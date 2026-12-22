// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package intel

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

func TestManagerLiveTier(t *testing.T) {
	community := newFixture(t)
	var comPub, livePub atomic.Value
	var gets atomic.Int32
	comPub.Store(community.write())
	comSrv := server(t, &comPub, &gets)

	live := *community
	live.feed.Tier, live.feed.Serial, live.ts.Serial = "network", 2, 2
	livePub.Store(live.write())
	edgeKey := "good"
	liveSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(PassHeader) != edgeKey {
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}
		http.ServeFile(w, r, filepath.Join(livePub.Load().(string), filepath.Base(r.URL.Path)))
	}))
	t.Cleanup(liveSrv.Close)

	passErr := error(nil)
	passCalls := 0
	var tier string
	dir := t.TempDir()
	m := &Manager{Dir: dir, URL: comSrv.URL + "/", LiveURL: liveSrv.URL + "/", Roots: community.roots(),
		Now: func() time.Time { return community.now },
		Pass: func(context.Context) (string, time.Time, error) {
			passCalls++
			return "good", community.now.Add(25 * time.Hour), passErr
		},
		OnUpdate: func(s *Set, _ *Verified) { tier = s.Tier }}
	ctx := context.Background()

	// 1. Entitled: the live tier, at its own (lower) serial.
	if _, err := m.Refresh(ctx); err != nil || tier != "network" {
		t.Fatalf("live: %v %s", err, tier)
	}
	// The pass is reused while it has over an hour left.
	m.Refresh(ctx)
	if passCalls != 1 {
		t.Fatalf("pass fetched %d times", passCalls)
	}
	// 2. Lapsed: the edge refuses the pass, the sensor falls back now.
	edgeKey = "rotated"
	if _, err := m.Refresh(ctx); err != nil || tier != "community" {
		t.Fatalf("fallback after refusal: %v %s", err, tier)
	}
	// 3. No live feed on the account: community, no error.
	passErr = ErrNoLiveFeed
	if _, err := m.Refresh(ctx); err != nil || tier != "community" {
		t.Fatalf("no live feed: %v %s", err, tier)
	}
	// 4. Back on the live feed, but someone serves an older live release:
	// refused, per-tier rollback protection still holds.
	passErr, edgeKey = nil, "good"
	old := live
	old.feed.Serial, old.ts.Serial = 1, 1
	livePub.Store(old.write())
	if _, err := m.Refresh(ctx); err == nil {
		t.Fatal("live rollback accepted after a stay on the community feed")
	}
	// 5. A community feed served at the live URL is refused.
	livePub.Store(community.write())
	if _, err := m.Refresh(ctx); err == nil {
		t.Fatal("wrong tier accepted at the live URL")
	}
	// 6. A newer live release is accepted and survives a restart.
	newer := live
	newer.feed.Serial, newer.ts.Serial = 3, 3
	livePub.Store(newer.write())
	if _, err := m.Refresh(ctx); err != nil || tier != "network" {
		t.Fatalf("newer live: %v %s", err, tier)
	}
	tier = ""
	m2 := &Manager{Dir: dir, Roots: community.roots(), Now: m.Now, OnUpdate: m.OnUpdate}
	if _, err := m2.Load(); err != nil || tier != "network" {
		t.Fatalf("reload: %v %s", err, tier)
	}
	st, _ := ReadState(dir)
	if st.FeedSerial != 5 || st.TierSerials["network"] != 3 || st.TierSerials["community"] != 5 {
		t.Fatalf("state %+v", st)
	}
	// A transient pass failure keeps a pass that is still valid.
	m.pass, m.passExpiry = "good", community.now.Add(30*time.Minute)
	passErr = errors.New("metrics server down")
	if _, err := m.Refresh(ctx); err != nil || tier != "network" {
		t.Fatalf("transient failure: %v %s", err, tier)
	}
}
