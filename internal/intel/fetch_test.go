// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package intel

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

// server publishes whatever directory pub points at, counting feed fetches.
func server(t *testing.T, pub *atomic.Value, feedGets *atomic.Int32) *httptest.Server {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/"+FeedFile {
			feedGets.Add(1)
		}
		http.ServeFile(w, r, filepath.Join(pub.Load().(string), filepath.Base(r.URL.Path)))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestManagerRefresh(t *testing.T) {
	f := newFixture(t)
	var pub atomic.Value
	var feedGets atomic.Int32
	pub.Store(f.write())
	srv := server(t, &pub, &feedGets)

	var got *Set
	dir := t.TempDir()
	m := &Manager{Dir: dir, URL: srv.URL + "/", Roots: f.roots(), Client: srv.Client(),
		Now: func() time.Time { return f.now }, OnUpdate: func(s *Set, _ *Verified) { got = s }}

	if v, err := m.Load(); v != nil || err != nil {
		t.Fatalf("empty dir: %v %v", v, err)
	}
	if _, err := m.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got == nil || got.Serial != 5 || len(got.MatchHost("evil.example")) != 1 {
		t.Fatal("set not delivered")
	}

	// Same feed, new timestamp: the body is reused, not downloaded again.
	f.ts.Expires = f.now.Add(48 * time.Hour)
	pub.Store(f.write())
	if _, err := m.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	if n := feedGets.Load(); n != 1 {
		t.Errorf("feed downloaded %d times, want 1", n)
	}

	// A rolled-back feed is refused and the current one stays.
	f2 := *f
	f2.feed.Serial, f2.ts.Serial = 4, 4
	pub.Store(f2.write())
	if _, err := m.Refresh(context.Background()); err == nil {
		t.Fatal("rollback accepted")
	}
	// A tampered body for a new feed is refused too.
	f3 := *f
	f3.feed.Serial, f3.ts.Serial = 6, 6
	bad := f3.write()
	must(t, os.WriteFile(filepath.Join(bad, FeedFile), []byte(`{"type":"x"}`), 0o600))
	pub.Store(bad)
	if _, err := m.Refresh(context.Background()); err == nil {
		t.Fatal("tampered feed accepted")
	}

	// After a restart the verified feed loads from disk.
	got = nil
	m2 := &Manager{Dir: dir, Roots: f.roots(), Now: m.Now, OnUpdate: m.OnUpdate}
	if _, err := m2.Load(); err != nil || got == nil || got.Serial != 5 {
		t.Fatalf("reload: %v", err)
	}
	entries, _ := os.ReadDir(dir)
	feeds := 0
	for _, e := range entries {
		if e.IsDir() {
			feeds++
		}
	}
	if feeds != 1 {
		t.Errorf("%d feed directories left, want 1", feeds)
	}
}

func TestCheckURL(t *testing.T) {
	for u, ok := range map[string]bool{
		"https://intel.aiaiowe.uk/v0/": true,
		"http://127.0.0.1:8080/":       true,
		"http://intel.aiaiowe.uk/":     false,
		"file:///etc/":                 false,
	} {
		if (CheckURL(u) == nil) != ok {
			t.Errorf("CheckURL(%q) ok=%v", u, !ok)
		}
	}
}
