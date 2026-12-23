// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package orgpolicy

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/aiaiowe/sensor/internal/upload"
)

// bundleFrom packs a rig-written policy directory as the service would.
func bundleFrom(t *testing.T, dir string) Bundle {
	t.Helper()
	rd := func(n string) []byte {
		b, err := os.ReadFile(filepath.Join(dir, n))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	var aps []Approval
	if err := json.Unmarshal(rd(ApprovalsFile), &aps); err != nil {
		t.Fatal(err)
	}
	return Bundle{
		Delegation: base64.StdEncoding.EncodeToString(rd(DelegationFile)), DelegationSig: string(rd(DelegationFile + SigSuffix)),
		Policy: base64.StdEncoding.EncodeToString(rd(PolicyFile)), PolicySig: string(rd(PolicyFile + SigSuffix)),
		Approvals: aps,
	}
}

type fakeService struct {
	mu      sync.Mutex
	pub     ed25519.PublicKey
	bundle  *Bundle
	serials []uint64
	status  int
	t       *testing.T
}

func (f *fakeService) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.URL.Path != upload.PolicySyncPath || r.Method != http.MethodPost {
		http.NotFound(w, r)
		return
	}
	body, _ := io.ReadAll(r.Body)
	ts, _ := strconv.ParseInt(r.Header.Get(upload.HeaderTimestamp), 10, 64)
	sig, _ := base64.StdEncoding.DecodeString(r.Header.Get(upload.HeaderSignature))
	if !ed25519.Verify(f.pub, upload.SigningMessageFor(upload.PolicySignContext, r.Header.Get(upload.HeaderSensor), ts, body), sig) {
		http.Error(w, "bad signature", http.StatusUnauthorized)
		return
	}
	var req SyncRequest
	if err := json.Unmarshal(body, &req); err != nil {
		http.Error(w, "bad body", http.StatusBadRequest)
		return
	}
	f.serials = append(f.serials, req.Serial)
	if f.status != 0 {
		w.WriteHeader(f.status)
		return
	}
	if f.bundle == nil {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	json.NewEncoder(w).Encode(f.bundle)
}

func newManager(t *testing.T, r *rig) (*Manager, *fakeService, func()) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	f := &fakeService{pub: pub, t: t}
	srv := httptest.NewServer(f)
	m := &Manager{Dir: t.TempDir(), URL: srv.URL, SensorID: "s_test", Version: "test", Key: priv,
		Trust: r.trust, Client: srv.Client(), Now: func() time.Time { return r.now }}
	return m, f, srv.Close
}

func TestManagerRefresh(t *testing.T) {
	r := newRig(t)
	m, f, done := newManager(t, r)
	defer done()

	// Nothing published yet.
	if v, err := m.Refresh(context.Background()); err != nil || v != nil {
		t.Fatalf("empty service: %v %v", v, err)
	}

	dir, _ := r.write(r.policy(3), r.admins[0])
	b := bundleFrom(t, dir)
	f.bundle = &b
	var updates int
	m.OnUpdate = func(*Verified) { updates++ }
	type change struct{ prev, next uint64 }
	var changes []change
	m.OnChange = func(prev, next *Verified) {
		c := change{next: next.Policy.Serial}
		if prev != nil {
			c.prev = prev.Policy.Serial
		}
		changes = append(changes, c)
	}
	v, err := m.Refresh(context.Background())
	if err != nil || v == nil || v.Policy.Serial != 3 {
		t.Fatalf("refresh: %v %v", v, err)
	}
	if updates != 1 || len(changes) != 1 || changes[0] != (change{0, 3}) {
		t.Fatalf("updates = %d, changes = %v", updates, changes)
	}
	// Same policy again: no new directory, no update.
	if _, err := m.Refresh(context.Background()); err != nil || updates != 1 {
		t.Fatalf("resend: %v updates=%d", err, updates)
	}
	if got := f.serials[len(f.serials)-1]; got != 3 {
		t.Fatalf("sensor sent serial %d, want 3", got)
	}
	ents, _ := os.ReadDir(m.Dir)
	var dirs int
	for _, e := range ents {
		if e.IsDir() {
			dirs++
		}
	}
	if dirs != 1 {
		t.Fatalf("%d policy directories left", dirs)
	}

	// A fresh manager on the same directory loads it from disk.
	m2 := &Manager{Dir: m.Dir, Trust: r.trust, Now: m.Now}
	if v, err := m2.Load(); err != nil || v == nil || v.Policy.Serial != 3 {
		t.Fatalf("load: %v %v", v, err)
	}

	// Rollback to an older serial is refused and serial 3 stays.
	old, _ := r.write(r.policy(2), r.admins[0])
	ob := bundleFrom(t, old)
	f.bundle = &ob
	if _, err := m.Refresh(context.Background()); err == nil {
		t.Fatal("rollback accepted")
	}
	if m.Last().Policy.Serial != 3 {
		t.Fatal("rollback replaced the policy")
	}

	// Tampered policy bytes are refused.
	tb := b
	tb.Policy = base64.StdEncoding.EncodeToString([]byte(`{"type":"aiaiowe.policy.v0"}`))
	f.bundle = &tb
	if _, err := m.Refresh(context.Background()); err == nil {
		t.Fatal("tampered bundle accepted")
	}

	// A Check veto keeps the old policy.
	nb, _ := r.write(r.policy(4), r.admins[0])
	nbb := bundleFrom(t, nb)
	f.bundle = &nbb
	m.Check = func(*Verified) error { return errors.New("veto") }
	if _, err := m.Refresh(context.Background()); err == nil || m.Last().Policy.Serial != 3 {
		t.Fatal("vetoed policy accepted")
	}
	m.Check = nil
	if v, err := m.Refresh(context.Background()); err != nil || v.Policy.Serial != 4 {
		t.Fatalf("serial 4: %v %v", v, err)
	}
	// Only accepted policies are reported, each with the one it replaced.
	if len(changes) != 2 || changes[1] != (change{3, 4}) {
		t.Fatalf("changes = %v", changes)
	}

	// Service errors keep the policy in force.
	f.status = http.StatusInternalServerError
	if v, err := m.Refresh(context.Background()); err == nil || v == nil || v.Policy.Serial != 4 {
		t.Fatalf("500: %v %v", v, err)
	}
}

func TestManagerStaleOnExpiry(t *testing.T) {
	r := newRig(t)
	m, f, done := newManager(t, r)
	defer done()
	dir, _ := r.write(r.policy(1), r.admins[0])
	b := bundleFrom(t, dir)
	f.bundle = &b
	if _, err := m.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	f.bundle = nil
	r.now = r.now.Add(30 * 24 * time.Hour)
	v, err := m.Refresh(context.Background())
	if err != nil || v == nil || !v.Stale {
		t.Fatalf("expected stale policy kept: %v %v", v, err)
	}
}

func TestManagerRefusesPlainHTTP(t *testing.T) {
	r := newRig(t)
	m := &Manager{Dir: t.TempDir(), URL: "http://example.com", Trust: r.trust}
	if _, err := m.Refresh(context.Background()); err == nil {
		t.Fatal("plain http accepted")
	}
}
