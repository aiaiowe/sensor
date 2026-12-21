// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package tlog

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

const origin = "metrics.test/ce-log/v1"

// fakeLog is a minimal log server that can misbehave on demand.
type fakeLog struct {
	mu       sync.Mutex
	key      ed25519.PrivateKey
	tree     Tree
	sensor   ed25519.PublicKey
	cosigs   int
	hideLast bool // serve a checkpoint without the newest leaf (forked view)
	fork     *Tree
}

func (f *fakeLog) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	q := r.URL.Query()
	n := func(k string) uint64 { v, _ := strconv.ParseUint(q.Get(k), 10, 64); return v }
	tree := &f.tree
	if f.fork != nil {
		tree = f.fork
	}
	proofOut := func(p []Hash, err error) {
		if err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		var out []string
		for _, h := range p {
			out = append(out, base64.StdEncoding.EncodeToString(h[:]))
		}
		json.NewEncoder(w).Encode(map[string][]string{"proof": out})
	}
	switch r.URL.Path {
	case "/log/v1/key":
		fmt.Fprintln(w, Verifier{Name: origin, Key: f.key.Public().(ed25519.PublicKey)}.String())
	case "/log/v1/checkpoint":
		size := tree.Size()
		if f.hideLast && size > 0 {
			size--
		}
		body := Checkpoint{Origin: origin, Size: size, Root: tree.Root(size)}.Body()
		io.WriteString(w, body+"\n"+SignLine(body, origin, f.key))
	case "/log/v1/proof/inclusion":
		proofOut(tree.InclusionProof(n("index"), n("size")))
	case "/log/v1/proof/consistency":
		proofOut(tree.ConsistencyProof(n("old"), n("size")))
	case "/v1/log/anchor", "/v1/log/cosign":
		body, _ := io.ReadAll(r.Body)
		sum := sha256.Sum256(body)
		msg := SignContext + "\n" + r.Header.Get("X-Aiaiowe-Sensor") + "\n" + r.Header.Get("X-Aiaiowe-Timestamp") + "\n" + hex.EncodeToString(sum[:])
		sig, _ := base64.StdEncoding.DecodeString(r.Header.Get("X-Aiaiowe-Signature"))
		if !ed25519.Verify(f.sensor, []byte(msg), sig) {
			http.Error(w, "unauthorized", 401)
			return
		}
		if r.URL.Path == "/v1/log/cosign" {
			f.cosigs++
			w.WriteHeader(204)
			return
		}
		if _, err := ParseAnchor(body); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		h := LeafHash(body)
		i := f.tree.Size()
		f.tree.Append(h)
		if f.fork != nil {
			f.fork.Append(h)
		}
		json.NewEncoder(w).Encode(map[string]any{"index": i, "leaf_hash": hex.EncodeToString(h[:])})
	default:
		http.NotFound(w, r)
	}
}

func (f *fakeLog) addOther(n int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i := 0; i < n; i++ {
		f.tree.Append(LeafHash([]byte(fmt.Sprintf("other-%d-%d", f.tree.Size(), i))))
	}
}

type wrig struct {
	f     *fakeLog
	w     *Witness
	now   time.Time
	finds []string
	dir   string
	seq   uint64
}

func newWRig(t *testing.T) *wrig {
	_, logKey, _ := ed25519.GenerateKey(rand.Reader)
	spub, spriv, _ := ed25519.GenerateKey(rand.Reader)
	f := &fakeLog{key: logKey, sensor: spub}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	r := &wrig{f: f, now: time.Date(2026, 12, 21, 15, 10, 0, 0, time.UTC), dir: t.TempDir()}
	r.w = &Witness{
		Client:    &Client{Base: srv.URL, SensorID: "s_aaaaaaaaaaaaaaaa", Key: spriv, Now: func() time.Time { return r.now }},
		Origin:    origin,
		StatePath: filepath.Join(r.dir, "tlog-state.json"),
		Receipts:  filepath.Join(r.dir, "tlog-receipts.jsonl"),
		Head: func() (uint64, string, error) {
			r.seq += 10
			h := sha256.Sum256([]byte(fmt.Sprint(r.seq)))
			return r.seq, hex.EncodeToString(h[:]), nil
		},
		Finding: func(rule, detail string) { r.finds = append(r.finds, rule) },
		Now:     func() time.Time { return r.now },
	}
	return r
}

func TestWitnessHappyPath(t *testing.T) {
	r := newWRig(t)
	ctx := context.Background()
	r.f.addOther(3)
	if err := r.w.Step(ctx); err != nil {
		t.Fatal(err)
	}
	// Same hour: no second anchor.
	r.f.addOther(2)
	if err := r.w.Step(ctx); err != nil {
		t.Fatal(err)
	}
	if r.f.tree.Size() != 6 {
		t.Fatalf("anchored twice in one hour: size %d", r.f.tree.Size())
	}
	r.now = r.now.Add(time.Hour)
	r.f.addOther(4)
	if err := r.w.Step(ctx); err != nil {
		t.Fatal(err)
	}
	if len(r.finds) != 0 || r.f.cosigs != 3 {
		t.Fatalf("findings %v, cosigs %d", r.finds, r.f.cosigs)
	}
	s, _ := r.w.load()
	if s.Included != 2 || len(s.Pending) != 0 || s.Size != 11 {
		t.Fatalf("state %+v", s)
	}
	// Receipts verify offline.
	fh, _ := os.Open(r.w.Receipts)
	defer fh.Close()
	sc := bufio.NewScanner(fh)
	n := 0
	for sc.Scan() {
		var rc Receipt
		json.Unmarshal(sc.Bytes(), &rc)
		if err := VerifyReceipt(rc, s.LogKey); err != nil {
			t.Fatalf("receipt %d: %v", n, err)
		}
		n++
	}
	if n != 2 {
		t.Fatalf("%d receipts", n)
	}
}

func TestWitnessCatchesSplitViewAndRollback(t *testing.T) {
	r := newWRig(t)
	ctx := context.Background()
	r.f.addOther(5)
	if err := r.w.Step(ctx); err != nil {
		t.Fatal(err)
	}
	// The server now shows a fork: same prefix length rewritten.
	fork := &Tree{}
	for i := 0; i < 8; i++ {
		fork.Append(LeafHash([]byte(fmt.Sprintf("forged-%d", i))))
	}
	r.f.mu.Lock()
	r.f.fork = fork
	r.f.mu.Unlock()
	cos := r.f.cosigs
	if err := r.w.Step(ctx); err == nil || !strings.Contains(err.Error(), "split view") {
		t.Fatalf("fork not caught: %v", err)
	}
	if r.f.cosigs != cos {
		t.Fatal("cosigned a forked checkpoint")
	}
	if len(r.finds) != 1 || r.finds[0] != RuleSplitView {
		t.Fatalf("findings %v", r.finds)
	}
	// Halted: stays halted even if the server goes back to the true view.
	r.f.mu.Lock()
	r.f.fork = nil
	r.f.mu.Unlock()
	if err := r.w.Step(ctx); err == nil || r.f.cosigs != cos {
		t.Fatal("witness resumed cosigning after a split view")
	}

	// Rollback on a fresh witness.
	r2 := newWRig(t)
	r2.f.addOther(5)
	if err := r2.w.Step(ctx); err != nil {
		t.Fatal(err)
	}
	r2.f.mu.Lock()
	r2.f.hideLast = true
	r2.f.mu.Unlock()
	if err := r2.w.Step(ctx); err == nil || len(r2.finds) != 1 || r2.finds[0] != RuleRollback {
		t.Fatalf("rollback not caught: %v %v", err, r2.finds)
	}
}

func TestWitnessRefusesWrongKey(t *testing.T) {
	r := newWRig(t)
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	r.w.PinnedKey = Verifier{Name: origin, Key: other.Public().(ed25519.PublicKey)}.String()
	if err := r.w.Step(context.Background()); err == nil || len(r.finds) != 1 || r.finds[0] != RuleBadSig {
		t.Fatalf("wrong log key accepted: %v %v", err, r.finds)
	}
	if r.f.cosigs != 0 {
		t.Fatal("cosigned under the wrong key")
	}
}
