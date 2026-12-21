// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package upload

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
)

type fakeServer struct {
	mu     sync.Mutex
	pub    ed25519.PublicKey
	status int
	got    []string
}

func (f *fakeServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	body, _ := io.ReadAll(r.Body)
	ts, _ := strconv.ParseInt(r.Header.Get(HeaderTimestamp), 10, 64)
	sig, _ := base64.StdEncoding.DecodeString(r.Header.Get(HeaderSignature))
	if r.URL.Path != IngestPath || !ed25519.Verify(f.pub, SigningMessage(r.Header.Get(HeaderSensor), ts, body), sig) {
		http.Error(w, "bad signature", 401)
		return
	}
	zr, err := gzip.NewReader(bytes.NewReader(body))
	if err != nil {
		http.Error(w, "gzip", 400)
		return
	}
	plain, _ := io.ReadAll(zr)
	if f.status != 0 {
		http.Error(w, "nope", f.status)
		return
	}
	f.got = append(f.got, strings.Split(strings.TrimSpace(string(plain)), "\n")...)
}

func rig(t *testing.T) (*Uploader, *fakeServer, string) {
	t.Helper()
	dir := t.TempDir()
	key, err := LoadOrCreateKey(filepath.Join(dir, "upload.key"))
	if err != nil {
		t.Fatal(err)
	}
	fs := &fakeServer{pub: key.Public().(ed25519.PublicKey)}
	ts := httptest.NewServer(fs)
	t.Cleanup(ts.Close)
	spool := filepath.Join(dir, "egress.jsonl")
	u := &Uploader{Cfg: Config{URL: ts.URL, BatchMax: 2},
		Spools: []string{spool}, SensorID: "s_0123456789abcdef", Key: key, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	return u, fs, spool
}

func appendSpool(t *testing.T, path, s string) {
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	f.WriteString(s)
	f.Close()
}

func TestSendsCompleteLinesInBatches(t *testing.T) {
	u, fs, spool := rig(t)
	ctx := context.Background()
	if n, err := u.SendOnce(ctx); n != 0 || err != nil {
		t.Fatalf("missing spool: %d %v", n, err)
	}
	appendSpool(t, spool, `{"a":1}`+"\n"+`{"a":2}`+"\n"+`{"a":3}`+"\n"+`{"a":4,"partial`)
	for i, want := range []int{2, 1, 0} {
		n, err := u.SendOnce(ctx)
		if err != nil || n != want {
			t.Fatalf("send %d: %d %v, want %d", i, n, err, want)
		}
	}
	appendSpool(t, spool, "}\n")
	if n, _ := u.SendOnce(ctx); n != 1 {
		t.Fatalf("finished line not sent: %d", n)
	}
	if len(fs.got) != 4 || fs.got[3] != `{"a":4,"partial}` {
		t.Errorf("server got %q", fs.got)
	}
	b, _ := os.ReadFile(spool)
	if off := off(u); off != int64(len(b)) {
		t.Errorf("offset %d, spool %d bytes", off, len(b))
	}
}

func TestServerErrorsKeepOffset(t *testing.T) {
	u, fs, spool := rig(t)
	appendSpool(t, spool, "{}\n")
	fs.status = 503
	if _, err := u.SendOnce(context.Background()); err == nil || off(u) != 0 {
		t.Fatal("5xx must keep the record for a retry")
	}
	fs.status = 401
	if _, err := u.SendOnce(context.Background()); err != ErrAuth || off(u) != 0 {
		t.Fatalf("401: %v", err)
	}
	fs.status = 400
	if n, err := u.SendOnce(context.Background()); err != nil || n != 1 || off(u) != 3 || u.Stats()["upload_rejected"] != 1 {
		t.Fatalf("400 must skip and count: %d %v", n, err)
	}
}

func TestWrongKeyRefused(t *testing.T) {
	u, _, spool := rig(t)
	_, other, _ := ed25519.GenerateKey(nil)
	u.Key = other
	appendSpool(t, spool, "{}\n")
	if _, err := u.SendOnce(context.Background()); err != ErrAuth {
		t.Fatalf("got %v", err)
	}
}

func TestTruncatedSpoolRestarts(t *testing.T) {
	u, fs, spool := rig(t)
	appendSpool(t, spool, "{}\n{}\n")
	u.SendOnce(context.Background())
	os.WriteFile(spool, []byte("{\"new\":1}\n"), 0o600)
	if n, _ := u.SendOnce(context.Background()); n != 1 || fs.got[len(fs.got)-1] != `{"new":1}` {
		t.Fatalf("after truncation: %d %q", n, fs.got)
	}
}

func TestEnroll(t *testing.T) {
	key, _ := LoadOrCreateKey(filepath.Join(t.TempDir(), "k"))
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req EnrollRequest
		json.NewDecoder(r.Body).Decode(&req)
		pub, _ := base64.StdEncoding.DecodeString(req.PublicKey)
		if r.URL.Path != EnrollPath || req.Code != "ABCD-1234" || !bytes.Equal(pub, key.Public().(ed25519.PublicKey)) {
			http.Error(w, "bad code", 403)
			return
		}
		json.NewEncoder(w).Encode(EnrollResponse{TenantID: "t_abcdefabcdef0123"})
	}))
	defer ts.Close()
	got, err := Enroll(context.Background(), nil, ts.URL, "ABCD-1234", "s_0123456789abcdef", "0.1.0", key)
	if err != nil || got != "t_abcdefabcdef0123" {
		t.Fatalf("%q %v", got, err)
	}
	if _, err := Enroll(context.Background(), nil, ts.URL, "wrong", "s_0123456789abcdef", "0.1.0", key); err == nil {
		t.Error("bad code accepted")
	}
}

func TestCheckURL(t *testing.T) {
	for u, ok := range map[string]bool{"https://metrics.aiaiowe.uk": true, "http://127.0.0.1:8080": true,
		"http://metrics.aiaiowe.uk": false, "https://user:pw@metrics.aiaiowe.uk": false, "ftp://x": false} {
		if (CheckURL(u) == nil) != ok {
			t.Errorf("CheckURL(%q) ok=%v", u, !ok)
		}
	}
}

func TestKeyFileMode(t *testing.T) {
	p := filepath.Join(t.TempDir(), "k")
	k1, _ := LoadOrCreateKey(p)
	k2, _ := LoadOrCreateKey(p)
	st, _ := os.Stat(p)
	if !k1.Equal(k2) || st.Mode().Perm() != 0o600 {
		t.Errorf("key not stable or mode %v", st.Mode())
	}
}

func off(u *Uploader) int64 {
	n, _ := readState(u.Spools[0] + ".offset")
	return n
}

func TestTwoSpools(t *testing.T) {
	u, fs, spool := rig(t)
	k := filepath.Join(filepath.Dir(spool), "kernel-egress.jsonl")
	u.Spools = append(u.Spools, k)
	appendSpool(t, spool, "{\"h\":1}\n")
	appendSpool(t, k, "{\"k\":1}\n")
	if n, err := u.SendOnce(context.Background()); n != 2 || err != nil || len(fs.got) != 2 {
		t.Fatalf("%d %v %q", n, err, fs.got)
	}
}
