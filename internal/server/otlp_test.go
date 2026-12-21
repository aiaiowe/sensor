// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package server

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aiaiowe/sensor/internal/features"
	"github.com/aiaiowe/sensor/internal/rules"
	"github.com/aiaiowe/sensor/internal/store"
)

func newUsageRig(t *testing.T) (*Server, *httptest.Server, *bytes.Buffer, string, *time.Time) {
	t.Helper()
	dir := t.TempDir()
	eng, _ := rules.New(rules.Config{})
	x, _ := features.NewExtractor("t_0123456789abcdef", "s_0123456789abcdef", "0.1.0", bytes.Repeat([]byte{1}, 32))
	evPath := filepath.Join(dir, "evidence.jsonl")
	ev, err := store.Open(evPath)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(0, 1797840000000000000).UTC()
	spool := &bytes.Buffer{}
	s := &Server{Engine: eng, Extractor: x, Evidence: ev, Spool: spool, Token: []byte(token),
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Now: func() time.Time { return now }}
	s.EnableUsage()
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(func() { ts.Close(); ev.Close() })
	return s, ts, spool, evPath, &now
}

func postOTLP(t *testing.T, ts *httptest.Server, path string, body []byte, hdr map[string]string) int {
	t.Helper()
	req, _ := http.NewRequest("POST", ts.URL+path, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	for k, v := range hdr {
		if v == "" {
			req.Header.Del(k)
		} else {
			req.Header.Set(k, v)
		}
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode
}

// TestUsageEndToEnd sends Claude Code-shaped OTLP carrying canary content
// through the receiver and checks the egress spool: the numbers arrive,
// the canaries do not, and every record passes the contract.
func TestUsageEndToEnd(t *testing.T) {
	s, ts, spool, evPath, now := newUsageRig(t)
	logs, _ := os.ReadFile("../otlp/testdata/logs.json")
	metrics, _ := os.ReadFile("../otlp/testdata/metrics.json")
	if c := postOTLP(t, ts, "/v1/logs", logs, nil); c != 200 {
		t.Fatalf("logs: %d", c)
	}
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	zw.Write(metrics)
	zw.Close()
	if c := postOTLP(t, ts, "/v1/metrics", gz.Bytes(), map[string]string{"Content-Encoding": "gzip"}); c != 200 {
		t.Fatalf("metrics: %d", c)
	}
	*now = now.Add(5 * time.Minute)
	if n := s.FlushUsage(false); n != 3 {
		t.Fatalf("flushed %d records, want 3 (request, error and session buckets)", n)
	}
	out := spool.String()
	for _, canary := range []string{"canary-session-1", "canary.user@example.com", "CANARY", "AKIA", "Go"} {
		if strings.Contains(out, canary) {
			t.Errorf("canary %q leaked into egress: %s", canary, out)
		}
	}
	var tot features.Event
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		var e features.Event
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			t.Fatal(err)
		}
		if err := e.Validate(); err != nil {
			t.Errorf("spooled record fails contract: %v", err)
		}
		if e.Kind != features.KindUsage || e.EvidenceHash == "" {
			t.Errorf("bad record %+v", e)
		}
		tot.Requests += e.Requests
		tot.CostMicros += e.CostMicros
		tot.RateLimited += e.RateLimited
		tot.ActiveSecondsUser += e.ActiveSecondsUser
		tot.Commits += e.Commits
		tot.EditsAccepted += e.EditsAccepted
	}
	if tot.Requests != 1 || tot.CostMicros != 12300 || tot.RateLimited != 1 || tot.ActiveSecondsUser != 43 ||
		tot.Commits != 1 || tot.EditsAccepted != 3 {
		t.Errorf("totals wrong: %+v", tot)
	}
	// Local evidence keeps the raw session ID for the customer.
	if err := s.Evidence.Sync(); err != nil {
		t.Fatal(err)
	}
	f, _ := os.Open(evPath)
	defer f.Close()
	if n, err := store.Verify(f); err != nil || n != 3 {
		t.Errorf("evidence: %d records, %v", n, err)
	}
	b, _ := os.ReadFile(evPath)
	if !bytes.Contains(b, []byte("canary-session-1")) {
		t.Error("raw session ID should stay in local evidence")
	}
}

func TestOTLPGuards(t *testing.T) {
	_, ts, _, _, _ := newUsageRig(t)
	logs, _ := os.ReadFile("../otlp/testdata/logs.json")
	for name, tc := range map[string]struct {
		hdr  map[string]string
		want int
	}{
		"no token":    {map[string]string{"Authorization": ""}, 401},
		"wrong token": {map[string]string{"Authorization": "Bearer nope"}, 401},
		"browser":     {map[string]string{"Origin": "https://evil.example"}, 403},
		"protobuf":    {map[string]string{"Content-Type": "application/x-protobuf"}, 415},
		"deflate":     {map[string]string{"Content-Encoding": "deflate"}, 400},
	} {
		if c := postOTLP(t, ts, "/v1/logs", logs, tc.hdr); c != tc.want {
			t.Errorf("%s: status %d want %d", name, c, tc.want)
		}
	}
	if c := postOTLP(t, ts, "/v1/logs", []byte("{"), nil); c != 400 {
		t.Errorf("bad json: %d", c)
	}
}

func TestUsageOffByDefault(t *testing.T) {
	r := newRig(t, false)
	req, _ := http.NewRequest("POST", r.ts.URL+"/v1/logs", strings.NewReader("{}"))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 404 && resp.StatusCode != 405 {
		t.Errorf("OTLP route served without EnableUsage: %d", resp.StatusCode)
	}
	if r.srv.FlushUsage(true) != 0 {
		t.Error("flush without usage")
	}
}
