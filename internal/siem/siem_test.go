// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package siem

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/aiaiowe/sensor/internal/features"
)

func finding() *Finding {
	return &Finding{
		Event: features.Event{
			SchemaVersion: features.SchemaVersion, EventID: "1b4e28ba-2fa1-41d2-883f-0016d3cca427",
			TenantID: "t_0123456789abcdef", SensorID: "s_0123456789abcdef", SensorVersion: "0.1.0",
			Time: "2026-12-19T18:00:00Z", Kind: features.KindToolCall, HookEvent: "PreToolUse",
			ToolName: "Bash", ToolClass: "shell", Decision: "deny",
			RuleIDs: []string{"aiw.egress.unknown_host", "aiw.bash.pipe_to_shell"}, RiskScore: 80,
		},
		Reasons: []string{"a=b|c"},
	}
}

func TestCEF(t *testing.T) {
	s := FormatSyslog(finding(), "dev1", "0.1.0")
	if !strings.HasPrefix(s, "<163>1 2026-12-19T18:00:00Z dev1 aiaiowe-sensor - - - CEF:0|AIAIOWE|sensor|0.1.0|aiw.bash.pipe_to_shell|") {
		t.Errorf("header: %s", s)
	}
	if !strings.Contains(s, `msg=a\=b|c`) {
		t.Errorf("extension escaping: %s", s)
	}
	if !strings.Contains(s, "rt=1797703200000 ") || strings.Contains(s, "cs4=") {
		t.Errorf("rt or empty fields: %s", s)
	}
	if !strings.Contains(s, "|8|") {
		t.Errorf("severity: %s", s)
	}
}

func TestOCSFShape(t *testing.T) {
	o := OCSF(finding(), "0.1.0")
	if o["class_uid"] != 2004 || o["type_uid"] != 200401 || o["severity_id"] != 5 || o["action_id"] != 2 {
		t.Errorf("ocsf core fields: %v", o)
	}
	if o["time"] != int64(1797703200000) {
		t.Errorf("time ms: %v", o["time"])
	}
}

func TestWebhookSigned(t *testing.T) {
	secret := strings.Repeat("s", 32)
	t.Setenv("HOOK_SECRET", secret)
	got := make(chan bool, 1)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		want := "sha256=" + Sign([]byte(secret), r.Header.Get("X-AIAIOWE-Timestamp"), body)
		var o map[string]any
		got <- r.Header.Get("X-AIAIOWE-Signature") == want && json.Unmarshal(body, &o) == nil
	}))
	defer ts.Close()
	if _, err := New(Config{Webhook: &WebhookConfig{URL: "http://siem.example.com/in", SecretEnv: "HOOK_SECRET"}}, "0.1.0", slog.New(slog.NewTextHandler(io.Discard, nil))); err == nil {
		t.Fatal("plain http to a remote host should be refused")
	}
	x, err := New(Config{Webhook: &WebhookConfig{URL: ts.URL, SecretEnv: "HOOK_SECRET"}}, "0.1.0", slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	f := finding()
	x.Submit(f)
	select {
	case ok := <-got:
		if !ok {
			t.Fatal("bad signature or body")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("webhook not called")
	}
	x.Close()
}

// TestOnlyHostNamesLeave: a piece of a command in the list of hosts stays here.
func TestOnlyHostNamesLeave(t *testing.T) {
	x := &Exporter{q: make(chan *Finding, 1), cfg: Config{IncludeLocalContext: true}}
	f := finding()
	f.DestHosts = []string{"$(cat notes | head", "a b.example", "x.example/path", "(unreadable)", "", "-o", "fe80::1%a b c", "docs.example", "192.0.2.1", "2001:db8::1"}
	x.Submit(f)
	got := <-x.q
	if want := []string{"docs.example", "192.0.2.1", "2001:db8::1"}; !slices.Equal(got.DestHosts, want) {
		t.Errorf("hosts %q, want %q", got.DestHosts, want)
	}
	if h := OCSF(got, "0.1.0")["dst_endpoint"]; fmt.Sprint(h) != "map[hostname:docs.example]" {
		t.Errorf("the finding names %v", h)
	}
}

func TestQueueNeverBlocks(t *testing.T) {
	x := &Exporter{q: make(chan *Finding, 1), cfg: Config{IncludeLocalContext: false}}
	x.sinks = []Sink{blockingSink{}}
	start := time.Now()
	for i := 0; i < 1000; i++ {
		x.Submit(finding())
	}
	if time.Since(start) > 100*time.Millisecond {
		t.Fatal("Submit blocked the caller")
	}
	if x.Dropped() != 999 {
		t.Fatalf("dropped %d want 999", x.Dropped())
	}
}

type blockingSink struct{}

func (blockingSink) Send(ctx context.Context, _ *Finding) error { <-ctx.Done(); return ctx.Err() }
func (blockingSink) Close() error                               { return nil }
