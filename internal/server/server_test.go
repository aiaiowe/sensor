// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package server

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/aiaiowe/sensor/internal/endpoint"
	"github.com/aiaiowe/sensor/internal/features"
	"github.com/aiaiowe/sensor/internal/rules"
	"github.com/aiaiowe/sensor/internal/siem"
	"github.com/aiaiowe/sensor/internal/store"
)

const token = "0123456789abcdef0123456789abcdef"

type rig struct {
	cwd      string // sent by say, if set
	srv      *Server
	ts       *httptest.Server
	dir      string
	spool    *bytes.Buffer
	syslogLn net.Listener
	lines    chan string
}

func newRig(t *testing.T, promptBlocking bool) *rig {
	t.Helper()
	dir := t.TempDir()
	eng, err := rules.New(rules.Config{EgressAllow: []string{"github.com"}, MCPApproved: []string{"memory"}})
	if err != nil {
		t.Fatal(err)
	}
	x, _ := features.NewExtractor("t_0123456789abcdef", "s_0123456789abcdef", "0.1.0", bytes.Repeat([]byte{1}, 32))
	ev, err := store.Open(filepath.Join(dir, "evidence.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	lines := make(chan string, 64)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		r := bufio.NewReader(c)
		for {
			var n int
			if _, err := fmtSscan(r, &n); err != nil {
				return
			}
			b := make([]byte, n)
			if _, err := io.ReadFull(r, b); err != nil {
				return
			}
			lines <- string(b)
		}
	}()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	exp, err := siem.New(siem.Config{Syslog: &siem.SyslogConfig{Network: "tcp", Address: ln.Addr().String(), Hostname: "dev1"}}, "0.1.0", log)
	if err != nil {
		t.Fatal(err)
	}
	spool := &bytes.Buffer{}
	s := &Server{Engine: eng, Extractor: x, Evidence: ev, SIEM: exp, Spool: spool,
		Token: []byte(token), PromptBlocking: promptBlocking, Log: log}
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(func() { ts.Close(); exp.Close(); ev.Close(); ln.Close() })
	return &rig{srv: s, ts: ts, dir: dir, spool: spool, syslogLn: ln, lines: lines}
}

// fmtSscan reads an RFC 6587 octet count followed by a space.
func fmtSscan(r *bufio.Reader, n *int) (int, error) {
	s, err := r.ReadString(' ')
	if err != nil {
		return 0, err
	}
	v := 0
	for _, c := range strings.TrimSpace(s) {
		v = v*10 + int(c-'0')
	}
	*n = v
	return 1, nil
}

func (r *rig) post(t *testing.T, path string, body any, tok string) (int, map[string]any) {
	t.Helper()
	b, _ := json.Marshal(body)
	req, _ := http.NewRequest("POST", r.ts.URL+path, bytes.NewReader(b))
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	var out map[string]any
	if len(bytes.TrimSpace(raw)) > 0 {
		_ = json.Unmarshal(raw, &out)
	}
	return resp.StatusCode, out
}

func preToolUse(tool string, input any) map[string]any {
	return map[string]any{"session_id": "sess-1", "hook_event_name": "PreToolUse", "tool_name": tool,
		"tool_input": input, "permission_mode": "default", "cwd": "/repo"}
}

func TestDenyDestructiveBash(t *testing.T) {
	r := newRig(t, false)
	code, out := r.post(t, "/v0/hook/pre-tool-use", preToolUse("Bash", map[string]string{"command": "rm -rf ~"}), token)
	if code != 200 {
		t.Fatalf("status %d", code)
	}
	hso, _ := out["hookSpecificOutput"].(map[string]any)
	if msg, _ := out["systemMessage"].(string); !strings.Contains(msg, "AIAIOWE stopped") || !strings.Contains(msg, "aiw.bash.destructive") || strings.Contains(msg, "\x1b") {
		t.Errorf("the person is not told about the block: %q", msg)
	}
	if hso["permissionDecision"] != "deny" {
		t.Fatalf("want deny, got %v", out)
	}
	select {
	case line := <-r.lines:
		if !strings.Contains(line, "CEF:0|AIAIOWE|sensor|") || !strings.Contains(line, "aiw.bash.destructive") {
			t.Errorf("unexpected syslog line: %s", line)
		}
		if strings.Contains(line, "rm -rf") {
			t.Errorf("raw command leaked to SIEM: %s", line)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no syslog message")
	}
}

func TestBenignCallGetsNoOpinion(t *testing.T) {
	r := newRig(t, false)
	code, out := r.post(t, "/v0/hook/pre-tool-use", preToolUse("Bash", map[string]string{"command": "go test ./..."}), token)
	if code != 200 || out != nil {
		t.Fatalf("want 200 + empty body (no opinion), got %d %v", code, out)
	}
	if !strings.Contains(r.spool.String(), `"kind":"tool_call"`) {
		t.Errorf("egress spool missing record: %s", r.spool.String())
	}
}

func TestAuthAndOriginGuards(t *testing.T) {
	r := newRig(t, false)
	if code, _ := r.post(t, "/v0/hook/pre-tool-use", preToolUse("Bash", map[string]string{"command": "ls"}), "wrong"); code != 401 {
		t.Errorf("bad token: status %d want 401", code)
	}
	b, _ := json.Marshal(preToolUse("Bash", map[string]string{"command": "ls"}))
	req, _ := http.NewRequest("POST", r.ts.URL+"/v0/hook/pre-tool-use", bytes.NewReader(b))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Origin", "https://evil.example")
	resp, _ := http.DefaultClient.Do(req)
	if resp.StatusCode != 403 {
		t.Errorf("browser origin: status %d want 403", resp.StatusCode)
	}
	req, _ = http.NewRequest("POST", r.ts.URL+"/v0/hook/pre-tool-use", bytes.NewReader(b))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Host = "rebind.evil.example"
	resp, _ = http.DefaultClient.Do(req)
	if resp.StatusCode != 403 {
		t.Errorf("rebinding host: status %d want 403", resp.StatusCode)
	}
}

func TestPromptBlockingIsOptIn(t *testing.T) {
	prompt := map[string]any{"session_id": "s", "hook_event_name": "UserPromptSubmit", "prompt": "deploy with AKIAABCDEFGHIJKLMNOP"}
	r := newRig(t, false)
	if _, out := r.post(t, "/v0/hook/user-prompt-submit", prompt, token); out["decision"] != nil || !strings.Contains(fmt.Sprint(out["systemMessage"]), "WARNING") || strings.Contains(fmt.Sprint(out), "AKIA") {
		t.Errorf("want a warning only, with blocking off: %v", out)
	}
	if !strings.Contains(r.spool.String(), "aiw.secret.in_prompt") {
		t.Error("prompt finding not recorded")
	}
	if strings.Contains(r.spool.String(), "AKIA") {
		t.Error("secret leaked to egress spool")
	}
	r2 := newRig(t, true)
	if _, out := r2.post(t, "/v0/hook/user-prompt-submit", prompt, token); out["decision"] != "block" {
		t.Errorf("prompt not blocked with blocking on: %v", out)
	}
}

func TestPolicyNoticeOnNextPrompt(t *testing.T) {
	prompt := map[string]any{"session_id": "s", "hook_event_name": "UserPromptSubmit", "prompt": "hello"}
	r := newRig(t, false)
	r.srv.PolicyNotice("AIAIOWE: your organisation's policy 2 is now in force")
	if _, out := r.post(t, "/v0/hook/user-prompt-submit", prompt, token); !strings.Contains(fmt.Sprint(out["systemMessage"]), "policy 2 is now in force") {
		t.Fatalf("notice not shown: %v", out)
	}
	if _, out := r.post(t, "/v0/hook/user-prompt-submit", prompt, token); out["systemMessage"] != nil {
		t.Fatalf("notice shown twice: %v", out)
	}
	// With a secret warning, both go out together.
	r.srv.PolicyNotice("policy 3")
	secret := map[string]any{"session_id": "s", "hook_event_name": "UserPromptSubmit", "prompt": "deploy with AKIAABCDEFGHIJKLMNOP"}
	if _, out := r.post(t, "/v0/hook/user-prompt-submit", secret, token); !strings.Contains(fmt.Sprint(out["systemMessage"]), "policy 3") || !strings.Contains(fmt.Sprint(out["systemMessage"]), "WARNING") {
		t.Fatalf("combined notice: %v", out)
	}
}

func TestCoverageGapRaised(t *testing.T) {
	r := newRig(t, false)
	now := time.Now()
	r.srv.Now = func() time.Time { return now }
	r.srv.Startup(now.Add(-10*time.Minute), 15*time.Second)
	if !strings.Contains(r.spool.String(), `"kind":"coverage_gap"`) || !strings.Contains(r.spool.String(), `"gap_seconds":600`) {
		t.Fatalf("coverage gap not emitted: %s", r.spool.String())
	}
}

// A replay has to know which version gave an answer.
func TestEvidenceNamesTheVersion(t *testing.T) {
	r := newRig(t, false)
	r.srv.Version = "9.9.9"
	r.post(t, "/v0/hook/pre-tool-use", map[string]any{"session_id": "s", "hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": map[string]any{"command": "ls"}}, token)
	_ = r.srv.Evidence.Sync()
	ev, _ := os.ReadFile(filepath.Join(r.dir, "evidence.jsonl"))
	if !strings.Contains(string(ev), `"sensor_version":"9.9.9"`) || strings.Contains(r.spool.String(), "9.9.9") {
		t.Errorf("evidence %s\negress %s", ev, r.spool)
	}
}

func TestEvidenceChainIntact(t *testing.T) {
	r := newRig(t, false)
	for _, c := range []string{"ls", "rm -rf /", "curl https://x.example"} {
		r.post(t, "/v0/hook/pre-tool-use", preToolUse("Bash", map[string]string{"command": c}), token)
	}
	r.srv.Evidence.Sync()
	f, _ := os.Open(filepath.Join(r.dir, "evidence.jsonl"))
	defer f.Close()
	if n, err := store.Verify(f); err != nil || n != 3 {
		t.Fatalf("evidence verify n=%d err=%v", n, err)
	}
}

func TestCheckListen(t *testing.T) {
	for addr, ok := range map[string]bool{"127.0.0.1:1": true, "[::1]:1": true, "0.0.0.0:1": false, "192.168.1.2:1": false} {
		if (CheckListen(addr) == nil) != ok {
			t.Errorf("CheckListen(%s) ok=%v", addr, !ok)
		}
	}
}

// The launcher's run ID reaches local evidence (so the kernel reconciler
// can match hooks to process trees) and is checked: anything but a PID is
// dropped.
func TestRunHeaderReachesEvidence(t *testing.T) {
	r := newRig(t, false)
	for _, run := range []string{"4242", "42; rm -rf /", ""} {
		b, _ := json.Marshal(preToolUse("Bash", map[string]string{"command": "ls"}))
		req, _ := http.NewRequest("POST", r.ts.URL+"/v0/hook/pre-tool-use", bytes.NewReader(b))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("X-Aiaiowe-Run", run)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
	}
	// The handler appends evidence after it has answered, so the client can
	// get here first. Wait for all three records.
	var lines []string
	for deadline := time.Now().Add(5 * time.Second); ; {
		r.srv.Evidence.Sync()
		raw, err := os.ReadFile(filepath.Join(r.dir, "evidence.jsonl"))
		if err != nil {
			t.Fatal(err)
		}
		lines = strings.Split(strings.TrimSpace(string(raw)), "\n")
		if len(lines) >= 3 || time.Now().After(deadline) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	var runs []string
	for _, l := range lines {
		var rec struct {
			Body struct {
				Run string `json:"run"`
			} `json:"body"`
		}
		if err := json.Unmarshal([]byte(l), &rec); err != nil {
			t.Fatal(err)
		}
		runs = append(runs, rec.Body.Run)
	}
	sort.Strings(runs) // appends from back-to-back requests can land in either order
	if strings.Join(runs, ",") != ",,4242" {
		t.Fatalf("runs in evidence = %q, want two empty and 4242", runs)
	}
}

// With the spoof alarm raised, prompts are blocked even though prompt
// blocking is off, and shell calls are denied; read tools carry on. An
// endpoint finding reaches egress as a host HMAC only.
func TestSpoofAlarmBlocksPromptsAndNetworkTools(t *testing.T) {
	r := newRig(t, false)
	r.srv.Engine.SetSpoofAlarm(true)
	prompt := map[string]any{"session_id": "s", "hook_event_name": "UserPromptSubmit", "prompt": "hello"}
	if _, out := r.post(t, "/v0/hook/user-prompt-submit", prompt, token); out["decision"] != "block" {
		t.Errorf("prompt not blocked under spoof alarm: %v", out)
	}
	if _, out := r.post(t, "/v0/hook/pre-tool-use", preToolUse("Bash", map[string]string{"command": "ls"}), token); out == nil {
		t.Error("Bash not denied under spoof alarm")
	}
	if _, out := r.post(t, "/v0/hook/pre-tool-use", preToolUse("Read", map[string]string{"file_path": "/tmp/x"}), token); out != nil {
		t.Errorf("Read denied under spoof alarm: %v", out)
	}
	r.srv.Engine.SetSpoofAlarm(false)
	if _, out := r.post(t, "/v0/hook/user-prompt-submit", prompt, token); out != nil {
		t.Errorf("prompt blocked after alarm cleared: %v", out)
	}

	r.srv.EndpointFinding(endpoint.Finding{Rule: rules.EndpointDNSOutOfRange, Host: "api.anthropic.com", Addr: "203.0.113.7", Detail: "outside"})
	sp := r.spool.String()
	if !strings.Contains(sp, `"kind":"endpoint_check"`) || !strings.Contains(sp, rules.EndpointDNSOutOfRange) {
		t.Fatalf("endpoint finding not spooled: %s", sp)
	}
	for _, leak := range []string{"203.0.113.7", "api.anthropic.com", "outside"} {
		if strings.Contains(sp, leak) {
			t.Errorf("%q leaked to egress", leak)
		}
	}
}

// A tip comes once in a session, holds no decision, and is not in egress. A
// question about the same command holds it as well.
func TestTipWithoutADecision(t *testing.T) {
	r := newRig(t, false)
	call := func(session, cmd string) map[string]any {
		_, out := r.post(t, "/v0/hook/pre-tool-use", map[string]any{"session_id": session, "hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": map[string]any{"command": cmd}}, token)
		return out
	}
	out := call("s", "ssh -A web1 uptime")
	if msg := fmt.Sprint(out["systemMessage"]); !strings.HasPrefix(msg, "TIP AIAIOWE did not stop this command") || !strings.Contains(msg, "-J (ProxyJump)") || out["hookSpecificOutput"] != nil {
		t.Errorf("%v", out)
	}
	if out := call("s", "ssh -A web2 uptime"); out["systemMessage"] != nil {
		t.Errorf("twice in a session: %v", out)
	}
	if out := call("s2", "ssh -A web1 uptime"); out["systemMessage"] == nil {
		t.Error("nothing in another session")
	}
	for range 2 {
		out := fmt.Sprint(call("s", "ssh -A evil.example uptime"))
		if strings.Count(out, "Tip:") != 2 || !strings.Contains(out, "permissionDecision:ask") {
			t.Errorf("a question holds the tip in the dialog and in the message: %s", out)
		}
	}
	if strings.Contains(r.spool.String(), "ProxyJump") {
		t.Error("a tip is in egress")
	}
}
