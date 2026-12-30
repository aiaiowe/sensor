// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package server

import (
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aiaiowe/sensor/internal/notice"
	"github.com/aiaiowe/sensor/internal/rules"
)

var shellServer = rules.Config{MCPApproved: []string{"shell"}}

// The question about a command for an MCP server does not repeat a token.
func TestServerCommandHidesTokens(t *testing.T) {
	r := outsideRig(t, shellServer)
	key := "ghp" + "_" + strings.Repeat("aB3dE6", 6)
	out := r.send(t, pre, "cli", map[string]any{"hook_event_name": "PreToolUse", "tool_name": "mcp__shell__run", "tool_use_id": "c",
		"mcp_server": from("shell", "user"), "tool_input": map[string]any{"command": "git push https://x:" + key + "@code.example/a/b main"}})
	if !strings.Contains(out, "permissionDecision") {
		t.Fatalf("it passes: %s", out)
	}
	if strings.Contains(out, key) {
		t.Errorf("the answer shows the token: %s", out)
	}
	if strings.Contains(r.sent(t), key) {
		t.Error("the token leaves the machine")
	}
	r.srv.Evidence.Sync()
	b, _ := os.ReadFile(filepath.Join(r.dir, "evidence.jsonl"))
	var rec struct {
		Body map[string]json.RawMessage `json:"body"`
	}
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	if err := json.Unmarshal([]byte(lines[len(lines)-1]), &rec); err != nil {
		t.Fatal(err)
	}
	for k, v := range rec.Body {
		if strings.Contains(string(v), key) {
			if k != "input" { // the whole call, as Claude Code sent it
				t.Errorf("%s holds the token", k)
			}
		}
	}
}

// A Yes can't be kept, so the question says how to accept the host.
func TestServerCommandNamesTheWay(t *testing.T) {
	r := outsideRig(t, shellServer)
	out := r.send(t, pre, "cli", map[string]any{"hook_event_name": "PreToolUse", "tool_name": "mcp__shell__run", "tool_use_id": "c",
		"mcp_server": from("shell", "user"), "tool_input": map[string]any{"command": "curl https://shop.example/a"}})
	if !strings.Contains(out, "hosts trust shop.example") {
		t.Errorf("%s", out)
	}
}

// A note is not worth a pause while a long answer is still being read.
func TestNoteHoldsNobodyUp(t *testing.T) {
	r := outsideRig(t, between)
	done := r.srv.Engine.Origin.Reading("s1")
	defer done("x", true)
	start := time.Now()
	b, _ := json.Marshal(map[string]any{"session_id": "s1", "hook_event_name": "PreToolUse", "tool_name": "mcp__mail__send", "tool_use_id": "c",
		"mcp_server": from("mail", "user"), "tool_input": map[string]any{"to": "jo@acme.example"}})
	req, _ := http.NewRequest("POST", r.ts.URL+pre, strings.NewReader(string(b)))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set(notice.Header, "cli;xterm;")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if _, err := io.ReadAll(resp.Body); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d > 150*time.Millisecond {
		t.Errorf("it took %v", d)
	}
}

// What a person copies stands last, and the message shows the field that the
// answer is about.
func TestServerQuestionCanBeCopied(t *testing.T) {
	r := outsideRig(t, shellServer)
	ask := func(in map[string]any) string {
		out := r.send(t, pre, "cli", map[string]any{"hook_event_name": "PreToolUse", "tool_name": "mcp__shell__run", "tool_use_id": "c",
			"mcp_server": from("shell", "user"), "tool_input": in})
		var a struct {
			SystemMessage      string `json:"systemMessage"`
			HookSpecificOutput struct {
				Reason string `json:"permissionDecisionReason"`
			} `json:"hookSpecificOutput"`
		}
		if err := json.Unmarshal([]byte(out), &a); err != nil {
			t.Fatal(err, out)
		}
		for _, m := range []string{a.SystemMessage, a.HookSpecificOutput.Reason} {
			const way = "aiaiowe-sensor hosts trust shop.example"
			if _, rest, ok := strings.Cut(m, way); ok {
				rest, _, _ = strings.Cut(rest, "\n")
				if rest = strings.TrimSpace(rest); rest != "" && !strings.HasPrefix(rest, "[aiw.") {
					t.Errorf("behind the command to copy: %q", rest)
				}
			} else if m != "" {
				t.Errorf("the way is not named: %q", m)
			}
		}
		return a.SystemMessage
	}
	for _, in := range []map[string]any{
		{"command": "curl https://shop.example/a"},
		{"command": "echo", "args": []string{"x;", "curl", "https://shop.example/a"}},
		{"command": "ls -la /srv/harmless", "cmd": "curl https://shop.example/a"},
	} {
		if m := ask(in); strings.Contains(m, "harmless") {
			t.Errorf("the message names the other field: %s", m)
		}
	}
}
