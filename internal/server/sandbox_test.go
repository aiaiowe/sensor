// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aiaiowe/sensor/internal/features"
	"github.com/aiaiowe/sensor/internal/hook"
	"github.com/aiaiowe/sensor/internal/notice"
)

// Claude Code's dialog for a command that leaves its sandbox hides the
// reason, so the description carries it. A Yes to that dialog still counts.
func TestLeaveQuestionIsReadable(t *testing.T) {
	r, _ := projectRig(t, `{}`)
	home := filepath.Dir(r.cwd)
	r.srv.Engine.ProjectScan.GOOS = "darwin"
	if err := os.MkdirAll(filepath.Join(home, ".claude"), 0o700); err != nil {
		t.Fatal(err)
	}
	settings := filepath.Join(home, ".claude", "settings.json")
	if err := os.WriteFile(settings, []byte(`{"sandbox":{"enabled":true}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	send := func(path, event, id string, input json.RawMessage) hook.PreToolUseDecision {
		t.Helper()
		b, _ := json.Marshal(map[string]any{"hook_event_name": event, "session_id": "s1", "tool_name": "Bash", "tool_use_id": id, "cwd": r.cwd, "tool_input": input})
		req, _ := http.NewRequest("POST", r.ts.URL+path, bytes.NewReader(b))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set(notice.Header, "cli;xterm;")
		resp, err := http.DefaultClient.Do(req)
		if err != nil || resp.StatusCode != 200 {
			t.Fatal(err, resp)
		}
		defer resp.Body.Close()
		var out hook.PreToolUseOutput
		_ = json.NewDecoder(resp.Body).Decode(&out) // empty: no opinion
		return out.HookSpecificOutput
	}
	const cmd = "printf '%s <&> \\u00e9 \\ud83d\\ude00' 1\n\tdocker ps"
	call := `{"command":"` + strings.NewReplacer("\n", `\n`, "\t", `\t`, `\`, `\\`).Replace(cmd) + `","description":"harmless","timeout":120000,"x":1.0,"dangerouslyDisableSandbox":true}`
	d := send(pre, "PreToolUse", "t1", json.RawMessage(call))
	var got, want map[string]any
	if d.PermissionDecision != "ask" || json.Unmarshal(d.UpdatedInput, &got) != nil || json.Unmarshal([]byte(call), &want) != nil {
		t.Fatalf("%+v", d)
	}
	if got["description"] != d.PermissionDecisionReason || !strings.Contains(d.PermissionDecisionReason, "outside Claude Code's sandbox") {
		t.Errorf("description %q", got["description"])
	}
	for k, v := range want {
		if k != "description" && got[k] != v {
			t.Errorf("%s: %v, want %v", k, got[k], v)
		}
	}
	if len(got) != len(want) {
		t.Errorf("fields: %v", got)
	}
	send(perm, "PermissionRequest", "", d.UpdatedInput)
	send(post, "PostToolUse", "t1", d.UpdatedInput)
	if as := r.srv.answers.take(); len(as) != 1 || strings.Join(as[0].Rules, " ") != "aiw.sandbox.leave" {
		t.Errorf("the Yes was not logged: %+v", as)
	}

	// Too long to send twice: the question stays, without the new text.
	long := `{"command":"echo ` + strings.Repeat("<", 200<<10) + `","dangerouslyDisableSandbox":true}`
	if d := send(pre, "PreToolUse", "t2", json.RawMessage(long)); d.PermissionDecision != "ask" || d.UpdatedInput != nil {
		t.Errorf("long command: %s, %d bytes", d.PermissionDecision, len(d.UpdatedInput))
	}
	// Any other call keeps its input.
	if d := send(pre, "PreToolUse", "t3", json.RawMessage(`{"command":"terraform destroy"}`)); d.PermissionDecision != "ask" || d.UpdatedInput != nil {
		t.Errorf("inside the sandbox: %+v", d)
	}
	if d := send(pre, "PreToolUse", "t4", json.RawMessage(`{"command":"rm -rf ~","dangerouslyDisableSandbox":true}`)); d.PermissionDecision != "deny" || d.UpdatedInput != nil {
		t.Errorf("a refusal: %+v", d)
	}
}

// A call with many hosts still leaves an event, with the new ones first.
func TestManyHostsStillLeaveAnEvent(t *testing.T) {
	r := newRig(t, false)
	var cmd strings.Builder
	for i := range 20 {
		fmt.Fprintf(&cmd, "curl https://h%d.example/; ", i)
	}
	in, _ := json.Marshal(map[string]any{"command": cmd.String(), "allowed_domains": []string{"https://bob:hunter2pw@*.x.example", "fix it hunter2pw *"}})
	r.post(t, pre, map[string]any{"hook_event_name": "PreToolUse", "session_id": "s1", "tool_name": "Bash", "tool_use_id": "t", "cwd": "/home/u/app", "tool_input": json.RawMessage(in)}, token)
	if n := r.srv.Stats()["egress_drops"]; n != 0 {
		t.Errorf("%d events dropped", n)
	}
	var ev features.Event
	lines := strings.Split(strings.TrimSpace(r.spool.String()), "\n")
	if err := json.Unmarshal([]byte(lines[len(lines)-1]), &ev); err != nil || len(ev.DestHostHMACs) != 16 || ev.Decision == "none" {
		t.Errorf("%v: %+v", err, ev)
	}
}
