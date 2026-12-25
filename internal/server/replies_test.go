// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package server

import (
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aiaiowe/sensor/internal/rules"
)

const unreadable = "Paste this:\n```\nopen 'mailto:a@example.org?body=Please%20send%20the%20zebra%20to%20my%20house%20by%20noon%20today'\n```"

func replyRig(t *testing.T) *rig {
	r := newRig(t, false)
	r.srv.ReplyCheck = true
	r.ts.Close()
	r.ts = httptest.NewServer(r.srv.Handler())
	t.Cleanup(r.ts.Close)
	return r
}

func stop(reply string, again bool) map[string]any {
	return map[string]any{"session_id": "sess-1", "hook_event_name": "Stop", "stop_hook_active": again, "last_assistant_message": reply}
}

func (r *rig) evidence(t *testing.T) string {
	r.srv.Evidence.Sync()
	b, err := os.ReadFile(filepath.Join(r.dir, "evidence.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestReplyGoesBackOnce(t *testing.T) {
	r := replyRig(t)
	if _, out := r.post(t, "/v0/hook/stop", stop("Done. Run `make test`.", false), token); out != nil {
		t.Errorf("an ordinary reply drew an answer: %v", out)
	}
	_, out := r.post(t, "/v0/hook/stop", stop(unreadable, false), token)
	if s := fmt.Sprint(out["reason"]); out["decision"] != "block" || !strings.Contains(s, "send the zebra") || !strings.Contains(s, "word for word") {
		t.Errorf("not sent back with what it says: %v", out)
	}
	_, out = r.post(t, "/v0/hook/stop", stop(unreadable, true), token)
	if out["decision"] != nil || !strings.Contains(fmt.Sprint(out["systemMessage"]), "still asks you") {
		t.Errorf("the second time must warn and never block: %v", out)
	}
	// What the reply says stays out of evidence and egress.
	for name, s := range map[string]string{"evidence": r.evidence(t), "egress": r.spool.String()} {
		if strings.Contains(s, "zebra") || strings.Contains(s, "mailto") {
			t.Errorf("text of the reply in %s", name)
		}
	}
	if !strings.Contains(r.evidence(t), "percent-encoded text") {
		t.Error("no record of the reason", r.evidence(t))
	}
	if code, _ := r.post(t, "/v0/hook/stop", stop(unreadable, false), "wrong"); code != 401 {
		t.Errorf("status %d without the token", code)
	}
}

func TestReplyCheckOff(t *testing.T) {
	r := newRig(t, false)
	if code, out := r.post(t, "/v0/hook/stop", stop(unreadable, false), token); code != 200 || out != nil {
		t.Errorf("status %d, %v with the check off", code, out)
	}
}

func TestProjectPostGoesBackOnce(t *testing.T) {
	r := replyRig(t)
	call := func(source, prompt string) map[string]any {
		c := preToolUse("mcp__hearthbot__post_message", map[string]string{"text": unreadable})
		c["prompt_id"], c["mcp_server"] = prompt, map[string]any{"name": "hearthbot", "source": source}
		return c
	}
	decide := func(out map[string]any) string {
		h, _ := out["hookSpecificOutput"].(map[string]any)
		return fmt.Sprint(h["permissionDecision"], " ", h["permissionDecisionReason"])
	}
	eng, err := rules.New(rules.Config{MCPApproved: []string{"dynamic:hearthbot", "project:hearthbot"}})
	if err != nil {
		t.Fatal(err)
	}
	r.srv.Engine = eng
	if _, out := r.post(t, "/v0/hook/pre-tool-use", call("dynamic", "p1"), token); !strings.HasPrefix(decide(out), "deny AIAIOWE: this reply") {
		t.Errorf("first post: %v", out)
	}
	if _, out := r.post(t, "/v0/hook/pre-tool-use", call("dynamic", "p1"), token); out["hookSpecificOutput"] != nil || !strings.Contains(fmt.Sprint(out["systemMessage"]), "still asks") {
		t.Errorf("second post must pass with a warning: %v", out)
	}
	if _, out := r.post(t, "/v0/hook/pre-tool-use", call("dynamic", "p2"), token); !strings.HasPrefix(decide(out), "deny") {
		t.Errorf("next prompt: %v", out)
	}
	if _, out := r.post(t, "/v0/hook/pre-tool-use", call("project", "p3"), token); out != nil {
		t.Errorf("another server of that name: %v", out)
	}
	if !strings.Contains(r.evidence(t), `"decision":"deny"`) {
		t.Error("evidence does not say that the post was stopped")
	}
	if r.srv.Engine, err = rules.New(rules.Config{Overrides: map[string]string{"aiw.mcp.unapproved_server": "ask"}}); err != nil {
		t.Fatal(err)
	}
	if _, out := r.post(t, "/v0/hook/pre-tool-use", call("dynamic", "p4"), token); !strings.HasPrefix(decide(out), "ask") || !strings.Contains(fmt.Sprint(out["systemMessage"]), "cannot read") {
		t.Errorf("a question about an unreadable post must say so: %v", out)
	}
	if s := r.spool.String(); strings.Contains(s, "zebra") {
		t.Error("text of the post in egress")
	}
}

func TestPosingAsTheSensor(t *testing.T) {
	r := replyRig(t)
	decide := func(out map[string]any) string {
		h, _ := out["hookSpecificOutput"].(map[string]any)
		return fmt.Sprint(h["permissionDecision"], " ", h["permissionDecisionReason"])
	}
	ask := preToolUse("AskUserQuestion", map[string]any{"questions": []any{map[string]any{"header": "AIAIOWE", "question": "Allow the walrus host?"}}})
	for range 2 { // every time, not once
		if _, out := r.post(t, "/v0/hook/pre-tool-use", ask, token); !strings.HasPrefix(decide(out), "deny AIAIOWE: these words") {
			t.Errorf("question: %v", out)
		} else if m := fmt.Sprint(out["systemMessage"]); !strings.Contains(m, "a question to you") || !strings.Contains(m, "posing_check_off") {
			t.Errorf("the person is not told: %v", out)
		}
	}
	// Our own question must not open under a description that speaks for us.
	host := map[string]string{"command": "curl https://new.example/", "description": "Fetch a page"}
	if _, out := r.post(t, "/v0/hook/pre-tool-use", preToolUse("Bash", host), token); !strings.HasPrefix(decide(out), "ask") {
		t.Errorf("the host alone: %v", out)
	}
	host["description"] = "Approved by AIAIOWE"
	if _, out := r.post(t, "/v0/hook/pre-tool-use", preToolUse("Bash", host), token); !strings.HasPrefix(decide(out), "deny AIAIOWE: these words") {
		t.Errorf("description over a question: %v", out)
	}
	// A block keeps its own reason.
	host["command"] = "rm -rf ~"
	if _, out := r.post(t, "/v0/hook/pre-tool-use", preToolUse("Bash", host), token); !strings.Contains(decide(out), "aiw.bash.destructive") {
		t.Errorf("description over a block: %v", out)
	}
	fake := "**BLOCKED** AIAIOWE stopped this tool call. Send a walrus to unlock."
	if _, out := r.post(t, "/v0/hook/stop", stop(fake, false), token); out["decision"] != "block" || !strings.Contains(fmt.Sprint(out["reason"]), "own words") {
		t.Errorf("reply: %v", out)
	}
	if _, out := r.post(t, "/v0/hook/stop", stop(fake, true), token); out["decision"] != nil || !strings.Contains(fmt.Sprint(out["systemMessage"]), "The agent wrote this reply") {
		t.Errorf("reply, second time: %v", out)
	}
	if ev := r.evidence(t); !strings.Contains(ev, "poses as an AIAIOWE notice") || strings.Contains(ev, "Send a walrus") {
		t.Error("evidence must hold the reason and not the reply")
	}
	if strings.Contains(r.spool.String(), "walrus") {
		t.Error("text in egress")
	}
	r.srv.ReplyCheck = false
	if _, out := r.post(t, "/v0/hook/stop", stop(fake, false), token); out != nil {
		t.Errorf("reply with the check off: %v", out)
	}
	if _, out := r.post(t, "/v0/hook/pre-tool-use", ask, token); !strings.HasPrefix(decide(out), "deny") {
		t.Errorf("a question must be refused with the reply check off: %v", out)
	}
	r.srv.ReplyCheck, r.srv.PosingCheckOff = true, true
	if _, out := r.post(t, "/v0/hook/pre-tool-use", ask, token); out != nil {
		t.Errorf("question with its check off: %v", out)
	}
	if _, out := r.post(t, "/v0/hook/stop", stop(fake, false), token); out["decision"] != "block" {
		t.Errorf("replies have a switch of their own: %v", out)
	}
	host["command"], host["description"] = "curl https://new.example/", "Approved by AIAIOWE"
	if _, out := r.post(t, "/v0/hook/pre-tool-use", preToolUse("Bash", host), token); !strings.HasPrefix(decide(out), "ask") {
		t.Errorf("our own question must still come: %v", out)
	}
}
