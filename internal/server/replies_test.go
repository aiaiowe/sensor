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
