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

	"github.com/aiaiowe/sensor/internal/knownhosts"
	"github.com/aiaiowe/sensor/internal/notice"
	"github.com/aiaiowe/sensor/internal/rules"
)

const (
	pre  = "/v0/hook/pre-tool-use"
	perm = "/v0/hook/permission-request"
	post = "/v0/hook/post-tool-use"
)

func knownRig(t *testing.T) *rig {
	r := newRig(t, false)
	s, err := knownhosts.Open(filepath.Join(r.dir, "known_hosts.json"), 0)
	if err != nil {
		t.Fatal(err)
	}
	r.srv.Known, r.srv.Engine.Known = s, s
	return r
}

// say sends one hook event as Claude Code does and returns the answer.
func (r *rig) say(t *testing.T, path, event, entry, session, id, cmd string) string {
	t.Helper()
	m := map[string]any{"hook_event_name": event, "session_id": session, "tool_name": "Bash", "tool_input": map[string]any{"command": cmd}}
	if event != "PermissionRequest" {
		m["tool_use_id"] = id
	}
	if r.cwd != "" {
		m["cwd"] = r.cwd
	}
	b, _ := json.Marshal(m)
	req, _ := http.NewRequest("POST", r.ts.URL+path, bytes.NewReader(b))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set(notice.Header, entry+";xterm;")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out bytes.Buffer
	out.ReadFrom(resp.Body)
	if resp.StatusCode != 200 {
		t.Fatalf("%s: %d %s", event, resp.StatusCode, &out)
	}
	return out.String()
}

func TestYesIsRemembered(t *testing.T) {
	r := knownRig(t)
	cmd := "curl https://docs.example/x"
	if out := r.say(t, pre, "PreToolUse", "cli", "s1", "t1", cmd); !strings.Contains(out, `HOST:  docs.example\nFirst contact. Yes: allow, and remember`) {
		t.Fatal(out)
	}
	r.say(t, perm, "PermissionRequest", "cli", "s1", "", cmd)
	if out := r.say(t, post, "PostToolUse", "cli", "s1", "t1", cmd); !strings.Contains(out, "will not ask about docs.example again") {
		t.Fatal(out)
	}
	if out := r.say(t, pre, "PreToolUse", "cli", "s2", "t2", "curl https://docs.example/y"); strings.TrimSpace(out) != "" {
		t.Errorf("asked again: %s", out)
	}
	r.srv.Evidence.Sync()
	ev, _ := os.ReadFile(filepath.Join(r.dir, "evidence.jsonl"))
	if !bytes.Contains(ev, []byte(`"kind":"host_approval"`)) || !bytes.Contains(ev, []byte(`"known_hosts":["docs.example"]`)) {
		t.Errorf("evidence: %s", ev)
	}
	if strings.Contains(r.spool.String(), "docs.example") {
		t.Error("host name left in egress")
	}
}

// So is a Yes to an owner of repositories, and it is no approval of the host.
func TestYesToOwner(t *testing.T) {
	r := knownRig(t)
	const cmd = "git push https://git.example/Acme/x main"
	r.srv.Known.Add(knownhosts.SourceCommand, "git.example")
	if out := r.say(t, pre, "PreToolUse", "cli", "s1", "t1", cmd); !strings.Contains(out, `SENDS CODE TO:  git.example/acme  https://git.example/Acme/x`) || !strings.Contains(out, "Yes: allow, and remember git.example/acme so later pushes there pass.") || !strings.Contains(out, "git push https://git.example/Acme/x main: Uploads commits") {
		t.Fatal(out)
	}
	r.say(t, perm, "PermissionRequest", "cli", "s1", "", cmd)
	if out := r.say(t, post, "PostToolUse", "cli", "s1", "t1", cmd); !strings.Contains(out, "will not ask about git.example/acme again") {
		t.Fatal(out)
	}
	if out := r.say(t, pre, "PreToolUse", "cli", "s2", "t2", "git push https://git.example/acme/y main"); strings.TrimSpace(out) != "" {
		t.Errorf("asked again: %s", out)
	}
	if out := r.say(t, pre, "PreToolUse", "cli", "s2", "t3", "git push https://git.example/evil/y main"); !strings.Contains(out, "git.example/evil") {
		t.Errorf("another owner: %s", out)
	}
	// A new host and a new owner are one question, and one Yes.
	const both = "git push https://new.example/me/x"
	if out := r.say(t, pre, "PreToolUse", "cli", "s3", "t4", both); !strings.Contains(out, "First contact") || !strings.Contains(out, "new.example/me") {
		t.Fatal(out)
	}
	r.say(t, perm, "PermissionRequest", "cli", "s3", "", both)
	r.say(t, post, "PostToolUse", "cli", "s3", "t4", both)
	if !r.srv.Known.Known("new.example") || !r.srv.Known.Known("new.example/me") {
		t.Error("not both remembered")
	}
	// A Yes keeps nothing that a rule only recorded, and names all that it keeps.
	if got := (&rules.Result{Hits: []rules.Hit{{RuleID: rules.EgressUnknownHost, Action: rules.ActionAsk}, {RuleID: rules.EgressGitOwner, Action: rules.ActionRecord}}, NewHosts: []string{"a.example"}, NewOwners: []string{"b.example/c"}}).ToRemember(); fmt.Sprint(got) != "[a.example]" {
		t.Errorf("keeps %v", got)
	}
	if got := notice.Remembered([]string{"a.example", "a.example/me"}, notice.Style{}); !strings.HasSuffix(got, "hosts forget a.example a.example/me") {
		t.Error(got)
	}
	// With nobody there a Yes is not kept, so the text doesn't promise it.
	for c, trust := range map[string]string{"git push https://git.example/evil/y main": "hosts trust git.example/evil", "curl https://other.example": "hosts trust other.example"} {
		if out := r.say(t, pre, "PreToolUse", "sdk-cli", "s4", "t5"+trust, c); strings.Contains(out, "and remember") || !strings.Contains(out, trust) {
			t.Errorf("nobody there: %s", out)
		}
	}
	if strings.Contains(r.spool.String(), "acme") {
		t.Error("owner left in egress")
	}
}

// A command that fails was still approved.
func TestYesToFailingCommand(t *testing.T) {
	r := knownRig(t)
	cmd := "curl https://docs.example/x"
	r.say(t, pre, "PreToolUse", "cli", "s1", "t1", cmd)
	r.say(t, perm, "PermissionRequest", "cli", "s1", "", cmd)
	r.say(t, post, "PostToolUseFailure", "cli", "s1", "t1", cmd)
	if !r.srv.Known.Known("docs.example") {
		t.Error("not remembered")
	}
}

// Nothing short of a person's Yes to that very call is remembered.
func TestNotRemembered(t *testing.T) {
	const cmd = "curl https://docs.example/x"
	for name, f := range map[string]func(*testing.T, *rig){
		"no answer": func(t *testing.T, r *rig) {
			r.say(t, pre, "PreToolUse", "cli", "s1", "t1", cmd)
			r.say(t, perm, "PermissionRequest", "cli", "s1", "", cmd)
		},
		"no dialog": func(t *testing.T, r *rig) {
			r.say(t, pre, "PreToolUse", "cli", "s1", "t1", cmd)
			r.say(t, post, "PostToolUse", "cli", "s1", "t1", cmd)
		},
		"dialog for another call": func(t *testing.T, r *rig) {
			r.say(t, pre, "PreToolUse", "cli", "s1", "t1", cmd)
			r.say(t, perm, "PermissionRequest", "cli", "s1", "", "ls")
			r.say(t, post, "PostToolUse", "cli", "s1", "t1", cmd)
		},
		"dialog in another session": func(t *testing.T, r *rig) {
			r.say(t, pre, "PreToolUse", "cli", "s1", "t1", cmd)
			r.say(t, perm, "PermissionRequest", "cli", "s2", "", cmd)
			r.say(t, post, "PostToolUse", "cli", "s1", "t1", cmd)
		},
		"never asked": func(t *testing.T, r *rig) {
			r.say(t, perm, "PermissionRequest", "cli", "s1", "", cmd)
			r.say(t, post, "PostToolUse", "cli", "s1", "t1", cmd)
		},
		"SDK program answers": func(t *testing.T, r *rig) {
			r.say(t, pre, "PreToolUse", "sdk-ts", "s1", "t1", cmd)
			r.say(t, perm, "PermissionRequest", "sdk-ts", "s1", "", cmd)
			r.say(t, post, "PostToolUse", "sdk-ts", "s1", "t1", cmd)
		},
		"a second question in the same ask": func(t *testing.T, r *rig) {
			c := cmd + " -T db.sql"
			r.say(t, pre, "PreToolUse", "cli", "s1", "t1", c)
			r.say(t, perm, "PermissionRequest", "cli", "s1", "", c)
			r.say(t, post, "PostToolUse", "cli", "s1", "t1", c)
		},
	} {
		t.Run(name, func(t *testing.T) {
			r := knownRig(t)
			f(t, r)
			if r.srv.Known.Known("docs.example") {
				t.Error("remembered")
			}
		})
	}
}
