// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package server

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aiaiowe/sensor/internal/intel"
	"github.com/aiaiowe/sensor/internal/notice"
)

func dockerRig(t *testing.T) *rig {
	t.Helper()
	r := newRig(t, false)
	r.srv.Engine.SetIntel(intel.NewSet(&intel.Feed{Type: intel.FeedType, Indicators: []intel.Indicator{
		{ID: "1", Type: intel.TypeBaseImageOld, MatchForm: "plain", Match: intel.Match{Ecosystem: "docker", Name: "ubuntu", Versions: []string{"20.04"}}},
		{ID: "2", Type: intel.TypeBaseImageCurrent, MatchForm: "plain", Match: intel.Match{Ecosystem: "docker", Name: "ubuntu", Versions: []string{"26.04"}}},
		{ID: "3", Type: intel.TypePackage, MatchForm: "plain", Match: intel.Match{Ecosystem: "npm", Name: "reqeusts-async"}, Action: "ask", Severity: 65},
	}}, time.Now()))
	return r
}

// file sends one event about a written Dockerfile.
func (r *rig) file(t *testing.T, event, entry, id, text string) string {
	t.Helper()
	path := map[string]string{"PreToolUse": "pre-tool-use", "PermissionRequest": "permission-request", "PostToolUse": "post-tool-use"}[event]
	m := map[string]any{"hook_event_name": event, "session_id": "s", "tool_name": "Write",
		"tool_input": map[string]any{"file_path": filepath.Join(r.dir, "Dockerfile"), "content": text}}
	if event != "PermissionRequest" {
		m["tool_use_id"] = id
	}
	b, _ := json.Marshal(m)
	req, _ := http.NewRequest("POST", r.ts.URL+"/v0/hook/"+path, bytes.NewReader(b))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set(notice.Header, entry+";xterm;")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	return string(out)
}

func TestOldImageGoesBackThenAsks(t *testing.T) {
	r := dockerRig(t)
	kept := "# keep ubuntu:20.04: the vendor's driver needs it\nFROM ubuntu:20.04\n"
	if out := r.file(t, "PreToolUse", "cli", "1", "FROM ubuntu:20.04\n"); !strings.Contains(out, `"deny"`) || !strings.Contains(out, "Use ubuntu:26.04") {
		t.Fatalf("first: %s", out)
	}
	out := r.file(t, "PreToolUse", "cli", "2", kept)
	if !strings.Contains(out, `"ask"`) || !strings.Contains(out, "the vendor's driver needs it") || !strings.Contains(out, "in its own words") {
		t.Fatalf("second: %s", out)
	}
	if strings.Contains(r.evidence(t), `"answers"`) {
		t.Fatal("logged a yes that nobody gave")
	}
	r.file(t, "PermissionRequest", "cli", "", kept)
	r.file(t, "PostToolUse", "cli", "2", kept)
	if strings.Count(r.evidence(t), "\n") != 2 {
		t.Error("the number of records tells that somebody said yes")
	}
	if out := r.file(t, "PreToolUse", "cli", "3", kept+"RUN true\n"); strings.TrimSpace(out) != "" {
		t.Errorf("asked again after a yes: %s", out)
	}
	if ev := r.evidence(t); !strings.Contains(ev, `"answers":[{"at":"`) || !strings.Contains(ev, `"tool_use_id":"2"`) {
		t.Fatalf("yes not logged: %s", ev)
	}
	if strings.Contains(r.spool.String(), "ubuntu") || strings.Contains(r.spool.String(), "old_image") {
		t.Errorf("left the machine: %s", r.spool)
	}
}

// Two files at once: the agent has not seen the answer to the first.
func TestTwoOldImagesAtOnce(t *testing.T) {
	r := dockerRig(t)
	r.file(t, "PreToolUse", "cli", "1", "FROM ubuntu:20.04\n")
	was := r.dir
	r.dir = t.TempDir()
	if out := r.file(t, "PreToolUse", "cli", "2", "FROM ubuntu:20.04\n"); !strings.Contains(out, `"deny"`) {
		t.Errorf("%s", out)
	}
	if out := r.file(t, "PreToolUse", "cli", "3", "FROM ubuntu:20.04\n"); !strings.Contains(out, `"ask"`) {
		t.Errorf("%s", out)
	}
	r.dir = was
}

func TestOldImageWithNobodyThere(t *testing.T) {
	for _, entry := range []string{"sdk-cli", "claude-code-github-action"} {
		r := dockerRig(t)
		r.file(t, "PreToolUse", entry, "1", "FROM ubuntu:20.04\n")
		if out := r.file(t, "PreToolUse", entry, "2", "FROM ubuntu:20.04\n"); strings.TrimSpace(out) != "" {
			t.Errorf("%s: stopped for good: %s", entry, out)
		}
		if !strings.Contains(r.evidence(t), `"what":"ubuntu:20.04"`) {
			t.Error("no trace of it")
		}
	}
}

func TestOldImageBesideARule(t *testing.T) {
	r := dockerRig(t)
	text := "FROM ubuntu:20.04\nRUN npm install reqeusts-async\n"
	out := r.file(t, "PreToolUse", "cli", "1", text)
	if !strings.Contains(out, `"ask"`) || !strings.Contains(out, "reqeusts-async") || !strings.Contains(out, "ubuntu:20.04") {
		t.Fatalf("%s", out)
	}
	r.file(t, "PermissionRequest", "cli", "", text)
	r.file(t, "PostToolUse", "cli", "1", text)
	// The sensor stops and starts: the yes waits for the next record.
	r.srv.AnswersFile = filepath.Join(r.dir, "pending.json")
	n := strings.Count(r.evidence(t), "\n")
	r.srv.SaveAnswers()
	if i, err := os.Stat(r.srv.AnswersFile); err != nil || i.Mode().Perm() != 0o600 || strings.Count(r.evidence(t), "\n") != n {
		t.Errorf("%v %v", i, err)
	}
	r.srv.LoadAnswers()
	if _, err := os.Stat(r.srv.AnswersFile); err == nil {
		t.Error("the file is still there")
	}
	r.file(t, "PreToolUse", "cli", "9", "FROM scratch\n")
	if ev := r.evidence(t); !strings.Contains(ev, `"rules":["aiw.intel.package"]`) {
		t.Errorf("%s", ev)
	}
	if out := r.file(t, "PreToolUse", "cli", "2", "FROM ubuntu:20.04\n"); strings.TrimSpace(out) != "" {
		t.Errorf("asked again: %s", out)
	}
}

// bash sends one event about a command.
func (r *rig) bash(t *testing.T, event, entry, id, cmd string) string {
	t.Helper()
	path := map[string]string{"PreToolUse": "pre-tool-use", "PermissionRequest": "permission-request", "PostToolUse": "post-tool-use"}[event]
	m := map[string]any{"hook_event_name": event, "session_id": "s", "tool_name": "Bash", "tool_input": map[string]any{"command": cmd}}
	if event != "PermissionRequest" {
		m["tool_use_id"] = id
	}
	b, _ := json.Marshal(m)
	req, _ := http.NewRequest("POST", r.ts.URL+"/v0/hook/"+path, bytes.NewReader(b))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set(notice.Header, entry+";xterm;")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	return string(out)
}

// A package with a backdoored version, from a list that may be out of date:
// the same command again must not pass in silence.
func TestStaleListIsNeverSilent(t *testing.T) {
	const cmd = "docker run ubuntu:26.10 apt-get install -y anacron"
	feed := intel.NewSet(&intel.Feed{Type: intel.FeedType, Indicators: []intel.Indicator{
		{ID: "3", Type: intel.TypeSystemPackage, MatchForm: "plain", Action: "ask", Severity: 95, Match: intel.Match{Ecosystem: "ubuntu:26.10", Name: "anacron", Versions: []string{"2.3-53"}}},
		{ID: "4", Type: intel.TypeSystemPackageFixed, MatchForm: "plain", Match: intel.Match{Ecosystem: "ubuntu:26.10", Name: "anacron", Versions: []string{"2.3-54"}}},
	}}, time.Now())
	r := dockerRig(t)
	r.srv.Engine.SetIntel(feed)
	if out := r.bash(t, "PreToolUse", "cli", "1", cmd); !strings.Contains(out, `"deny"`) || !strings.Contains(out, "If it does not, you decide") {
		t.Fatalf("first: %s", out)
	}
	for _, id := range []string{"2", "3"} { // a yes is for one command
		out := r.bash(t, "PreToolUse", "cli", id, cmd)
		if !strings.Contains(out, `"ask"`) || !strings.Contains(out, "repaired in 2.3-54") || !strings.Contains(out, "this once") || strings.Contains(out, "old_images_off") {
			t.Fatalf("again: %s", out)
		}
		r.bash(t, "PermissionRequest", "cli", "", cmd)
		r.bash(t, "PostToolUse", "cli", id, cmd)
	}
	good := "docker run ubuntu:26.10 sh -c 'apt-get update && apt-get install -y anacron'"
	if out := r.bash(t, "PreToolUse", "cli", "4", good); strings.TrimSpace(out) != "" {
		t.Errorf("list fetched: %s", out)
	}
	if ev := r.evidence(t); !strings.Contains(ev, `"answers":[{"at":"`) || !strings.Contains(ev, "stale_package_list") {
		t.Errorf("yes not logged: %s", ev)
	}
	for _, entry := range []string{"sdk-cli", "claude-code-github-action", ""} {
		r := dockerRig(t)
		r.srv.Engine.SetIntel(feed)
		for _, id := range []string{"1", "2", "3"} {
			if out := r.bash(t, "PreToolUse", entry, id, cmd); !strings.Contains(out, `"deny"`) {
				t.Errorf("%q, call %s: %s", entry, id, out)
			}
		}
		if out := r.bash(t, "PreToolUse", entry, "4", good); strings.TrimSpace(out) != "" {
			t.Errorf("%q, list fetched: %s", entry, out)
		}
	}
}
