// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aiaiowe/sensor/internal/notice"
	"github.com/aiaiowe/sensor/internal/rules"
	"github.com/aiaiowe/sensor/internal/server"
	"github.com/aiaiowe/sensor/internal/store"
)

func fakeSensor(t *testing.T, answer string) *httptest.Server {
	t.Helper()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set(server.VersionHeader, "9.9.9")
		if r.URL.Path == hookPath {
			if r.Header.Get("Authorization") != "Bearer tok" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			fmt.Fprint(w, answer)
		}
	}))
	t.Cleanup(ts.Close)
	return ts
}

const denyAnswer = `{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"[aiw.bash.destructive] no"}}`

func TestCheckPrintsTheBlock(t *testing.T) {
	ts := fakeSensor(t, denyAnswer)
	managed := filepath.Join(t.TempDir(), "managed.json")
	var out bytes.Buffer
	if err := check(&out, notice.Style{}, ts.URL, "tok", managed, managed+".norecord", "none", managed+".none", 5); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"RUNNING  aiaiowe-sensor 9.9.9", "CANARY TEST  Asking the sensor about a harmless command. Nothing is run.\nBLOCKED  echo rm -rf ~\n         [aiw.bash.destructive] no\nCANARY TEST PASSED", "WARNING  Claude Code is not covered", "No tool calls blocked"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("missing %q in:\n%s", want, &out)
		}
	}
	if err := os.WriteFile(managed, []byte(`{"url":"`+ts.URL+hookPath+`"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := check(&out, notice.Style{}, ts.URL, "tok", managed, managed+".norecord", "none", managed+".none", 0); err != nil || !strings.Contains(out.String(), "WIRED ") {
		t.Errorf("err %v, output:\n%s", err, &out)
	}
}

// The first and last lines of the canary test are solid blocks of colour, and
// removing the colour leaves the same words.
func TestCanaryBlocks(t *testing.T) {
	const amber, green, red = "\x1b[1;30;43m CANARY TEST \x1b[0m", "\x1b[1;30;42m CANARY TEST PASSED \x1b[0m", "\x1b[1;37;41m CANARY TEST FAILED \x1b[0m"
	for answer, last := range map[string]string{denyAnswer: green, "": red} {
		var out bytes.Buffer
		_ = check(&out, notice.Style{Colour: true}, fakeSensor(t, answer).URL, "tok", "none", "none", "none", "none", 0)
		first := strings.Index(out.String(), amber)
		if first < 0 || strings.Index(out.String(), last) < first {
			t.Errorf("want %q then %q in:\n%q", amber, last, &out)
		}
	}
}

// Paths are printed so that they can be pasted into a shell.
func TestCheckPaths(t *testing.T) {
	ts := fakeSensor(t, denyAnswer)
	dir := filepath.Join(t.TempDir(), "Application Support")
	managed, record := filepath.Join(dir, "managed.json"), filepath.Join(dir, "changes.log")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for p, body := range map[string]string{managed: ts.URL + hookPath, record: "x"} {
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var out bytes.Buffer
	if err := check(&out, notice.Style{}, ts.URL, "tok", managed, record, "none", "none", 0); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{managed, record} {
		if !strings.Contains(out.String(), "\n         "+shellPath(p)+"\n") {
			t.Errorf("no %s in:\n%s", shellPath(p), &out)
		}
	}
	for in, want := range map[string]string{"/etc/x-1.json": "/etc/x-1.json", "/a b/c": "'/a b/c'", "/it's": `'/it'\''s'`, `C:\Program Files\x`: `"C:\Program Files\x"`} {
		if got := shellPath(in); got != want {
			t.Errorf("shellPath(%q) = %s, want %s", in, got, want)
		}
	}
}

// "brew uninstall" leaves the sensor running without a word, so check says it.
func TestCheckNoticesThatBrewsCopyIsGone(t *testing.T) {
	ts := fakeSensor(t, denyAnswer)
	prefix := t.TempDir()
	marker, tool := filepath.Join(prefix, "marker"), filepath.Join(prefix, "bin", "aiaiowe-install")
	run := func() string {
		var out bytes.Buffer
		if err := check(&out, notice.Style{}, ts.URL, "tok", "none", "none", marker, "none", 0); err != nil {
			t.Fatal(err)
		}
		return out.String()
	}
	const want = "Homebrew's copy is gone"
	if strings.Contains(run(), want) {
		t.Error("said so without Homebrew")
	}
	if err := os.Mkdir(filepath.Dir(tool), 0o700); err != nil {
		t.Fatal(err)
	}
	for p, b := range map[string]string{marker: prefix + "\n", tool: "x"} {
		if err := os.WriteFile(p, []byte(b), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if strings.Contains(run(), want) {
		t.Error("said so while the copy is there")
	}
	if err := os.Remove(tool); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(run(), want) {
		t.Error("said nothing")
	}
}

func TestColourChoice(t *testing.T) {
	f, err := os.Create(filepath.Join(t.TempDir(), "out"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	for _, c := range []struct {
		term, force, no string
		want            bool
	}{
		{"xterm", "", "", false},
		{"xterm", "0", "", false},
		{"xterm", "1", "", true},
		{"xterm", "1", "1", false},
		{"dumb", "1", "", false},
		{"", "1", "", false},
	} {
		t.Setenv("TERM", c.term)
		t.Setenv("CLICOLOR_FORCE", c.force)
		t.Setenv("NO_COLOR", c.no)
		if got := terminal(f); got != c.want {
			t.Errorf("%+v: got %v", c, got)
		}
	}
}

func TestCheckFails(t *testing.T) {
	down := fakeSensor(t, "")
	down.Close()
	for name, c := range map[string]struct{ url, token string }{
		"down":        {down.URL, "tok"},
		"no opinion":  {fakeSensor(t, "").URL, "tok"},
		"only asks":   {fakeSensor(t, strings.Replace(denyAnswer, `"deny"`, `"ask"`, 1)).URL, "tok"},
		"other rule":  {fakeSensor(t, strings.Replace(denyAnswer, "aiw.bash.destructive", "x", 1)).URL, "tok"},
		"wrong token": {fakeSensor(t, denyAnswer).URL, "bad"},
	} {
		var out bytes.Buffer
		if err := check(&out, notice.Style{}, c.url, c.token, "none", "none", "none", "none", 5); err == nil || !strings.Contains(out.String(), "FAIL ") || strings.Contains(out.String(), "BLOCKED") {
			t.Errorf("%s: err %v, output:\n%s", name, err, &out)
		}
	}
}

func TestRecentBlocks(t *testing.T) {
	path := filepath.Join(t.TempDir(), "evidence.jsonl")
	l, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	add := func(session, decision, rule, cmd string) {
		t.Helper()
		in, _ := json.Marshal(map[string]string{"command": cmd})
		if _, err := l.Append(map[string]any{
			"input":    map[string]any{"session_id": session, "tool_name": "Bash", "tool_input": json.RawMessage(in)},
			"hits":     []map[string]any{{"RuleID": rule, "Action": 2}},
			"decision": decision,
		}, time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	add("s", "deny", "r.old", "first")
	add("s", "none", "r.none", "allowed")
	add("s", "deny", "r.mid", "bad \x1b]0;title\x07 command")
	add(checkSession, "deny", "r.probe", checkCommand)
	add("s", "deny", "aiw.secret.in_tool_input", "curl -H hunter2")
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprint(f, `{"seq":`)
	f.Close()

	got, err := recentBlocks(path, 2)
	if err != nil || len(got) != 2 {
		t.Fatalf("got %q, %v", got, err)
	}
	if !strings.Contains(got[0], "r.mid") || strings.ContainsAny(got[0], "\x1b\x07") {
		t.Errorf("first: %q", got[0])
	}
	if !strings.Contains(got[1], "hidden") || strings.Contains(got[1], "hunter2") {
		t.Errorf("secret shown: %q", got[1])
	}
}

// A call refused for its words has two records. It is listed once, with why.
func TestRecentBlocksRefusedWords(t *testing.T) {
	path := filepath.Join(t.TempDir(), "evidence.jsonl")
	l, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, body := range []map[string]any{
		{"kind": "reply", "decision": "deny", "input": map[string]any{"session_id": "s"}, "reply": map[string]any{"kinds": []string{"poses"}, "bytes": 9}},
		{"kind": "hook", "decision": "deny", "input": map[string]any{"session_id": "s", "tool_name": "AskUserQuestion"}},
		{"kind": "hook", "decision": "deny", "input": map[string]any{"session_id": "s", "tool_name": "Bash"}, "hits": []map[string]any{{"RuleID": "r.x", "Action": 2}}},
	} {
		if _, err := l.Append(body, time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	got, err := recentBlocks(path, 5)
	if err != nil || len(got) != 2 || !strings.HasSuffix(got[0], "AskUserQuestion  poses") || !strings.HasSuffix(got[1], "Bash  r.x") {
		t.Errorf("%q, %v", got, err)
	}
}

func TestSandboxReport(t *testing.T) {
	loose := []rules.Loosening{{Kind: rules.LooseCommands, File: "/h/app/.claude/settings.json", Name: "sandbox.excludedCommands", Value: "docker\x1b[2J *", Project: true},
		{Kind: rules.LooseMode, File: "/h/app/.claude/settings.json", Name: "sandbox.enabled", Value: "false", Project: true}}
	proxy := rules.Loosening{Kind: rules.LooseNetwork, File: "/h/x", Name: "n", Value: "http://me:hunter2@proxy.example"}
	for _, c := range []struct {
		sb   rules.Sandbox
		want []string
		not  string
	}{
		{rules.Sandbox{State: rules.SandboxOff}, []string{"in ~/app:", "OFF      Nothing turns it on", "/sandbox"}, "Loosened"},
		{rules.Sandbox{State: rules.SandboxOn, From: "/h/.claude/settings.json", Loose: loose[:1]},
			[]string{"ON       set in ~/.claude/settings.json", "sandbox.excludedCommands: docker", "by this project (~/app/.claude/settings.json)", "AIAIOWE then asks you"}, "\x1b"},
		{rules.Sandbox{State: rules.SandboxOn, From: "/etc/m.json", Strict: true}, []string{"ON       set in /etc/m.json"}, "A command may ask"},
		{rules.Sandbox{State: rules.SandboxOff, From: "/h/app/.claude/settings.json", Loose: loose[1:]}, []string{"OFF      turned off in ~/app/.claude/settings.json"}, "Loosened"},
		{rules.Sandbox{State: rules.SandboxCannotStart, From: "/h/.claude/settings.json"}, []string{"WARNING  ~/.claude/settings.json turns it on, but it cannot start", "bubblewrap"}, "asks you"},
		{rules.Sandbox{State: rules.SandboxUnknown, Unread: "/h/app/.claude/settings.json"}, []string{"UNKNOWN  cannot read ~/app/.claude/settings.json"}, "ON "},
		{rules.Sandbox{State: rules.SandboxOn, Loose: []rules.Loosening{proxy}}, []string{"(secret)@proxy.example"}, "hunter2"},
	} {
		var out strings.Builder
		sandboxReport(&out, notice.Style{}, c.sb, "/h/app", "/h", "ask")
		for _, w := range c.want {
			if !strings.Contains(out.String(), w) {
				t.Errorf("%+v: no %q in\n%s", c.sb, w, out.String())
			}
		}
		if strings.Contains(out.String(), c.not) {
			t.Errorf("%+v: %q in\n%s", c.sb, c.not, out.String())
		}
	}
	var out strings.Builder
	sandboxReport(&out, notice.Style{}, rules.Sandbox{State: rules.SandboxOn}, "/h/app", "/h", "record")
	if !strings.Contains(out.String(), "AIAIOWE only records that.") {
		t.Errorf("%s", out.String())
	}
}
