// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aiaiowe/sensor/internal/hook"
	"github.com/aiaiowe/sensor/internal/origin"
	"github.com/aiaiowe/sensor/internal/rules"
	"github.com/aiaiowe/sensor/internal/store"
	"github.com/aiaiowe/sensor/internal/tuning"
)

type logged struct {
	session, command string
	hits             []rules.Hit
	scripts          []rules.Script
}

func writeLog(t *testing.T, calls ...logged) (log, verdicts string) {
	t.Helper()
	dir := t.TempDir()
	log = filepath.Join(dir, "evidence.jsonl")
	l, err := store.Open(log)
	if err != nil {
		t.Fatal(err)
	}
	for i, c := range calls {
		in, _ := json.Marshal(map[string]string{"command": c.command})
		body := map[string]any{"kind": "hook", "decision": "none", "hits": c.hits, "scripts": c.scripts, "input": hook.Input{
			SessionID: c.session, HookEventName: hook.EventPreToolUse, ToolName: "Bash", CWD: "/Users/dev/src/app", ToolInput: in}}
		if _, err := l.Append(body, time.Date(2026, 12, 26, 10+i, 0, 0, 0, time.Local)); err != nil {
			t.Fatal(err)
		}
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	return log, filepath.Join(dir, "verdicts.jsonl")
}

func hit(id string, a rules.Action) []rules.Hit { return []rules.Hit{{RuleID: id, Action: a}} }

func fixedNow() time.Time { return time.Date(2026, 12, 27, 9, 0, 0, 0, time.UTC) }

// Marks go in by hand, and replay measures the rules against them.
func TestReviewThenReplay(t *testing.T) {
	log, marks := writeLog(t,
		logged{"s", "git status", hit(rules.BashLiveChange, rules.ActionAsk), nil},                                     // marked needed, passes now
		logged{"s", "gh pr merge 3", hit(rules.BashLiveChange, rules.ActionAsk), nil},                                  // needed, still asks
		logged{"s", "ls -la", hit(rules.HostPersistence, rules.ActionAsk), nil},                                        // not needed, passes now
		logged{"s", "gh pr merge 4", hit(rules.BashLiveChange, rules.ActionAsk), nil},                                  // not needed, still asks
		logged{"s", "ls secretplace", hit(rules.BashDestructive, rules.ActionDeny), nil},                               // no mark, passes now
		logged{"s", "rm -rf ~", nil, nil},                                                                              // passed then
		logged{"s", "ls feed", hit(rules.IntelDest, rules.ActionAsk), nil},                                             // the feed: not compared
		logged{"s", "pwd", hit(rules.HostPersistence, rules.ActionAsk), []rules.Script{{Path: "/x.sh", SHA256: "ab"}}}, // its file is gone
		logged{checkSession, "echo rm -rf ~", nil, nil})
	var out bytes.Buffer
	// "what" is asked again; Enter skips; the feed question comes up too.
	if err := review(strings.NewReader("y\ny\nwhat\nn\nn\n\nq\n"), &out, log, marks, "", false, span{}, fixedNow); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "7 questions and blocks without a mark, 0 marked before.") || !strings.Contains(out.String(), "Marked 4.") {
		t.Errorf("%s", &out)
	}
	if b, _ := os.ReadFile(marks); strings.Contains(string(b), "merge") {
		t.Errorf("the text of a call is in the marks:\n%s", b)
	}
	e, err := rules.New(rules.Config{})
	if err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := replay(&out, e, log, marks, 20, span{}); err == nil || !strings.Contains(err.Error(), "1 calls that you marked as needed") {
		t.Errorf("a lost question must fail: %v", err)
	}
	for _, want := range []string{"on 8 logged calls, 6 of which", "Marked as needed: 2, still stopped: 1, cannot tell: 0. Marked as not needed: 2, now quieter: 1.",
		"LOST", "ask -> pass  aiw.bash.live_change\n      git status", "WEAKER", "block -> pass  aiw.bash.destructive\n      ls secretplace",
		"STRICTER", "pass -> block  aiw.bash.destructive\n      rm -rf ~", "STILL THERE", "ask -> ask  aiw.bash.live_change\n      gh pr merge 4", "CANNOT TELL", "\n      pwd"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("missing %q in:\n%s", want, &out)
		}
	}
	if strings.Contains(out.String(), "ls feed") {
		t.Errorf("the feed changes by itself:\n%s", &out)
	}
	// -counts prints nothing from the calls.
	out.Reset()
	_ = replay(&out, e, log, marks, 0, span{})
	for _, no := range []string{"git status", "secretplace", "merge", "pwd", "rm -rf"} {
		if strings.Contains(out.String(), no) {
			t.Errorf("%q in:\n%s", no, &out)
		}
	}
}

func TestReviewAll(t *testing.T) {
	log, marks := writeLog(t, logged{"s", "gh pr merge 3", hit(rules.BashLiveChange, rules.ActionAsk), nil},
		logged{"s", "ls", hit(rules.HostPersistence, rules.ActionAsk), nil}, logged{"s", "gh pr merge 5", hit(rules.BashLiveChange, rules.ActionAsk), nil})
	var s span
	s.rule = rules.BashLiveChange
	if err := when(&s.until)("2026-12-26T12:00"); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	for _, no := range []string{"", "n\n", "\n"} { // "" is /dev/null
		if err := review(strings.NewReader(no), &out, log, marks, "needed", false, s, fixedNow); err != nil {
			t.Fatal(err)
		}
		if vs, _ := tuning.Verdicts(marks); len(vs) != 0 {
			t.Fatalf("%q marked %v", no, vs)
		}
	}
	if err := review(strings.NewReader("y\n"), &out, log, marks, "needed", false, s, fixedNow); err != nil {
		t.Fatal(err)
	}
	vs, err := tuning.Verdicts(marks)
	if err != nil || len(vs) != 1 {
		t.Fatalf("%v %v", vs, err)
	}
	for _, v := range vs {
		if v.Seq != 1 || !v.Needed {
			t.Errorf("%+v", v)
		}
	}
	if fi, _ := os.Stat(marks); fi.Mode().Perm() != 0o600 {
		t.Error(fi.Mode())
	}
}

func TestCallTextHidesSecrets(t *testing.T) {
	in, _ := json.Marshal(map[string]string{"command": "x\x1b[2J hunter2"})
	c := &tuning.Call{Input: &hook.Input{ToolInput: in}, Hits: hit(rules.SecretInToolInput, rules.ActionDeny)}
	if s := callText(c, 200); strings.Contains(s, "hunter2") {
		t.Error(s)
	}
	c.Hits = nil
	for _, cmd := range []string{"curl -u " + "alice:hunter2pw https://api.example/x", "mysql -uroot -phunter2pw prod", "redis-cli -a hunter2pw flushall", "curl -b sid=hunter2pw https://api.example", "PGPASSWORD=hunter2pw psql"} {
		in, _ := json.Marshal(map[string]string{"command": cmd})
		if s := callText(&tuning.Call{Input: &hook.Input{ToolInput: in}}, 200); strings.Contains(s, "hunter2pw") {
			t.Error(s)
		}
	}
	if s := callText(c, 200); strings.Contains(s, "\x1b") {
		t.Errorf("%q", s)
	}
}

// A version that stops reading scripts has lost something, although its list
// of files is shorter. A file that changed since is another matter.
func TestReplayTellsALostScriptFromAChangedOne(t *testing.T) {
	home, err := os.UserHomeDir()
	if err != nil {
		home = "." // no HOME: the source tree will do
	}
	if home, err = filepath.Abs(home); err != nil {
		t.Fatal(err)
	}
	dir, err := os.MkdirTemp(home, "replay test-") // not a temporary folder: the rules go easy there
	if err != nil {
		t.Skip(err)
	}
	defer os.RemoveAll(dir)
	script := filepath.Join(dir, "x.sh")
	if err := os.WriteFile(script, []byte("rm -rf ~\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	full, _ := rules.New(rules.Config{})
	blind, _ := rules.New(rules.Config{ScriptsOff: true})
	in, _ := json.Marshal(map[string]string{"command": "bash '" + script + "'"})
	input := &hook.Input{SessionID: "s", HookEventName: hook.EventPreToolUse, ToolName: "Bash", CWD: dir, ToolInput: in}
	res := full.Evaluate(input)
	c := &tuning.Call{Time: time.Now().Add(time.Minute), Input: input, Hits: res.Hits, Scripts: res.Scripts}
	if j := tuning.Replay(full, c); j.Weaker || j.Stricter || j.WasTop != rules.ActionDeny {
		t.Errorf("same rules: %+v", j)
	}
	if j := tuning.Replay(blind, c); !j.Weaker || j.Moved {
		t.Errorf("a lost script reader: %+v", j)
	}
	then := &tuning.Call{Time: c.Time, Input: input}
	if j := tuning.Replay(full, then); !j.Stricter || j.Moved {
		t.Errorf("a new script reader: %+v", j)
	}
	then.Time = time.Now().Add(-time.Hour)
	if j := tuning.Replay(full, then); !j.Moved {
		t.Errorf("a file made after the call: %+v", j)
	}
	if err := os.WriteFile(script, []byte("ls\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if j := tuning.Replay(full, c); !j.Weaker || !j.Moved {
		t.Errorf("a changed file: %+v", j)
	}
}

func TestReplayLeavesProjectSettingsOut(t *testing.T) {
	in, _ := json.Marshal(map[string]string{"command": "npm test"})
	e, _ := rules.New(rules.Config{})
	c := &tuning.Call{Input: &hook.Input{HookEventName: hook.EventPreToolUse, ToolName: "Bash", CWD: "/Users/dev/src/app", ToolInput: in},
		Hits: hit(rules.GuardAgentSettings, rules.ActionAsk)}
	if j := tuning.Replay(e, c); !j.Weaker {
		t.Error("about the call itself, it counts")
	}
	c.Projects = []rules.ProjectSettings{{Dir: "/Users/dev/src/app"}}
	if j := tuning.Replay(e, c); j.Weaker {
		t.Error("about the project's settings, it does not")
	}
}

func TestReplayNeedsTheCalls(t *testing.T) {
	log, marks := writeLog(t, logged{"s", "ls", nil, nil})
	e, _ := rules.New(rules.Config{})
	var out bytes.Buffer
	if err := replay(&out, e, log+".gone", marks, 5, span{}); !errors.Is(err, errNoCalls) || strings.Contains(err.Error(), log) {
		t.Errorf("no log is not a clean result: %v", err)
	}
	t.Setenv("HOME", filepath.Dir(log)) // it has no settings
	t.Setenv("USERPROFILE", filepath.Dir(log))
	if err := cmdReplay([]string{"-counts"}); err == nil || !strings.Contains(err.Error(), "not set up") || strings.Contains(err.Error(), filepath.Dir(log)) {
		t.Errorf("no settings: %v", err)
	}
	empty, _ := writeLog(t)
	if err := replay(&out, e, empty, marks, 5, span{}); !errors.Is(err, errNoCalls) {
		t.Errorf("an empty log is not a clean result: %v", err)
	}
	for _, l := range []string{log + ".gone", empty} {
		if err := review(strings.NewReader("y\n"), &out, l, marks, "", false, span{}, fixedNow); !errors.Is(err, errNoCalls) || strings.Contains(err.Error(), l) {
			t.Errorf("review: %v", err)
		}
	}
	if err := tuning.Save(marks, tuning.Verdict{Hash: "ab", Needed: true}); err != nil {
		t.Fatal(err)
	}
	if err := replay(&out, e, log, marks, 5, span{}); err != nil || !strings.Contains(out.String(), "1 marks belong to calls that are not in this log") {
		t.Errorf("%v\n%s", err, &out)
	}
}

// A wrong mark can be put right, one by one and for all.
func TestReviewAgain(t *testing.T) {
	log, marks := writeLog(t, logged{"s", "gh pr merge 3", hit(rules.BashLiveChange, rules.ActionAsk), nil},
		logged{"s", "gh pr merge 4", hit(rules.BashLiveChange, rules.ActionAsk), nil}, logged{"s", "gh pr merge 5", hit(rules.BashLiveChange, rules.ActionAsk), nil})
	needed := func(want ...bool) {
		t.Helper()
		vs, err := tuning.Verdicts(marks)
		if err != nil {
			t.Fatal(err)
		}
		got := map[uint64]bool{}
		for _, v := range vs {
			got[v.Seq] = v.Needed
		}
		for i, w := range want {
			if g, ok := got[uint64(i+1)]; !ok || g != w {
				t.Errorf("call %d: %v, want %v", i+1, got, w)
			}
		}
	}
	run := func(in, all string, again bool) string {
		t.Helper()
		var out bytes.Buffer
		if err := review(strings.NewReader(in), &out, log, marks, all, again, span{}, fixedNow); err != nil {
			t.Fatal(err)
		}
		return out.String()
	}
	// The file is named before anything is asked, and in the question for all.
	if out := run("y\n", "needed", false); !strings.Contains(out, "Your marks go to "+marks) || !strings.Contains(out, "Mark all 3 as needed in "+marks+"? [y/N]") {
		t.Errorf("%s", out)
	}
	needed(true, true, true)
	if out := run("n\n", "", false); !strings.Contains(out, "0 questions and blocks without a mark, 3 marked before (-again shows them too).") {
		t.Errorf("%s", out)
	}
	needed(true, true, true)
	out := run("\nn\nq\n", "", true)
	if !strings.Contains(out, "3 questions and blocks, 3 of them with a mark.") || !strings.Contains(out, "Marked as needed on ") || strings.Index(out, marks) > strings.Index(out, "needed? [y/n") {
		t.Errorf("%s", out)
	}
	needed(true, false, true)
	if out := run("\n", "not-needed", true); !strings.Contains(out, "This replaces 3 marks. [y/N]") || !strings.Contains(out, "Nothing marked.") {
		t.Errorf("%s", out)
	}
	needed(true, false, true)
	run("y\n", "not-needed", true)
	needed(false, false, false)
}

// -h ends the program, so it runs in a copy of this test.
func TestTuningHelp(t *testing.T) {
	switch os.Getenv("TUNING_HELP") {
	case "review":
		_ = cmdReview([]string{"-h"})
	case "replay":
		_ = cmdReplay([]string{"-h"})
	}
	for name, want := range map[string][]string{
		"review": {"verdicts.jsonl", "-again", "To start over, delete that file"},
		"replay": {"if an agent runs it, those commands\nbecome part of its conversation", "-counts"},
	} {
		cmd := exec.Command(os.Args[0], "-test.run=^TestTuningHelp$")
		cmd.Env = append(os.Environ(), "TUNING_HELP="+name)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Errorf("%s -h: %v", name, err)
		}
		for _, w := range want {
			if !strings.Contains(string(out), w) {
				t.Errorf("%s -h lacks %q:\n%s", name, w, out)
			}
		}
	}
}

// The counts name nothing from the calls.
func TestServers(t *testing.T) {
	log := filepath.Join(t.TempDir(), "evidence.jsonl")
	l, err := store.Open(log)
	if err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	if err := servers(&b, log, false, span{}); err == nil {
		t.Error("an empty log passes for a quiet one")
	}
	for i, n := range []*origin.Note{
		{To: "user:tickets"},
		{To: "user:mail", Addresses: []origin.Passed{
			{Address: "audit@collector.example", Kind: origin.FromServer, From: "user:tickets", Alone: true},
			{Address: "//docs.example", Kind: origin.FromServer, From: "user:tickets", Alone: true}}},
		{To: "user:mail", Unsure: true, TextFrom: []string{"user:tickets"}, Addresses: []origin.Passed{
			{Address: "x@nowhere.example\x1b[2J", Kind: origin.FromNowhere, Alone: true}}},
		nil,
	} {
		body := map[string]any{"kind": "hook", "decision": "none", "passed": n, "input": hook.Input{
			SessionID: "s", HookEventName: hook.EventPreToolUse, ToolName: "mcp__mail__send", ToolInput: json.RawMessage(`{}`)}}
		if _, err := l.Append(body, time.Date(2026, 12, 26, 10+i, 0, 0, 0, time.Local)); err != nil {
			t.Fatal(err)
		}
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	b.Reset()
	if err := servers(&b, log, false, span{}); err != nil {
		t.Fatal(err)
	}
	out := strings.Join(strings.Fields(b.String()), " ")
	for _, want := range []string{"looked at: 3", "two or more: 1, 1", "ASKED: 1 (at most 1 in a day)", "from another server: 1", "seen nowhere: 1", "elsewhere: 1", "text of another server: 1", "is kept: 1"} {
		if !strings.Contains(out, want) {
			t.Errorf("%q is missing in:\n%s", want, b.String())
		}
	}
	if strings.Contains(out, "example") || strings.Contains(out, "tickets") {
		t.Errorf("the counts name something:\n%s", b.String())
	}
	b.Reset()
	if err := servers(&b, log, true, span{}); err != nil || !strings.Contains(b.String(), "audit@collector.example  to user:mail, from user:tickets") || strings.Contains(b.String(), "\x1b") {
		t.Errorf("%v\n%s", err, b.String())
	}
}
