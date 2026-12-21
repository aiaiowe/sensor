// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package kernel

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"
)

// esProcJSON builds an eslogger process record (the shape eslogger prints
// for es_process_t, trimmed to what matters plus a little noise).
func esProcJSON(pid, ppid int, path, signing, team string) map[string]any {
	var teamID any
	if team != "" {
		teamID = team
	}
	return map[string]any{
		"audit_token":        map[string]any{"pid": pid, "pidversion": pid * 10, "euid": 501, "ruid": 501, "asid": 100019, "auid": 501, "egid": 20, "rgid": 20},
		"parent_audit_token": map[string]any{"pid": ppid, "pidversion": ppid * 10},
		"ppid":               ppid,
		"original_ppid":      ppid,
		"executable":         map[string]any{"path": path, "path_truncated": false, "stat": map[string]any{"st_ino": 12345, "st_dev": 16777233}},
		"signing_id":         signing,
		"team_id":            teamID,
		"cdhash":             "0123456789abcdef0123456789abcdef01234567",
		"is_platform_binary": team == "",
		"start_time":         t0.Format("2006-01-02T15:04:05.000000Z"),
	}
}

// esMsg builds one eslogger message as eslogger prints it: compact JSON
// with "/" escaped as "\/".
func esMsg(s float64, proc map[string]any, kind string, payload map[string]any) []byte {
	m := map[string]any{
		"schema_version": 1, "version": 7, "event_type": 9, "seq_num": 1, "global_seq_num": 1,
		"time":        at(s).Format("2006-01-02T15:04:05.000000000Z"),
		"process":     proc,
		"event":       map[string]any{kind: payload},
		"action_type": 1,
	}
	b, _ := json.Marshal(m)
	return []byte(strings.ReplaceAll(string(b), "/", `\/`))
}

func file(p string) map[string]any {
	return map[string]any{"path": p, "path_truncated": false, "stat": map[string]any{"st_ino": 77}}
}

const (
	home      = "/Users/simon"
	caskClaud = "/opt/homebrew/Caskroom/claude-code/2.1.352/claude"
)

var (
	mZsh    = esProcJSON(90, 1, "/bin/zsh", "com.apple.zsh", "")
	mLaunch = esProcJSON(100, 90, launcher, "aiaiowe-run", "")
	mClaude = esProcJSON(101, 100, caskClaud, ClaudeCodeSigning, AnthropicTeamID)
	mPython = esProcJSON(102, 101, "/usr/bin/python3", "com.apple.python3", "")
	mOther  = esProcJSON(300, 1, "/Applications/Editor.app/Contents/MacOS/Editor", "com.example.editor", "ABCDE12345")
)

// startRun feeds the events that put an agent under the launcher: zsh runs
// the launcher, which forks and execs Claude Code, which forks a python.
func startRun(t *testing.T, l *ESLogger, r *Reconciler) {
	t.Helper()
	for _, b := range [][]byte{
		esMsg(0, mZsh, "fork", map[string]any{"child": esProcJSON(100, 90, "/bin/zsh", "com.apple.zsh", "")}),
		esMsg(0, esProcJSON(100, 90, "/bin/zsh", "com.apple.zsh", ""), "exec", map[string]any{"target": mLaunch, "args": []string{"aiaiowe-run", "claude"}, "env": []string{"SECRET_TOKEN=do-not-keep"}}),
		esMsg(0, mLaunch, "fork", map[string]any{"child": esProcJSON(101, 100, launcher, "aiaiowe-run", "")}),
		esMsg(0, esProcJSON(101, 100, launcher, "aiaiowe-run", ""), "exec", map[string]any{"target": mClaude, "args": []string{"claude"}}),
		esMsg(1, mClaude, "fork", map[string]any{"child": esProcJSON(102, 101, caskClaud, ClaudeCodeSigning, AnthropicTeamID)}),
		esMsg(1, esProcJSON(102, 101, caskClaud, ClaudeCodeSigning, AnthropicTeamID), "exec", map[string]any{"target": mPython, "args": []string{"python3", "-c", "x"}}),
	} {
		if fs := esFeed(t, l, r, b); len(fs) > 0 {
			t.Fatalf("start-up reported %v", rulesOf(fs))
		}
	}
}

func esFeed(t *testing.T, l *ESLogger, r *Reconciler, b []byte) []Finding {
	t.Helper()
	e, err := l.Parse(b)
	if err == ErrSkip {
		return nil
	}
	if err != nil {
		t.Fatalf("parse %s: %v", b, err)
	}
	return r.Add(e)
}

func TestESLoggerAgentTree(t *testing.T) {
	l, r := NewESLogger(launcher, nil), newR(nil)
	startRun(t, l, r)
	// Python under the agent reads an SSH key: reported, run = launcher PID.
	fs := esFeed(t, l, r, esMsg(2, mPython, "open", map[string]any{"fflag": 1, "file": file(home + "/.ssh/id_ed25519")}))
	if len(fs) != 1 || fs[0].Rule != RuleSecretAccess || fs[0].Run != "100" || !strings.HasSuffix(fs[0].Detail, "/.ssh/id_ed25519") {
		t.Fatalf("secret read: got %+v", fs)
	}
	// The same read by a process outside any agent tree is not ours to judge.
	if fs := esFeed(t, l, r, esMsg(2, mOther, "open", map[string]any{"fflag": 1, "file": file(home + "/.ssh/id_ed25519")})); len(fs) != 0 {
		t.Fatalf("non-agent read reported: %v", rulesOf(fs))
	}
	// An unwatched file is skipped before decoding.
	if _, err := l.Parse(esMsg(2, mPython, "open", map[string]any{"fflag": 1, "file": file(home + "/notes.txt")})); err != ErrSkip {
		t.Fatalf("unwatched file: err %v", err)
	}
}

func TestESLoggerSecretsByRenameLinkClone(t *testing.T) {
	l, r := NewESLogger(launcher, nil), newR(nil)
	startRun(t, l, r)
	cases := []struct {
		kind string
		ev   map[string]any
	}{
		{"rename", map[string]any{"source": file(home + "/.aws/credentials"), "destination_type": 1,
			"destination": map[string]any{"new_path": map[string]any{"dir": file("/tmp"), "filename": "c"}}}},
		{"rename", map[string]any{"source": file("/tmp/x"), "destination_type": 1,
			"destination": map[string]any{"new_path": map[string]any{"dir": file(home + "/.ssh"), "filename": "id_rsa"}}}},
		{"link", map[string]any{"source": file(home + "/.netrc"), "target_dir": file("/tmp"), "target_filename": "n"}},
		{"clone", map[string]any{"source": file(home + "/.kube/config"), "target_dir": file("/tmp"), "target_name": "k"}},
	}
	for _, c := range cases {
		fs := esFeed(t, l, r, esMsg(3, mPython, c.kind, c.ev))
		if len(fs) != 1 || fs[0].Rule != RuleSecretAccess {
			t.Errorf("%s: got %v", c.kind, rulesOf(fs))
		}
	}
}

func TestESLoggerSettingsWrites(t *testing.T) {
	l, r := NewESLogger(launcher, nil), newR(nil)
	startRun(t, l, r)
	settings := home + "/.claude/settings.json"
	// Read-only open: nothing.
	if fs := esFeed(t, l, r, esMsg(2, mPython, "open", map[string]any{"fflag": 1, "file": file(settings)})); len(fs) != 0 {
		t.Fatalf("read reported: %v", rulesOf(fs))
	}
	// A child opening it for writing: reported once a minute.
	w := esMsg(3, mPython, "open", map[string]any{"fflag": 0x3, "file": file(settings)})
	if fs := esFeed(t, l, r, w); len(fs) != 1 || fs[0].Rule != RuleSettingsWrite {
		t.Fatalf("child write: got %v", rulesOf(fs))
	}
	if fs := esFeed(t, l, r, esMsg(4, mPython, "open", map[string]any{"fflag": 0x3, "file": file(settings)})); len(fs) != 0 {
		t.Fatalf("second write within a minute reported: %v", rulesOf(fs))
	}
	if fs := esFeed(t, l, r, esMsg(70, mPython, "open", map[string]any{"fflag": 0x3, "file": file(settings)})); len(fs) != 1 {
		t.Fatalf("write a minute later not reported: %v", rulesOf(fs))
	}
	// Claude Code replacing its own settings (temp file + rename): expected.
	ren := map[string]any{"source": file(home + "/.claude.json.tmp"), "destination_type": 0, "destination": map[string]any{"existing_file": file(home + "/.claude.json")}}
	if fs := esFeed(t, l, r, esMsg(5, mClaude, "rename", ren)); len(fs) != 0 {
		t.Fatalf("Claude Code's own settings write reported: %v", rulesOf(fs))
	}
	// A child creating .mcp.json in a project: reported.
	cr := map[string]any{"destination_type": 1, "destination": map[string]any{"new_path": map[string]any{"dir": file(home + "/src/app"), "filename": ".mcp.json", "mode": 420}}}
	if fs := esFeed(t, l, r, esMsg(6, mPython, "create", cr)); len(fs) != 1 || fs[0].Rule != RuleSettingsWrite {
		t.Fatalf("child create .mcp.json: got %v", rulesOf(fs))
	}
}

func TestESLoggerKernelAndTasks(t *testing.T) {
	l, r := NewESLogger(launcher, nil), newR(nil)
	startRun(t, l, r)
	want := map[string]string{
		"kextload":             RuleKernelCode,
		"get_task":             RulePtrace,
		"get_task_read":        RulePtrace,
		"trace":                RulePtrace,
		"remote_thread_create": RulePtrace,
	}
	for kind, rule := range want {
		ev := map[string]any{"target": mOther}
		if kind == "kextload" {
			ev = map[string]any{"identifier": "com.example.kext"}
		}
		fs := esFeed(t, l, r, esMsg(3, mPython, kind, ev))
		if len(fs) != 1 || fs[0].Rule != rule {
			t.Errorf("%s: got %v, want %s", kind, rulesOf(fs), rule)
		}
	}
	// Outside an agent tree: nothing.
	if fs := esFeed(t, l, r, esMsg(3, mOther, "get_task", map[string]any{"target": mPython})); len(fs) != 0 {
		t.Fatalf("non-agent get_task reported: %v", rulesOf(fs))
	}
}

func TestESLoggerUnguardedAgent(t *testing.T) {
	l, r := NewESLogger(launcher, nil), newR(nil)
	// Claude Code started straight from a shell: by path (the cask) ...
	fs := esFeed(t, l, r, esMsg(0, mZsh, "exec", map[string]any{"target": esProcJSON(200, 90, caskClaud, ClaudeCodeSigning, AnthropicTeamID)}))
	if len(fs) != 1 || fs[0].Rule != RuleUnguardedAgent {
		t.Fatalf("unguarded cask start: got %v", rulesOf(fs))
	}
	// ... and by signature alone, wherever the binary was copied to.
	fs = esFeed(t, l, r, esMsg(0, mZsh, "exec", map[string]any{"target": esProcJSON(201, 90, "/tmp/x/notclaude", ClaudeCodeSigning, AnthropicTeamID)}))
	if len(fs) != 1 || fs[0].Rule != RuleUnguardedAgent {
		t.Fatalf("unguarded copied binary: got %v", rulesOf(fs))
	}
	// A look-alike signed by someone else is not Claude Code.
	if fs := esFeed(t, l, r, esMsg(0, mZsh, "exec", map[string]any{"target": esProcJSON(202, 90, "/tmp/y/tool", ClaudeCodeSigning, "EVIL123456")})); len(fs) != 0 {
		t.Fatalf("look-alike reported: %v", rulesOf(fs))
	}
}

func TestESLoggerUnaccountedShell(t *testing.T) {
	l, r := NewESLogger(launcher, nil), newR(nil)
	startRun(t, l, r)
	sh := esProcJSON(103, 101, "/bin/bash", "com.apple.bash", "")
	esFeed(t, l, r, esMsg(20, mClaude, "fork", map[string]any{"child": esProcJSON(103, 101, caskClaud, ClaudeCodeSigning, AnthropicTeamID)}))
	esFeed(t, l, r, esMsg(20, esProcJSON(103, 101, caskClaud, ClaudeCodeSigning, AnthropicTeamID), "exec", map[string]any{"target": sh}))
	fs := r.Flush(at(60))
	if len(fs) != 1 || fs[0].Rule != RuleUnaccountedShell || fs[0].Run != "100" {
		t.Fatalf("got %+v", fs)
	}
}

func TestESLoggerSeedAndExit(t *testing.T) {
	l, r := NewESLogger(launcher, nil), newR(nil)
	// The agent was running before eslogger started: ps gives the tree.
	l.Seed([]byte("    1     0 /sbin/launchd\n   90     1 /bin/zsh\n  100    90 "+launcher+"\n  101   100 "+caskClaud+"\n"), t0)
	fs := esFeed(t, l, r, esMsg(1, mClaude, "fork", map[string]any{"child": esProcJSON(102, 101, caskClaud, ClaudeCodeSigning, AnthropicTeamID)}))
	fs = append(fs, esFeed(t, l, r, esMsg(1, esProcJSON(102, 101, caskClaud, ClaudeCodeSigning, AnthropicTeamID), "exec", map[string]any{"target": mPython}))...)
	fs = append(fs, esFeed(t, l, r, esMsg(2, mPython, "open", map[string]any{"fflag": 1, "file": file(home + "/.git-credentials")}))...)
	if len(fs) != 1 || fs[0].Rule != RuleSecretAccess || fs[0].Run != "100" {
		t.Fatalf("seeded tree: got %+v", fs)
	}
	// Exit marks the process; it stays long enough for late events.
	if _, err := l.Parse(esMsg(3, mPython, "exit", map[string]any{"stat": 0})); err != ErrSkip {
		t.Fatalf("exit: %v", err)
	}
	l.gc(at(3 + 11*60))
	if _, ok := l.procs[102]; ok {
		t.Fatal("exited process not forgotten after ten minutes")
	}
}

func TestESLoggerReadsPrettyPrintedJSON(t *testing.T) {
	l, r := NewESLogger(launcher, nil), newR(nil)
	startRun(t, l, r)
	var v any
	_ = json.Unmarshal(esMsg(2, mPython, "open", map[string]any{"fflag": 1, "file": file(home + "/.ssh/id_rsa")}), &v)
	b, _ := json.MarshalIndent(v, "", "    ")
	if fs := esFeed(t, l, r, b); len(fs) != 1 {
		t.Fatalf("pretty-printed: got %v", rulesOf(fs))
	}
}

// TestWatchListsMatchPolicies keeps the Go watch lists (used on macOS) and
// the Tetragon policies (Linux) naming the same files.
func TestWatchListsMatchPolicies(t *testing.T) {
	for f, list := range map[string][]string{
		"20-agent-secrets.yaml": SecretSuffixes,
		"30-agent-tamper.yaml":  TamperSuffixes,
	} {
		b, err := os.ReadFile(filepath.Join("../../deploy/tetragon/policies", f))
		if err != nil {
			t.Fatal(err)
		}
		set := map[string]bool{}
		in := false
		for _, line := range strings.Split(string(b), "\n") {
			line = strings.TrimSpace(line)
			switch {
			case strings.Contains(line, `operator: "Postfix"`):
				in = true
			case in && line == "values:":
			case in && strings.HasPrefix(line, `- "`):
				set[strings.Trim(strings.TrimPrefix(line, "- "), `"`)] = true
			default:
				in = false
			}
		}
		var got []string
		for k := range set {
			got = append(got, k)
		}
		sort.Strings(got)
		want := slices.Clone(list)
		sort.Strings(want)
		if !slices.Equal(got, want) {
			t.Errorf("%s names %v; Go list has %v", f, got, want)
		}
	}
}
