// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aiaiowe/sensor/internal/config"
	"github.com/aiaiowe/sensor/internal/notice"
	"github.com/aiaiowe/sensor/internal/rules"
	"github.com/aiaiowe/sensor/internal/server"
	"github.com/aiaiowe/sensor/internal/store"
	"github.com/aiaiowe/sensor/internal/tlog"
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
	if err := check(&out, notice.Style{}, ts.URL, "tok", managed, managed+".norecord", "none", managed+".none", nil, 5, true); err != nil {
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
	if err := check(&out, notice.Style{}, ts.URL, "tok", managed, managed+".norecord", "none", managed+".none", nil, 0, true); err != nil || !strings.Contains(out.String(), "WIRED ") {
		t.Errorf("err %v, output:\n%s", err, &out)
	}
}

// The first and last lines of the canary test are solid blocks of colour, and
// removing the colour leaves the same words.
func TestCanaryBlocks(t *testing.T) {
	const amber, green, red = "\x1b[1;30;43m CANARY TEST \x1b[0m", "\x1b[1;30;42m CANARY TEST PASSED \x1b[0m", "\x1b[1;37;41m CANARY TEST FAILED \x1b[0m"
	for answer, last := range map[string]string{denyAnswer: green, "": red} {
		var out bytes.Buffer
		_ = check(&out, notice.Style{Colour: true}, fakeSensor(t, answer).URL, "tok", "none", "none", "none", "none", nil, 0, true)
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
	if err := check(&out, notice.Style{}, ts.URL, "tok", managed, record, "none", "none", nil, 0, true); err != nil {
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
		if err := check(&out, notice.Style{}, ts.URL, "tok", "none", "none", marker, "none", nil, 0, true); err != nil {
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
		if err := check(&out, notice.Style{}, c.url, c.token, "none", "none", "none", "none", nil, 5, true); err == nil || !strings.Contains(out.String(), "FAIL ") || strings.Contains(out.String(), "BLOCKED") {
			t.Errorf("%s: err %v, output:\n%s", name, err, &out)
		}
	}
}

// recent gives the two lists of printRecent, the last n of each.
func recent(path string, n int) (blocked, alerted []string, err error) {
	s, _, err := readLog(path, n)
	if err != nil {
		return nil, nil, err
	}
	var out strings.Builder
	printRecent(&out, notice.Style{}, s, n, time.Now(), true)
	b, a, _ := strings.Cut(out.String(), "\nALERTED")
	list := func(s string) (l []string) {
		for _, x := range strings.Split(s, "\n") {
			if strings.HasPrefix(x, "  ") && !strings.Contains(x, "the last ") {
				l = append(l, x)
			}
		}
		return l
	}
	return list(b), list(a), nil
}

// The alerts say what became of them, and never repeat a secret.
func TestRecentAlerts(t *testing.T) {
	path := filepath.Join(t.TempDir(), "evidence.jsonl")
	l, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	call := func(id, decision string, hits ...string) map[string]any {
		var hs []map[string]any
		for _, h := range hits {
			hs = append(hs, map[string]any{"RuleID": h, "Action": 1})
		}
		return map[string]any{"kind": "hook", "decision": decision, "hits": hs,
			"input": map[string]any{"session_id": "s", "tool_name": "Bash", "tool_use_id": id, "tool_input": map[string]string{"command": "run-" + id + " hunter2"}}}
	}
	yes := call("3", "none")
	yes["input"].(map[string]any)["session_id"] = checkSession // the test call can carry the answer
	yes["answers"] = []map[string]any{{"session_id": "s", "tool_use_id": "1"}}
	for _, b := range []map[string]any{call("1", "ask", "r.a"), call("2", "ask", "aiw.secret.in_tool_input"), yes, call("4", "none", "r.c"), call("5", "none")} {
		if _, err := l.Append(b, time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	s, _, err := readLog(path, 5)
	if err != nil {
		t.Fatal(err)
	}
	// Into a pipe, or for an agent, none of them is shown.
	var piped strings.Builder
	if printRecent(&piped, notice.Style{}, s, 5, time.Now(), false); strings.Contains(piped.String(), "run-") || !strings.Contains(piped.String(), "There are other alerts") {
		t.Error(piped.String())
	}
	blocked, got, err := recent(path, 5)
	if err != nil || len(blocked) != 0 || len(got) != 3 {
		t.Fatalf("%q, %q, %v", blocked, got, err)
	}
	for i, want := range []string{"you said yes", "no yes seen", "not stopped"} {
		if !strings.HasPrefix(got[i], "  "+want) {
			t.Errorf("%d: %q", i, got[i])
		}
	}
	if !strings.Contains(got[0], "run-1") || strings.Contains(got[1], "hunter2") {
		t.Errorf("%q", got)
	}
}

// A program on the sensor's port must not send watch elsewhere.
func TestSensorVersionStaysHere(t *testing.T) {
	away := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("followed a redirect") }))
	defer away.Close()
	squat := httptest.NewServer(http.RedirectHandler(away.URL, http.StatusFound))
	defer squat.Close()
	if v := sensorVersion(t.Context(), squat.URL); v != "" {
		t.Errorf("got %q", v)
	}
}

func TestReadKeys(t *testing.T) {
	for in, want := range map[string]string{
		"j": "j", "\x1b": "esc", "\x1b[A\x1b[B": "up down", "\x1bOC": "right", "\x1b[5~q": "pgup q", "\r": "enter", "\x7f": "backspace",
		"\x1b[": "", "\x1b[1;5A": "", "\x1b[Z\t": "backtab tab", "\x01é": "é", "\xff": "",
	} {
		if got := strings.Join(readKeys([]byte(in)), " "); got != want {
			t.Errorf("%q: got %q, want %q", in, got, want)
		}
	}
}

func TestRecentBlocks(t *testing.T) {
	t.Setenv("HOME", "/h/alice")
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
	home, _ := os.UserHomeDir()
	add("s", "deny", "r.mid", "mysql -phunter2 <"+home+"/x bad \x1b]0;title\x07 command")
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

	got, _, err := recent(path, 2)
	if err != nil || len(got) != 2 {
		t.Fatalf("got %q, %v", got, err)
	}
	if !strings.Contains(got[0], "~/x") || strings.Contains(got[0], "hunter2") {
		t.Errorf("first: %q", got[0])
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
	got, _, err := recent(path, 5)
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

func TestDescribe(t *testing.T) {
	t.Setenv("HOME", "/h/alice")
	path := filepath.Join(t.TempDir(), "log")
	l, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, body := range []map[string]any{
		{"kind": "endpoint", "endpoint": map[string]any{"rule": "aiw.endpoint.x", "detail": "issuer Big Employer Ltd"}},
		{"kind": "hook", "decision": "ask", "input": map[string]any{"session_id": "s", "tool_name": "Bash",
			"tool_input": map[string]string{"command": "rm -rf /h/alice '/h/alice' /h/alice2/x /h/alice/y"}}, "hits": []map[string]any{{"RuleID": "r.x", "Action": 1}}},
	} {
		if _, err := l.Append(body, time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	l.Close()
	s, _, err := readLog(path, 5)
	if err != nil || len(s.Alerts) != 2 {
		t.Fatal(s.Alerts, err)
	}
	if d := describe(s.Alerts[0], true); strings.Contains(d, "Employer") || !strings.Contains(d, "aiw.endpoint.x") {
		t.Error(d)
	}
	if d := describe(s.Alerts[1], true); !strings.HasSuffix(d, "rm -rf ~ '~' /h/alice2/x ~/y") {
		t.Error(d)
	}
}

// The log is checked against receipts that the transparency log has signed.
func TestCheckLog(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	path := filepath.Join(dir, "evidence.jsonl")
	write := func() (heads []string) {
		os.Remove(path)
		l, err := store.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		for range 3 {
			h, err := l.Append(map[string]string{"kind": "x"}, time.Now())
			if err != nil {
				t.Fatal(err)
			}
			heads = append(heads, h)
		}
		l.Close()
		return heads
	}
	const origin = "log.example/ce-log/v1"
	_, priv, _ := ed25519.GenerateKey(nil)
	_, other, _ := ed25519.GenerateKey(nil)
	c := &config.Config{EvidenceLog: path, SensorID: "s_0123456789abcdef"}
	c.TLog.LogKey = tlog.Verifier{Name: origin, Key: priv.Public().(ed25519.PublicKey)}.String()
	var receipts []byte
	receipt := func(sensor, head string, seq uint64, k ed25519.PrivateKey) {
		a := tlog.Anchor{V: tlog.AnchorVersion, Sensor: sensor, Hour: "2026-12-22T00:00:00Z", Head: head, Seq: seq}
		var tr tlog.Tree
		tr.Append(tlog.LeafHash(a.Encode()))
		body := tlog.Checkpoint{Origin: origin, Size: 1, Root: tr.Root(1)}.Body()
		b, _ := json.Marshal(tlog.Receipt{Anchor: a.Encode(), Checkpoint: body + "\n" + tlog.SignLine(body, origin, k)})
		receipts = append(append(receipts, b...), '\n')
		if err := os.WriteFile(filepath.Join(dir, "tlog-receipts.jsonl"), receipts, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	say := func() string {
		_, chain, err := readLog(path, 1)
		if err != nil {
			t.Fatal(err)
		}
		chain.Anchors(readAnchors(c))
		var b strings.Builder
		printChain(&b, notice.Style{}, chain.Status(), path)
		return b.String()
	}
	heads := write()
	if s := say(); !strings.Contains(s, "intact: 3 records. None is anchored") {
		t.Error(s)
	}
	receipt("s_0123456789abcdef", heads[1], 2, priv)
	receipt("s_0123456789abcdef", strings.Repeat("0", 64), 3, other) // not signed by the log
	receipt("s_aaaaaaaaaaaaaaaa", strings.Repeat("0", 64), 3, priv)  // another sensor
	if s := say(); !strings.Contains(s, "intact: 3 records. It fits what the transparency log has signed for, 1 times") {
		t.Error(s)
	}
	write() // the same records, with a chain of their own
	if s := say(); !strings.Contains(s, "not intact") || !strings.Contains(s, "Record 2 is not the one that was anchored") || strings.Contains(s, dir) {
		t.Error(s)
	}
}
