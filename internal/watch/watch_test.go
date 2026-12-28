// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package watch

import (
	"encoding/json"
	"fmt"
	"github.com/aiaiowe/sensor/internal/notice"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/aiaiowe/sensor/internal/store"
)

var t0 = time.Date(2026, 12, 27, 9, 0, 0, 0, time.UTC)

type m = map[string]any

func add(s *State, at time.Time, b m) {
	raw, _ := json.Marshal(b)
	l, _ := json.Marshal(store.Record{Seq: uint64(at.Unix()), Time: at, Body: raw})
	s.Add(l)
}

func call(session, id, tool, decision string, input m, hits ...string) m {
	act := map[string]int{"deny": 2, "ask": 1}[decision]
	var hs []m
	for _, h := range hits {
		hs = append(hs, m{"RuleID": h, "Action": act, "Reason": "Because."})
	}
	return m{"kind": "hook", "decision": decision, "hits": hs, "entrypoint": "cli",
		"input": m{"session_id": session, "cwd": "/h/src/" + session, "hook_event_name": "PreToolUse", "tool_name": tool, "tool_use_id": id, "tool_input": input}}
}

var reSGR = regexp.MustCompile("\x1b\\[[0-9;]*m")

// frame is the screen as text. It fails if a line is not exactly w wide, or
// holds a control character that is not ours.
func frame(t *testing.T, u *UI, s *State, now time.Time, w, h int) string {
	t.Helper()
	ls := u.Frame(s, now, w, h)
	if len(ls) != h {
		t.Fatalf("%d lines, want %d", len(ls), h)
	}
	for i, l := range ls {
		ls[i] = reSGR.ReplaceAllString(l, "")
		if width(ls[i]) != w || strings.ContainsFunc(ls[i], func(r rune) bool { return r < ' ' || r >= 0x7f && r < 0xa0 }) {
			t.Fatalf("view %d, %dx%d, line %d is %d wide: %q", u.View, w, h, i, width(ls[i]), ls[i])
		}
	}
	return strings.Join(ls, "\n")
}

func TestQuote(t *testing.T) {
	long := "cd /h; run --limit web.example 2>&1 | grep -E \"a|b\" " + strings.Repeat("x", 50) + " 日本語日本語日本語日本語\nsecond  line"
	for _, w := range []int{1, 22, 40, 100, 300} {
		got := quote(long, w)
		all := ""
		for _, l := range got {
			if !strings.HasPrefix(l, "| ") || width(l) > max(22, w) {
				t.Errorf("%d: %q", w, l)
			}
			all += l[2:]
		}
		if want := strings.ReplaceAll(notice.Plain(strings.ReplaceAll(long, "\n", "§")), "§", ""); !strings.HasSuffix(all, "second  line") || strings.ReplaceAll(all, "§", "") != strings.ReplaceAll(want, "\\u00a7", "") {
			t.Errorf("%d: something is missing:\n%s\n%s", w, all, want)
		}
	}
	if got := quote("run --tags ha --limit web.example", 24); len(got) != 2 || got[1] != "| web.example" {
		t.Errorf("%q", got)
	}
	if got := quote("", 40); len(got) != 1 {
		t.Errorf("%q", got)
	}
}

func sample() *State {
	s := &State{Skip: "test"}
	add(s, t0, call("app", "1", "Bash", "none", m{"command": "go test ./..."}))
	add(s, t0.Add(1*time.Second), call("app", "2", "Bash", "ask", m{"command": "terraform apply"}, "aiaiowe.live"))
	b := call("app", "3", "Edit", "none", m{"file_path": "/h/src/app/main.go", "new_string": "FILECONTENT"})
	b["answers"] = []m{{"session_id": "app", "tool_use_id": "2"}}
	add(s, t0.Add(2*time.Second), b)
	add(s, t0.Add(3*time.Second), call("app", "4", "Bash", "deny", m{"command": "evil \x1b]0;x\x07\x1b[2J\u202e 日本語"}, "r.deny"))
	add(s, t0.Add(4*time.Second), call("web", "5", "Bash", "ask", m{"command": "curl https://new.example"}, "r.host"))
	add(s, t0.Add(5*time.Second), call("web2", "6", "Bash", "deny", m{"command": "curl -H hunter2"}, "aiw.secret.in_tool_input"))
	add(s, t0.Add(6*time.Second), call("test", "7", "Bash", "deny", m{"command": "canary"}, "r.deny"))
	add(s, t0.Add(7*time.Second), m{"kind": "hook", "decision": "none", "input": m{"session_id": "app", "hook_event_name": "UserPromptSubmit", "prompt": "PROMPTTEXT"}})
	add(s, t0.Add(8*time.Second), m{"kind": "usage", "usage": m{"minute": t0, "session_id": "app", "cost_usd_micros": 1250000}})
	s.Add([]byte(`{"seq":`))
	return s
}

func TestState(t *testing.T) {
	s := sample()
	now := t0.Add(10 * time.Second)
	if c := s.Total(now); c != (Count{Checked: 7, Blocked: 2, Asked: 2, Allowed: 1, CostMicros: 1250000}) {
		t.Errorf("total %+v", c)
	}
	if len(s.Blocked) != 2 || len(s.Alerts) != 2 || s.Alerts[0].Outcome != Allowed || s.Alerts[1].Outcome != Asked {
		t.Errorf("blocked %d, alerts %+v", len(s.Blocked), s.Alerts)
	}
	for id, want := range map[string]string{"app": "working", "web": "ASKED YOU"} {
		if got := s.Sessions[id].Doing(now); got != want {
			t.Errorf("%s: %s, want %s", id, got, want)
		}
	}
	if f := s.Files["/h/src/app/main.go"]; f == nil || f.Edits != 1 || !f.Editing {
		t.Errorf("file %+v", f)
	}
	// Another call of the same agent: the question is over, though without a Yes.
	add(s, t0.Add(9*time.Second), call("web", "8", "Bash", "none", m{"command": "ls"}))
	if got := s.Sessions["web"].Doing(now); got != "working" {
		t.Errorf("after the question: %s", got)
	}
	if got := s.Sessions["web"].Doing(now.Add(time.Hour)); got != "quiet" {
		t.Errorf("an hour later: %s", got)
	}
	s.Forget(now.Add(25 * time.Hour))
	if len(s.Sessions)+len(s.Files)+len(s.minutes)+len(s.asks) != 0 || len(s.Blocked) != 2 {
		t.Errorf("not forgotten: %+v", s)
	}
}

// Every view, at every size: whole lines, no control characters, and nothing
// that must not be shown.
func TestFrames(t *testing.T) {
	s := sample()
	now := t0.Add(10 * time.Second)
	for _, plain := range []bool{false, true} {
		for _, w := range []int{1, 10, 40, 80, 100, 130, 250} {
			for _, h := range []int{1, 3, 6, 12, 24, 60} {
				u := &UI{Home: "/h", Theme: Theme{Plain: plain}, Procs: []Proc{{PID: 1, Command: "claude", Folder: "/h/src/app"}}}
				all := ""
				for _, k := range []string{"1", "2", "3", "4", "5", "?", "x", "3", "down", "enter", "esc", "G", "enter", "down", "esc", "/", "a", "enter", "t", "end", "pgup"} {
					u.Key(k)
					all += frame(t, u, s, now, w, h)
				}
				for _, bad := range []string{"hunter2", "PROMPTTEXT", "FILECONTENT", "canary"} {
					if strings.Contains(all, bad) {
						t.Errorf("%dx%d shows %q", w, h, bad)
					}
				}
			}
		}
	}
}

func TestOverviewOrder(t *testing.T) {
	u := &UI{Home: "/h"}
	f := frame(t, u, sample(), t0.Add(10*time.Second), 140, 40)
	at := -1
	for _, want := range []string{" Blocked ", "secret.in_tool_input", "<U+001B>", " Alerted, not blocked", "new.example", "you said yes", " Claude sessions", "ASKED YOU"} {
		i := strings.Index(f, want)
		if i <= at {
			t.Fatalf("%q is at %d, after %d:\n%s", want, i, at, f)
		}
		at = i
	}
}

// The cursor stays with its line when newer ones come in, and the first line
// follows the newest.
func TestCursor(t *testing.T) {
	s, u := &State{}, &UI{View: Log}
	put := func(from, to int) {
		for i := from; i < to; i++ {
			add(s, t0.Add(time.Duration(i)*time.Second), call("s", fmt.Sprint(i), "Bash", "none", m{"command": fmt.Sprintf("cmd-%03d", i)}))
		}
	}
	chosen := func() string {
		for _, l := range strings.Split(frame(t, u, s, t0, 100, 20), "\n") {
			if strings.HasPrefix(l, "> ") {
				return regexp.MustCompile(`cmd-\d+`).FindString(l)
			}
		}
		return ""
	}
	put(0, 50)
	if got := chosen(); got != "cmd-049" {
		t.Errorf("first: %q", got)
	}
	put(50, 60)
	if got := chosen(); got != "cmd-059" {
		t.Errorf("following: %q", got)
	}
	u.Key("down")
	put(60, 100)
	if got := chosen(); got != "cmd-058" {
		t.Errorf("held: %q", got)
	}
	u.Key("G")
	if got := chosen(); got != "cmd-000" {
		t.Errorf("last: %q", got)
	}
}

func TestSessionFilter(t *testing.T) {
	u, s, now := &UI{Home: "/h"}, sample(), t0.Add(10*time.Second)
	u.Key("2")
	frame(t, u, s, now, 120, 30)
	u.Key("/")
	for _, k := range []string{"w", "e", "b", "2", "enter"} {
		u.Key(k)
	}
	frame(t, u, s, now, 120, 30)
	u.Key("enter")
	u.Key("esc") // the filter
	f := frame(t, u, s, now, 120, 30)
	if u.View != Log || u.Session != "web2" || !strings.Contains(f, "hidden") || strings.Contains(f, "terraform") {
		t.Errorf("view %d, session %q:\n%s", u.View, u.Session, f)
	}
	if u.Key("esc"); u.Session != "" || u.View != Sessions {
		t.Errorf("not back: %q, %d", u.Session, u.View)
	}
}

// After a No the agent asks the model again, and only that shows in the log.
func TestQuestionAnsweredNo(t *testing.T) {
	for _, c := range []struct {
		source string
		minute time.Duration
		want   string
	}{
		{"main", time.Minute, "working"},
		{"repl_main_thread", time.Minute, "working"},
		{"main", 0, "ASKED YOU"}, // the request that led to the question
		{"subagent", time.Minute, "ASKED YOU"},
	} {
		s := &State{}
		add(s, t0.Add(30*time.Second), call("s", "1", "Bash", "ask", m{"command": "terraform apply"}, "r.a"))
		add(s, t0.Add(150*time.Second), m{"kind": "usage", "usage": m{"minute": t0.Add(c.minute), "session_id": "s", "query_source": c.source, "requests": 1}})
		x := s.Sessions["s"]
		if got := x.Doing(t0.Add(151 * time.Second)); got != c.want {
			t.Errorf("%s, %v: %s, want %s", c.source, c.minute, got, c.want)
		}
		if want := t0.Add(c.minute + time.Minute); !x.Last.Equal(want) {
			t.Errorf("%s, %v: last %v, want %v", c.source, c.minute, x.Last, want)
		}
	}
}

// A long command that the person allowed: the log shows only the question.
func TestRunning(t *testing.T) {
	names := " 10 claude\n 11 /bin/zsh\n 20 claude\n"
	line := func(up, cmd string) string {
		return "501 10 1 0.0 100 10:00:00 claude\n501 20 1 0.0 100 10:00:00 claude\n501 11 10 0.0 100 " + up +
			" /bin/zsh -c -l ${X+false} || { \\builtin setopt x; } && eval '" + cmd + "' < /dev/null && pwd -P >| /tmp/x\n"
	}
	cmd := "cd /h/src/app\ngh run watch 520 --exit-status | jq '.a'"
	inShell := strings.ReplaceAll(cmd, "'", `'\\''`)
	now := t0.Add(5 * time.Minute)
	for _, c := range []struct{ name, up, cmd, folder, want string }{
		{"running", "04:50", inShell, "/h/src/app", "running"},
		{"in a folder below", "04:50", inShell, "/h/src", "running"},
		{"started before the question", "07:00", inShell, "/h/src/app", "ASKED YOU"},
		{"another command", "04:50", "sleep 1000", "/h/src/app", "ASKED YOU"},
		{"another project", "04:50", inShell, "/h/src/web", "ASKED YOU"},
	} {
		s := &State{}
		add(s, t0, call("app", "1", "Bash", "ask", m{"command": cmd}, "r.a"))
		ps := tree(names, line(c.up, strings.ReplaceAll(c.cmd, "\n", " ")), 99, 501)
		ps[0].Folder = c.folder
		s.See(ps, now)
		if got := s.Sessions["app"].Doing(now); got != c.want {
			t.Errorf("%s: %s, want %s", c.name, got, c.want)
		}
		if c.want != "running" {
			continue
		}
		if got := ps[1].Command; !strings.HasPrefix(got, "/bin/zsh -c ... cd /h/src/app gh run watch") {
			t.Errorf("command: %s", got)
		}
		s.See(ps[:1], now) // it has ended
		if got := s.Sessions["app"].Doing(now); got != "quiet" {
			t.Errorf("%s, ended: %s", c.name, got)
		}
	}
	if telling("ls 'a b'") != "" || telling("echo 'x' && make release") != " && make release" {
		t.Errorf("%q %q", telling("ls 'a b'"), telling("echo 'x' && make release"))
	}
}

func TestNames(t *testing.T) {
	s, u := &State{}, &UI{Home: "/h"}
	in := func(folder, cmd string) *Event {
		b := call("7d41-x", "1", "Bash", "deny", m{"command": cmd}, "r.x")
		b["input"].(m)["cwd"] = folder
		add(s, t0, b)
		return s.Events[len(s.Events)-1]
	}
	for _, c := range [][3]string{
		{"/h/app", "cd /h/app && make", "... make"},
		{"/h/app", "cd ~/app; make", "... make"},
		{"/h/app", "cd /h/app\nmake", "... make"},
		{"/h/app", "cd /h/other && make", "cd /h/other && make"},
		{"/h/app", "cd /h/app-2 && make", "cd /h/app-2 && make"},
		{"/h/app", "cd /h/app", "cd /h/app"},
		{"", "cd  && make", "cd  && make"},
	} {
		if got := u.what(in(c[0], c[1])); got != c[2] {
			t.Errorf("%q in %q: %q", c[1], c[0], got)
		}
	}
	e := in("/h/aws-cloud-builder", "ls")
	if got := u.sessionName(s, e.Session, "", 18); got != "aws-cloud-bu… 7d41" {
		t.Errorf("long name: %q", got)
	}
	s.Forget(t0.Add(48 * time.Hour))
	if got := u.sessionName(s, e.Session, e.Folder, 30); got != "aws-cloud-builder 7d41" {
		t.Errorf("forgotten session: %q", got)
	}
}

func TestViewFile(t *testing.T) {
	dir := t.TempDir()
	write := func(name, text string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	secret := write(".env", "PASS=hunter2\n")
	link := filepath.Join(dir, "innocent.txt")
	if err := os.Symlink(secret, link); err != nil {
		t.Fatal(err)
	}
	pipe := filepath.Join(dir, "pipe")
	if err := exec.Command("mkfifo", pipe).Run(); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ path, want, not string }{
		{write("a.go", "package a\n\n\tx := 1 \x1b[2J\u202e\r\nlast\n"), "3      x := 1 <U+001B>[2J<U+202E>", "<U+000D>"},
		{write("t.txt", "token ghp_"+strings.Repeat("a1B2", 9)+"\n"), "token (secret)", "ghp_"},
		{write("wide.txt", strings.Repeat("日本", 100)), "1  日本", ""},
		{write("empty", ""), "1 line,", ""},
		{write("bin", "a\x00b"), "not a text file", ""},
		{write("long", strings.Repeat("0123456789\n", 300000)), "changed", ""},
		{secret, "passwords or keys", "hunter2"},
		{write("prod.env", "x"), "passwords or keys", ""},
		{write("credentials.json", "x"), "passwords or keys", ""},
		{write(".npmrc", "x"), "passwords or keys", ""},
		{write("secrets.yaml", "x"), "passwords or keys", ""},
		{write("terraform.tfstate", "x"), "passwords or keys", ""},
		{write("prod.tfvars", "x"), "passwords or keys", ""},
		{write(".envrc", "x"), "passwords or keys", ""},
		{write("app.yml", "db_pass: hunter2\ndb-pass = \"hunter2\"\nbypass: no\n"), "bypass: no", "hunter2"},
		{write("c.yml", "name: a\npassword: hunter2\n"), "password: (secret)", "hunter2"},
		{write("d.json", `{"client_secret":"hunter2","b":1}`), `"client_secret":(secret),"b":1`, "hunter2"},
		{write("e.txt", "me https://me:hunter2@a.example/x\nme\n"), "2  me", "hunter2"},
		{write("f.txt", "a\n-----BEGIN RSA PRIVATE"+" KEY-----\nhunter2\n-----END RSA PRIVATE KEY-----\nafter\n"), "5  after", "hunter2"},
		{write("min.js", strings.Repeat("password=hunter2 ", 100000)), "(secret)", "hunter2"},
		{write("g.txt", "-----BEGIN PRIVATE KEY-----\nhunter2\n"), "(secret)", "hunter2"},
		{link, "passwords or keys", "hunter2"},
		{dir, "not a regular file", ""},
		{pipe, "not a regular file", ""},
		{filepath.Join(dir, "gone"), "not there any more", ""},
	} {
		for _, key := range []string{"v", "enter"} {
			s, u := &State{}, &UI{View: Files, Home: "/h"}
			add(s, t0, call("app", "1", "Edit", "none", m{"file_path": c.path}))
			frame(t, u, s, t0, 100, 20)
			u.Key(key)
			f := frame(t, u, s, t0, 100, 20)
			if !strings.Contains(f, c.want) || c.not != "" && strings.Contains(f, c.not) {
				t.Errorf("%s: no %q, or %q, in\n%s", c.path, c.want, c.not, f)
			}
			frame(t, u, s, t0, 7, 3)
			u.Key("G")
			frame(t, u, s, t0, 30, 9)
			if u.Key("esc"); !strings.Contains(frame(t, u, s, t0, 100, 20), "EDITS") {
				t.Errorf("%s: not back in the list", c.path)
			}
		}
	}

	// It keeps up with edits, and stands still when paused.
	p := write("live", "one\n")
	s, u := &State{}, &UI{View: Log}
	add(s, t0, call("app", "1", "Edit", "none", m{"file_path": p}))
	frame(t, u, s, t0, 100, 20)
	u.Key("v")
	for _, c := range []struct{ key, text, want string }{{"", "one\n", "1  one"}, {"", "one\ntwo\n", "2  two"}, {"p", "three, four\n", "2  two"}, {"p", "three, four\n", "1  three"}} {
		write("live", c.text)
		u.Key(c.key)
		if f := frame(t, u, s, t0, 100, 20); !strings.Contains(f, c.want) {
			t.Errorf("no %q in\n%s", c.want, f)
		}
	}
}

// The temporary folder of a Mac has a long name, and so have many projects.
func TestLongPathLeavesRoom(t *testing.T) {
	p := filepath.Join(t.TempDir(), strings.Repeat("a-long-folder/", 9))
	if err := os.MkdirAll(p, 0o700); err != nil {
		t.Fatal(err)
	}
	p = filepath.Join(p, "the-file.go")
	if err := os.WriteFile(p, []byte("a\nb\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	s, u := &State{}, &UI{View: Files}
	add(s, t0, call("app", "1", "Edit", "none", m{"file_path": p}))
	frame(t, u, s, t0, 100, 20)
	u.Key("v")
	if f := frame(t, u, s, t0, 100, 20); !strings.Contains(f, "…") || !strings.Contains(f, "/the-file.go   2 lines, changed") {
		t.Error(f)
	}
	for s, want := range map[string]string{"/a/b": "/a/b", "/abcd/ef": "…d/ef", "/日本日本": "…日本", "": ""} {
		if got := fitEnd(s, 5); got != want {
			t.Errorf("%q: %q, want %q", s, got, want)
		}
	}
}

func TestEnterProcess(t *testing.T) {
	u := &UI{View: Processes, Procs: []Proc{{PID: 7, Command: "claude", Folder: "/x/y"}, {PID: 8, Depth: 1, Command: strings.Repeat("long ", 60) + "end"}}}
	for _, k := range []string{"", "down", "enter"} {
		u.Key(k)
		frame(t, u, &State{}, t0, 100, 30)
	}
	if f := frame(t, u, &State{}, t0, 100, 30); !strings.Contains(f, "| ") || !strings.Contains(f, "long end") {
		t.Error(f)
	}
}

func TestTail(t *testing.T) {
	path := filepath.Join(t.TempDir(), "log")
	var got []string
	tail := &Tail{Path: path, Last: 10}
	poll := func(want string) {
		t.Helper()
		got = nil
		if err := tail.Poll(func(b []byte) { got = append(got, string(b)) }); err != nil || strings.Join(got, ",") != want {
			t.Errorf("got %q, %v, want %q", got, err, want)
		}
	}
	write := func(flag int, s string) {
		f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|flag, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprint(f, s)
		f.Close()
	}
	poll("")
	write(os.O_APPEND, "one\ntw")
	poll("one")
	write(os.O_APPEND, "o\nthree\n")
	poll("two,three")
	poll("")
	write(os.O_TRUNC, "new\n")
	poll("new")

	tail = &Tail{Path: path, Last: 10}
	write(os.O_TRUNC, "a long first line\nlast\n")
	poll("last")
}

func TestTree(t *testing.T) {
	names := "  1 /sbin/launchd\n 10 claude\n 11 /bin/zsh\n 12 /opt/node\n 13 claude\n 20 /usr/bin/vim\n 30 node\n 40 /Applications/Claude.app/Contents/MacOS/Claude\n 50 claude\n 99 aiaiowe-sensor\n"
	all := ` 501   1  0  0.0  100 10-00:00:01 /sbin/launchd
 501  10  1 12.5 204800 01:02:03 claude --resume
 501  11 10  0.0 1024 02:03 /bin/zsh -c mysql -phunter22x x; claude -p 'PROMPTTEXT'
 501  12 11  0.0 1024 00:03 /opt/node server.js
 501  13 10  0.0 1024 00:03 claude -p PROMPTTEXT -and more --model=opus
 501  20  1  0.0 1024 00:03 vim /h/bin/claude
 501  30  1  0.0 1024 00:03 node /usr/lib/node_modules/@anthropic-ai/claude-code/cli.js
 501  40  1  0.0 1024 00:03 /Applications/Claude.app/Contents/MacOS/Claude
 501  99 10  0.0 1024 00:03 aiaiowe-sensor watch
   0 50  1  0.0  100 00:03 claude
`
	var got []string
	for _, p := range tree(names, all, 99, 501) {
		got = append(got, fmt.Sprintf("%d/%d", p.PID, p.Depth))
		if strings.Contains(p.Command, "hunter22x") || strings.Contains(p.Command, "PROMPTTEXT") {
			t.Errorf("password or prompt shown: %q", p.Command)
		}
	}
	if s := strings.Join(got, " "); s != "10/0 11/1 12/2 13/1 30/0" {
		t.Errorf("got %s", s)
	}
	if ps := tree(names, all, 99, 501); ps[0].Up != time.Hour+2*time.Minute+3*time.Second || ps[0].CPU != 12.5 {
		t.Errorf("%+v", ps[0])
	}
	if d := elapsed("10-00:00:01"); d != 240*time.Hour+time.Second {
		t.Errorf("elapsed %v", d)
	}
}

func TestCommand(t *testing.T) {
	for in, want := range map[string]string{
		"claude":                             "claude",
		"claude --resume 1234 -c":            "claude --resume (text hidden) -c",
		"claude Draft the letter --for Jane": "claude (text hidden)",
		"claude mcp serve":                   "claude mcp (text hidden)",
		"/Users/x/Library/Application Support/C/claude --model=o":     "/Users/x/Library/Application Support/C/claude --model (text hidden)",
		"/h/.local/share/claude/versions/2.1.358 -p hello you":        "/h/.local/share/claude/versions/2.1.358 -p (text hidden)",
		"/bin/sh -c claude -p 'secret plan'":                          "/bin/sh -c claude -p (text hidden)",
		"/bin/bash -l -c mysql -phunter2zz2 db":                       "/bin/bash -l -c mysql -p(secret) db",
		"npm exec @anthropic-ai/claude-code -p secret plan":           "npm exec @anthropic-ai/claude-code -p (text hidden)",
		"npx -y @anthropic-ai/claude-code@2.1 -p secret plan":         "npx -y @anthropic-ai/claude-code@2.1 -p (text hidden)",
		"/bin/zsh -c x=$(claude -p secret plan)":                      "/bin/zsh -c x=$(claude -p (text hidden)",
		`/bin/zsh -c x && eval 'R=$(claude -p "secret")' < /dev/null`: "/bin/zsh -c ... R=$(claude -p (text hidden)",
		"true;claude -p secret":                                       "true;claude -p (text hidden)",
		`C:\bin\claude.exe -p secret`:                                 `C:\bin\claude.exe -p (text hidden)`,
		"/opt/claude-code -p secret":                                  "/opt/claude-code -p (text hidden)",
		"/opt/claude-code/cli.js -p secret":                           "/opt/claude-code/cli.js -p (text hidden)",
		"curl -u " + "bob:hunter2zz3 https://a.example/":              "curl -u bob:(secret) https://a.example/",
	} {
		if got := command(in); got != want {
			t.Errorf("%s:\n got %s\nwant %s", in, got, want)
		}
	}
}

func TestTextHidesPasswords(t *testing.T) {
	for _, c := range []string{
		"curl -u " + "bob:hunter2 https://a.example/", "mysql -u root -phunter2 db", "redis-cli -a hunter2 ping",
		"tool --password 'hunter2 more'", "https://files.example/x?X-Amz-Signature=hunter2", "cd /x && PGPASSWORD=hunter2 psql",
	} {
		e := &Event{}
		if e.set(c); strings.Contains(e.Text(), "hunter2") || !strings.Contains(e.Text(), "(secret)") {
			t.Errorf("%s: %s", c, e.Text())
		}
	}
}

// A password must not come through, whatever the length of the text.
func TestShort(t *testing.T) {
	for n := maxText - 60; n < maxText+20; n++ {
		e := &Event{}
		e.set(strings.Repeat("x", n) + " https://bob:hunter2long@a.example/ " + strings.Repeat("y ", 50))
		if strings.Contains(e.Text(), "hunter") {
			t.Fatalf("%d: %s", n, e.Text()[maxText-80:])
		}
	}
}

func TestWidths(t *testing.T) {
	if fit("日本語", 4) != "日…" || width(pad("日本語", 5)) != 5 || fitEnd("/a/long/path", 6) != "…/path" || pad("7", -3) != "  7" {
		t.Errorf("%q %q %q %q", fit("日本語", 4), pad("日本語", 5), fitEnd("/a/long/path", 6), pad("7", -3))
	}
	for d, want := range map[time.Duration]string{-1: "0s", 90 * time.Second: "90s", 3 * time.Minute: "3m", 5 * time.Hour: "5h", 72 * time.Hour: "3d"} {
		if Ago(d) != want {
			t.Errorf("%v: %s", d, Ago(d))
		}
	}
}
