// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package kernel

import (
	"bufio"
	"bytes"
	"encoding/json"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// ESLoggerEvents are the Endpoint Security events the macOS source asks
// eslogger for. eslogger is NOTIFY-only: it reports what happened and
// refuses nothing. It has no TCP or UDP events at all, so connects and the
// sensor-port guard are not covered by this source (docs/macos.md).
var ESLoggerEvents = []string{
	"exec", "fork", "exit", // the process tree
	"open", "rename", "link", "create", "clone", "copyfile", // secrets, settings
	"kextload", "get_task", "get_task_read", "trace", "remote_thread_create", // kernel, other processes
}

// fFWRITE is the FWRITE bit of an open event's fflag (sys/fcntl.h).
const fFWRITE = 0x2

// ESLogger turns the JSON that Apple's eslogger writes (one Endpoint
// Security message per object) into reconciler events.
//
// Tetragon follows an agent's process tree in the kernel; eslogger sees the
// whole machine, so ESLogger keeps the tree itself from fork, exec and exit
// and passes on only events from processes below the launcher, plus the
// starts of Claude Code anywhere (for unguarded-agent detection).
//
// eslogger's output carries every process's arguments and environment:
// content we promise never to hold. It is read from a pipe, used in memory
// and never written anywhere; only findings reach the local evidence log.
//
// Not safe for concurrent use.
type ESLogger struct {
	Launcher string
	Agent    *regexp.Regexp

	// Counters for health logging: messages seen, decoded (past the
	// pre-filter) and passed on to the reconciler.
	Seen, Decoded, Emitted int

	procs map[int]*esNode
	// last tamper report per process and path, for the one-a-minute limit
	// the Linux policy applies.
	tamper map[string]time.Time
	n      int
	tokens [][]byte
}

type esNode struct {
	p      Proc
	ppid   int
	exited time.Time
}

// NewESLogger builds the macOS source.
func NewESLogger(launcher string, agent *regexp.Regexp) *ESLogger {
	if launcher == "" {
		launcher = "/usr/local/libexec/aiaiowe/aiaiowe-run"
	}
	if agent == nil {
		agent = DefaultAgent
	}
	l := &ESLogger{Launcher: launcher, Agent: agent, procs: map[int]*esNode{}, tamper: map[string]time.Time{}}
	// A cheap test before decoding: most of a Mac's file events name
	// none of the watched files. eslogger escapes "/" as "\/", so each
	// token is kept in both spellings. A rename or create to a new path
	// carries the directory and the file name apart, so the bare file
	// name, as a whole JSON string, is a token too.
	for _, k := range []string{`"exec"`, `"fork"`, `"exit"`, `"kextload"`, `"get_task"`, `"get_task_read"`, `"trace"`, `"remote_thread_create"`} {
		l.tokens = append(l.tokens, []byte(k))
	}
	for _, s := range append(append([]string{}, SecretSuffixes...), TamperSuffixes...) {
		s = strings.TrimPrefix(s, "/")
		l.tokens = append(l.tokens, []byte(s), []byte(strings.ReplaceAll(s, "/", `\/`)), []byte(`"`+path.Base(s)+`"`))
	}
	return l
}

// Seed adds processes that were running before eslogger started, from
// `ps -axo pid=,ppid=,comm=` (macOS prints the executable's full path in
// comm). Without it an agent started before the reconciler has no known
// ancestry.
func (l *ESLogger) Seed(ps []byte, at time.Time) {
	sc := bufio.NewScanner(bytes.NewReader(ps))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 3 {
			continue
		}
		pid, err1 := strconv.Atoi(f[0])
		ppid, err2 := strconv.Atoi(f[1])
		if err1 != nil || err2 != nil {
			continue
		}
		bin := strings.Join(f[2:], " ")
		l.procs[pid] = &esNode{p: Proc{ExecID: strconv.Itoa(pid), PID: pid, Binary: bin, StartTime: at}, ppid: ppid}
	}
}

type esToken struct {
	PID        int `json:"pid"`
	PIDVersion int `json:"pidversion"`
}

type esProcess struct {
	AuditToken esToken `json:"audit_token"`
	PPID       int     `json:"ppid"`
	Executable struct {
		Path string `json:"path"`
	} `json:"executable"`
	SigningID string    `json:"signing_id"`
	TeamID    *string   `json:"team_id"`
	StartTime time.Time `json:"start_time"`
}

type esMessage struct {
	Time    time.Time                  `json:"time"`
	Process esProcess                  `json:"process"`
	Event   map[string]json.RawMessage `json:"event"`
}

func (l *ESLogger) upsert(p esProcess) *esNode {
	pid := p.AuditToken.PID
	pr := Proc{
		ExecID:    strconv.Itoa(pid) + ":" + strconv.Itoa(p.AuditToken.PIDVersion),
		PID:       pid,
		Binary:    p.Executable.Path,
		StartTime: p.StartTime,
		SigningID: p.SigningID,
	}
	if p.TeamID != nil {
		pr.TeamID = *p.TeamID
	}
	n := &esNode{p: pr, ppid: p.PPID}
	l.procs[pid] = n
	return n
}

// node returns the tree's record of the acting process, adding it if the
// tree has not seen it yet (eslogger started after it, and Seed missed it).
func (l *ESLogger) node(p esProcess) *esNode {
	if n, ok := l.procs[p.AuditToken.PID]; ok && n.exited.IsZero() {
		if n.p.Binary == p.Executable.Path {
			if n.p.SigningID == "" && p.SigningID != "" { // seeded from ps
				return l.upsert(p)
			}
			return n
		}
	}
	return l.upsert(p)
}

// chain builds an Event's process, parent and ancestors from the tree.
func (l *ESLogger) chain(n *esNode) (Proc, Proc, []Proc, bool) {
	var c []Proc
	under := false
	seen := map[int]bool{}
	for x := n; x != nil && len(c) < 64 && !seen[x.p.PID]; x = l.procs[x.ppid] {
		seen[x.p.PID] = true
		if len(c) > 0 && x.p.Binary == l.Launcher {
			under = true
		}
		c = append(c, x.p)
		if x.p.PID <= 1 {
			break
		}
	}
	var parent Proc
	var anc []Proc
	if len(c) > 1 {
		parent = c[1]
	}
	if len(c) > 2 {
		anc = c[2:]
	}
	return c[0], parent, anc, under
}

// Parse decodes one eslogger message. It returns ErrSkip for messages that
// only update the process tree or that concern no agent.
func (l *ESLogger) Parse(b []byte) (Event, error) {
	e, err := l.parse(b)
	if err == nil {
		l.Emitted++
	}
	return e, err
}

func (l *ESLogger) parse(b []byte) (Event, error) {
	l.Seen++
	if !l.wanted(b) {
		return Event{}, ErrSkip
	}
	var m esMessage
	if err := json.Unmarshal(b, &m); err != nil {
		return Event{}, err
	}
	l.Decoded++
	l.n++
	if l.n%4096 == 0 {
		l.gc(m.Time)
	}
	var kind string
	var raw json.RawMessage
	for k, v := range m.Event {
		kind, raw = k, v
	}
	switch kind {
	case "fork":
		var f struct {
			Child esProcess `json:"child"`
		}
		if json.Unmarshal(raw, &f) == nil && f.Child.AuditToken.PID > 0 {
			l.upsert(f.Child)
		}
		return Event{}, ErrSkip
	case "exit":
		if n, ok := l.procs[m.Process.AuditToken.PID]; ok {
			n.exited = m.Time
		}
		return Event{}, ErrSkip
	case "exec":
		var x struct {
			Target esProcess `json:"target"`
		}
		if err := json.Unmarshal(raw, &x); err != nil {
			return Event{}, err
		}
		if x.Target.AuditToken.PID == 0 {
			x.Target.AuditToken = m.Process.AuditToken
		}
		if x.Target.PPID == 0 {
			if old, ok := l.procs[x.Target.AuditToken.PID]; ok {
				x.Target.PPID = old.ppid
			} else {
				x.Target.PPID = m.Process.PPID
			}
		}
		n := l.upsert(x.Target)
		p, parent, anc, under := l.chain(n)
		if !under && !isAgent(l.Agent, p) {
			return Event{}, ErrSkip
		}
		return Event{Kind: Exec, Time: m.Time, Proc: p, Parent: parent, Ancestors: anc}, nil
	}
	n := l.node(m.Process)
	p, parent, anc, under := l.chain(n)
	if !under {
		return Event{}, ErrSkip
	}
	e := Event{Kind: Kprobe, Time: m.Time, Proc: p, Parent: parent, Ancestors: anc, Function: kind}
	switch kind {
	case "kextload", "get_task", "get_task_read", "trace", "remote_thread_create":
		e.Policy = PolicyKernel
		return e, nil
	}
	paths := filePaths(raw)
	write := kind != "open"
	if kind == "open" {
		var o struct {
			FFlag int64 `json:"fflag"`
		}
		_ = json.Unmarshal(raw, &o)
		write = o.FFlag&fFWRITE != 0
	}
	for _, fp := range paths {
		if hasSuffix(fp, SecretSuffixes) && kind != "create" {
			e.Policy = PolicySecrets
			e.Args = []Arg{{Path: &struct{ Path string }{fp}}}
			return e, nil
		}
	}
	if !write {
		return Event{}, ErrSkip
	}
	for _, fp := range paths {
		if hasSuffix(fp, TamperSuffixes) {
			key := strconv.Itoa(p.PID) + " " + fp
			if last, ok := l.tamper[key]; ok && m.Time.Sub(last) < time.Minute {
				return Event{}, ErrSkip
			}
			l.tamper[key] = m.Time
			e.Policy = PolicyTamper
			e.Args = []Arg{{Path: &struct{ Path string }{fp}}}
			return e, nil
		}
	}
	return Event{}, ErrSkip
}

func (l *ESLogger) wanted(b []byte) bool {
	for _, t := range l.tokens {
		if bytes.Contains(b, t) {
			return true
		}
	}
	return false
}

// gc forgets processes that exited more than ten minutes ago (their
// orphans' events have arrived by then) and old tamper marks.
func (l *ESLogger) gc(now time.Time) {
	for pid, n := range l.procs {
		if !n.exited.IsZero() && now.Sub(n.exited) > 10*time.Minute {
			delete(l.procs, pid)
		}
	}
	for k, t := range l.tamper {
		if now.Sub(t) > time.Minute {
			delete(l.tamper, k)
		}
	}
}

// filePaths collects the file paths of a file event: every {"path": …}
// object (skipping process records) and every directory plus file name pair
// (a rename or create to a new path, a link's target).
func filePaths(raw json.RawMessage) []string {
	var v any
	if json.Unmarshal(raw, &v) != nil {
		return nil
	}
	var out []string
	var walk func(any)
	walk = func(v any) {
		switch x := v.(type) {
		case map[string]any:
			if _, isProc := x["audit_token"]; isProc {
				return
			}
			if s, ok := x["path"].(string); ok {
				out = append(out, s)
			}
			for dk, nk := range map[string]string{"dir": "filename", "target_dir": "target_filename"} {
				d, _ := x[dk].(map[string]any)
				name, _ := x[nk].(string)
				if dp, ok := d["path"].(string); ok && name != "" {
					out = append(out, path.Join(dp, name))
				}
			}
			for k, c := range x {
				if k != "stat" {
					walk(c)
				}
			}
		case []any:
			for _, c := range x {
				walk(c)
			}
		}
	}
	walk(v)
	return out
}
