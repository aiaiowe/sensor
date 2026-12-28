// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

// Package watch turns the local evidence log into lists a person can follow:
// what was blocked, what raised an alert and was allowed, and what each Claude
// session on this machine is doing. It only reads.
//
// The log holds text that the agent, or whoever wrote what it read, chose. So
// every string goes through package notice on its way to the screen, prompts
// and file contents are not kept at all, a call that held a secret is shown
// without its text, and a process that may have a prompt among its arguments
// without those. A file is read only when the person opens it (file.go).
package watch

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/aiaiowe/sensor/internal/hook"
	"github.com/aiaiowe/sensor/internal/notice"
	"github.com/aiaiowe/sensor/internal/rules"
	"github.com/aiaiowe/sensor/internal/store"
	"github.com/aiaiowe/sensor/internal/usage"
)

// Outcome is what became of a call.
type Outcome int

const (
	Passed  Outcome = iota
	Noticed         // a rule matched, nothing was stopped
	Asked           // a question, and no Yes in the log (yet)
	Allowed         // a question, and a person said Yes
	Blocked
	Gap // the sensor was not running
)

// String is the label for a list.
func (o Outcome) String() string {
	return [...]string{"passed", "noticed", "asked", "you said yes", "BLOCKED", "not running"}[o]
}

const (
	maxText   = 4 << 10 // bytes of a command that are kept
	day       = 24 * time.Hour
	openAsk   = time.Hour       // a question older than this counts as settled
	busy      = 2 * time.Minute // a session with a call this recent is working
	fewEvents = 5000
)

// Event is one line of the log that is worth showing.
type Event struct {
	Seq     uint64
	Time    time.Time
	Session string
	Agent   string // subagent type, if any
	Folder  string
	Tool    string
	Outcome Outcome
	Rules   []string
	Reasons []string
	// Secret: the call held one, so Text is empty.
	Secret bool

	text        string // command, path or address, as the agent wrote it
	cut, isFile bool
	shown, line *string
}

// Text is what the call was about. Passwords that we recognise are hidden, but it is still
// the agent's text: print it with notice.Exact or notice.Quote.
func (e *Event) Text() string {
	if e.shown == nil {
		t := rules.HideInCommand(e.text)
		if e.cut {
			t += " ... (cut here)"
		}
		e.shown = &t
	}
	return *e.shown
}

// file is the file that a file tool was used on, or "".
func (e *Event) file() string {
	switch {
	case !e.isFile || e.Secret || e.cut:
		return ""
	case filepath.IsAbs(e.text):
		return e.text
	case e.Folder != "":
		return filepath.Join(e.Folder, e.text)
	}
	return ""
}

// Line is Text on one line, safe to print.
func (e *Event) Line() string {
	if e.Secret {
		return "(hidden: it holds a secret)"
	}
	if e.line == nil {
		t := notice.Exact(rules.KindCommand, e.Text())
		e.line = &t
	}
	return *e.line
}

// Session is one Claude Code session.
type Session struct {
	ID, Folder, Entry string
	Cowork            bool
	First, Last       time.Time
	Calls             int
	Blocked           int
	Asked, Allowed    int
	CostMicros        int64
	LastEvent         *Event
	running           bool              // its command was still running when we last looked
	open              map[string]*Event // the unanswered question of each agent in it
}

// Doing says what the session is up to, as far as the log shows.
func (s *Session) Doing(now time.Time) string {
	for _, e := range s.open {
		if now.Sub(e.Time) < openAsk {
			return "ASKED YOU"
		}
	}
	if s.running {
		return "running"
	}
	if now.Sub(s.Last) < busy {
		return "working"
	}
	return "quiet"
}

// File is a file that a file tool was used on.
type File struct {
	Path         string
	Session      string
	Last         time.Time
	Reads, Edits int
	Editing      bool // the last use was an edit
}

// Count is what happened in a span of time.
type Count struct {
	Checked, Blocked, Asked, Allowed, Noticed int
	CostMicros                                int64
}

func (c *Count) add(o Count) {
	c.Checked += o.Checked
	c.Blocked += o.Blocked
	c.Asked += o.Asked
	c.Allowed += o.Allowed
	c.Noticed += o.Noticed
	c.CostMicros += o.CostMicros
}

// State is what the log says so far. Lists run from old to new.
type State struct {
	// Skip is the session of the sensor's own test calls.
	Skip string
	// Keep is how many blocked calls, and how many alerts, are kept.
	Keep int

	Events   []*Event
	Blocked  []*Event
	Alerts   []*Event // matched a rule and were not blocked
	Sessions map[string]*Session
	Files    map[string]*File
	Since    time.Time // of the first line read

	why     string
	asks    map[string]*Event
	minutes map[int64]*Count
}

// mainAgent are the names Claude Code has for requests of a session's main
// agent, and not of a subagent or a background job.
var mainAgent = map[string]bool{"main": true, "repl_main_thread": true, "sdk": true}

type yes struct {
	SessionID string `json:"session_id"`
	ToolUseID string `json:"tool_use_id"`
}

type finding struct {
	Rule   string `json:"rule"`
	Detail string `json:"detail"`
}

type body struct {
	Kind       string `json:"kind"`
	Reply      struct{ Kinds []string }
	Input      *hook.Input       `json:"input"`
	Hits       []rules.Hit       `json:"hits"`
	Decision   string            `json:"decision"`
	Challenges []rules.Challenge `json:"challenges"`
	Answers    []yes             `json:"answers"`
	Approval   *yes              `json:"approval"`
	Entrypoint string            `json:"entrypoint"`
	Cowork     bool              `json:"cowork"`
	Usage      *usage.Rollup     `json:"usage"`
	Endpoint   *finding          `json:"endpoint"`
	Tlog       *finding          `json:"tlog"`
	Policy     *finding          `json:"policy"`
	Gap        *struct {
		Last time.Time `json:"last_heartbeat"`
	} `json:"gap"`
}

// Add takes one line of the log. A line it cannot read is passed over: the
// chain is verify-evidence's job.
func (s *State) Add(line []byte) {
	var rec store.Record
	var b body
	if json.Unmarshal(line, &rec) != nil || json.Unmarshal(rec.Body, &b) != nil {
		return
	}
	if s.Sessions == nil {
		s.Sessions, s.Files = map[string]*Session{}, map[string]*File{}
		s.asks, s.minutes = map[string]*Event{}, map[int64]*Count{}
		s.Since = rec.Time
	}
	// Any call may carry the answers to earlier questions, the test call too.
	for _, y := range b.Answers {
		s.said(y)
	}
	switch b.Kind {
	case "host_approval", "project_approval":
		if b.Approval != nil {
			s.said(*b.Approval)
		}
	case "usage":
		if u := b.Usage; u != nil {
			s.minute(u.Minute).CostMicros += u.CostMicros
			if u.SessionID != "" {
				// This record comes a minute or two after the fact.
				end := u.Minute.Add(time.Minute)
				if end.After(rec.Time) {
					end = rec.Time
				}
				ses := s.session(u.SessionID, end)
				ses.CostMicros += u.CostMicros
				// A No leaves no trace of its own. But if the main agent has
				// asked the model for more since the question, it got its answer.
				if e := ses.open[""]; e != nil && u.Requests > 0 && mainAgent[u.QuerySource] && u.Minute.After(e.Time) {
					delete(ses.open, "")
				}
			}
		}
	case "coverage_gap":
		if b.Gap != nil {
			t := "The sensor was not running for " + Ago(rec.Time.Sub(b.Gap.Last)) + "."
			s.list(&Event{Seq: rec.Seq, Time: rec.Time, Tool: "sensor", Outcome: Gap, Reasons: []string{t}, text: t})
		}
	case "endpoint", "tlog", "policy":
		if f := cmp.Or(b.Endpoint, b.Tlog, b.Policy); f != nil {
			e := &Event{Seq: rec.Seq, Time: rec.Time, Tool: b.Kind, Outcome: Noticed, Rules: []string{f.Rule}}
			e.set(f.Detail)
			s.minute(rec.Time).Noticed++
			s.list(e)
		}
	case "reply":
		// A call that was refused for its words, and not by a rule, has this
		// record just before its own. It says why.
		if b.Input != nil && b.Decision == "deny" {
			s.why = b.Input.SessionID + "\x00" + strings.Join(b.Reply.Kinds, ", ")
		}
	default: // "hook"
		if b.Input != nil && b.Input.SessionID != s.Skip {
			s.call(&rec, &b)
		}
	}
}

func (s *State) call(rec *store.Record, b *body) {
	in := b.Input
	e := &Event{Seq: rec.Seq, Time: rec.Time, Session: in.SessionID, Agent: in.AgentType, Folder: in.CWD, Tool: in.ToolName}
	prompt := in.HookEventName == hook.EventUserPromptSubmit
	if prompt {
		e.Tool = "(prompt)"
	}
	// The hits that decided come first; for a call that passed, all count.
	least := rules.ActionRecord
	switch b.Decision {
	case "deny", "block":
		e.Outcome, least = Blocked, rules.ActionDeny
		if prompt {
			least = rules.ActionRecord
		}
	case "ask":
		e.Outcome, least = Asked, rules.ActionAsk
	default:
		if len(b.Hits) > 0 {
			e.Outcome = Noticed
		}
	}
	for _, h := range b.Hits {
		e.Secret = e.Secret || h.RuleID == rules.SecretInToolInput || h.RuleID == rules.SecretInPrompt
		if h.Action >= least && !slices.Contains(e.Rules, h.RuleID) {
			e.Rules = append(e.Rules, h.RuleID)
			e.Reasons = append(e.Reasons, h.Reason)
		}
	}
	if session, kinds, _ := strings.Cut(s.why, "\x00"); e.Outcome == Blocked && len(e.Rules) == 0 && session == in.SessionID {
		e.Rules = append(e.Rules, kinds)
	}
	s.why = ""
	if e.Outcome >= Asked && len(e.Rules) == 0 {
		for _, c := range b.Challenges {
			e.Rules = append(e.Rules, c.Kind)
		}
	}

	var t struct {
		Command  string `json:"command"`
		File     string `json:"file_path"`
		Notebook string `json:"notebook_path"`
		Path     string `json:"path"`
		URL      string `json:"url"`
	}
	if !prompt && !e.Secret {
		_ = json.Unmarshal(in.ToolInput, &t)
		e.set(cmp.Or(t.Command, t.File, t.Notebook, t.Path, t.URL))
		e.isFile = t.Command == "" && cmp.Or(t.File, t.Notebook) != ""
	}

	m := s.minute(rec.Time)
	m.Checked++
	ses := s.session(in.SessionID, rec.Time)
	ses.Calls++
	ses.Folder = cmp.Or(in.CWD, ses.Folder)
	ses.Entry = cmp.Or(b.Entrypoint, ses.Entry)
	ses.Cowork = ses.Cowork || b.Cowork
	ses.LastEvent = e
	// The agent goes on only once its question is answered, either way.
	delete(ses.open, in.AgentID)
	switch e.Outcome {
	case Blocked:
		m.Blocked++
		ses.Blocked++
	case Asked:
		m.Asked++
		ses.Asked++
		ses.open[in.AgentID] = e
		if in.ToolUseID != "" {
			s.asks[in.SessionID+"\x00"+in.ToolUseID] = e
		}
	case Noticed:
		m.Noticed++
	}
	if p := cmp.Or(t.File, t.Notebook); p != "" && e.Outcome != Blocked {
		f := s.Files[p]
		if f == nil {
			f = &File{Path: p}
			s.Files[p] = f
		}
		f.Session, f.Last, f.Editing = in.SessionID, rec.Time, in.ToolName != "Read"
		if f.Editing {
			f.Edits++
		} else {
			f.Reads++
		}
	}
	s.list(e)
}

// set keeps the start of a text.
func (e *Event) set(t string) {
	e.cut = len(t) > maxText
	e.text = strings.Clone(short(t))
}

// short cuts a long text between two words. Half a password would no longer
// look like one, so passwords go first, and a half word goes too.
func short(t string) string {
	if len(t) <= maxText {
		return t
	}
	t = rules.HideInCommand(t[:min(len(t), 4*maxText)])
	t = t[:min(len(t), maxText)]
	return t[:strings.LastIndexAny(t, " \t\n")+1]
}

func (s *State) list(e *Event) {
	s.Events = keep(append(s.Events, e), fewEvents)
	n := cmp.Or(s.Keep, 500)
	switch e.Outcome {
	case Passed, Gap:
	case Blocked:
		s.Blocked = keep(append(s.Blocked, e), n)
	default:
		s.Alerts = keep(append(s.Alerts, e), n)
	}
}

// keep drops the oldest once there are twice as many as wanted.
func keep(l []*Event, n int) []*Event {
	if len(l) < 2*n {
		return l
	}
	return slices.Clone(l[len(l)-n:])
}

func (s *State) said(y yes) {
	k := y.SessionID + "\x00" + y.ToolUseID
	e := s.asks[k]
	if e == nil {
		return
	}
	delete(s.asks, k)
	e.Outcome = Allowed
	s.minute(e.Time).Allowed++
	if ses := s.Sessions[y.SessionID]; ses != nil {
		ses.Allowed++
		for a, o := range ses.open {
			if o == e {
				delete(ses.open, a)
			}
		}
	}
}

func (s *State) session(id string, now time.Time) *Session {
	ses := s.Sessions[id]
	if ses == nil {
		ses = &Session{ID: id, First: now, open: map[string]*Event{}}
		s.Sessions[id] = ses
	}
	if now.After(ses.Last) {
		ses.Last = now
	}
	return ses
}

func (s *State) minute(t time.Time) *Count {
	k := t.Unix() / 60
	if s.minutes[k] == nil {
		s.minutes[k] = &Count{}
	}
	return s.minutes[k]
}

// Total counts the 24 hours before now.
func (s *State) Total(now time.Time) (c Count) {
	from := now.Add(-day).Unix() / 60
	for k, m := range s.minutes {
		if k > from {
			c.add(*m)
		}
	}
	return c
}

// Minutes are the counts of the last n minutes, oldest first.
func (s *State) Minutes(now time.Time, n int) []Count {
	out := make([]Count, n)
	for i := range out {
		if m := s.minutes[now.Unix()/60-int64(n-1-i)]; m != nil {
			out[i] = *m
		}
	}
	return out
}

// Forget drops what is older than a day, so that a view left open for weeks
// does not grow. The blocked calls and the alerts stay.
func (s *State) Forget(now time.Time) {
	for k := range s.minutes {
		if k < now.Add(-day).Unix()/60 {
			delete(s.minutes, k)
		}
	}
	for k, x := range s.Sessions {
		if now.Sub(x.Last) > day {
			delete(s.Sessions, k)
		}
	}
	for k, x := range s.Files {
		if now.Sub(x.Last) > day {
			delete(s.Files, k)
		}
	}
	for k, x := range s.asks {
		if now.Sub(x.Time) > day {
			delete(s.asks, k)
		}
	}
}

// Ago is a length of time in one or two characters and a unit.
func Ago(d time.Duration) string {
	n, unit := int(d/time.Second), "s"
	switch {
	case d < 0:
		n = 0
	case d >= 2*day:
		n, unit = int(d/day), "d"
	case d >= 2*time.Hour:
		n, unit = int(d/time.Hour), "h"
	case d >= 2*time.Minute:
		n, unit = int(d/time.Minute), "m"
	}
	return strconv.Itoa(n) + unit
}

// Tail reads a growing file line by line.
type Tail struct {
	Path string
	// Last limits the first read to this many bytes at the end. 0 reads all.
	Last int64

	off     int64
	part    []byte
	started bool
}

// Poll passes each new whole line to add. A file that is not there yet has no
// lines, and one that shrank is read again from its start.
func (t *Tail) Poll(add func([]byte)) error {
	f, err := os.Open(t.Path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	if fi.Size() < t.off {
		t.off, t.part = 0, nil
	}
	skip := false
	if !t.started && t.Last > 0 && fi.Size() > t.Last {
		t.off, skip = fi.Size()-t.Last, true // begins inside a line
	}
	t.started = true
	if _, err := f.Seek(t.off, io.SeekStart); err != nil {
		return err
	}
	buf := make([]byte, 256<<10)
	for {
		n, err := f.Read(buf)
		t.off += int64(n)
		b := buf[:n]
		for {
			i := bytes.IndexByte(b, '\n')
			if i < 0 {
				t.part = append(t.part, b...) // a write in progress
				break
			}
			line := append(t.part, b[:i]...)
			if t.part, b = t.part[:0], b[i+1:]; skip {
				skip = false
				continue
			}
			add(line)
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
	}
}
