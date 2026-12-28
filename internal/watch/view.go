// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package watch

import (
	"cmp"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/aiaiowe/sensor/internal/notice"
	"github.com/aiaiowe/sensor/internal/rules"
)

// The views, by the number key that opens them.
const (
	Overview = iota
	Sessions
	Log
	Files
	Processes
	Cost
	views
)

var viewNames = [views]string{"Overview", "Sessions", "Log", "Files", "Processes", "Cost"}

// UI is what the person is looking at.
type UI struct {
	Theme Theme
	Home  string
	// Sensor is what the sensor said about itself: its version, or "" if it
	// does not answer. Asked is whether it had time to.
	Sensor string
	Asked  bool
	// Log is what the check of the log found, or nil while it still runs.
	Log *Status
	// Spend is nil until the whole log is read.
	Spend *Spend
	Note  string // a fault to show, such as an unreadable log
	Procs []Proc

	View    int
	Session string // show only this session
	Filter  string
	Typing  bool // the filter is being typed
	Help    bool
	Paused  bool

	detail *Event // the call, file or process that is open, if any
	file   *page
	proc   *Proc
	scope  *scope
	pump   *pump
	quiet  bool           // no sound with it
	last   string         // the letters typed last
	scroll int            // in it
	cursor [views]int     // the line in the list
	key    [views]string  // and what it is, so that the cursor stays with it
	top    map[string]int // the first line shown, by section
	items  []item         // the lines of the last frame
	page   int
}

// item is one line that the cursor can be on.
type item struct {
	key     string
	event   *Event
	session *Session
	proc    *Proc
	scope   *scope
	file    string // the file it is about
	cells   []Span
	match   string
}

type column struct {
	name string
	w    int // negative: to the right. 0: what is left
	from int // shown only on a screen at least this wide
}

type section struct {
	title  string
	colour Colour
	empty  string
	cols   []column
	items  []item
}

// Key is one key press: a character, or a name such as "up".
func (u *UI) Key(k string) (quit bool) {
	if u.Typing {
		switch k {
		case "enter":
			u.Typing = false
		case "esc":
			u.Typing, u.Filter = false, ""
		case "backspace":
			if r := []rune(u.Filter); len(r) > 0 {
				u.Filter = string(r[:len(r)-1])
			}
		default:
			if len([]rune(k)) == 1 && len(u.Filter) < 100 {
				u.Filter += k
			}
		}
		return false
	}
	if u.Help {
		u.Help = false
		return k == "q"
	}
	if u.pump != nil {
		switch k {
		case "q":
			return true
		case " ":
			u.Paused = !u.Paused
		case "m":
			u.quiet = !u.quiet
		case "t":
			u.Theme.Light = !u.Theme.Light
		default:
			u.pump = nil
		}
		return false
	}
	if u.last += k; strings.HasSuffix(u.last, "fuel") {
		u.last, u.Paused = "", false
		u.open(u.View)
		u.pump = &pump{}
		return false
	}
	u.last = u.last[max(0, len(u.last)-3):]
	move := func(n int) {
		if u.opened() {
			u.scroll = max(0, u.scroll+n)
			return
		}
		u.cursor[u.View] = max(0, min(len(u.items)-1, u.cursor[u.View]+n))
		u.key[u.View] = ""
		if c := u.cursor[u.View]; c > 0 && c < len(u.items) {
			u.key[u.View] = u.items[c].key
		}
	}
	switch k {
	case "q":
		return true
	case "?", "h":
		u.Help = true
	case "up", "k":
		move(-1)
	case "down", "j":
		move(1)
	case "pgup":
		move(-max(1, u.page))
	case "pgdn":
		move(max(1, u.page))
	case "home", "g":
		move(-1 << 30)
	case "end", "G":
		move(1 << 30)
	case "tab", "right":
		u.open((u.View + 1) % views)
	case "backtab", "left":
		u.open((u.View + views - 1) % views)
	case "1", "2", "3", "4", "5", "6":
		u.open(int(k[0] - '1'))
	case "/":
		u.open(u.View)
		u.Typing = true
	case "t":
		u.Theme.Light = !u.Theme.Light
	case " ", "p":
		u.Paused = !u.Paused
	case "enter":
		if c := u.cursor[u.View]; !u.opened() && c < len(u.items) {
			if it := u.items[c]; it.event != nil {
				u.detail, u.scroll = it.event, 0
			} else if it.file != "" {
				u.view(it.file)
			} else if it.proc != nil {
				u.proc, u.scroll = it.proc, 0
			} else if it.scope != nil {
				u.scope, u.scroll = it.scope, 0
			} else if it.session != nil {
				u.Session = it.session.ID
				u.open(Log)
			}
		}
	case "v":
		if u.detail != nil {
			u.view(u.detail.file())
		} else if c := u.cursor[u.View]; !u.opened() && c < len(u.items) {
			u.view(u.items[c].file)
		}
	case "esc", "backspace":
		switch {
		case u.opened():
			u.open(u.View)
		case u.Filter != "":
			u.Filter = ""
		case u.Session != "":
			u.Session = ""
			u.open(Sessions)
		default:
			u.open(Overview)
		}
	}
	return false
}

// open shows a list.
func (u *UI) open(view int) {
	if view != u.View {
		u.items = nil // the next frame lists them
	}
	u.View, u.detail, u.file, u.proc, u.scope = view, nil, nil, nil, nil
}

func (u *UI) opened() bool {
	return u.detail != nil || u.file != nil || u.proc != nil || u.scope != nil
}

// view opens a file.
func (u *UI) view(path string) {
	if path != "" {
		u.open(u.View)
		u.file, u.scroll = &page{path: path}, 0
	}
}

// Frame is the whole screen as h lines of w columns.
func (u *UI) Frame(s *State, now time.Time, w, h int) []string {
	if u.top == nil {
		u.top = map[string]int{}
	}
	if u.pump != nil {
		return u.pumpFrame(s, now, w, h)
	}
	rows := u.header(s, now, w)
	room := max(0, h-len(rows)-1)
	switch {
	case u.Help:
		rows = append(rows, helpRows()...)
	case u.opened():
		var d []Row
		switch {
		case u.file != nil:
			if !u.Paused || u.file.mod.IsZero() {
				u.file.load()
			}
			about := u.file.about(now)
			rows = append(rows, row(Span{Colour: Blue, Text: " " + fitEnd(u.path(u.file.path), max(10, w-1-width(about))), Bold: true}, Span{Colour: Dim, Text: about}))
			room = max(0, room-1)
			d = u.file.layout(w)
		case u.proc != nil:
			d = u.procRows(u.proc, w)
		case u.scope != nil:
			d = u.costRows(s, *u.scope, now)
		default:
			d = u.details(s, u.detail, w)
		}
		u.scroll = min(u.scroll, max(0, len(d)-room))
		u.page = room
		rows = append(rows, d[u.scroll:]...)
	case u.View == Cost && u.Spend == nil:
		rows = append(rows, row(Span{Colour: Dim, Text: " Reading the whole log ..."}))
		u.items = nil
	case u.View == Cost:
		rows = append(rows, row(Span{Colour: Dim, Text: " " + notABill}))
		rows = append(rows, u.lists(u.sections(s, now), w, max(0, room-1))...)
	default:
		rows = append(rows, u.lists(u.sections(s, now), w, room)...)
	}
	for len(rows) < h-1 {
		rows = append(rows, Row{})
	}
	rows = append(rows[:max(0, h-1)], u.footer())
	return u.painted(rows, w, h)
}

func (u *UI) painted(rows []Row, w, h int) []string {
	out := make([]string, h)
	for i := range out {
		out[i] = u.Theme.paint(rows[i], w)
	}
	return out
}

// logState says whether the log is as the sensor wrote it.
func (u *UI) logState() []Span {
	l := u.Log
	switch {
	case l == nil:
		return []Span{{Text: "   log "}, {Colour: Dim, Text: "being checked"}}
	case l.Broken > 0:
		return []Span{{Text: "   "}, {Colour: Red, Text: " THE LOG IS NOT INTACT ", Tag: true}}
	case l.Records == 0:
		return []Span{{Text: "   log "}, {Colour: Dim, Text: "empty"}}
	}
	out := []Span{{Text: "   log "}, {Colour: Green, Text: "intact", Bold: true}, {Text: fmt.Sprintf(" %d records", l.Records)}}
	if l.Matched > 0 {
		out = append(out, Span{Text: fmt.Sprintf(", %d anchored", l.Matched)})
	}
	return out
}

func (u *UI) header(s *State, now time.Time, w int) []Row {
	state := Span{Colour: Green, Text: "running " + notice.Printable(u.Sensor, 20), Bold: true}
	if !u.Asked {
		state = Span{Colour: Dim, Text: "looking for the sensor"}
	} else if u.Sensor == "" {
		state = Span{Colour: Red, Text: " THE SENSOR DOES NOT ANSWER ", Tag: true}
	}
	first := row(Span{Colour: Cyan, Text: " AIAIOWE ", Tag: true}, Span{Text: "  sensor "}, state)
	first.Spans = append(first.Spans, u.logState()...)
	if u.Paused {
		first.Spans = append(first.Spans, Span{Text: "  "}, Span{Colour: Yellow, Text: " PAUSED ", Tag: true})
	}
	if u.Note != "" {
		first.Spans = append(first.Spans, Span{Colour: Red, Text: "  " + notice.Printable(u.Note, 200)})
	}

	c := s.Total(now)
	span := "last 24 h"
	if !s.Since.IsZero() && now.Sub(s.Since) < day {
		span = "since " + s.Since.Local().Format("15:04")
	}
	num := func(col Colour, n int, what string) []Span {
		if n == 0 {
			col = Text
		}
		return []Span{{Colour: col, Text: fmt.Sprint(n), Bold: n > 0}, {Text: " " + what + "   "}}
	}
	working, asking := 0, 0
	for _, x := range s.Sessions {
		switch x.Doing(now) {
		case "working", "running":
			working++
		case "ASKED YOU":
			asking++
		}
	}
	second := row(Span{Colour: Dim, Text: " " + pad(span, 13)})
	second.Spans = append(second.Spans, num(Red, c.Blocked, "blocked")...)
	second.Spans = append(second.Spans, num(Yellow, c.Asked, "asked")...)
	second.Spans = append(second.Spans, num(Green, c.Allowed, "allowed by you")...)
	second.Spans = append(second.Spans, num(Strong, c.Checked, "calls checked")...)
	if c.CostMicros > 0 {
		second.Spans = append(second.Spans, Span{Colour: Violet, Text: dollars(c.CostMicros), Bold: true}, Span{Text: " estimated"})
	}

	third := row(Span{Colour: Dim, Text: " " + pad("last hour", 13)})
	third.Spans = append(third.Spans, spark(s.Minutes(now, 60))...)
	third.Spans = append(third.Spans, Span{Text: "   "})
	third.Spans = append(third.Spans, num(Green, working, "working")...)
	third.Spans = append(third.Spans, num(Yellow, asking, "waiting for you")...)

	tabs := Row{Raised: true}
	for i, n := range viewNames {
		t := fmt.Sprintf(" %d %s ", i+1, n)
		tabs.Spans = append(tabs.Spans, Span{Colour: Blue, Text: t, Tag: i == u.View && !u.opened()}, Span{Text: " "})
	}
	if u.Session != "" {
		tabs.Spans = append(tabs.Spans, Span{Colour: Cyan, Text: " only " + u.sessionName(s, u.Session, "", 40)})
	}
	if u.Typing || u.Filter != "" {
		t := " /" + notice.Printable(u.Filter, 100)
		if u.Typing {
			t += "_"
		}
		tabs.Spans = append(tabs.Spans, Span{Colour: Orange, Text: t, Bold: true})
	}
	if u.Log != nil && u.Log.Broken > 0 {
		t := fmt.Sprintf(" %s  Faults: %d. See docs/watch.md", u.Log.First, u.Log.Broken)
		return []Row{first, row(Span{Colour: Red, Text: t, Bold: true}), second, third, tabs}
	}
	return []Row{first, second, third, tabs}
}

func (u *UI) footer() Row {
	keys := "1-6 view   enter open   / filter   space pause   t light or dark   ? help   q quit"
	switch {
	case u.Typing:
		keys = "type to filter   enter keep   esc clear"
	case u.detail != nil && u.detail.file() != "":
		keys = "up, down scroll   v view the file   esc back   q quit"
	case u.opened():
		keys = "up, down scroll   g top   G end   esc back   q quit"
	case u.View == Files:
		keys = strings.Replace(keys, "enter open", "v view the file", 1)
	}
	if (u.Session != "" || u.Filter != "") && !u.Typing && !u.opened() {
		keys = "esc show all   " + keys
	}
	return Row{Raised: true, Spans: []Span{{Colour: Text, Text: " " + keys}}}
}

// spark draws calls per minute as bars. A minute with a block is red.
func spark(m []Count) []Span {
	most := 1
	for _, c := range m {
		most = max(most, c.Checked)
	}
	bars := []rune("▁▂▃▄▅▆▇█")
	var out []Span
	for _, c := range m {
		s := Span{Colour: Dim, Text: string(bars[0])}
		if c.Checked > 0 {
			s = Span{Colour: Cyan, Text: string(bars[(c.Checked*(len(bars)-1)+most-1)/most])}
		}
		if c.Asked > 0 {
			s.Colour = Yellow
		}
		if c.Blocked > 0 {
			s.Colour = Red
		}
		out = append(out, s)
	}
	return out
}

func dollars(micros int64) string { return fmt.Sprintf("$%.2f", float64(micros)/1e6) }

func (u *UI) path(p string) string {
	if u.Home != "" {
		if r, err := filepath.Rel(u.Home, p); err == nil && r != ".." && !strings.HasPrefix(r, "../") {
			p = filepath.Join("~", r)
		}
	}
	return exact(p)
}

// what a call was about. A file in the session's folder goes by its place there.
func (u *UI) what(e *Event) string {
	if e.Secret {
		return e.Line()
	}
	if !e.isFile {
		return u.command(e)
	}
	if r, err := filepath.Rel(e.Folder, e.Text()); err == nil && e.Folder != "" && r != ".." && !strings.HasPrefix(r, "../") {
		return exact(r)
	}
	return u.path(e.Text())
}

// command is a command for a list. Most begin by going to the session's own
// folder, which the list shows already, so that part becomes "...". The whole
// command is in the details.
func (u *UI) command(e *Event) string {
	t := e.Text()
	if rest, ok := strings.CutPrefix(t, "cd "); ok && e.Folder != "" {
		for _, dir := range []string{e.Folder, u.path(e.Folder)} {
			for _, sep := range []string{" && ", "; ", "\n"} {
				if r, ok := strings.CutPrefix(rest, dir+sep); ok && strings.TrimSpace(r) != "" {
					return notice.Exact(rules.KindCommand, "... "+r)
				}
			}
		}
	}
	return e.Line()
}

func exact(s string) string { return notice.Exact(rules.KindFile, s) }

// sessionName is short and tells two sessions in one folder apart. folder is
// used for a session that is no longer in the list.
func (u *UI) sessionName(s *State, id, folder string, w int) string {
	code := strings.TrimSuffix(notice.Printable(id, 4), "...")
	if x := s.Sessions[id]; x != nil {
		folder = cmp.Or(x.Folder, folder)
	}
	if folder == "" {
		return code
	}
	return fit(exact(filepath.Base(folder)), w-1-width(code)) + " " + code
}

var outcomeColour = map[Outcome]Colour{Passed: Dim, Noticed: Orange, Asked: Yellow, Allowed: Green, Blocked: Red, Gap: Violet}

var eventCols = []column{{"WHEN", 8, 0}, {"RESULT", 12, 0}, {"SESSION", 22, 110}, {"TOOL", 12, 70}, {"RULE", 28, 90}, {"WHAT", 0, 0}}

func when(t, now time.Time) string {
	if t = t.Local(); t.Format("20060102") == now.Local().Format("20060102") {
		return t.Format("15:04:05")
	}
	return t.Format("2 Jan")
}

func (u *UI) event(s *State, e *Event, now time.Time) item {
	what, rule := u.what(e), exact(strings.Join(e.Rules, ", "))
	c := outcomeColour[e.Outcome]
	body := Text
	if e.Outcome != Passed {
		body = Strong
	}
	tool := notice.Printable(strings.TrimPrefix(e.Tool, "mcp__"), 60)
	return item{key: fmt.Sprint(e.Seq), event: e, file: e.file(), cells: []Span{
		{Colour: Dim, Text: when(e.Time, now)}, {Colour: c, Text: e.Outcome.String(), Bold: e.Outcome == Blocked},
		{Colour: Blue, Text: u.sessionName(s, e.Session, e.Folder, 22)}, {Colour: Cyan, Text: tool},
		{Colour: c, Text: strings.ReplaceAll(rule, "aiw.", "")}, {Colour: body, Text: what}},
		match: e.Session + " " + e.Outcome.String() + " " + tool + " " + rule + " " + what + " " + e.Folder}
}

// events lists the newest first.
func (u *UI) events(s *State, l []*Event, now time.Time) (out []item) {
	for _, e := range slices.Backward(l) {
		if u.Session == "" || e.Session == u.Session {
			if it := u.event(s, e, now); u.matches(it) {
				out = append(out, it)
			}
		}
	}
	return out
}

func (u *UI) matches(it item) bool {
	return u.Filter == "" || strings.Contains(strings.ToLower(it.match), strings.ToLower(u.Filter))
}

func (u *UI) sections(s *State, now time.Time) []section {
	switch u.View {
	case Sessions:
		return []section{u.sessions(s, now)}
	case Log:
		return []section{{"Every call the sensor checked, newest first", Blue, "No calls yet.", eventCols, u.events(s, s.Events, now)}}
	case Files:
		return []section{u.files(s, now)}
	case Processes:
		return []section{u.processes()}
	case Cost:
		return u.costs(s, now)
	}
	return []section{
		{"Blocked", Red, "Nothing blocked.", eventCols, u.events(s, s.Blocked, now)},
		{"Alerted, not blocked", Yellow, "No alerts.", eventCols, u.events(s, s.Alerts, now)},
		u.sessions(s, now),
	}
}

func started(x *Session) string {
	switch {
	case x.Cowork:
		return "Cowork"
	case x.Entry == "cli":
		return "terminal"
	case x.Entry == "":
		return "-"
	}
	return exact(x.Entry)
}

func (u *UI) sessions(s *State, now time.Time) section {
	out := section{"Claude sessions of the last 24 hours, counted from their start", Blue, "No sessions yet.", []column{{"STATE", 10, 0}, {"SESSION", 24, 0}, {"FROM", 14, 120},
		{"LAST", -5, 0}, {"CALLS", -6, 70}, {"BLOCKED", -8, 80}, {"ASKED", -6, 80}, {"COST", -9, 90}, {"DOING", 0, 0}}, nil}
	var l []*Session
	for _, x := range s.Sessions {
		if (u.Session == "" || x.ID == u.Session) && now.Sub(x.Last) < day {
			l = append(l, x)
		}
	}
	slices.SortFunc(l, func(a, b *Session) int { return cmp.Or(b.Last.Compare(a.Last), cmp.Compare(a.ID, b.ID)) })
	for _, x := range l {
		doing, c := x.Doing(now), Dim
		switch doing {
		case "working", "running":
			c = Green
		case "ASKED YOU":
			c = Yellow
		}
		last := ""
		if e := x.LastEvent; e != nil {
			last = notice.Printable(strings.TrimPrefix(e.Tool, "mcp__"), 60)
			if t := u.what(e); t != "" {
				last += "  " + t
			}
		}
		count := func(n int, c Colour) Span {
			if n == 0 {
				c = Dim
			}
			return Span{Colour: c, Text: fmt.Sprint(n)}
		}
		cost := "-"
		if x.CostMicros > 0 {
			cost = dollars(x.CostMicros)
		}
		name := u.sessionName(s, x.ID, "", 24)
		it := item{key: x.ID, session: x, match: strings.Join([]string{x.ID, name, x.Folder, doing, started(x), last}, " "), cells: []Span{
			{Colour: c, Text: doing, Bold: c == Yellow}, {Colour: Blue, Text: name}, {Text: started(x)}, {Text: Ago(now.Sub(x.Last))},
			count(x.Calls, Text), count(x.Blocked, Red), count(x.Asked, Yellow), {Colour: Violet, Text: cost}, {Text: last}}}
		if u.matches(it) {
			out.items = append(out.items, it)
		}
	}
	return out
}

func (u *UI) files(s *State, now time.Time) section {
	out := section{"Files that Claude read or edited, last 24 hours. Commands may touch others", Blue, "No files yet.",
		[]column{{"LAST", -5, 0}, {"USE", 7, 0}, {"EDITS", -6, 60}, {"READS", -6, 60}, {"SESSION", 24, 90}, {"FILE", 0, 0}}, nil}
	var l []*File
	for _, f := range s.Files {
		if (u.Session == "" || f.Session == u.Session) && now.Sub(f.Last) < day {
			l = append(l, f)
		}
	}
	slices.SortFunc(l, func(a, b *File) int { return cmp.Or(b.Last.Compare(a.Last), cmp.Compare(a.Path, b.Path)) })
	for _, f := range l {
		use, c, body := "reading", Dim, Text
		if f.Editing {
			use, c, body = "editing", Orange, Strong
		}
		if now.Sub(f.Last) > busy {
			use = map[bool]string{true: "edited", false: "read"}[f.Editing]
		}
		p := u.path(f.Path)
		it := item{key: f.Path, file: f.Path, match: f.Path + " " + use + " " + u.sessionName(s, f.Session, "", 24), cells: []Span{{Text: Ago(now.Sub(f.Last))}, {Colour: c, Text: use},
			{Text: fmt.Sprint(f.Edits)}, {Text: fmt.Sprint(f.Reads)}, {Colour: Blue, Text: u.sessionName(s, f.Session, "", 24)}, {Colour: body, Text: p}}}
		if u.matches(it) {
			out.items = append(out.items, it)
		}
	}
	return out
}

func (u *UI) processes() section {
	out := section{"Claude processes and what they started", Blue, "No Claude process found.",
		[]column{{"PID", -7, 0}, {"CPU%", -6, 0}, {"MEM", -7, 0}, {"UP", -5, 60}, {"FOLDER", 24, 100}, {"COMMAND", 0, 0}}, nil}
	for _, p := range u.Procs {
		c, body := Text, Text
		if p.CPU >= 50 {
			c = Orange
		}
		if p.Depth == 0 {
			body = Strong
		}
		folder := ""
		if p.Folder != "" {
			folder = fitEnd(u.path(p.Folder), 24)
		}
		cmd := strings.Repeat("  ", min(p.Depth, 8)) + notice.Exact(rules.KindCommand, p.Command)
		it := item{key: fmt.Sprint(p.PID), proc: &p, match: cmd + " " + folder + " " + fmt.Sprint(p.PID), cells: []Span{{Colour: Dim, Text: fmt.Sprint(p.PID)}, {Colour: c, Text: fmt.Sprintf("%.1f", p.CPU)},
			{Text: fmt.Sprintf("%dM", p.KB/1024)}, {Text: Ago(p.Up)}, {Colour: Blue, Text: folder}, {Colour: body, Text: cmd, Bold: p.Depth == 0}}}
		if u.matches(it) {
			out.items = append(out.items, it)
		}
	}
	return out
}

// lists lays the sections out below each other in h lines.
func (u *UI) lists(secs []section, w, h int) (rows []Row) {
	u.items = nil
	for _, x := range secs {
		u.items = append(u.items, x.items...)
	}
	// The cursor stays with its line when others come in above it. On the
	// first line it stays there, and so follows the newest.
	cur := &u.cursor[u.View]
	if k := u.key[u.View]; k != "" {
		if i := slices.IndexFunc(u.items, func(it item) bool { return it.key == k }); i >= 0 {
			*cur = i
		}
	}
	*cur = max(0, min(*cur, len(u.items)-1))

	first := 0
	for i, x := range secs {
		// A section that needs less than its share leaves the rest to others.
		need := func(x section) int { return 2 + max(1, len(x.items)) }
		share := h / (len(secs) - i)
		later := 0
		for _, y := range secs[i+1:] {
			later += min(need(y), share)
		}
		n := max(0, min(need(x), h-later)-2)
		h -= n + 2
		at := *cur - first
		first += len(x.items)
		u.page = max(1, n-1)

		count := ""
		if len(x.items) > 0 {
			count = fmt.Sprintf("  %d", len(x.items))
		}
		rows = append(rows, row(Span{Colour: x.colour, Text: " " + x.title, Bold: true}, Span{Colour: Dim, Text: count}), heading(x.cols, w))
		if len(x.items) == 0 {
			if n > 0 {
				rows = append(rows, row(Span{Colour: Dim, Text: "   " + x.empty}))
			}
			continue
		}
		id := viewNames[u.View] + x.title
		top := u.top[id]
		if at >= 0 && at < len(x.items) {
			top = max(min(top, at), at-n+1)
		} else if at < 0 {
			top = 0
		}
		top = max(0, min(top, len(x.items)-n))
		u.top[id] = top
		for j := top; j < min(len(x.items), top+n); j++ {
			rows = append(rows, line(x.cols, x.items[j].cells, w, j == at))
		}
	}
	return rows
}

// widths gives each column its place; 0 leaves it out.
func widths(cols []column, w int) []int {
	out := make([]int, len(cols))
	left, flex := w-2, 0
	for i, c := range cols {
		if c.w == 0 {
			flex = i
			continue
		}
		if w >= c.from {
			out[i] = c.w
			left -= max(c.w, -c.w) + 2
		}
	}
	out[flex] = max(1, left) // the last column, so no gap after it
	return out
}

func gap(c column) string {
	if c.w == 0 {
		return ""
	}
	return "  "
}

func heading(cols []column, w int) Row {
	r := Row{Raised: true, Spans: []Span{{Text: "  "}}}
	for i, n := range widths(cols, w) {
		if n != 0 {
			r.Spans = append(r.Spans, Span{Colour: Text, Text: pad(cols[i].name, n) + gap(cols[i])})
		}
	}
	return r
}

func line(cols []column, cells []Span, w int, chosen bool) Row {
	mark := "  "
	if chosen {
		mark = "> "
	}
	r := Row{Chosen: chosen, Spans: []Span{{Colour: Cyan, Text: mark}}}
	for i, n := range widths(cols, w) {
		if n == 0 {
			continue
		}
		c := cells[i]
		c.Text = pad(c.Text, n) + gap(cols[i])
		r.Spans = append(r.Spans, c)
	}
	return r
}

// details shows one call in full.
func (u *UI) details(s *State, e *Event, w int) []Row {
	out := []Row{{}}
	say := func(name string, c Colour, text string) {
		if text != "" {
			out = append(out, row(Span{Colour: Dim, Text: "  " + pad(name, 10)}, Span{Colour: c, Text: text}))
		}
	}
	say("Result", outcomeColour[e.Outcome], map[Outcome]string{
		Passed:  "Passed. No rule matched.",
		Noticed: "A rule matched. It was not stopped.",
		Asked:   "AIAIOWE asked. The log holds no Yes, so it was refused, is still open, or no person answered.",
		Allowed: "AIAIOWE asked, and you said Yes.",
		Blocked: "Blocked. It did not run.",
		Gap:     "No call was checked in this time.",
	}[e.Outcome])
	say("When", Text, e.Time.Local().Format("Monday 2 January 2006, 15:04:05"))
	for i, r := range e.Rules {
		say("Rule", outcomeColour[e.Outcome], exact(r))
		if i < len(e.Reasons) {
			for j, l := range wrap(notice.Printable(e.Reasons[i], 1000), 74) {
				say(map[bool]string{true: "Why"}[j == 0], Text, l)
			}
		}
	}
	say("Tool", Cyan, notice.Printable(e.Tool, 200))
	if e.Session != "" {
		say("Session", Blue, notice.Printable(e.Session, 80))
	}
	if e.Agent != "" {
		say("Subagent", Text, notice.Printable(e.Agent, 80))
	}
	if e.Folder != "" {
		say("Folder", Blue, u.path(e.Folder))
	}
	out = append(out, Row{})
	switch {
	case e.Secret:
		say("Call", Text, "Hidden, because it holds a secret.")
	case e.Text() != "":
		for i, l := range quote(e.Text(), w-14) {
			say(map[bool]string{true: "Call"}[i == 0], Strong, l)
		}
	default:
		say("Call", Text, "This view does not show what this tool was given.")
	}
	out = append(out, Row{})
	say("Log line", Dim, fmt.Sprint(e.Seq))
	return out
}

// procRows shows one process in full.
func (u *UI) procRows(p *Proc, w int) []Row {
	out := []Row{{}}
	say := func(name, text string) {
		out = append(out, row(Span{Colour: Dim, Text: "  " + pad(name, 10)}, Span{Colour: Strong, Text: text}))
	}
	say("Process", fmt.Sprintf("%d, started by %d", p.PID, p.Parent))
	say("Running", Ago(p.Up))
	say("Memory", fmt.Sprintf("%dM", p.KB/1024))
	if p.Folder != "" {
		say("Folder", u.path(p.Folder))
	}
	for i, l := range quote(p.Command, w-14) {
		say(map[bool]string{true: "Command"}[i == 0], l)
	}
	return out
}

// quote lays out text that someone else wrote in at most w columns, as
// notice.Quote does: every line starts with a bar. It breaks after a space
// where it can, and leaves nothing out.
func quote(s string, w int) (out []string) {
	w = max(20, w-2)
	for _, l := range strings.Split(strings.ReplaceAll(s, "\r\n", "\n"), "\n") {
		r := []rune(notice.Plain(l))
		for {
			n, end, space := 0, 0, 0
			for end < len(r) && n+runeWidth(r[end]) <= w {
				n += runeWidth(r[end])
				if end++; r[end-1] == ' ' {
					space = end
				}
			}
			if end < len(r) && space > end/2 {
				end = space
			}
			out = append(out, "| "+string(r[:end]))
			if r = r[end:]; len(r) == 0 {
				break
			}
		}
	}
	return out
}

func wrap(s string, w int) (out []string) {
	l := ""
	for _, x := range strings.Fields(s) {
		if l != "" && width(l)+1+width(x) > w {
			out, l = append(out, l), ""
		}
		l = strings.TrimSpace(l + " " + x)
	}
	return append(out, l)
}

func helpRows() []Row {
	out := []Row{{}}
	for _, l := range [][2]string{
		{"1 to 6", "Overview, Sessions, Log, Files, Processes, Cost. Tab goes to the next one"},
		{"up, down", "move (also k, j, page up, page down, g and G for the first and the last line)"},
		{"enter", "open a call, a file, a process or a cost, or show only the calls of a session"},
		{"v", "view the file that a line is about"},
		{"esc", "back"},
		{"/", "show only lines that hold a word, such as a folder, a rule or a tool"},
		{"space", "stop and go on: the lists stand still while you read"},
		{"t", "Solarized light or dark"},
		{"q", "quit"},
		{"", ""},
		{"BLOCKED", "the call did not run"},
		{"asked", "you got a question, and the log holds no Yes (yet)"},
		{"you said yes", "you got a question and let the call run"},
		{"noticed", "a rule matched and nothing was stopped"},
		{"", ""},
		{"working", "a call in the last 2 minutes"},
		{"running", "its last command is still running"},
		{"ASKED YOU", "the last thing the sensor saw is a question of ours without a Yes"},
		{"", "Claude Code's own questions are not in our log, so they do not show here"},
	} {
		out = append(out, row(Span{Colour: Cyan, Text: "  " + pad(l[0], 14)}, Span{Text: l[1]}))
	}
	return append(out, Row{}, row(Span{Colour: Dim, Text: "  This view changes nothing. To answer a question, go to the Claude session that asks. Any key goes back."}))
}
