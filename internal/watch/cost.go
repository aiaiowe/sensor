// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package watch

import (
	"cmp"
	"encoding/json"
	"fmt"
	"maps"
	"math"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/aiaiowe/sensor/internal/notice"
	"github.com/aiaiowe/sensor/internal/store"
	"github.com/aiaiowe/sensor/internal/usage"
)

const week = 7 * day

// Spend adds up what Claude Code said about its requests: how many, how many
// tokens, and its own estimate of the cost.
type Spend struct {
	Since   time.Time         // the first record of the log
	rows    map[spendKey]*Use // by the hour
	folders map[string]string // of each session
}

type spendKey struct {
	hour                   int64 // since 1970
	session, model, source string
}

// Use is a sum of requests.
type Use struct {
	Requests, Limited                 int64
	Micros                            int64 // millionths of a dollar, as Claude Code estimates them
	In, Out, CacheRead, CacheWrite    int64 // tokens
	LinesAdded, LinesRemoved, Commits int64
	// The estimate again, split by what it went on. Unsplit is the part of
	// models whose prices we do not know.
	costIn, costOut, costRead, costWrite, unsplit float64
}

func (u *Use) add(o *Use) {
	u.Requests += o.Requests
	u.Limited += o.Limited
	u.Micros += o.Micros
	u.In += o.In
	u.Out += o.Out
	u.CacheRead += o.CacheRead
	u.CacheWrite += o.CacheWrite
	u.LinesAdded += o.LinesAdded
	u.LinesRemoved += o.LinesRemoved
	u.Commits += o.Commits
	u.costIn += o.costIn
	u.costOut += o.costOut
	u.costRead += o.costRead
	u.costWrite += o.costWrite
	u.unsplit += o.unsplit
}

// context is how many tokens Claude read for one request, on average.
func (u *Use) context() int64 {
	if u.Requests == 0 {
		return 0
	}
	return (u.In + u.CacheRead + u.CacheWrite) / u.Requests
}

// What a token costs next to a new one that goes in. We keep no prices, only
// these, which hold at a discount and in fast mode too. Checked on 27 December
// 2026: https://platform.claude.com/docs/en/about-claude/pricing
const (
	outPrice = 5
	// Between 1.25, for a cache of 5 minutes, and 2, for one of an hour. The
	// log does not say which it was.
	writePrice = 1.6
)

var reModel = regexp.MustCompile(`claude-(fable|mythos|opus|sonnet|haiku)-(\d+)(?:[-.](\d{1,2}))?(?:\D|$)`)

var readPrice = map[string]float64{
	"fable 5.2": 0.025, "mythos 5.2": 0.025, "fable 5.1": 0.025, "mythos 5.1": 0.025,
	"opus 5.6": 0.05, "opus 5.5": 0.05, "sonnet 5.6": 0.05, "sonnet 5.5": 0.05,
	"fable 5": 0.1, "mythos 5": 0.1, "opus 5": 0.1, "sonnet 5": 0.1, "haiku 5.5": 0.1, "haiku 4.5": 0.1,
	"opus 4.8": 0.1, "opus 4.7": 0.1, "opus 4.6": 0.1, "opus 4.5": 0.1, "opus 4.1": 0.1, "opus 4": 0.1,
	"sonnet 4.6": 0.1, "sonnet 4.5": 0.1, "sonnet 4": 0.1,
}

// modelName is short, such as "opus 5.6", or what Claude Code called it.
func modelName(id string) string {
	g := reModel.FindStringSubmatch(strings.ToLower(id))
	switch {
	case g == nil && strings.HasPrefix(id, "arn:"):
		return "(AWS profile)" // it holds the account number
	case g == nil:
		return cmp.Or(notice.Printable(id, 40), "(not named)")
	case g[3] == "" || g[3] == "0":
		return g[1] + " " + g[2]
	}
	return g[1] + " " + g[2] + "." + g[3]
}

// split shares the estimate out over the four kinds of token.
func (u *Use) split(model string) {
	read, ok := readPrice[model]
	in, out, rd, wr := float64(u.In), float64(u.Out)*outPrice, float64(u.CacheRead)*read, float64(u.CacheWrite)*writePrice
	all := in + out + rd + wr
	if c := float64(u.Micros); !ok || all == 0 {
		u.unsplit = c
	} else {
		u.costIn, u.costOut, u.costRead, u.costWrite = c*in/all, c*out/all, c*rd/all, c*wr/all
	}
}

// who says in our words which part of Claude Code asked.
func who(source string) string {
	switch {
	case mainAgent[source] || strings.HasPrefix(source, "repl_main_thread"):
		return "main agent"
	case source == "subagent" || strings.HasPrefix(source, "agent:") || strings.HasPrefix(source, "agent."):
		return "subagents"
	}
	return "background work"
}

// Add takes one line of the log. It reports whether that changed anything.
func (s *Spend) Add(line []byte) bool {
	var rec store.Record
	var b struct {
		Kind  string        `json:"kind"`
		Usage *usage.Rollup `json:"usage"`
		Input struct {
			SessionID string `json:"session_id"`
			CWD       string `json:"cwd"`
		} `json:"input"`
	}
	if json.Unmarshal(line, &rec) != nil || json.Unmarshal(rec.Body, &b) != nil {
		return false
	}
	if s.rows == nil {
		s.rows, s.folders, s.Since = map[spendKey]*Use{}, map[string]string{}, rec.Time
	}
	if id := b.Input.SessionID; id != "" && b.Input.CWD != "" && s.folders[id] == "" {
		s.folders[id] = b.Input.CWD
		return true
	}
	r := b.Usage
	if b.Kind != "usage" || r == nil {
		return false
	}
	o := &Use{Requests: r.Requests, Limited: r.RateLimited, Micros: r.CostMicros, In: r.TokensIn, Out: r.TokensOut, CacheRead: r.TokensCacheRead,
		CacheWrite: r.TokensCacheWrite, LinesAdded: r.LinesAdded, LinesRemoved: r.LinesRemoved, Commits: r.Commits}
	k := spendKey{hour: r.Minute.Unix() / 3600, session: r.SessionID}
	if o.Requests+o.Micros > 0 {
		k.model, k.source = modelName(r.Model), who(r.QuerySource)
		o.split(k.model)
	}
	if s.rows[k] == nil {
		s.rows[k] = &Use{}
	}
	s.rows[k].add(o)
	return true
}

// Copy is safe to hand to another goroutine. It leaves out what is older than
// a week.
func (s *Spend) Copy(now time.Time) *Spend {
	from := now.Add(-week).Unix() / 3600
	maps.DeleteFunc(s.rows, func(k spendKey, _ *Use) bool { return k.hour < from })
	out := &Spend{Since: s.Since, rows: make(map[spendKey]*Use, len(s.rows)), folders: maps.Clone(s.folders)}
	for k, v := range s.rows {
		c := *v
		out.rows[k] = &c
	}
	return out
}

// sum adds up the rows of the last week by what name gives, dearest first. A
// row whose name is "" stays out.
func (s *Spend) sum(now time.Time, name func(spendKey) string) (names []string, by map[string]*Use) {
	by = map[string]*Use{}
	if s == nil {
		return nil, by
	}
	from := now.Add(-week).Unix() / 3600
	for k, v := range s.rows {
		n := name(k)
		if n == "" || k.hour < from {
			continue
		}
		if by[n] == nil {
			by[n] = &Use{}
		}
		by[n].add(v)
	}
	names = slices.SortedFunc(maps.Keys(by), func(a, b string) int {
		return cmp.Or(cmp.Compare(by[b].Micros, by[a].Micros), cmp.Compare(by[b].Requests, by[a].Requests), cmp.Compare(a, b))
	})
	return names, by
}

func spendDay(hour int64) string { return time.Unix(hour*3600, 0).Format("2006-01-02") }

// scope is a part of the spending: one session, one model or one day.
type scope struct{ kind, name string }

func (c scope) has(k spendKey) bool {
	switch c.kind {
	case "session":
		return k.session == c.name
	case "model":
		return k.model == c.name
	}
	return spendDay(k.hour) == c.name
}

// part is one kind of token and what it cost.
type part struct {
	what   string
	tokens int64
	cost   float64
}

func (u *Use) parts() []part {
	l := []part{
		{"reading the conversation again", u.CacheRead, u.costRead},
		{"keeping new parts of it ready", u.CacheWrite, u.costWrite},
		{"other text going in", u.In, u.costIn},
		{"what Claude wrote and thought", u.Out, u.costOut},
	}
	slices.SortStableFunc(l, func(a, b part) int { return cmp.Compare(b.cost, a.cost) })
	return l
}

// mostly names the largest part, if we can tell.
func (u *Use) mostly() string {
	p := u.parts()[0]
	if u.Micros == 0 || p.cost == 0 || u.unsplit > float64(u.Micros)/2 {
		return ""
	}
	return fmt.Sprintf("%s  %s", percent(p.cost, float64(u.Micros)), p.what)
}

func percent(a, b float64) string {
	if b <= 0 {
		return ""
	}
	return fmt.Sprintf("%d%%", int(math.Round(100*a/b)))
}

func tokens(n int64) string {
	switch {
	case n >= 999_500:
		return fmt.Sprintf("%.1fM", float64(n)/1e6)
	case n >= 1000:
		return fmt.Sprintf("%dk", (n+500)/1000)
	}
	return fmt.Sprint(n)
}

// cents is an amount that is not made to look like nothing.
func cents(micros int64) string {
	if micros > 0 && micros < 5000 {
		return "<$0.01"
	}
	return dollars(micros)
}

// bar is n characters long at most.
func bar(a, b float64, n int) string {
	if a <= 0 || b <= 0 {
		return ""
	}
	return strings.Repeat("█", max(1, int(math.Round(float64(n)*min(a/b, 1)))))
}

const notABill = "Claude Code's own estimate from tokens and prices. Not a bill, least of all on a subscription."

// costs are the lists of the view Cost.
func (u *UI) costs(s *State, now time.Time) []section {
	since := ""
	if u.Spend != nil && now.Sub(u.Spend.Since) < week {
		since = ", since " + u.Spend.Since.Local().Format("2 January 15:04")
	}
	list := func(kind, title string, first column, name func(spendKey) string, show func(string) string) section {
		out := section{title, Violet, "No requests yet. Claude Code reports them about 2 minutes later.", []column{first, {"ESTIMATED", -9, 0}, {"SHARE", -5, 0}, {"", 12, 100},
			{"REQUESTS", -8, 80}, {"READ PER REQUEST", -16, 110}, {"MOSTLY", 0, 0}}, nil}
		names, by := u.Spend.sum(now, func(k spendKey) string {
			if u.Session != "" && k.session != u.Session {
				return ""
			}
			return name(k)
		})
		var all, most float64
		for _, x := range by {
			all += float64(x.Micros)
			most = max(most, float64(x.Micros))
		}
		if kind == "day" {
			slices.Sort(names)
			slices.Reverse(names)
		}
		for _, n := range names {
			x, c := by[n], float64(by[n].Micros)
			label := show(n)
			it := item{key: kind + n, scope: &scope{kind, n}, match: label + " " + n, cells: []Span{{Colour: Blue, Text: label}, {Colour: Violet, Text: cents(x.Micros), Bold: true},
				{Text: percent(c, all)}, {Colour: Violet, Text: bar(c, most, 12)}, {Text: fmt.Sprint(x.Requests)}, {Text: tokens(x.context())}, {Text: cmp.Or(x.mostly(), "-")}}}
			if u.matches(it) {
				out.items = append(out.items, it)
			}
		}
		return out
	}
	priced := func(f func(spendKey) string) func(spendKey) string {
		return func(k spendKey) string {
			if k.model == "" {
				return ""
			}
			return f(k)
		}
	}
	return []section{
		list("session", "Estimated cost by session, last 7 days"+since, column{"SESSION", 24, 0}, priced(func(k spendKey) string { return cmp.Or(k.session, "(none)") }),
			func(n string) string { return u.spendName(s, n) }),
		list("model", "By model", column{"MODEL", 24, 0}, func(k spendKey) string { return k.model }, func(n string) string { return n }),
		list("day", "By day", column{"DAY", 24, 0}, priced(func(k spendKey) string { return spendDay(k.hour) }), dayName),
	}
}

func dayName(n string) string {
	t, err := time.ParseInLocation("2006-01-02", n, time.Local)
	if err != nil {
		return n
	}
	return t.Format("Monday 2 January")
}

func (u *UI) spendName(s *State, id string) string {
	return u.sessionName(s, id, u.Spend.folders[id], 24)
}

// costRows shows what drove the cost of one session, model or day.
func (u *UI) costRows(s *State, c scope, now time.Time) []Row {
	out := []Row{{}}
	say := func(name string, spans ...Span) {
		out = append(out, Row{Spans: append([]Span{{Colour: Dim, Text: "  " + pad(name, 12)}}, spans...)})
	}
	_, by := u.Spend.sum(now, func(k spendKey) string {
		if c.has(k) {
			return "x"
		}
		return ""
	})
	x := by["x"]
	if x == nil {
		return append(out, row(Span{Text: "  Nothing in the last 7 days."}))
	}
	total := float64(x.Micros)
	switch c.kind {
	case "session":
		say("Session", Span{Colour: Blue, Text: notice.Printable(c.name, 80)})
		if f := u.Spend.folders[c.name]; f != "" {
			say("Folder", Span{Colour: Blue, Text: u.path(f)})
		}
	case "model":
		say("Model", Span{Colour: Blue, Text: c.name})
	default:
		say("Day", Span{Colour: Blue, Text: dayName(c.name)})
	}
	say("Estimated", Span{Colour: Violet, Text: dollars(x.Micros), Bold: true}, Span{Text: fmt.Sprintf(" for %d requests in the last 7 days", x.Requests)})
	say("", Span{Colour: Dim, Text: notABill})
	for i, l := range wrap(x.plain(c), 90) {
		if l != "" {
			say(map[bool]string{true: "In short"}[i == 0], Span{Colour: Strong, Text: l})
		}
	}
	if x.Limited > 0 {
		say("Limits", Span{Colour: Orange, Text: fmt.Sprintf("%d requests were turned away because of a rate limit", x.Limited)})
	}
	if x.LinesAdded+x.LinesRemoved+x.Commits > 0 {
		say("Work", Span{Text: fmt.Sprintf("%d lines added, %d removed, %d commits", x.LinesAdded, x.LinesRemoved, x.Commits)})
	}

	table := func(title string, l []part) {
		out = append(out, Row{}, row(Span{Colour: Violet, Text: "  " + title, Bold: true}))
		for _, p := range l {
			if p.tokens == 0 && p.cost == 0 {
				continue
			}
			out = append(out, row(Span{Text: "  " + pad(p.what, 32)}, Span{Colour: Violet, Text: pad(cents(int64(p.cost)), -9) + "  "}, Span{Text: pad(percent(p.cost, total), -4) + "  "},
				Span{Colour: Violet, Text: pad(bar(p.cost, total, 24), 24) + "  "}, Span{Colour: Dim, Text: tokens(p.tokens) + " tokens"}))
		}
	}
	if x.mostly() != "" {
		table("What it went on, about", x.parts())
	} else if x.Micros > 0 {
		out = append(out, Row{}, row(Span{Colour: Dim, Text: "  What it went on: not known, because we have no prices for this model."}))
	}
	group := func(title string, name func(spendKey) string) {
		names, by := u.Spend.sum(now, func(k spendKey) string {
			if !c.has(k) || k.model == "" {
				return ""
			}
			return name(k)
		})
		var l []part
		for _, n := range names {
			b := by[n]
			l = append(l, part{n, b.In + b.Out + b.CacheRead + b.CacheWrite, float64(b.Micros)})
		}
		table(title, l)
	}
	if c.kind != "model" {
		group("By model", func(k spendKey) string { return k.model })
	}
	group("Who asked", func(k spendKey) string { return k.source })
	return out
}

// plain says in a sentence or two what stands out. It says what the numbers
// show, and what usually helps.
func (u *Use) plain(c scope) string {
	if u.mostly() == "" {
		return ""
	}
	p, total := u.parts()[0], float64(u.Micros)
	per := fmt.Sprintf("Claude read %s tokens for each request, on average.", tokens(u.context()))
	switch p.cost {
	case u.costRead:
		s := fmt.Sprintf("The largest part, about %s, went on reading the same conversation again. ", percent(p.cost, total)) + per
		if c.kind == "session" && u.context() >= 50_000 {
			s += " For work on something else, /clear starts a fresh one, and each request then reads less."
		}
		return s
	case u.costWrite:
		return fmt.Sprintf("The largest part, about %s, went on keeping new parts of the conversation ready to read again. ", percent(p.cost, total)) + per +
			" After a long break the whole conversation has to be stored again."
	case u.costOut:
		return fmt.Sprintf("The largest part, about %s, went on what Claude wrote. That includes its thinking, which a lower /effort shortens.", percent(p.cost, total))
	}
	return fmt.Sprintf("The largest part, about %s, went on text that was not in the cache. ", percent(p.cost, total)) + per
}
