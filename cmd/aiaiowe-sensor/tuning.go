// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/aiaiowe/sensor/internal/config"
	"github.com/aiaiowe/sensor/internal/knowntargets"
	"github.com/aiaiowe/sensor/internal/notice"
	"github.com/aiaiowe/sensor/internal/orgpolicy"
	"github.com/aiaiowe/sensor/internal/rules"
	"github.com/aiaiowe/sensor/internal/tuning"
)

// span is the part of the log that review and replay look at.
type span struct {
	since, until time.Time
	rule         string
}

func (s *span) flags(fs *flag.FlagSet) {
	fs.Func("since", "only calls from this day or time on, such as 2026-12-26 or 2026-12-26T16:54", when(&s.since))
	fs.Func("until", "only calls before this day or time", when(&s.until))
	fs.StringVar(&s.rule, "rule", "", "only calls that this rule asked about or blocked")
}

func when(t *time.Time) func(string) error {
	return func(v string) (err error) {
		for _, f := range []string{"2006-01-02", "2006-01-02T15:04", "2006-01-02 15:04"} {
			if *t, err = time.ParseInLocation(f, v, time.Local); err == nil {
				return nil
			}
		}
		return errors.New("write it as 2026-12-26 or 2026-12-26T16:54")
	}
}

func (s *span) check() error {
	if _, ok := rules.Registry[s.rule]; s.rule != "" && !ok {
		return fmt.Errorf("no rule is called %q", s.rule)
	}
	return nil
}

func (s *span) holds(c *tuning.Call, ids []string) bool {
	return !c.Time.Before(s.since) && (s.until.IsZero() || c.Time.Before(s.until)) && (s.rule == "" || slices.Contains(ids, s.rule))
}

// verdictsFile lies next to the evidence log.
func verdictsFile(c *config.Config) string {
	return filepath.Join(filepath.Dir(c.EvidenceLog), "verdicts.jsonl")
}

func loadConfig(path string) (*config.Config, error) {
	if path == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return nil, err
		}
		path = filepath.Join(home, ".aiaiowe", "sensor.json")
		if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
			return nil, errors.New("the sensor is not set up for this user: there is no ~/.aiaiowe/sensor.json")
		}
	}
	return config.Load(path)
}

// callText is what a call was about, for a person to read. Passwords in it are
// hidden, and so is all of it if it held a secret.
func callText(c *tuning.Call, limit int) string {
	if slices.ContainsFunc(c.Hits, func(h rules.Hit) bool { return h.RuleID == rules.SecretInToolInput }) {
		return "(hidden: it holds a secret)"
	}
	var in map[string]any
	_ = json.Unmarshal(c.Input.ToolInput, &in)
	for _, k := range []string{"command", "file_path", "notebook_path", "path", "url"} {
		if s, _ := in[k].(string); s != "" {
			if len(s) > rules.HideLimit {
				s = strings.ToValidUTF8(s[:rules.HideLimit], "") + " ..."
			}
			return notice.Printable(rules.HideInCommand(s), limit)
		}
	}
	return ""
}

// cmdReview asks a person, for each question and block in the log, whether it
// was needed. The answers change no rule: replay measures against them.
func cmdReview(args []string) error {
	fs := flag.NewFlagSet("review", flag.ExitOnError)
	cfg := fs.String("config", "", "config file (default ~/.aiaiowe/sensor.json)")
	all := fs.String("all", "", "mark every call that has no mark yet, with one question for all: needed or not-needed")
	again := fs.Bool("again", false, "also the calls that have a mark, to correct it")
	usageText(fs, `aiaiowe-sensor review: say which questions and blocks in the log were needed.
It changes no rule. It adds your marks to verdicts.jsonl, next to the evidence
log, and shows the full path before it asks. It is for a person, in a terminal.
To correct a mark, run it with -again. To start over, delete that file.
`)
	var s span
	s.flags(fs)
	fs.Parse(args)
	if fs.NArg() > 0 {
		return fmt.Errorf("review: unexpected %q", fs.Arg(0))
	}
	if *all != "" && *all != "needed" && *all != "not-needed" {
		return errors.New("review: -all takes needed or not-needed")
	}
	if err := s.check(); err != nil {
		return err
	}
	c, err := loadConfig(*cfg)
	if err != nil {
		return err
	}
	// An agent must not mark its own questions. Its stdin is often /dev/null,
	// which counts as a terminal here but answers nothing, also with -all.
	if !isTerminal(os.Stdin) {
		return errors.New("review: this is for a person, so run it in your own terminal")
	}
	return review(os.Stdin, os.Stdout, c.EvidenceLog, verdictsFile(c), *all, *again, s, time.Now)
}

func isTerminal(f *os.File) bool {
	fi, err := f.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

// usageText puts text above the list of flags that -h prints.
func usageText(fs *flag.FlagSet, text string) {
	fs.Usage = func() {
		fmt.Fprint(fs.Output(), text, "\n")
		fs.PrintDefaults()
	}
}

// errNoCalls is for a log that is missing or still empty. It names no path,
// because replay -counts is for showing to others.
var errNoCalls = errors.New("no calls are logged yet: the sensor logs each call of Claude Code that it checks, so try again after some work with it")

func readCalls(log string, f func(*tuning.Call)) error {
	some := false
	err := tuning.Read(log, checkSession, func(c *tuning.Call) {
		some = true
		f(c)
	})
	if errors.Is(err, os.ErrNotExist) || err == nil && !some {
		return errNoCalls
	}
	return err
}

func neededName(needed bool) string {
	if needed {
		return "needed"
	}
	return "not needed"
}

func review(r io.Reader, w io.Writer, log, file, all string, again bool, s span, now func() time.Time) error {
	marks, err := tuning.Verdicts(file)
	if err != nil {
		return err
	}
	var open []*tuning.Call
	marked := 0
	err = readCalls(log, func(c *tuning.Call) {
		if ids, top := tuning.Stopped(c.Hits); top < rules.ActionAsk || !s.holds(c, ids) {
			return
		}
		if _, ok := marks[c.Hash]; ok {
			if marked++; !again {
				return
			}
		}
		open = append(open, c)
	})
	if err != nil {
		return fmt.Errorf("review: %w", err)
	}
	if abs, err := filepath.Abs(file); err == nil {
		file = abs
	}
	if again {
		fmt.Fprintf(w, "%d questions and blocks, %d of them with a mark.\n", len(open), marked)
	} else {
		fmt.Fprintf(w, "%d questions and blocks without a mark, %d marked before", len(open), marked)
		if marked > 0 {
			fmt.Fprint(w, " (-again shows them too)")
		}
		fmt.Fprintln(w, ".")
	}
	if len(open) == 0 {
		return nil
	}
	fmt.Fprintf(w, "Your marks go to %s\nThey change no rule and stay on this machine. To correct a mark, run review with -again. To start over, delete that file.\n", file)
	in := bufio.NewScanner(r)
	if all != "" {
		fmt.Fprintf(w, "Mark all %d as %s in %s?", len(open), neededName(all == "needed"), file)
		if again && marked > 0 {
			fmt.Fprintf(w, " This replaces %d marks.", marked)
		}
		fmt.Fprint(w, " [y/N] ")
		if in.Scan(); !slices.Contains([]string{"y", "yes"}, strings.ToLower(strings.TrimSpace(in.Text()))) {
			fmt.Fprintln(w, "Nothing marked.")
			return in.Err()
		}
		var vs []tuning.Verdict
		for _, c := range open {
			vs = append(vs, tuning.Verdict{Hash: c.Hash, Seq: c.Seq, Needed: all == "needed", At: now().UTC().Truncate(time.Second)})
		}
		if err := tuning.Save(file, vs...); err != nil {
			return err
		}
		fmt.Fprintf(w, "Marked %d as %s in %s\n", len(vs), neededName(all == "needed"), file)
		return nil
	}
	fmt.Fprintln(w, "Was it right that AIAIOWE stopped to ask, or refused? y = needed, n = not needed, Enter = skip, q = quit.")
	saved := 0
	for i, c := range open {
		ids, top := tuning.Stopped(c.Hits)
		fmt.Fprintf(w, "\n%d of %d  %s  %s  %s  %s\n  %s\n", i+1, len(open), c.Time.Local().Format("2006-01-02 15:04"),
			map[rules.Action]string{rules.ActionAsk: "asked", rules.ActionDeny: "blocked"}[top], notice.Printable(c.Input.ToolName, 60), strings.Join(ids, ", "), callText(c, 1500))
		if m, ok := marks[c.Hash]; ok {
			fmt.Fprintf(w, "  Marked as %s on %s. Enter keeps that.\n", neededName(m.Needed), m.At.Local().Format("2006-01-02 15:04"))
		}
		for ask := true; ask; {
			fmt.Fprint(w, "needed? [y/n/Enter/q] ")
			if !in.Scan() {
				fmt.Fprintf(w, "\nMarked %d.\n", saved)
				return in.Err()
			}
			ask = false
			switch a := strings.ToLower(strings.TrimSpace(in.Text())); a {
			case "y", "yes", "n", "no":
				// Saved at once, so that nothing is lost if the person stops.
				if err := tuning.Save(file, tuning.Verdict{Hash: c.Hash, Seq: c.Seq, Needed: a[0] == 'y', At: now().UTC().Truncate(time.Second)}); err != nil {
					return err
				}
				saved++
			case "", "s":
			case "q":
				fmt.Fprintf(w, "Marked %d.\n", saved)
				return nil
			default:
				ask = true
			}
		}
	}
	fmt.Fprintf(w, "\nMarked %d. To measure a version against them: aiaiowe-sensor replay\n", saved)
	return nil
}

// cmdReplay lets the rules of this program judge the logged calls again, and
// shows which answers differ. It runs nothing and changes nothing.
func cmdReplay(args []string) (err error) {
	fs := flag.NewFlagSet("replay", flag.ExitOnError)
	cfg := fs.String("config", "", "config file (default ~/.aiaiowe/sensor.json)")
	counts := fs.Bool("counts", false, "print only rule names and numbers, nothing from the calls")
	n := fs.Int("n", 20, "how many calls to show in each list")
	usageText(fs, `aiaiowe-sensor replay: let the rules of this version judge the logged calls again.
It runs none of them, changes nothing and sends nothing. It prints commands from
the log, so run it in your own terminal: if an agent runs it, those commands
become part of its conversation and go to its model provider. -counts prints
only rule names and numbers.
`)
	var s span
	s.flags(fs)
	fs.Parse(args)
	defer func() {
		if err != nil && *counts { // what it prints is for showing to others
			err = errors.New(noHome(err.Error()))
		}
	}()
	if fs.NArg() > 0 {
		return fmt.Errorf("replay: unexpected %q", fs.Arg(0))
	}
	if err := s.check(); err != nil {
		return err
	}
	c, err := loadConfig(*cfg)
	if err != nil {
		return err
	}
	e, err := replayEngine(c)
	if err != nil {
		return err
	}
	if *counts {
		*n = 0
	}
	return replay(os.Stdout, e, c.EvidenceLog, verdictsFile(c), *n, s)
}

// replayEngine is the engine of serve with this machine's settings, but
// without what serve writes to or fetches: approved hosts (looking one up
// notes its use), project settings and the feed. The organisation's policy is
// the one on disk.
func replayEngine(c *config.Config) (*rules.Engine, error) {
	e, err := rules.New(c.Rules)
	if err != nil {
		return nil, err
	}
	if e.Targets, err = knowntargets.Open(c.KnownTargets); err != nil {
		return nil, err
	}
	// A policy also changes ordinary rules, so without it every such answer
	// would look like a change.
	now := time.Now()
	v, err := loadVerifiedPolicy(c, now)
	if err != nil {
		return nil, fmt.Errorf("the organisation's policy on disk: %w", err)
	}
	if v != nil {
		if err := e.SetPolicy(orgpolicy.Compile(&v.Policy, now)); err != nil {
			return nil, err
		}
	}
	if runtime.GOOS == "darwin" {
		home, _ := os.UserHomeDir()
		e.SkipScript = macGuarded(home)
	}
	return e, nil
}

func replay(w io.Writer, e *rules.Engine, log, file string, n int, s span) error {
	marks, err := tuning.Verdicts(file)
	if err != nil {
		return err
	}
	type list struct {
		title string
		n     int
		rules map[string]int
		lines []string
	}
	lost := &list{title: "LOST: you marked it as needed, and this version would let it pass, or ask where it blocked"}
	weaker := &list{title: "WEAKER: this version does less than the sensor did then"}
	stricter := &list{title: "STRICTER: this version asks or blocks where the sensor did less, a possible false alarm"}
	noisy := &list{title: "STILL THERE: you marked it as not needed, and this version does as much as the sensor did then"}
	moved := &list{title: "CANNOT TELL: the answer differs, but a file that the command runs has changed since"}
	add := func(l *list, j *tuning.Judged) {
		if l.rules == nil {
			l.rules = map[string]int{}
		}
		l.n++
		ids := j.Now
		if j.Weaker {
			ids = j.Was
		}
		for _, id := range ids {
			l.rules[id]++
		}
		if len(l.lines) < n {
			l.lines = append(l.lines, fmt.Sprintf("  %s  %s -> %s  %s\n      %s", j.Time.Local().Format("2006-01-02 15:04"), answerName(j.WasTop), answerName(j.NowTop),
				strings.Join(ids, ", "), callText(j.Call, 200)))
		}
	}
	calls, stopped, needed, notNeeded, kept, gone, unsure := 0, 0, 0, 0, 0, 0, 0
	met := map[string]bool{}
	err = readCalls(log, func(c *tuning.Call) {
		met[c.Hash] = true
		if ids, _ := tuning.Stopped(c.Hits); !s.holds(c, ids) {
			return
		}
		j := tuning.Replay(e, c)
		calls++
		if j.WasTop >= rules.ActionAsk {
			stopped++
		}
		v, ok := marks[c.Hash]
		differs := j.Weaker || j.Stricter
		// A mark counts only where a rule that replay can judge had stopped
		// the call.
		if ok = ok && j.WasTop >= rules.ActionAsk; ok && v.Needed {
			needed++
		} else if ok {
			notNeeded++
		}
		switch {
		case differs && j.Moved:
			if add(moved, &j); ok && v.Needed && j.Weaker {
				unsure++
			}
		case ok && v.Needed && j.Weaker:
			add(lost, &j)
		case ok && !v.Needed && j.Weaker:
			gone++
		case ok && !v.Needed:
			add(noisy, &j)
		case j.Weaker:
			add(weaker, &j)
		case j.Stricter:
			add(stricter, &j)
		}
		if ok && v.Needed && !j.Weaker {
			kept++
		}
	})
	if err != nil {
		return fmt.Errorf("replay: %w", err)
	}
	fmt.Fprintf(w, "The rules of aiaiowe-sensor %s on %d logged calls, %d of which were asked about or blocked.\n", version, calls, stopped)
	fmt.Fprintf(w, "Marked as needed: %d, still stopped: %d, cannot tell: %d. Marked as not needed: %d, now quieter: %d.\n", needed, kept, unsure, notNeeded, gone)
	away := 0
	for h := range marks {
		if !met[h] {
			away++
		}
	}
	if away > 0 {
		fmt.Fprintf(w, "%d marks belong to calls that are not in this log, so they were not checked.\n", away)
	}
	fmt.Fprintln(w, "Not compared: unknown hosts, unapproved MCP servers, the threat feed, project and sandbox settings, your organisation's package and server lists.")
	for _, l := range []*list{lost, weaker, stricter, noisy, moved} {
		if l.n == 0 {
			continue
		}
		fmt.Fprintf(w, "\n%s\n  %d calls:", l.title, l.n)
		for _, id := range slices.SortedFunc(maps.Keys(l.rules), func(a, b string) int {
			if d := l.rules[b] - l.rules[a]; d != 0 {
				return d
			}
			return strings.Compare(a, b)
		}) {
			fmt.Fprintf(w, "  %s %d", id, l.rules[id])
		}
		fmt.Fprintln(w)
		for _, t := range l.lines {
			fmt.Fprintln(w, t)
		}
		if n > 0 && l.n > len(l.lines) {
			fmt.Fprintf(w, "  ... and %d more (-n shows more)\n", l.n-len(l.lines))
		}
	}
	if lost.n > 0 {
		return fmt.Errorf("replay: %d calls that you marked as needed would do less", lost.n)
	}
	return nil
}

func answerName(a rules.Action) string {
	switch a {
	case rules.ActionDeny:
		return "block"
	case rules.ActionAsk:
		return "ask"
	}
	return "pass"
}
