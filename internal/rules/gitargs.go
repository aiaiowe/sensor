// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package rules

import (
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/aiaiowe/sensor/internal/shell"
)

// What $1 stands for in a script and in its functions, and which folders a
// function runs in (docs/git-owners.md). It matters which function was called
// with what: a script also has functions for messages and for logins, and what
// they get must not show up as the place of a push.

// gitText is a text with commands: a command line, a script, or an alias.
type gitText struct {
	text  string
	cmds  []shell.Command
	funcs []shell.Func
	loops []shell.Loop
	calls map[string][]int // where each function is called, in cmds
	// loose are functions whose end is not known. A command may be in one.
	loose map[string]bool
	runs  []argRun // the calls of the text itself
	known bool     // runs holds all of them
	// outer is the text that this one stands in, if it takes its arguments.
	outer   *gitText
	outerAt int
	given   map[int][]int       // each set A B, by where its function starts, or -1
	traps   map[int]bool        // where a trap keeps commands for later
	last    string              // the folder at the end
	starts  []int               // where commands start, in order
	arrays  map[string]argLists // see lists
	memo    map[int]argRuns     // see runsAt, by where the function starts, or -1
	before  map[int]string      // see ahead
	moves   map[int]*argMoves   // see dropped, by where the function starts
}

// argRun is one call: its arguments. From args[loose] on, one of them may
// stand for several or for none.
type argRun struct {
	args  []string
	loose int
}

type argRuns struct {
	runs  []argRun
	known bool
}

// argMoves are the shifts of a script or a function. sure: each one runs once,
// where it stands.
type argMoves struct {
	any, sure bool
	at, by    []int
}

const (
	unknownArg  = "$arg" // an argument that is not known
	maxRunsRead = 32
	maxGitRuns  = 256 // of calls that may be about git
	maxShifts   = 8
	maxCallArgs = 512
	maxLists    = 32 // values of one array
	maxArgDepth = 4
)

var (
	reShift   = regexp.MustCompile(`(?m)(?:^|[\s;&|{(])(?:shift|getopts)(?:[\s;&|})]|$)`)
	reBlock   = regexp.MustCompile(`[(){}]|(?:^|[\s;&|])(?:if|case|for|while|until|select|exit|return|exec|set)(?:\s|$)|(?:&&|\|\|?|\\)\s*$`)
	reHasBody = regexp.MustCompile(`\(\s*\)|\bfunction\b|\bdo\b|\btrap\b`)
	reArgPart = regexp.MustCompile(`\$\{(?:[1-9]|[@*])[#%/,^:][^{}=+?-][^{}]*\}`)
	// reWholeList is all of an array.
	reWholeList = regexp.MustCompile(`^"?\$\{(\w+)\[[@*]\](?::(\d))?\}"?$`)
	reWholeArg  = regexp.MustCompile(`^"?\$(?:[@*]|\{[@*](?::([1-9]))?\})"?$`)
	reShiftWord = regexp.MustCompile(`\b(?:shift|getopts)\b`)
	reOpens     = regexp.MustCompile(`\b(?:if|case|for|while|until|select)\b|[{(]`)
	reCloses    = regexp.MustCompile(`[;\n]\s*(?:fi|esac|done)\b|[})]`)
	reEsac      = regexp.MustCompile(`\besac\b`)
	reFuncOpens = regexp.MustCompile(`^[^{}();&|]*(?:\(\s*\))?\s*[{(]`)
	// reAddress is an address beyond doubt. In a list of arguments, a:b may as
	// well be a name and a password.
	reAddress = regexp.MustCompile(`^(?:[A-Za-z][\w+]*://|git@[\w.-]+:|(?:[\w.-]+@)?[\w-]+(?:\.[\w-]+)+:.*(?:/|\.git$)|[./~])`)
	reGitWord = regexp.MustCompile(`(?:^|[\s/'"=])(?:git|gh)(?:-[\w-]+)?(?:\.exe)?["']?(?:\s|$)`)
)

var fastHasBody = needs(reHasBody)

// newGitText looks at the functions of a text. shape is what the shell reader
// says about it, or nil.
func newGitText(text string, cmds []shell.Command, shape *shell.ScriptText) *gitText {
	t := &gitText{text: text, cmds: cmds, calls: map[string][]int{}, loose: map[string]bool{}, given: map[int][]int{}, traps: map[int]bool{}, arrays: map[string]argLists{}, memo: map[int]argRuns{}, before: map[int]string{}, moves: map[int]*argMoves{}}
	if shape == nil && fastHasBody.in(text) && reHasBody.MatchString(text) {
		s := shell.ParseScript(text)
		shape = &s
	}
	if shape != nil {
		t.funcs, t.loops, t.last = shape.Funcs, shape.Loops, shape.Folder
	}
	all := map[string]bool{}
	for _, f := range t.funcs {
		all[f.Name] = true
	}
	var named [][]int
	if strings.Contains(text, "(") {
		named = reFuncName.FindAllStringSubmatchIndex(text, maxFillVars)
	}
	for _, m := range named {
		if n := text[m[2]:m[3]]; !all[n] && !reOnlyTells.MatchString(text[m[1]:]) {
			t.loose[n] = true
		}
	}
	for i := range cmds {
		c := &cmds[i]
		if len(c.Args) == 0 {
			continue
		}
		if n := c.Args[0].Text; all[n] || t.loose[n] {
			t.calls[n] = append(t.calls[n], i)
		} else if n == "trap" {
			t.traps[c.At] = true
		} else if n == "set" && len(setArgs(c)) > 0 {
			key := -1
			if f := t.funcAt(c.At); f != nil {
				key = f.From
			}
			t.given[key] = append(t.given[key], i)
		}
		t.starts = append(t.starts, c.At)
	}
	slices.Sort(t.starts)
	t.starts = slices.Compact(t.starts)
	return t
}

// setArgs are the arguments that set A B gives a script, without its options.
func setArgs(c *shell.Command) []shell.Word {
	ws := c.Args[1:]
	for len(ws) > 0 {
		t := ws[0].Text
		if t == "--" || t == "-" {
			return ws[1:]
		} else if t == "" || t[0] != '-' && t[0] != '+' {
			return ws
		}
		ws = ws[1:]
		if strings.HasSuffix(t, "o") && len(ws) > 0 { // -euo pipefail
			ws = ws[1:]
		}
	}
	return nil
}

// repeats says that commands may run later than they are read, or again.
func (t *gitText) repeats() bool {
	return len(t.funcs)+len(t.loops)+len(t.traps)+len(t.loose) > 0
}

// always says that a command at an offset runs in any case, as the first one of
// a line does: not after && or in an if.
func (t *gitText) always(at, depth int) bool {
	if t.outer != nil || depth > 0 || at < 0 || at > len(t.text) || t.funcAt(at) != nil {
		return false
	}
	s := strings.TrimRight(unquoted(t.text[:at]), " \t")
	return !reBlock.MatchString(s) && (s == "" || strings.HasSuffix(s, ";") || strings.HasSuffix(s, "\n"))
}

// funcAt is the innermost function around an offset, or nil.
func (t *gitText) funcAt(at int) (in *shell.Func) {
	for i := range t.funcs {
		if f := &t.funcs[i]; f.From <= at && at < f.To && (in == nil || f.To-f.From < in.To-in.From) {
			in = f
		}
	}
	return in
}

// runsAt lists the calls that give the commands at an offset their arguments.
// A set A B there counts as one more.
func (t *gitText) runsAt(at, depth int) argRuns {
	f, key := t.funcAt(at), -1
	if f != nil {
		key = f.From
	}
	if m, ok := t.memo[key]; ok {
		return m
	}
	if depth > maxArgDepth {
		return argRuns{}
	}
	t.memo[key] = argRuns{} // if it leads back here
	m := t.callsOf(f, depth)
	for _, i := range t.given[key] {
		if len(m.runs) > maxGitRuns { // cut off already, so one is unknown
			break
		}
		m.known = true
		// Each one may double the calls, so they are thinned out every time.
		m.runs = firstRuns(append(slices.Clip(m.runs), t.callOf(setArgs(&t.cmds[i]), m, t.shifts(at))...))
	}
	m.runs = firstRuns(m.runs)
	t.memo[key] = m
	return m
}

func (t *gitText) callsOf(f *shell.Func, depth int) (m argRuns) {
	if f == nil && t.outer != nil {
		return t.outer.runsAt(t.outerAt, depth+1)
	} else if f == nil {
		return argRuns{t.runs, t.known}
	}
	of := func(gitish bool) {
		n := 0
		for _, i := range t.calls[f.Name] {
			c := &t.cmds[i]
			if t.funcAt(c.At) == f || gitish != slices.ContainsFunc(c.Args[1:], func(w shell.Word) bool { return aboutGit(w.Text) }) {
				continue
			}
			m.known = true
			from, shifts := t.argsAt(c.At, depth+1)
			more := t.callOf(c.Args[1:], from, shifts)
			m.runs = append(m.runs, more...)
			if n += len(more); !gitish && n > maxRunsRead || n > 2*maxGitRuns {
				break
			}
		}
	}
	of(true)
	of(false)
	m.runs = firstRuns(m.runs)
	return m
}

// aboutGit says that an argument may belong to a push.
func aboutGit(a string) bool { return reAboutGit.MatchString(a) }

var reAboutGit = regexp.MustCompile(`\b(?:git|gh)\b|push|://`)

func (r argRun) aboutGit() bool { return slices.ContainsFunc(r.args, aboutGit) }

// firstRuns keeps each call once, those that may be about git first, and no
// more than can be judged. What is left out counts as unknown.
func firstRuns(runs []argRun) []argRun {
	var git, other []argRun
	seen := map[string]bool{}
	for _, r := range runs {
		k := strconv.Itoa(r.loose) + "\x00" + strings.Join(r.args, "\x00")
		if seen[k] {
			continue
		}
		seen[k] = true
		if len(r.args) >= maxCallArgs { // cut off
			git = append(git, argRun{[]string{"git", "push", unknownArg}, 3})
		}
		if r.aboutGit() {
			git = append(git, r)
		} else {
			other = append(other, r)
		}
	}
	if len(git) > maxGitRuns {
		git = append(git[:maxGitRuns:maxGitRuns], argRun{[]string{"git", "push", unknownArg}, 3}, argRun{[]string{"push", unknownArg}, 2})
	}
	if len(other) > maxRunsRead {
		other = append(other[:maxRunsRead:maxRunsRead], argRun{[]string{unknownArg}, 0})
	}
	return append(git, other...)
}

// callOf puts the arguments of the caller into those of a call.
func (t *gitText) callOf(ws []shell.Word, from argRuns, shifts bool) (out []argRun) {
	callers := from.runs
	if !from.known || !slices.ContainsFunc(ws, func(w shell.Word) bool { return strings.Contains(w.Text, "$") }) {
		callers = []argRun{{args: []string{unknownArg}}}
	}
	for _, by := range callers {
		var r argRun
		loose := -1
		for _, w := range ws {
			whole := reWholeArg.MatchString(w.Text)
			vs := []string{w.Text}
			if whole {
				vs = by.args
				if loose < 0 && (shifts || by.loose < len(by.args)) {
					if loose = len(r.args) + by.loose; shifts {
						loose = len(r.args)
					}
				}
			} else if strings.Contains(w.Text, "$") {
				vs = putIn(w.Text, func(n string) (vs []string, none bool) { return by.values(n, shifts) })
			}
			many := !whole && len(vs) != 1 || !whole && !w.Quoted && (strings.ContainsAny(w.Text, "$`") && strings.ContainsAny(strings.Join(vs, ""), "$` ") || strings.ContainsAny(w.Text, "*?["))
			if loose < 0 && (many || strings.Contains(w.Text, shell.XArgs)) {
				loose = len(r.args)
			}
			for _, v := range vs {
				if len(v) > maxFillText {
					v = unknownArg
				}
				if len(r.args) < maxCallArgs {
					r.args = append(r.args, v)
				}
			}
		}
		if r.loose = len(r.args); loose >= 0 {
			r.loose = min(loose, r.loose)
		}
		out = append(out, r)
	}
	return out
}

// values lists what $name may be in this call. none says that it may be empty.
func (r argRun) values(name string, shifts bool) (vs []string, none bool) {
	n, err := strconv.Atoi(name)
	switch {
	case err != nil: // $@
		for _, a := range r.args {
			if !strings.HasPrefix(a, "-") {
				vs = append(vs, a)
			}
		}
		return vs, len(vs) == 0
	case n == 0:
		return []string{unknownArg}, false
	case n <= r.loose && !shifts:
		return []string{r.args[n-1]}, false
	case !shifts && r.loose == len(r.args), n > len(r.args) && r.loose == len(r.args):
		return nil, true
	}
	for _, a := range r.args[min(n-1, r.loose):] {
		if !strings.HasPrefix(a, "-") {
			vs = append(vs, a)
		}
	}
	return vs, true
}

// putIn replaces the arguments in a text by all that they may be.
func putIn(text string, values func(name string) (vs []string, none bool)) []string {
	texts := []string{text}
	for _, m := range reAnyVar.FindAllStringSubmatch(text, 6) {
		name := m[1] + m[4]
		if !reArgument.MatchString(name) {
			continue
		}
		vs, none := values(name)
		if none = none || slices.Contains(vs, ""); none || slices.Contains(vs, unknownArg) {
			switch strings.TrimPrefix(m[2], ":") {
			case "-", "=":
				vs = append(slices.DeleteFunc(slices.Clone(vs), func(v string) bool { return v == "" || v == unknownArg }), strings.Trim(m[3], `"'`))
			case "+":
				vs = []string{"", m[3]}
			default:
				if none {
					vs = append(vs, "")
				}
			}
		} else if strings.HasSuffix(m[2], "+") {
			vs = []string{m[3]}
		}
		var next []string
		for _, t := range texts {
			for _, v := range vs {
				next = appendUnique(next, strings.Replace(t, m[0], strings.Trim(v, `"`), 1))
			}
		}
		if len(next) > maxFills {
			return []string{unknownArg}
		}
		texts = next
	}
	return texts
}

// shifts says that the arguments change places around an offset.
func (t *gitText) shifts(at int) bool {
	f := t.funcAt(at)
	if f == nil && t.outer != nil {
		return t.outer.shifts(t.outerAt)
	}
	return t.movesOf(f).any
}

// resets says that a set A B gives other arguments around an offset.
func (t *gitText) resets(at int) bool {
	if f := t.funcAt(at); f != nil {
		return len(t.given[f.From]) > 0
	}
	return len(t.given[-1]) > 0
}

// movesOf looks for the shifts in a function, or outside of all.
func (t *gitText) movesOf(f *shell.Func) *argMoves {
	key, from, to := -1, 0, len(t.text)
	if f != nil {
		key, from, to = f.From, min(f.From, to), min(f.To, to)
	}
	if m := t.moves[key]; m != nil {
		return m
	}
	m := &argMoves{}
	t.moves[key] = m
	in := func(at int) bool { g := t.funcAt(at); return g == nil && f == nil || g != nil && f != nil && *g == *f }
	m.any = slices.ContainsFunc(reShift.FindAllStringIndex(t.text[from:to], -1), func(i []int) bool { return f != nil || in(i[0]+1) })
	if !m.any || len(t.given[key]) > 0 || len(t.loose) > 0 {
		return m
	}
	body := t.text[from:to]
	if f != nil {
		from += len(reFuncOpens.FindString(body))
	}
	words := 0
	for _, i := range reShiftWord.FindAllStringIndex(body, maxShifts+1) {
		if f != nil || in(i[0]) {
			words++
		}
	}
	for i := range t.cmds {
		c := &t.cmds[i]
		if n := c.Name(); n != "shift" && n != "getopts" || c.Again || !in(c.At) {
			continue
		}
		by := 1
		if len(c.Args) > 1 {
			n, err := strconv.Atoi(c.Args[1].Text)
			if err != nil || n < 0 || n > maxFillText {
				return m
			}
			by = n
		}
		if c.Name() == "getopts" || c.Depth > 0 || c.At < from || len(m.at) == maxShifts {
			return m
		}
		s := strings.TrimRight(unquoted(t.text[from:c.At]), " \t")
		first := s == "" || strings.HasSuffix(s, ";") || strings.HasSuffix(s, "\n")
		s = strings.TrimSpace(s)
		if !first || len(reOpens.FindAllString(s, -1)) != len(reCloses.FindAllString(s, -1)) || strings.Count(s, "case ") != len(reEsac.FindAllString(s, -1)) || strings.HasSuffix(s, "&&") || strings.HasSuffix(s, "|") || !strings.HasPrefix(t.text[c.At:], "shift") {
			return m
		}
		m.at, m.by = append(m.at, c.At), append(m.by, by)
	}
	m.sure = len(m.at) > 0 && words == len(m.at)
	return m
}

// argsAt is runsAt after the shifts in front of an offset. shifts says that
// there are some that may not run, or more than once.
func (t *gitText) argsAt(at, depth int) (m argRuns, shifts bool) {
	m = t.runsAt(at, depth)
	f := t.funcAt(at)
	if f == nil && t.outer != nil {
		return m, t.shifts(at)
	}
	v := t.movesOf(f)
	if !v.sure {
		return m, v.any
	}
	n := 0
	for i, a := range v.at {
		if a < at {
			n += v.by[i]
		}
	}
	if n == 0 {
		return m, false
	}
	out := argRuns{known: m.known}
	for _, r := range m.runs {
		if r.loose < n && r.loose < len(r.args) {
			return m, true
		}
		if n > len(r.args) { // the shift fails, and drops none
			out.runs = append(out.runs, r)
		}
		k := min(n, len(r.args))
		out.runs = append(out.runs, argRun{r.args[k:], r.loose - k})
	}
	return out, false
}

// arguments puts the arguments into a text that stands at the current command.
func (l *gitLine) arguments(text string) []string {
	if !strings.Contains(text, "$") || reAsksGit.MatchString(text) { // its $1 may be one for awk
		return []string{text}
	}
	t := l.src
	from, shifts := t.argsAt(l.here, 0)
	reset := t.resets(l.here) && len(from.runs) > 1
	text = reArgPart.ReplaceAllStringFunc(text, func(string) string { // ${1#--remote=}
		if from.known && !slices.ContainsFunc(from.runs, func(r argRun) bool { return len(r.args) > 0 }) {
			return ""
		}
		return unknownArg
	})
	return putIn(text, func(name string) (vs []string, none bool) {
		if !from.known {
			vs = append(vs, unknownArg)
		}
		for _, r := range from.runs {
			more, no := r.values(name, shifts)
			for i, v := range more {
				if shifts || reset || i > 0 || len(more) > 1 {
					l.guess[v] = true
				}
				vs = appendUnique(vs, v)
			}
			none = none || no
		}
		if t.funcAt(l.here) == nil {
			for n := range t.loose {
				for _, i := range t.calls[n] {
					for _, w := range t.cmds[i].Args[1:] {
						if len(vs) >= maxFills/2 || len(w.Text) > maxFillText {
							return appendUnique(vs, unknownArg), none
						}
						if !reOwnArgs.MatchString(w.Text) {
							l.guess[w.Text] = true
							vs = appendUnique(vs, w.Text)
						}
					}
				}
			}
		}
		return vs, none
	})
}

// lists are the values that an array may have, a=(b c), with what a+=(d) adds
// if it runs. all is false if it gets others as well.
func (t *gitText) lists(name string) (out [][]shell.Word, all bool) {
	if a, ok := t.arrays[name]; ok {
		return a.lists, a.all
	}
	out, all = t.findLists(name)
	t.arrays[name] = argLists{out, all}
	return out, all
}

type argLists struct {
	lists [][]shell.Word
	all   bool
}

func (t *gitText) findLists(name string) (out [][]shell.Word, all bool) {
	seen := map[string]bool{}
	add := func(ws []shell.Word) {
		var b strings.Builder
		for _, w := range ws {
			b.WriteString(w.Text + "\x00" + w.Src + "\x00")
		}
		if !seen[b.String()] {
			seen[b.String()] = true
			out = append(out, ws)
		}
	}
	for i := range t.cmds {
		c := &t.cmds[i]
		if len(c.Args) > 0 || len(c.Assign) != 1 || c.Assign[0] != name+"=" || c.At < 0 || c.At > len(t.text) {
			continue
		}
		rest, more := strings.CutPrefix(t.text[c.At:], name+"+")
		if !more {
			rest = strings.TrimPrefix(rest, name)
		}
		if !strings.HasPrefix(rest, "=(") {
			continue
		}
		var ws []shell.Word
		if !reEmptyList.MatchString(rest) && i+1 < len(t.cmds) {
			ws = t.cmds[i+1].Args
		}
		if len(out) >= maxLists || len(out) > 0 && len(out[len(out)-1]) > maxFills {
			return out, false
		}
		if more {
			for _, o := range slices.Clone(out) {
				add(slices.Concat(o, ws))
			}
		}
		if !more || len(out) == 0 {
			add(ws)
		}
	}
	if len(out) == 0 || !strings.Contains(t.text, name+"[") && !strings.Contains(t.text, "read") && !strings.Contains(t.text, "mapfile") && !strings.Contains(t.text, "declare") && !strings.Contains(t.text, "local") && !strings.Contains(t.text, "typeset") {
		return out, true
	}
	n := regexp.QuoteMeta(name)
	other, err := regexp.Compile(`(?:^|[\s;&|({])` + n + `\[[^\]\n]*\]\+?=|\b(?:read|mapfile|readarray)\b[^;&|\n]*\s` + n + `\b|\b(?:declare|local|typeset|readonly|export)\b[^;&|\n]*\s` + n + `\+?=\(\s*[^\s)]`)
	return out, err == nil && !other.MatchString(t.text)
}

var reEmptyList = regexp.MustCompile(`^=\((?:\s|#[^\n]*\n)*\)`)

// spread puts the lists of words into a command, "$@" and "${a[@]}", once for
// each call. It leaves commands alone that can't become git.
func (l *gitLine) spread(c *shell.Command) (out []*shell.Command) {
	for i, w := range c.Args {
		m := reWholeList.FindStringSubmatch(w.Src)
		if m == nil || i > 0 && !isGit(c) && c.Name() != "gh" {
			continue
		}
		lists, all := l.src.lists(m[1])
		if len(lists) == 0 {
			continue
		}
		if !all {
			out = l.spreadArgs(c)
			if len(w.May) == 0 || i == 0 || len(lists) >= maxLists {
				d := *c
				d.Args = slices.Clone(c.Args)
				d.Args[i] = shell.Word{Text: unknownArg, Src: unknownArg}
				out = append(out, &d)
			}
		}
		for _, ws := range lists {
			skip, _ := strconv.Atoi(m[2])
			d := *c
			d.Args = slices.Concat(c.Args[:i], ws[min(skip, len(ws)):], c.Args[i+1:])
			if len(lists) > 1 { // some may be for another command
				for _, w := range ws {
					l.guess[w.Text] = true
				}
			}
			out = append(out, l.spreadArgs(&d)...)
		}
		l.trying = l.trying || all && len(lists) > 1
		return out
	}
	return l.spreadArgs(c)
}

func (l *gitLine) spreadArgs(c *shell.Command) []*shell.Command {
	if len(c.Args) == 0 {
		return []*shell.Command{c}
	}
	list := func(w shell.Word) bool {
		return reWholeArg.MatchString(w.Text) || w.Text == "" && reWholeList.MatchString(w.Src)
	}
	none := func(w shell.Word) bool { return w.Text == "" && w.Unset && !w.Quoted && len(w.May) == 0 }
	arg := reOwnArgs.MatchString(c.Args[0].Text)
	if !arg && !list(c.Args[0]) && (!isGit(c) && c.Name() != "gh" || !slices.ContainsFunc(c.Args, func(w shell.Word) bool { return list(w) || none(w) })) {
		return []*shell.Command{c}
	}
	from, shifts := l.src.argsAt(l.here, 0)
	runs := from.runs
	if !from.known || len(runs) == 0 {
		runs = []argRun{{args: []string{unknownArg}}}
	}
	if !isGit(c) && c.Name() != "gh" && (arg || reWholeArg.MatchString(c.Args[0].Text)) {
		// Only these can become git.
		if runs = slices.DeleteFunc(slices.Clone(runs), func(r argRun) bool { return !r.aboutGit() }); len(runs) == 0 {
			return []*shell.Command{c}
		}
	}
	reset := l.src.resets(l.here) && len(runs) > 1
	if l.trying = l.trying || shifts; shifts { // it may have dropped the first ones by then
		var all []argRun
		for _, r := range runs {
			for k := 0; k <= min(len(r.args), maxFills) && len(all) < 16*maxGitRuns; k++ {
				all = append(all, argRun{r.args[k:], max(0, r.loose-k)})
			}
		}
		runs = all
	}
	var out []*shell.Command
	for _, r := range runs {
		d := *c
		d.Args = nil
		add := func(a string) { d.Args = append(d.Args, shell.Word{Text: a, Src: a, Quoted: true}) }
		// What may not be meant for git could be a password.
		for i, w := range c.Args {
			switch {
			case none(w):
			case w.Text == "" && list(w):
				skip := 0
				if m := reWholeList.FindStringSubmatch(w.Src); m[2] != "" {
					skip, _ = strconv.Atoi(m[2])
				}
				for _, a := range w.May[min(skip, len(w.May)):] {
					l.guess[a] = true
					add(a)
				}
			case list(w):
				first := 0
				if m := reWholeArg.FindStringSubmatch(w.Text); m[1] != "" {
					first, _ = strconv.Atoi(m[1])
					first = min(first-1, len(r.args))
				}
				for i, a := range r.args[first:] {
					l.guess[a] = l.guess[a] || shifts || reset || i+first >= r.loose
					add(a)
				}
			case i < 2 && reOwnArgs.MatchString(w.Text):
				if vs, _ := r.values(strings.Trim(w.Text, `"${}`), false); len(vs) > 0 {
					add(vs[0])
				}
			default:
				d.Args = append(d.Args, w)
			}
		}
		out = append(out, &d)
	}
	return out
}

// seen is the folder d as a cd in the folder from would name it.
func seenFrom(from, d string) string {
	if d == from {
		return ""
	}
	if rest, ok := strings.CutPrefix(d, from+"/"); ok && from != "" {
		return rest
	}
	return d
}

// inside is shell.Join for a folder that may be the one that it is seen from.
func inside(from, d string) string {
	if d == "" {
		return from
	}
	return shell.Join(from, d)
}

// foldersAt lists where a command runs that was read in the folder d.
func (t *gitText) foldersAt(d string, at, depth int) []string {
	out := []string{d}
	if t.traps[at] {
		out = appendUnique(out, t.last)
	}
	for _, p := range t.loops { // from the second round on
		if end := inside(p.Folder, seenFrom(p.Start, d)); p.From <= at && at < p.To && !strings.ContainsAny(end, "$`") && len(out) < maxRunsRead {
			out = appendUnique(out, end)
		}
	}
	f := t.funcAt(at)
	if f == nil || depth > maxArgDepth {
		return out
	}
	var from []string
	for _, i := range t.calls[f.Name] {
		if c := &t.cmds[i]; t.funcAt(c.At) != f && len(from) < maxRunsRead {
			for _, d := range t.foldersAt(c.Folder, c.At, depth+1) {
				from = appendUnique(from, d)
			}
		}
	}
	if len(from) == 0 {
		return out
	}
	var all []string
	for _, b := range from {
		for _, d := range out {
			all = appendUnique(all, inside(b, seenFrom(f.Folder, d)))
		}
	}
	return all
}

// leftFrom is where the cd stood that led to the folder d: "$d" can be seen
// from there.
func (t *gitText) leftFrom(d string, at int) string {
	from := ""
	for i := range t.cmds {
		c := &t.cmds[i]
		if c.At >= at {
			break
		}
		if n := c.Name(); (n == "cd" || n == "pushd") && len(c.Args) > 1 {
			if to := c.Args[len(c.Args)-1].Text; to != "" && (d == to || strings.HasPrefix(d, strings.TrimSuffix(to, "/")+"/")) {
				from = c.Folder
			}
		}
	}
	return from
}

// folders lists the folders that the command c may run in.
func (l *gitLine) folders(c *shell.Command) (out []string) {
	for _, d := range l.src.foldersAt(c.Folder, c.At, 0) {
		from := []string{""}
		if strings.HasPrefix(d, "$") {
			from = l.fill(l.src.leftFrom(d, c.At))
		}
		for _, v := range l.fill(d) {
			if v == d || v == "" || strings.ContainsAny(v[:1], "$~/`") || strings.Contains(v, ":") {
				out = appendUnique(out, v)
				continue
			}
			for _, b := range from {
				out = appendUnique(out, inside(b, v))
			}
		}
	}
	return out[:min(len(out), maxPlaces)]
}

// ahead is what stands in front of git where the command c starts it. Options
// there can lead to another folder: env -C, find -execdir.
func (t *gitText) ahead(c *shell.Command) string {
	s, ok := t.before[c.At]
	if !ok {
		s = t.beforeGit(c)
		t.before[c.At] = s
	}
	return s
}

func (t *gitText) beforeGit(c *shell.Command) string {
	if c.At < 0 || c.At >= len(t.text) {
		return ""
	}
	end := len(t.text)
	if i, _ := slices.BinarySearch(t.starts, c.At+1); i < len(t.starts) {
		end = min(end, t.starts[i])
	}
	s := t.text[c.At:end]
	if ms := reGitWord.FindAllStringIndex(s, -1); len(ms) > 0 {
		return s[:ms[len(ms)-1][0]]
	}
	return s
}
