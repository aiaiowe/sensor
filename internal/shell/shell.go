// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

// Package shell reads a shell command line well enough for the rules engine
// to judge what it would run: it splits commands, removes quotes, follows
// simple variables, and looks inside substitutions, here-documents and
// `sh -c` strings. It never runs anything and never touches the disk.
//
// It is not a shell. Values known only at run time (command output, script
// files, globs, loops) stay unknown, so this narrows the ways to disguise a
// command; it does not close them (docs/threat-model.md, T7).
package shell

import (
	"cmp"
	"errors"
	"fmt"
	"hash/maphash"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Limits keep a crafted command from using much time or memory.
const (
	maxInput    = 64 << 10
	maxCommands = 512
	maxDepth    = 12
	maxValue    = 8 << 10
	maxDocs     = 256 // unmatched < inside one substitution

	// Script files are longer than command lines.
	maxScript         = 256 << 10
	maxScriptCommands = 32 << 10

	// So is text that goes to an MCP server.
	maxLong         = 128 << 10
	maxLongCommands = 4 << 10
)

// ErrTooComplex means the input is over a limit or not valid shell.
var ErrTooComplex = errors.New("shell: cannot parse")

// errDocs is ErrTooComplex because of maxDocs.
var errDocs = fmt.Errorf("%w: limit", ErrTooComplex)

// UnreadError is returned with the commands that could be read. A real shell
// runs those too, so the caller must judge them, and must not treat the rest
// as harmless.
type UnreadError struct {
	Near string // the text where reading stopped
	at   int    // where that is, or -1 if it is in a nested script
	// Limit: some of it was over a limit, whether or not it is valid shell.
	Limit bool
}

func (e *UnreadError) Error() string { return ErrTooComplex.Error() }
func (e *UnreadError) Unwrap() error { return ErrTooComplex }

// Word is one argument with its quotes removed. $HOME becomes ~.
type Word struct {
	Text   string
	Quoted bool // some part was quoted, so spaces in Text are literal
	Glob   bool // holds an unquoted *, ? or [
	// Unset says that the word is one variable that is empty here, and that
	// every other value it gets in the text is in May: a trap or a function
	// runs later.
	Unset bool
	May   []string
	// Src is how the source spells it.
	Src string
	// From is the command in a <(...) that the word stands for.
	From string
	// Values are what a loop gives the variable, if the word is only that.
	Values []string
	More   bool // there are more values
	// Shown stands for Text in a question, if Text holds part of a login.
	Shown string
	bare  bool   // "" or ''
	used  string // the empty variables in any word, as in vars
	vars  string // the empty variable, or variables, in an empty word
	proc  string // what the <(...) in it is known to print
	into  string // the script in a >(...) in it
}

// Redir is a redirection such as > file.
type Redir struct {
	Op     string // ">", ">>", "<", "<>", ">|", "&>", ">&", "<&"
	Target Word
	// Typed says that the target is spelled out and holds no variable.
	Typed bool
}

// Command is one simple command.
type Command struct {
	Args   []Word // Args[0] is the command, after wrappers such as sudo
	Redirs []Redir
	Assign []string // NAME=value words before the command
	// Front is what stood before Args[0] and was dropped, such as uv run.
	Front []Word
	// Heredoc is the body of a << or <<< redirection.
	Heredoc string
	// Input is the known text on its standard input: Heredoc, or what an
	// earlier stage of the pipeline prints.
	Input string
	// body is the source of the loop or group that this word closes, and
	// prints what its commands are known to print.
	body, prints string
	// ignores says that it does not read its input.
	ignores bool
	// Again says that the next command is this one without the A=b in front (see
	// behindAssign), or in the folder that env -C names.
	Again bool
	// Second says that it is from a second reading, which follows what a block
	// sets, and Redone that such a reading of it is there too: see withBlocks.
	Second, Redone bool
	// Later says that systemd-run starts the command at another time.
	Later bool
	// Pipe identifies the pipeline; Stage is the position in it.
	Pipe, Stage int
	// Dir is the last directory a preceding `cd` moved to, "" if none.
	Dir string
	// Folder is where the shell is by then. Unlike Dir it goes back at the end
	// of a (...), with popd and cd -, and at the next branch of a case or an if.
	// In a function it is as if the function ran where it is defined.
	Folder string
	// Subs are the pipelines substituted into this command, by Pipe.
	Subs []int
	// Depth is how deep in nested strings and substitutions it was found.
	Depth int
	// At is where in the source the command starts, or the outer command it
	// was found in.
	At int
}

// Group reports the end of a loop or of a (...) or {...}, which stands for
// all commands in it.
func (c *Command) Group() bool { return c.body != "" }

// Body is the source of what Group reports.
func (c *Command) Body() string { return c.body }

// Name is the command's base name, without a directory or ".exe".
func (c *Command) Name() string {
	if len(c.Args) == 0 {
		return ""
	}
	return base(c.Args[0].Text)
}

func base(s string) string {
	s = strings.ToLower(path.Base(strings.ReplaceAll(s, `\`, "/")))
	return strings.TrimSuffix(s, ".exe")
}

// Has reports whether any argument after the command equals one of vs.
func (c *Command) Has(vs ...string) bool {
	for i, a := range c.Args {
		if i == 0 {
			continue
		}
		for _, v := range vs {
			if a.Text == v {
				return true
			}
		}
	}
	return false
}

// Text joins the arguments with spaces.
func (c *Command) Text() string {
	var b strings.Builder
	for i, a := range c.Args {
		if i > 0 {
			b.WriteByte(' ')
		}
		b.WriteString(a.Text)
	}
	return b.String()
}

// Parse returns every simple command src would run, including nested ones.
// With an *UnreadError the list holds what was read.
func Parse(src string) ([]Command, error) { return parse(src, maxInput, maxCommands) }

// ParseLong is Parse with more room, for text that is often long and seldom
// shell. It is as strict as Parse about what it could not read.
func ParseLong(src string) ([]Command, error) { return parse(src, maxLong, maxLongCommands) }

// ParseScript is Parse for the text of a script file.
func ParseScript(src string) ScriptText {
	p, err := parseText(src, maxScript, maxScriptCommands)
	t := ScriptText{Commands: p.out, Funcs: p.funcs, Lists: p.lists, Loops: p.loops, Folder: p.last, Full: p.full() || p.more >= maxScriptCommands, Partly: p.partly}
	if u, ok := err.(*UnreadError); ok {
		t.Unread, t.At = cmp.Or(u.Near, "?"), u.at
	}
	return t
}

// ScriptText is what a script file holds.
type ScriptText struct {
	Commands []Command
	Full     bool     // it holds more commands than are read
	Unread   string   // the first line that could not be read, if any
	At       int      // where the command there starts, or -1 if it is nested
	Partly   bool     // text that the script puts together could not be read
	Funcs    []Func   // the functions that it defines, but not those in nested text
	Lists    [][2]int // where each x=(...) stands. Its lines are among Commands too
	Loops    []Loop   // but not those in nested text
	Folder   string   // where the shell is at the end, as in Command
}

// Loop is a loop in the source. Folder is where the shell is after one round,
// as in Command.
type Loop struct {
	From, To int
	Start    string // the same before the loop
	Folder   string
}

// Func is a function in the source, from its name to its last }. One of which
// the shell could see the end elsewhere is left out.
type Func struct {
	Name     string
	From, To int
	Folder   string // where the shell is when it reads it, as in Command
}

func parse(src string, input, commands int) ([]Command, error) {
	p, err := parseText(src, input, commands)
	return p.out, err
}

func parseText(src string, input, commands int) (*parser, error) {
	p, err := readText(src, input, commands, false, &namesIn{})
	p.withBlocks(src)
	return p, err
}

func readText(src string, input, commands int, follow bool, names *namesIn) (*parser, error) {
	p := &parser{follow: follow, namesIn: names, vars: map[string]string{}, given: map[string][]string{}, all: map[string][]string{}, over: map[string]bool{}, sure: map[string]bool{}, copies: map[string][]string{}, find: ownFind(src), alias: map[string]string{}, input: input, commands: commands}
	if len(src) > input {
		p.limit = true
		p.unread(src[input:], input)
		src = src[:input]
	}
	_ = p.script(src, 0, spot{})
	type fact struct {
		may   []string
		unset bool
	}
	facts := map[string]fact{}
	for i := range p.out {
		feedXArgs(&p.out[i])
		for k := range p.out[i].Redirs {
			p.values(&p.out[i].Redirs[k].Target)
		}
		for k, w := range p.out[i].Args {
			if w.Text != "" {
				p.values(&p.out[i].Args[k])
				continue
			}
			f, ok := facts[w.vars]
			if !ok && isName(w.vars) {
				f.may, f.unset = p.known(w.vars, src)
				facts[w.vars] = f
			}
			p.out[i].Args[k].May, p.out[i].Args[k].Unset = f.may, f.unset || w.bare
		}
	}
	if p.failed != nil {
		p.failed.Limit = p.limit
		return p, p.failed
	}
	return p, nil
}

// values fills in what w may be if it is a variable and nothing else.
func (p *parser) values(w *Word) {
	n := strings.Trim(w.Text, "${}")
	if strings.HasPrefix(w.Text, "$") && (w.Text == "$"+n || w.Text == "${"+n+"}") {
		w.Values, w.More = p.all[n], p.over[n]
	}
}

// set gives a variable its value.
func (p *parser) set(name, v string) {
	if len(v) > maxValue {
		p.sure[name] = false
		return
	}
	if v == "" {
		switch name {
		case "HOME", "USERPROFILE", "PWD", "SHELL", "BASH":
			return // HOME= make, or in a subshell: it is still set elsewhere
		}
	} else {
		p.may(name, v)
	}
	p.vars[name] = v
	delete(p.fromBlock, name)
}

func (p *parser) may(name, v string) {
	if g := p.all[name]; !slices.Contains(g, v) {
		if len(g) < maxAll && len(v) <= maxValue {
			p.all[name] = append(g, v)
		} else {
			p.over[name] = true
		}
	}
	if g := p.given[name]; !slices.Contains(g, v) {
		if len(g) >= maxGiven || len(v) > maxValue {
			p.sure[name] = false
			return
		}
		p.given[name] = append(g, v)
	}
}

// maxGiven is how many values of a variable are kept.
const maxGiven = 16

// maxAll is the same for the words of a loop that runs each of them.
const maxAll = 128

var (
	// What stands before a name that a command sets, on its line.
	reSetter = regexp.MustCompile(`(?:^|\W)(?:read|for|foreach|select|getopts|let|vared|coproc|mapfile|readarray|set["'\\ \t]+-A|printf["'\\ \t]+-["']?v|print["'\\ \t][^\n]*-["']?v|wait["'\\ \t]+-p)\W[^\n]*$`)
	// The name comes from a variable, or stands for another one.
	reAnyName  = regexp.MustCompile(`(?:^|[\n;&|({]|\b(?:while|until|if|then|do|else)\b)[ \t]*(?:\w+=\S*[ \t]+|(?:builtin|command)[ \t]+)*(?:(?:read|mapfile|readarray|printf["' \t]+-["']?v)\b[^\n;|&<]*\$[^0-9]|(?:declare|typeset|local)(?:(?:[ \t]|\\\n)+-\w+)*(?:[ \t]|\\\n)+-\w*n)`)
	reSetOp    = regexp.MustCompile(`^(?:\[[^\]]*\])?:{0,2}=`)
	reDefaults = regexp.MustCompile(`^:?[-=+?]`)
	reIndex    = regexp.MustCompile(`^\[\w+\]$`)
	rePlain    = regexp.MustCompile(`^[\w./ ~@%,:-]*$`)
)

// from notes that y=$x gave y its empty value.
func (p *parser) from(y string, w Word, raw string) {
	switch vars := w.used; {
	case isName(vars) && len(p.copies[y]) > maxGiven:
		p.sure[y] = false
	case isName(vars):
		if !slices.Contains(p.copies[y], vars) {
			p.copies[y] = append(p.copies[y], vars)
		}
	case strings.ContainsAny(raw, "$`"):
		p.sure[y] = false
	}
}

// known returns every value that the variable gets in src, if the reader
// understands every place that names it.
func (p *parser) known(name, src string) ([]string, bool) {
	if p.mentions == nil {
		p.mentions = map[string][]int{}
		for i := 0; i < len(src); i++ {
			from := i
			for i < len(src) && nameByte(src[i], i == from) {
				i++
			}
			if i > from {
				p.mentions[src[from:i]] = append(p.mentions[src[from:i]], from)
			}
			for i > from && i < len(src) && nameByte(src[i], false) {
				i++
			}
		}
		p.other = reAnyName.MatchString(src)
		p.plainly = map[string]bool{}
	}
	if p.other || len(p.dirs) > maxGiven {
		return nil, false
	}
	var vs []string
	names := []string{name}
	for i := 0; i < len(names); i++ {
		n := names[i]
		if _, bad := p.sure[n]; bad || len(names) > maxGiven || slices.Contains(shellSets, n) || !p.understands(src, n) {
			return nil, false
		}
		vs = append(vs, p.given[n]...)
		for _, c := range p.copies[n] {
			if !slices.Contains(names, c) {
				names = append(names, c)
			}
		}
	}
	for _, v := range vs[:len(vs):len(vs)] {
		for _, d := range p.dirs {
			vs = append(vs, Join(d, v))
		}
	}
	return vs, true
}

// shellSets are variables that the shell fills in by itself.
var shellSets = []string{"_", "REPLY", "OPTARG", "OPTIND", "OLDPWD", "PWD", "MAPFILE", "BASH_REMATCH", "PIPESTATUS", "DIRSTACK", "COPROC", "HOME", "USERPROFILE", "match", "reply"}

// understands is understood, once for each variable.
func (p *parser) understands(src, n string) bool {
	ok, seen := p.plainly[n]
	if !seen {
		ok = understood(src, n, p.mentions[n])
		p.plainly[n] = ok
	}
	return ok
}

// understood reports whether each mention of the variable n in src, at the
// given places, only reads it whole, or is n=value.
func understood(src, n string, at []int) bool {
	if len(at) > 1024 {
		return false
	}
	for _, i := range at {
		before, after := src[max(0, i-256):i], src[i+len(n):]
		switch {
		case strings.HasSuffix(before, "$"):
			if strings.HasPrefix(after, "[") || strings.HasPrefix(after, ":") {
				return false // zsh: $x[1], $x:h
			}
		case strings.HasSuffix(before, "${"):
			// Another operator makes the word in which it stands unknown.
			if reSetOp.MatchString(after[:min(len(after), 64)]) {
				return false
			}
		case strings.HasPrefix(after, "="):
		case strings.HasPrefix(after, "+=") || strings.HasPrefix(after, "["):
			return false
		default:
			line := before[strings.LastIndexByte(before, '\n')+1:]
			if !strings.HasPrefix(strings.TrimSpace(line), "#") && (reSetter.MatchString(line+" ") || len(line) == 256) {
				return false
			}
		}
	}
	return true
}

// ownFind reports a text that has a function or alias in place of find.
func ownFind(src string) bool {
	if strings.Contains(src, "PATH=") || strings.Contains(src, "hash ") || strings.Contains(src, "eval ") {
		return true // perhaps
	}
	for i := 0; ; i += 4 {
		n := strings.Index(src[i:], "find")
		if n < 0 {
			return false
		}
		i += n
		rest := strings.TrimLeft(src[i+4:], " \t")
		before := strings.TrimRight(src[:i], " \t\"'")
		if strings.HasPrefix(rest, "(") || strings.HasPrefix(rest, "=") || strings.HasSuffix(before, "function") || strings.HasSuffix(before, "alias") {
			return true
		}
	}
}

// unread notes the first text that could not be read.
func (p *parser) unread(s string, at int) {
	p.partly = p.partly || p.loose > 0
	if p.failed == nil && p.loose == 0 {
		s, _, _ = strings.Cut(strings.TrimSpace(s), "\n")
		p.failed = &UnreadError{Near: s[:min(len(s), 200)], at: at}
	}
}

type parser struct {
	out   []Command
	funcs []Func
	loops []Loop
	last  string // see ScriptText.Folder
	// goes is where a function leaves the shell, seen from where it is called.
	goes  map[string]string
	lists [][2]int
	vars  map[string]string
	given map[string][]string // the values that each variable gets
	all   map[string][]string // the same, but more of them
	over  map[string]bool     // there are more than all holds
	sure  map[string]bool     // holds the names for which given is not complete
	// copies[y] holds x if y=$x while x was empty.
	copies map[string][]string
	find   bool // the text has its own find
	// For known, also dirs, the folders that the text goes to.
	*namesIn
	dirs  []string
	alias map[string]string
	pipe  int
	work  int // bytes read, over all nested scripts
	// failed is set if any part could not be read.
	failed *UnreadError
	partly bool // some nested text could not be read
	limit  bool // some text was over a limit
	loose  int  // above 0 while reading text that need not be shell
	at     int  // where the outermost command being read starts
	// Limits on the length of the source and on len(out).
	input, commands int
	// again is above 0 while text is read that only a second reading runs, see
	// behindAssign. It has limits of its own, or a long line full of A=b would
	// hide what comes after it. more and moreWork are its part of out and work.
	again, more, moreWork int
	// setsInBlock says that a variable is set behind a keyword, which only a
	// reading with follow does: see withBlocks. blocks is how many { and if and
	// do are open, and inBlock what those variables were before.
	setsInBlock, follow bool
	blocks              int
	inBlock             []blockVar
	fromBlock           map[string]bool // those that have their value from one
}

// namesIn is what the text alone says of its variables, for known.
type namesIn struct {
	mentions map[string][]int // where each name stands
	other    bool             // a command may set any variable at all
	plainly  map[string]bool  // the names that are understood, or not
}

type blockVar struct {
	name, was string
	fromBlock bool // and it was set there, in a block as well
	block     int
}

// full reports that no more commands fit.
func (p *parser) full() bool {
	if p.again > 0 {
		return p.more >= p.commands
	}
	return len(p.out)-p.more >= p.commands
}

func (p *parser) keep(c Command) {
	if p.out = append(p.out, c); p.again > 0 {
		p.more++
	}
}

// second runs read with the limits of a second reading.
func (p *parser) second(read func()) {
	p.again++
	read()
	p.again--
}

// lexer reads one script.
type lexer struct {
	p     *parser
	s     string
	i     int
	depth int
	spot
	// begin is the spot where the && list being read starts, and back those
	// where each open ( does.
	begin spot
	back  []paren
	cur   Command
	stage int
	pipe  int
	docs  []pendingDoc
	in    string // known standard input of the whole script
	// groups are the (, { and loops still open. closed is one that ended
	// just now: redirections and a pipe may follow.
	groups []group
	closed *group
	from   int // where the current command starts
	scan   sumScan
	quoted bool           // in double quotes
	doc    bool           // or in a here-document, where a quote is a plain character
	list   int            // where the last x=(...) ends
	ends   map[string]int // where a line that is one word stands, for inSum
	empty  []string       // the variables found empty, in order
	// fn is a function of which only the name was read, and fnAt the place of
	// its {.
	fn   Func
	fnAt int
}

// spot is where the shell is: dir for Command.Dir, the rest for Folder.
type spot struct {
	dir, folder, was string
	pushed           []string // by pushd, the last one last
	moved            bool     // so that was is known
}

// to is the spot with the folder of another one.
func (s spot) to(o spot) spot {
	s.folder, s.was, s.pushed, s.moved = o.folder, o.was, o.pushed, o.moved
	return s
}

func (c *Command) spot() spot { return spot{dir: c.Dir, folder: c.Folder} }

type paren struct {
	groups      int // that are open around it
	from, begin spot
}

type group struct {
	from          spot
	loop          bool
	paren, choice bool // opened by ( or by case
	at, out       int  // start in the source, and in p.out
	pipe, stage   int
	body          string
	brace, odd    bool // opened by {; holds a } that zsh takes for its end
	fn            Func
}

type pendingDoc struct {
	delim  string
	strip  bool
	quoted bool
	cmd    int // index in p.out, or -1 for the command being read
}

func (p *parser) script(src string, depth int, from spot) error {
	return p.scriptIn(src, "", depth, from)
}

// scriptIn reads a script whose standard input is known.
func (p *parser) scriptIn(src, in string, depth int, from spot) error {
	work := &p.work
	if p.again > 0 {
		work = &p.moreWork
	}
	*work += len(src)
	if depth > maxDepth || *work > 8*p.input {
		p.limit = true
		p.unread(src, -1)
		return ErrTooComplex
	}
	l := &lexer{p: p, s: src, depth: depth, spot: from, begin: from, in: in, pipe: p.newPipe()}
	err := l.run()
	if depth == 0 {
		p.last = l.folder
	}
	if err != nil {
		p.limit = p.limit || errors.Is(err, errDocs)
		at := min(l.i, len(src))
		start := -1
		if depth == 0 {
			start = p.at
		}
		p.unread(src[strings.LastIndexByte(src[:at], '\n')+1:], start)
		// Keep the command that was being read.
		if args, assign := unwrap(l.cur.Args); len(args)+len(assign)+len(l.cur.Assign) > 0 && !p.full() {
			c := l.cur
			c.Front = front(c.Args, args)
			c.Args, c.Assign = args, append(c.Assign, assign...)
			c.Pipe, c.Stage, c.Dir, c.Folder, c.Depth, c.At = l.pipe, l.stage, l.dir, l.folder, l.depth, p.at
			d, ok := behindAssign(&c)
			c.Again = ok && p.more < p.commands
			if p.keep(c); c.Again {
				p.second(func() { p.keep(d) })
			}
		}
	}
	return err
}

func (p *parser) newPipe() int { p.pipe++; return p.pipe }

func (l *lexer) run() error {
	for l.i < len(l.s) {
		c := l.s[l.i]
		switch {
		case c == '\\' && strings.HasPrefix(l.s[l.i:], "\\\n"):
			l.i += 2
		case c == ' ' || c == '\t' || c == '\r':
			l.i++
		case c == '\n':
			l.i++
			if err := l.end(false); err != nil {
				return err
			}
			l.begin = l.spot
			if err := l.readDocs(); err != nil {
				return err
			}
		case c == '#':
			for l.i < len(l.s) && l.s[l.i] != '\n' {
				l.i++
			}
		case c == '(' && len(l.cur.Args)+len(l.cur.Assign)+len(l.cur.Redirs) == 0 && l.closed == nil:
			l.back = append(l.back, paren{len(l.groups), l.spot, l.begin})
			l.begin = l.spot
			l.open(group{paren: true, at: l.i})
			l.i++
		case c == ';' || c == '(' || c == ')':
			at := l.i
			if m := reFuncBody.FindString(l.s[l.i:min(len(l.s), l.i+64)]); m != "" {
				if f := l.function(); f.Name != "" {
					l.fn, l.fnAt = f, l.i+len(m)-1
				}
			}
			l.i++
			if err := l.end(false); err != nil {
				return err
			}
			if c == '(' {
				l.back = append(l.back, paren{len(l.groups), l.spot, l.begin})
			}
			n := len(l.groups)
			if c == ';' && n > 0 && l.groups[n-1].choice && strings.HasPrefix(l.s[l.i:], ";") { // the end of a branch
				l.spot = l.to(l.groups[n-1].from)
			}
			if l.begin = l.spot; c == ')' && n > 0 && !l.groups[n-1].choice {
				l.close(true, at)
			}
			if k := len(l.back) - 1; c == ')' && k >= 0 && l.back[k].groups == len(l.groups) {
				l.spot, l.begin = l.to(l.back[k].from), l.back[k].begin
				l.back = l.back[:k]
			}
		case strings.HasPrefix(l.s[l.i:], "&>"):
			l.i += 2
			if strings.HasPrefix(l.s[l.i:], ">") {
				l.i++
			}
			if err := l.redir("&>"); err != nil {
				return err
			}
		case c == '&':
			l.i++
			both := l.i < len(l.s) && l.s[l.i] == '&'
			if both {
				l.i++
			}
			if err := l.end(false); err != nil {
				return err
			}
			if !both { // it runs in a shell of its own
				l.spot = l.to(l.begin)
				l.begin = l.spot
			}
		case c == '|':
			l.i++
			piped := true
			if l.i < len(l.s) && l.s[l.i] == '|' {
				l.i++
				piped = false
			} else if l.i < len(l.s) && l.s[l.i] == '&' {
				l.i++
			}
			if err := l.end(piped); err != nil {
				return err
			}
		case (c == '<' || c == '>') && !strings.HasPrefix(l.s[l.i+1:], "(") && !reNumbers.MatchString(l.s[l.i:min(len(l.s), l.i+64)]):
			if err := l.operator(); err != nil {
				return err
			}
		default:
			if err := l.argument(); err != nil {
				return err
			}
		}
	}
	if err := l.end(false); err != nil {
		return err
	}
	return l.readDocs()
}

func (l *lexer) operator() error {
	rest := l.s[l.i:]
	switch {
	case strings.HasPrefix(rest, "<<<"):
		l.i += 3
		w, _, err := l.nextWord()
		if err != nil {
			return err
		}
		l.cur.Heredoc += w.Text + "\n"
		return nil
	case strings.HasPrefix(rest, "<<") && l.inSum():
		// ((x = 1 << 2)) is a shift. Taken for a here-document, it would
		// hide every line up to one that says 2.
		l.i += 2
		l.skipIndex()
		return nil
	case strings.HasPrefix(rest, "<<"):
		l.i += 2
		strip := strings.HasPrefix(l.s[l.i:], "-")
		if strip {
			l.i++
		}
		at := l.i
		w, _, err := l.nextWord()
		if err != nil || w.Text == "" {
			return ErrTooComplex
		}
		// <<\E quotes as <<'E' does.
		l.docs = append(l.docs, pendingDoc{delim: w.Text, strip: strip, quoted: w.Quoted || strings.Contains(l.s[at:l.i], "\\"), cmd: -1})
		return nil
	}
	if t := strings.TrimLeft(rest[1:], " \t"); len(t) < len(rest)-1 && strings.HasPrefix(t, "(") && l.isCommandSum() {
		l.i++ // ((a > (b + 1)))
		return nil
	}
	for _, op := range []string{">>|", ">>", ">|", ">&", "<>", "<&", ">", "<"} {
		if strings.HasPrefix(rest, op) {
			l.i += len(op)
			if op == ">>|" { // zsh
				op = ">>"
			}
			return l.redir(op)
		}
	}
	return ErrTooComplex
}

// sumScan follows the brackets of the line being read, up to at.
type sumScan struct {
	at, paren, index int
	sum              int  // the depth outside a ((, or -1
	start            int  // where that (( is
	name             bool // the index is of a name: a[
}

// isSum reports whether l.i is inside ((...)), $[...] or a[...]=.
func (l *lexer) isSum() bool {
	n := len(l.groups)
	in := n > 1 && l.groups[n-1].paren && l.groups[n-2].paren && l.groups[n-1].at == l.groups[n-2].at+1
	return l.bracketed() || in
}

// isCommandSum reports whether l.i is inside a ((...)) that stands where a
// command starts, and not in a list such as x=((...
func (l *lexer) isCommandSum() bool {
	if !l.bracketed() || l.scan.sum < 0 || l.i < l.list {
		return false
	}
	before := strings.TrimRight(l.s[max(0, l.scan.start-64):l.scan.start], " \t")
	return before == "" || strings.IndexByte("\n;&|!({", before[len(before)-1]) >= 0 || reBeforeSum.MatchString(before)
}

var reBeforeSum = regexp.MustCompile(`(?:^|[\s;&|(){}])(?:if|elif|while|until|for|then|do|else)$`)

// inSum reports whether the << at l.i is a shift, inside ((...)), $[...] or
// a[...]=.
func (l *lexer) inSum() bool {
	if !l.isSum() {
		return false
	}
	rest := strings.TrimLeft(l.s[l.i+2:], " \t")
	if rest != "" && (rest[0] >= '0' && rest[0] <= '9' || rest[0] == '$' || rest[0] == '(') {
		return true
	}
	// ((x << n)), or a here-document in ( (sh <<E)? The second has an end.
	word := strings.Trim(rest[:len(rest)-len(strings.TrimLeft(rest, "-'\"\\\\"+wordBytes))], "-'\"\\\\")
	if l.ends == nil {
		l.ends = map[string]int{}
		at := 0
		for line := range strings.Lines(l.s) {
			if t := strings.TrimSpace(line); t != "" && len(t) < 64 {
				l.ends[t] = at // the last one counts
			}
			at += len(line)
		}
	}
	return l.ends[word] <= l.i
}

const wordBytes = "_0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"

func (l *lexer) bracketed() bool {
	t := &l.scan
	if nl := strings.LastIndexByte(l.s[t.at:l.i], '\n'); nl >= 0 || t.at == 0 {
		*t = sumScan{at: t.at + nl + 1, sum: -1}
	}
	for ; t.at < l.i; t.at++ {
		switch c := l.s[t.at]; c {
		case '\\':
			t.at++
		case '\'', '"':
			end := t.at + 1
			for ; end < l.i && l.s[end] != c; end++ {
				if (c == '"' || t.at > 0 && l.s[t.at-1] == '$') && l.s[end] == '\\' {
					end++
				}
			}
			if end < l.i { // else it closes one from the line before
				t.at = end
			}
		case '$':
			if strings.HasPrefix(l.s[t.at:l.i], "${") {
				if e, _, err := closingBrace(l.s[t.at+1:l.i], false, false); err == nil {
					t.at += 1 + e
				}
			}
		case '(':
			if t.sum < 0 && t.at+1 < len(l.s) && l.s[t.at+1] == '(' {
				t.sum, t.start = t.paren, t.at
			}
			t.paren++
		case ')':
			if t.paren--; t.sum >= 0 && t.paren <= t.sum+1 {
				t.sum = -1
			}
		case '[':
			if t.index > 0 {
				t.index++
			} else if t.name = l.indexes(t.at); t.name || t.at > 0 && l.s[t.at-1] == '$' {
				t.index++
			}
		case ']':
			t.index = max(0, t.index-1)
		case ';', '|', '&':
			t.index = 0
		}
	}
	return t.sum >= 0 || t.index > 0
}

var reIndexed = regexp.MustCompile(`(?:^|[;&|({\n]|\b(?:declare|typeset|local|export|readonly|then|do|else)(?:[ \t]+-\w+)*[ \t])[ \t]*(?:\w+\+?=\(|[A-Za-z_]\w*)$`)

// indexes reports whether the [ at i opens the index in a[1]=x or a=([1]=x).
func (l *lexer) indexes(i int) bool {
	line, _, _ := strings.Cut(l.s[i:min(len(l.s), i+512)], "\n")
	if !strings.Contains(line, "]=") && !strings.Contains(line, "]+=") {
		return false
	}
	return reIndexed.MatchString(l.s[max(0, i-64):i])
}

// skipIndex reads on past the rest of a[1<<2]=3 in front of a command.
func (l *lexer) skipIndex() {
	if len(l.cur.Args) != 1 || l.scan.index == 0 {
		return
	}
	name, _, ok := strings.Cut(l.cur.Args[0].Text, "[")
	if !ok || !isName(name) {
		return
	}
	depth := l.scan.index
	for i := l.i; i < len(l.s) && !strings.ContainsRune(";&|\n", rune(l.s[i])); i++ {
		switch l.s[i] {
		case '[':
			depth++
		case ']':
			depth--
		}
		if depth == 0 {
			rest := strings.TrimPrefix(l.s[i+1:], "+")
			if !strings.HasPrefix(rest, "=") {
				return
			}
			if _, err := l.inner(l.s[l.i:i]); err != nil {
				return
			}
			l.i = len(l.s) - len(rest) + 1
			l.p.sure[name] = false
			l.cur.Args = nil
			if l.i < len(l.s) && !strings.ContainsRune(" \t\r\n;&|()", rune(l.s[l.i])) {
				if _, _, err := l.word(); err != nil {
					l.p.unread(l.s[l.i:], -1)
				}
			}
			return
		}
	}
}

func (l *lexer) redir(op string) error {
	at := l.i
	w, _, err := l.nextWord()
	if err != nil {
		return err
	}
	l.cur.Redirs = append(l.cur.Redirs, Redir{Op: op, Target: w, Typed: !strings.ContainsAny(l.s[at:l.i], "$`")})
	return nil
}

func (l *lexer) nextWord() (Word, []Word, error) {
	for l.i < len(l.s) && (l.s[l.i] == ' ' || l.s[l.i] == '\t') {
		l.i++
	}
	return l.word()
}

// argument reads one word into the current command, or a descriptor number
// in front of a redirection (2>file).
func (l *lexer) argument() error {
	start := l.i
	for l.i < len(l.s) && l.s[l.i] >= '0' && l.s[l.i] <= '9' {
		l.i++
	}
	if l.i > start && l.i < len(l.s) && (l.s[l.i] == '<' || l.s[l.i] == '>') {
		return nil // the operator is read next
	}
	l.i = start
	if len(l.cur.Args) == 0 {
		l.from = start
		if l.depth == 0 {
			l.p.at = start
		}
	}
	w, extra, err := l.word()
	if err != nil {
		return err
	}
	if raw, ok := strings.CutSuffix(l.s[start:l.i], "="); ok && l.i < len(l.s) && l.s[l.i] == '(' && isName(strings.TrimSuffix(raw, "+")) {
		if l.p.follow {
			delete(l.p.vars, strings.TrimSuffix(raw, "+"))
		}
		l.array(strings.TrimSuffix(raw, "+"))
	}
	if raw := l.s[start:l.i]; l.i < len(l.s) && (l.s[l.i] == '<' || l.s[l.i] == '>') && len(raw) > 2 && raw[0] == '{' && raw[len(raw)-1] == '}' && isName(raw[1:len(raw)-1]) {
		return nil // {fd}>file
	}
	w.Src = l.s[start:l.i]
	for i := range extra {
		extra[i].Src = w.Src
	}
	if len(l.cur.Args) == 0 && len(extra) == 0 {
		if name, val, ok := assignment(l.s[start:l.i], w.Text); ok {
			if _, raw, _ := strings.Cut(l.s[start:l.i], "="); val == "" {
				l.p.from(name, w, raw)
			} else if w.used != "" && w.used != name {
				l.p.sure[name] = false // y=/e$x, and x may change
			}
			l.cur.Assign = append(l.cur.Assign, name+"="+val)
			if l.p.follow && strings.HasPrefix(l.s[start:], name+"+") {
				val = l.p.vars[name] + val
			}
			l.p.set(name, val)
			return nil
		}
	}
	if !w.Quoted && !slices.ContainsFunc(l.cur.Args, func(w Word) bool { return w.Quoted || !keywords[w.Text] }) {
		l.p.keyword(w.Text)
	}
	l.cur.Args = append(l.cur.Args, w)
	l.cur.Args = append(l.cur.Args, extra...)
	if len(l.cur.Args) > 4096 {
		l.p.limit = true
		return ErrTooComplex
	}
	return nil
}

// array notes the values in the (...) at l.i, which the variable gets.
func (l *lexer) array(name string) {
	end, err := closing(l.s, l.i)
	if l.list = end; err != nil {
		l.list = len(l.s)
		l.p.unread(l.s[l.i:], -1)
	}
	if err != nil || end-l.i > maxValue {
		l.p.sure[name] = false
		return
	}
	if l.depth == 0 {
		l.p.lists = append(l.p.lists, [2]int{l.i, end})
	}
	in := &lexer{p: l.p, s: l.s[l.i+1 : end], depth: l.depth, spot: l.spot, begin: l.spot}
	before, more := len(l.p.out), l.p.more
	for in.i < len(in.s) {
		if strings.IndexByte(" \t\r\n", in.s[in.i]) >= 0 {
			in.i++
			continue
		}
		if in.s[in.i] == '#' {
			n := strings.IndexByte(in.s[in.i:], '\n')
			if n < 0 {
				break
			}
			in.i += n
			continue
		}
		if in.s[in.i] == '(' { // *(N) in zsh
			if strings.HasPrefix(in.s[in.i:], "((") {
				l.p.unread(l.s[l.i:], -1)
			}
			e, err := closing(in.s, in.i)
			if err != nil {
				l.p.sure[name] = false
				return
			}
			in.i = e + 1
			continue
		}
		w, more, err := in.word()
		if err != nil {
			// Bash stops at x=(a > b), and goes on with the next line.
			l.p.unread(l.s[l.i:], -1)
			l.p.sure[name] = false
			break
		}
		for _, w := range append(more, w) {
			v := w.Text
			if strings.HasPrefix(v, "[") { // [1]=x
				_, v, _ = strings.Cut(v, "=")
			}
			if v == "" {
				l.p.from(name, w, in.s)
				continue
			}
			l.p.may(name, v)
		}
	}
	l.p.out, l.p.more = l.p.out[:before], more // the commands in it are read again
}

// assignment splits NAME=value; raw is the source text, so that a quoted
// "A=b" command word is not taken for one.
func assignment(raw, text string) (string, string, bool) {
	eq := strings.IndexByte(raw, '=')
	if eq <= 0 {
		return "", "", false
	}
	if i := strings.IndexByte(raw, '['); i > 0 && strings.HasSuffix(strings.TrimSuffix(raw[:eq], "+"), "]") && isName(raw[:i]) {
		_, val, _ := strings.Cut(text, "=")
		return raw[:i], val, true // a[1]=x
	}
	if !isName(strings.TrimSuffix(raw[:eq], "+")) {
		return "", "", false
	}
	_, val, _ := strings.Cut(text, "=")
	return strings.TrimSuffix(raw[:eq], "+"), val, true
}

func isName(s string) bool {
	for i := 0; i < len(s); i++ {
		if !nameByte(s[i], i == 0) {
			return false
		}
	}
	return s != ""
}

func nameByte(c byte, first bool) bool {
	return c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || !first && c >= '0' && c <= '9'
}

// word reads one word. An unquoted variable holding spaces splits into
// several; the rest are returned as extra.
func (l *lexer) word() (Word, []Word, error) {
	var b strings.Builder
	var w Word
	var words []Word
	empty := len(l.empty)
	flush := func() {
		w.Text = b.String()
		for _, n := range l.empty[min(empty, len(l.empty)):] {
			if w.used == "" {
				w.used = n
			} else if w.used != n {
				w.used = "+" // more than one
				break
			}
		}
		if w.Text == "" {
			w.vars = w.used
		}
		words = append(words, w)
		w = Word{}
		b.Reset()
	}
	begin := l.i
loop:
	for l.i < len(l.s) {
		if b.Len() > maxInput {
			l.p.limit = true
			return w, nil, ErrTooComplex
		}
		c := l.s[l.i]
		switch c {
		case ' ', '\t', '\r', '\n', ';', '&', '|', ')':
			break loop
		case '(':
			break loop
		case '<', '>':
			if n := reNumbers.FindString(l.s[l.i:min(len(l.s), l.i+64)]); n != "" {
				n = n[:strings.IndexByte(n, '>')+1]
				b.WriteString(n)
				l.i += len(n)
				continue
			}
			if !strings.HasPrefix(l.s[l.i+1:], "(") {
				break loop
			}
			// Process substitution: <(cmd)
			l.i++
			at := l.i + 1
			v, err := l.substitution()
			if err != nil {
				return w, nil, err
			}
			if c == '<' {
				w.From = l.s[at : l.i-1]
			}
			if c == '>' {
				w.into = l.s[at : l.i-1]
			} else if !strings.HasPrefix(v, "$(") {
				w.proc = v
			}
			b.WriteString("/dev/fd/63")
		case '\\':
			l.i++
			if l.i < len(l.s) {
				if b.Len() >= 2 && b.String()[1] == ':' {
					b.WriteByte('/') // C:\Users on Windows
				}
				if l.s[l.i] != '\n' {
					b.WriteByte(l.s[l.i])
				}
				l.i++
			}
		case '\'':
			w.Quoted = true
			end := strings.IndexByte(l.s[l.i+1:], '\'')
			if end < 0 {
				return w, nil, ErrTooComplex
			}
			b.WriteString(l.s[l.i+1 : l.i+1+end])
			l.i += end + 2
		case '"':
			w.Quoted = true
			l.i++
			if err := l.doubleQuoted(&b, '"'); err != nil {
				return w, nil, err
			}
		case '$', '`':
			if strings.HasPrefix(l.s[l.i:], "$'") {
				w.Quoted = true
				l.i += 2
				if err := l.ansiC(&b); err != nil {
					return w, nil, err
				}
				continue
			}
			if strings.HasPrefix(l.s[l.i:], `$"`) {
				l.i++
				continue
			}
			v, err := l.expansion()
			if err != nil {
				return w, nil, err
			}
			// Unquoted, so the value splits on spaces.
			fields := []string{v}
			if !strings.HasPrefix(v, "$(") { // unknown output stays one word
				fields = splitKeep(v)
			}
			for i, f := range fields {
				if i > 0 {
					if b.Len() > 0 || w.Quoted {
						flush()
					}
				}
				if strings.ContainsAny(f, "*?[") {
					w.Glob = true
				}
				b.WriteString(f)
			}
		default:
			if c == '*' || c == '?' || c == '[' {
				w.Glob = true
			}
			b.WriteByte(c)
			l.i++
		}
	}
	if l.i == begin {
		return w, nil, ErrTooComplex // an operator where a word must be
	}
	if b.Len() > 0 || w.Quoted || len(words) == 0 {
		flush()
	}
	if raw := l.s[begin:l.i]; raw == `""` || raw == "''" {
		words[0].bare = true
	}
	if strings.IndexByte(l.s[begin:l.i], '\n') >= 0 {
		l.scan = sumScan{at: l.i, sum: -1} // the line began inside this word
	}
	return words[0], words[1:], nil
}

// splitKeep splits on white space, keeping empty ends so that a leading or
// trailing space still ends the word it touches.
func splitKeep(v string) []string {
	if !strings.ContainsAny(v, " \t\n") {
		return []string{v}
	}
	f := strings.Fields(v)
	if strings.ContainsAny(v[:1], " \t\n") {
		f = append([]string{""}, f...)
	}
	if len(f) > 0 && strings.ContainsAny(v[len(v)-1:], " \t\n") {
		f = append(f, "")
	}
	return f
}

// doubleQuoted reads up to the closing quote; end 0 reads to the end.
func (l *lexer) doubleQuoted(b *strings.Builder, end byte) error {
	l.quoted, l.doc = true, end == 0
	defer func() { l.quoted, l.doc = false, false }()
	for l.i < len(l.s) {
		if b.Len() > maxInput {
			l.p.limit = true
			return ErrTooComplex
		}
		c := l.s[l.i]
		switch {
		case c == end && end != 0:
			l.i++
			return nil
		case c == '\\' && l.i+1 < len(l.s):
			n := l.s[l.i+1]
			if n != '\n' {
				if !strings.ContainsRune("$`\"\\", rune(n)) {
					b.WriteByte('\\')
				}
				b.WriteByte(n)
			}
			l.i += 2
		case c == '$' || c == '`':
			v, err := l.expansion()
			if err != nil {
				return err
			}
			b.WriteString(v)
		default:
			b.WriteByte(c)
			l.i++
		}
	}
	if end == 0 {
		return nil
	}
	return ErrTooComplex
}

// ansiC reads a $'...' string.
func (l *lexer) ansiC(b *strings.Builder) error {
	for l.i < len(l.s) {
		c := l.s[l.i]
		l.i++
		if c == '\'' {
			return nil
		}
		if c != '\\' || l.i >= len(l.s) {
			b.WriteByte(c)
			continue
		}
		c = l.s[l.i]
		l.i++
		switch {
		case c == 'n':
			b.WriteByte('\n')
		case c == 't':
			b.WriteByte('\t')
		case c == 'r':
			b.WriteByte('\r')
		case c == 'x':
			b.WriteByte(byte(l.number(16, 2, 0)))
		case c == 'u':
			b.WriteRune(rune(l.number(16, 4, 0)))
		case c == 'U':
			b.WriteRune(rune(l.number(16, 8, 0)))
		case c >= '0' && c <= '7':
			b.WriteByte(byte(l.number(8, 2, int(c-'0'))))
		default:
			b.WriteByte(c)
		}
	}
	return ErrTooComplex
}

func (l *lexer) number(radix, digits, v int) int {
	for ; digits > 0 && l.i < len(l.s); digits-- {
		d := strings.IndexByte("0123456789abcdef", l.s[l.i]|0x20)
		if d < 0 || d >= radix {
			break
		}
		v = v*radix + d
		l.i++
	}
	return v
}

// expansion reads $NAME, ${...}, $(...), $((...)) or `...`.
func (l *lexer) expansion() (string, error) {
	if l.s[l.i] == '`' {
		end := l.i + 1
		for end < len(l.s) && l.s[end] != '`' {
			if l.s[end] == '\\' {
				end++
			}
			end++
		}
		if end >= len(l.s) {
			return "", ErrTooComplex
		}
		src := strings.ReplaceAll(l.s[l.i+1:end], "\\`", "`")
		l.i = end + 1
		return l.nested(src)
	}
	l.i++ // $
	rest := l.s[l.i:]
	switch {
	case strings.HasPrefix(rest, "(("):
		if end := strings.Index(rest, "))"); end >= 0 && !strings.ContainsAny(rest[2:end], "()`") {
			l.i += end + 2
			return "0", nil
		}
		// Sums can hold $(...), and $((a); b) is no sum at all.
		end, err := closing(l.s, l.i)
		if err != nil {
			return "", err
		}
		body := l.s[l.i+1 : end]
		if e, err := closing(body, 0); err != nil || e != len(body)-1 {
			return l.substitution()
		}
		l.i = end + 1
		if _, err := l.inner(body[1 : len(body)-1]); err != nil {
			return "", err
		}
		return "0", nil
	case strings.HasPrefix(rest, "("):
		return l.substitution()
	case strings.HasPrefix(rest, "{"):
		end, sure, err := closingBrace(rest, l.quoted, l.doc)
		if err != nil {
			return "", err
		}
		if !sure {
			l.p.unread(rest, -1)
		}
		body := rest[1:end]
		l.i += end + 1
		if strings.Contains(body, "$(") || strings.Contains(body, "`") {
			if body, err = l.inner(body); err != nil {
				return "", err
			}
		}
		n := 0
		for n < len(body) && nameByte(body[n], n == 0) {
			n++
		}
		name, op := body[:n], body[n:]
		v, known := l.lookup(name)
		if name == "" {
			return "${" + body + "}", nil
		}
		// ${X:-default}, ${X-default}, ${X:=default}: the default counts
		// when the value is unknown.
		for _, o := range []string{":-", ":=", "-", "="} {
			if d, ok := strings.CutPrefix(op, o); ok && !known {
				if d == "$HOME" {
					d = "~"
				}
				return d, nil
			}
		}
		if m := strings.TrimPrefix(op, ":"); known && v == "" && len(m) > 1 && strings.IndexByte("-=+", m[0]) >= 0 {
			// The value where this stands may be the one after the sign.
			if d := strings.Trim(m[1:], `"'`); d == "$HOME" || d == "${HOME}" {
				l.p.may(name, "~")
			} else if rePlain.MatchString(d) {
				l.p.may(name, d)
			} else {
				l.empty = append(l.empty, "+")
			}
		}
		if known && op != "" && !strings.HasPrefix(op, ":?") && !reIndex.MatchString(op) && !reDefaults.MatchString(op) && op != "[@]" && op != "[*]" {
			l.empty = append(l.empty, "+") // ${x%/*} is some other value
		}
		if !known || v == "" && strings.HasPrefix(op, ":?") { // the shell stops there
			return "${" + body + "}", nil
		}
		return v, nil
	}
	n := 0
	for n < len(rest) && nameByte(rest[n], n == 0) {
		n++
	}
	if n == 0 {
		return "$", nil // $1, $?, $$ or a lone dollar: keep the sign, read on
	}
	l.i += n
	if v, ok := l.lookup(rest[:n]); ok {
		return v, nil
	}
	return "$" + rest[:n], nil
}

// inner reads the substitutions in s, which is text and not a command.
func (l *lexer) inner(s string) (string, error) {
	sub := &lexer{p: l.p, s: s, depth: l.depth, spot: l.spot, begin: l.spot}
	var b strings.Builder
	err := sub.doubleQuoted(&b, 0)
	l.cur.Subs = append(l.cur.Subs, sub.cur.Subs...)
	return b.String(), err
}

// reNumbers is how zsh writes a range of numbers in a pattern: <1-9>. With such
// an operator behind it, no shell can read it as redirections. The > must not
// be the start of >& or >|.
var reNumbers = regexp.MustCompile(`^<[0-9]{0,9}-[0-9]{0,9}>(?:[ \t]{0,9}[);\n]|[ \t]{1,9}[|&])`)

// closingBrace finds the } that ends ${...}; s starts at the {. One in quotes
// ends nothing: ${x:-"{a}"}. inQuotes says that the whole of it stands in
// double quotes. There the shells disagree about the quotes inside, so sure is
// false if that changes what the rest of the text is. The first end is
// returned then, so that nothing is taken for a part of the value.
func closingBrace(s string, inQuotes, doc bool) (end int, sure bool, err error) {
	plain, err := closingBraceIn(s, false, false)
	if !inQuotes {
		if e, err := closingBraceIn(s, true, true); err == nil {
			return e, true, nil
		}
		return plain, true, err
	}
	if err != nil {
		return 0, false, err
	}
	sure = true
	special := "$`\\"
	if !doc {
		special += "\"\n"
	}
	for _, single := range []bool{false, true} {
		e, err := closingBraceIn(s, true, single)
		// A shell that fails there runs nothing. "${x:-'{}'}" is the same
		// text either way.
		if err == nil && e > plain && strings.ContainsAny(s[plain+1:e+1], special) {
			sure = false
		}
	}
	return plain, sure, nil
}

func closingBraceIn(s string, double, single bool) (int, error) {
	depth := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case '`':
			n := strings.IndexByte(s[i+1:], '`')
			if n < 0 {
				return 0, ErrTooComplex
			}
			i += n + 1
		case '\'':
			if single {
				n := strings.IndexByte(s[i+1:], '\'')
				if n < 0 {
					return 0, ErrTooComplex
				}
				i += n + 1
			}
		case '"':
			if double {
				for i++; i < len(s) && s[i] != '"'; i++ {
					if s[i] == '\\' {
						i++
					} else if strings.HasPrefix(s[i:], "$(") {
						e, err := closing(s, i+1)
						if err != nil {
							return 0, err
						}
						i = e
					}
				}
			}
		case '$':
			if strings.HasPrefix(s[i:], "$(") {
				e, err := closing(s, i+1)
				if err != nil {
					return 0, err
				}
				i = e
			} else if strings.HasPrefix(s[i:], "${") {
				depth++
				i++
			} else if single && strings.HasPrefix(s[i:], "$'") {
				for i += 2; i < len(s) && s[i] != '\''; i++ {
					if s[i] == '\\' {
						i++
					}
				}
			}
		case '{':
			if i == 0 {
				depth++
			}
		case '}':
			if depth--; depth == 0 {
				return i, nil
			}
		}
	}
	return 0, ErrTooComplex
}

func (l *lexer) lookup(name string) (string, bool) {
	if v, ok := l.p.vars[name]; ok {
		if v == "" {
			l.empty = append(l.empty, name)
		}
		return v, true
	}
	switch name {
	case "HOME", "USERPROFILE":
		return "~", true
	case "IFS":
		return " ", true
	case "PWD":
		return ".", true
	case "SHELL", "BASH":
		return "/bin/bash", true
	}
	return "", false
}

// substitution reads (...) at l.i and parses the script inside.
func (l *lexer) substitution() (string, error) {
	end, err := closing(l.s, l.i)
	if err != nil {
		return "", err
	}
	src := l.s[l.i+1 : end]
	l.i = end + 1
	return l.nested(src)
}

// closing finds the ) that matches the ( at i. A quote in a comment opens
// nothing.
func closing(s string, i int) (int, error) {
	comments := !strings.HasPrefix(s[i:], "((") // a sum has none
	if e, err := closingIn(s, i, comments); err == nil {
		return e, nil
	}
	return closingIn(s, i, !comments)
}

func closingIn(s string, i int, comments bool) (int, error) {
	depth, docs := 0, 0
	for ; i < len(s); i++ {
		switch s[i] {
		case '#':
			if comments && depth > 0 && strings.IndexByte(" \t\n;&|()", s[i-1]) >= 0 {
				n := strings.IndexByte(s[i:], '\n')
				if n < 0 {
					return 0, ErrTooComplex
				}
				i += n
			}
		case '\\':
			i++
		case '\'':
			n := strings.IndexByte(s[i+1:], '\'')
			if n < 0 {
				return 0, ErrTooComplex
			}
			i += n + 1
		case '"':
			for i++; i < len(s) && s[i] != '"'; i++ {
				if s[i] == '\\' {
					i++
				} else if strings.HasPrefix(s[i:], "$(") {
					e, err := closingIn(s, i+1, comments)
					if err != nil {
						return 0, err
					}
					i = e
				}
			}
		case '<':
			// A here-document body may hold unpaired quotes: skip it.
			if e, ok := skipDoc(s, i); ok {
				i = e
			} else if docs++; docs > maxDocs {
				return 0, errDocs
			}
		case '(':
			depth++
		case ')':
			if depth--; depth == 0 {
				return i, nil
			}
		}
	}
	return 0, ErrTooComplex
}

// skipDoc returns the index of the last byte of the here-document that
// starts at s[i:], if one does.
func skipDoc(s string, i int) (int, bool) {
	rest := s[i:]
	if !strings.HasPrefix(rest, "<<") || strings.HasPrefix(rest, "<<<") {
		return 0, false
	}
	nl := strings.IndexByte(rest, '\n')
	if nl < 0 {
		return 0, false
	}
	f := strings.FieldsFunc(strings.TrimPrefix(rest[2:nl], "-"), func(r rune) bool { return strings.ContainsRune(" \t;|&)<>", r) })
	if len(f) == 0 {
		return 0, false
	}
	delim := strings.Trim(f[0], `'"\`)
	pos := nl + 1
	for pos < len(rest) {
		line, _, more := strings.Cut(rest[pos:], "\n")
		if strings.TrimSpace(line) == delim {
			return i + pos + len(line) - 1, true
		}
		if !more {
			break
		}
		pos += len(line) + 1
	}
	return 0, false
}

// nested parses a substitution. Its text stands in for its output, except
// for echo and printf, whose output is known.
func (l *lexer) nested(src string) (string, error) {
	first := len(l.p.out)
	before := l.p.pipe
	if l.p.script(src, l.depth+1, l.spot) != nil {
		// Read on: what follows runs whatever is in here.
		return "$(" + strings.TrimSpace(src) + ")", nil
	}
	for i := before + 1; i <= l.p.pipe; i++ {
		l.cur.Subs = append(l.cur.Subs, i)
	}
	if got := l.p.out[first:]; len(got) == 1 && len(got[0].Redirs) == 0 {
		switch got[0].Name() {
		case "echo", "printf":
			var parts []string
			for _, a := range got[0].Args[1:] {
				if !strings.HasPrefix(a.Text, "-") || strings.ContainsAny(a.Text, " /~") || len(got[0].Args) == 2 {
					parts = append(parts, a.Text)
				}
			}
			return strings.Join(parts, " "), nil
		case "pwd":
			return ".", nil
		case "which":
			if n := len(got[0].Args); n > 1 {
				return got[0].Args[n-1].Text, nil
			}
		case "cat":
			if got[0].Heredoc != "" && len(got[0].Args) == 1 {
				return strings.TrimRight(got[0].Heredoc, "\n"), nil
			}
		}
	}
	return "$(" + strings.TrimSpace(src) + ")", nil
}

// readDocs reads the here-document bodies announced on the line just ended.
func (l *lexer) readDocs() error {
	docs := l.docs
	l.docs = nil
	for _, d := range docs {
		var body strings.Builder
		for l.i < len(l.s) {
			line, _, more := strings.Cut(l.s[l.i:], "\n")
			l.i += len(line)
			if more {
				l.i++
			}
			if d.strip {
				line = strings.TrimLeft(line, "\t")
			}
			if strings.TrimRight(line, "\r") == d.delim {
				break
			}
			body.WriteString(line)
			body.WriteByte('\n')
		}
		text := body.String()
		c := Command{}
		if !d.quoted {
			// The shell expands an unquoted body, substitutions included.
			sub := &lexer{p: l.p, s: text, depth: l.depth, spot: l.spot, begin: l.spot}
			var b strings.Builder
			if err := sub.doubleQuoted(&b, 0); err != nil {
				return err
			}
			text, c = b.String(), sub.cur
		}
		if d.cmd >= 0 && d.cmd < len(l.p.out) {
			t := &l.p.out[d.cmd]
			t.Heredoc += text
			t.Subs = append(t.Subs, c.Subs...)
			if t.Again {
				l.p.out[d.cmd+1].Heredoc += text
			}
			l.feed(d.cmd, text)
		}
	}
	return nil
}

// feed gives text to the command at i and the later stages of its pipeline.
func (l *lexer) feed(i int, text string) {
	pipe, stage := l.p.out[i].Pipe, l.p.out[i].Stage
	for ; i < len(l.p.out); i++ {
		c := l.p.out[i]
		if c.Pipe != pipe || c.Stage < stage {
			continue
		}
		l.p.out[i].Input += text
		c.Input = text
		if i > 0 && l.p.out[i-1].Again {
			l.p.second(func() { l.given(&c) })
			continue
		}
		l.given(&c)
	}
}

// given reads what c runs of its input, or passes on to scripts inside it.
func (l *lexer) given(c *Command) {
	if c.Input == "" && output(c) == "" {
		return
	}
	out, loose := inputScripts(c)
	l.runAll(c.spot(), out, loose)
	if c.body != "" && c.Input != "" {
		_ = l.p.scriptIn(c.body, c.Input, l.depth+1, c.spot())
	}
	for _, w := range c.Args {
		if w.into != "" {
			_ = l.p.scriptIn(w.into, output(c), l.depth+1, c.spot())
		}
	}
	for _, r := range c.Redirs {
		if r.Target.into != "" {
			_ = l.p.scriptIn(r.Target.into, output(c), l.depth+1, c.spot())
		}
	}
}

// reFuncBody is what follows the name in name() {.
var reFuncBody = regexp.MustCompile(`^\([ \t]*\)[ \t\r\n]*\{`)

// function is the function that the words read so far name, if they do only
// that, in plain letters.
func (l *lexer) function() (f Func) {
	ws := l.cur.Args
	for len(ws) > 1 && !ws[0].Quoted && (keywords[ws[0].Text] || ws[0].Text == "function") {
		ws = ws[1:]
	}
	if len(ws) == 1 && ws[0].Src == ws[0].Text && len(l.cur.Assign)+len(l.cur.Redirs) == 0 {
		f.Name, f.From = ws[0].Text, l.from
	}
	return f
}

func (l *lexer) open(g group) {
	g.out, g.pipe, g.stage, g.from = len(l.p.out), l.pipe, l.stage, l.spot
	l.groups = append(l.groups, g)
}

// close ends the innermost group, at offset end of the source.
func (l *lexer) close(paren bool, end int) {
	n := len(l.groups) - 1
	if n < 0 || l.groups[n].paren != paren {
		return
	}
	g := l.groups[n]
	l.groups = l.groups[:n]
	g.body = l.s[g.at:max(g.at, end)]
	if paren {
		g.body = strings.TrimPrefix(g.body, "(")
	}
	l.closed = &g
	if g.fn.Name != "" && !g.odd && l.depth == 0 {
		g.fn.To, g.fn.Folder = end+1, g.from.folder
		l.p.funcs = append(l.p.funcs, g.fn)
	}
	if g.loop && l.depth == 0 {
		l.p.loops = append(l.p.loops, Loop{g.at, end + 1, g.from.folder, l.folder})
	}
	if g.fn.Name != "" && !g.odd {
		if l.p.goes == nil {
			l.p.goes = map[string]string{}
		}
		if l.p.goes[g.fn.Name] = seenFrom(g.from.folder, l.folder); l.folder == g.from.folder {
			delete(l.p.goes, g.fn.Name)
		}
		l.spot = l.to(g.from)
	} else if g.loop && g.stage > 0 { // x | while read y; do ...
		l.spot = l.to(g.from)
	}
}

// seenFrom is the folder to as a cd in the folder from would write it.
func seenFrom(from, to string) string {
	if rest, ok := strings.CutPrefix(to, from+"/"); ok && from != "" {
		return rest
	}
	return to
}

// move follows the folder that c changes to, unless it only does so in a shell
// of its own, as a part of a pipe does.
func (l *lexer) move(c *Command, alone bool) {
	n := c.Name()
	if to, ok := l.p.goes[n]; ok && !alone {
		l.was, l.folder, l.moved = l.folder, Join(l.folder, to), true
		return
	}
	if alone || n != "cd" && n != "chdir" && n != "pushd" && n != "popd" {
		return
	}
	to, given := "~", false
	for _, a := range c.Args[1:] {
		if t := a.Text; t == "-" || !strings.HasPrefix(t, "-") && (n == "cd" || n == "chdir" || !strings.HasPrefix(t, "+")) {
			to, given = t, true
			break
		} else if n != "cd" && n != "chdir" && t != "--" { // pushd +2
			l.was, l.folder, l.moved = l.folder, "$pushed", true
			return
		}
	}
	k := len(l.pushed) - 1
	from, back := l.folder, l.was
	if !l.moved {
		back = "$OLDPWD"
	}
	l.was, l.moved = from, true
	switch {
	case n == "popd":
		if k < 0 {
			l.folder = "$pushed"
			break
		}
		l.folder, l.pushed = l.pushed[k], l.pushed[:k:k]
	case n == "pushd" && !given:
		if k < 0 { // it fails
			break
		}
		l.folder, l.pushed = l.pushed[k], append(l.pushed[:k:k], from)
	case to == "-":
		l.folder = back
	default:
		if n == "pushd" {
			l.pushed = append(l.pushed[:k+1:k+1], from)
		}
		if l.folder = Join(from, to); from == "" && to == "." {
			l.folder = ""
		}
	}
}

// openers and closers of loops and groups.
var openers = map[string]bool{"{": true, "while": true, "until": true, "for": true, "foreach": true, "select": true, "if": true, "case": true}
var closers = map[string]bool{"}": true, "done": true, "end": true, "fi": true, "esac": true}

// nest follows the groups that the first words of a command open and close.
func (l *lexer) nest(words []Word) {
	for i, w := range words {
		switch {
		case w.Quoted:
			return
		case closers[w.Text]:
			if n := len(l.groups); n > 0 && l.groups[n-1].brace != (w.Text == "}") {
				l.groups[n-1].odd = true
			}
			l.close(false, l.from)
		case openers[w.Text]:
			l.closed = nil
			g := group{choice: w.Text == "case", at: l.from, brace: w.Text == "{", loop: w.Text != "case" && w.Text != "{" && w.Text != "if"}
			if g.brace && i == 0 && l.fn.Name != "" && l.fnAt == l.from {
				g.fn = l.fn
			}
			l.open(g)
		case w.Text == "function" && len(words) > i+2 && words[i+2].Text == "{" && !words[i+2].Quoted: // function f { ...
			l.closed = nil
			g := group{at: l.from, brace: true}
			if n := words[i+1]; n.Src == n.Text {
				g.fn = Func{Name: n.Text, From: l.from}
			}
			l.open(g)
			l.mayClose(words[i+3:])
			return
		case !keywords[w.Text]:
			l.mayClose(words[i:])
			return
		case w.Text == "else" || w.Text == "elif":
			if n := len(l.groups); n > 0 && !l.groups[n-1].paren && !l.groups[n-1].brace && !l.groups[n-1].loop {
				l.spot = l.to(l.groups[n-1].from)
			}
		}
	}
}

// mayClose marks the open groups if zsh would end one inside a command: { ls }.
func (l *lexer) mayClose(words []Word) {
	if slices.ContainsFunc(words, func(w Word) bool { return w.Text == "}" && !w.Quoted }) {
		for i := range l.groups {
			l.groups[i].odd = true
		}
	}
}

// runAll reads scripts that a command in dir runs.
func (l *lexer) runAll(from spot, out, loose []string) {
	if l.p.input == maxScript {
		// In a script, eval "$1=$2" is text that is half known. What breaks it
		// is as a rule our guess at a value.
		l.p.loose++
		defer func() { l.p.loose-- }()
	}
	for _, s := range out {
		if strings.TrimSpace(s) != "" {
			_ = l.p.script(s, l.depth+1, from) // notes a failure itself
		}
	}
	l.p.loose++
	for _, s := range loose {
		_ = l.p.script(s, l.depth+1, from)
	}
	l.p.loose--
}

// end finishes the current command. piped is true at a | operator.
func (l *lexer) end(piped bool) error {
	c := l.cur
	l.cur = Command{}
	l.nest(c.Args)
	if g := l.closed; g != nil {
		l.closed = nil
		c.body, l.pipe, l.stage = g.body, g.pipe, g.stage
		for i := g.out; i < len(l.p.out) && len(c.prints) < maxValue; i++ {
			if p := &l.p.out[i]; p.Depth == l.depth {
				if s := output(p); s != "" {
					c.prints += s + "\n"
				}
			}
		}
	}
	defer func() {
		if piped {
			l.stage++
		} else {
			l.stage, l.pipe = 0, l.p.newPipe()
		}
	}()
	all := c.Args
	args, assign := unwrap(c.Args)
	c.Later, c.Front = later(c.Args, args), front(c.Args, args)
	c.Args, c.Assign = args, append(c.Assign, assign...)
	defer l.move(&c, piped || l.stage > 0)
	if len(c.Args) == 0 && len(c.Redirs) == 0 && len(c.Subs) == 0 && len(c.Assign) == 0 && c.Heredoc == "" && len(l.docs) == 0 && c.body == "" {
		return nil
	}
	if l.p.full() {
		l.p.limit = true
		return ErrTooComplex
	}
	c.Pipe, c.Stage, c.Dir, c.Folder, c.Depth, c.At = l.pipe, l.stage, l.dir, l.folder, l.depth, l.p.at
	c.Input = c.Heredoc
	for _, r := range c.Redirs {
		if r.Op == "<" || r.Op == "<>" {
			c.Input += r.Target.proc
		}
	}
	if l.stage == 0 && c.Input == "" {
		c.Input = l.in
	}
	for i := len(l.p.out) - 1; i >= 0 && l.stage > 0 && c.Input == ""; i-- {
		if p := &l.p.out[i]; p.Pipe == l.pipe && p.Stage == l.stage-1 {
			if !p.ignores || c.Name() != "xargs" && (len(all) == 0 || base(all[0].Text) != "xargs") {
				c.Input = output(p)
			}
			break
		}
	}
	l.p.blockSets(all, c.Args, !piped && l.stage == 0 && !(l.i > 1 && l.s[l.i-1] == '&' && l.s[l.i-2] != '&'))
	again, both := behindAssign(&c)
	if d := runsIn(l.dir, c.Front); d != l.dir && !both {
		// We can read the folder wrong, or not at all (env -C "$d"). So the
		// command is judged in both, and the second can only add answers.
		again, both = c, true
		again.Args, again.Assign, again.Subs, again.Dir = slices.Clone(c.Args), slices.Clone(c.Assign), slices.Clone(c.Subs), d
	}
	if both && l.p.more >= l.p.commands {
		both = false
		l.p.limit = true
		l.p.unread(all[0].Src+" "+c.Text(), l.p.at)
	}
	c.Again = both
	l.p.keep(c)
	at := len(l.p.out) - 1
	if both {
		l.p.second(func() { l.p.keep(again) })
	}
	if n := len(c.Args); n > 0 && (c.Args[0].Text == "find" || c.Args[0].Text == "/usr/bin/find") && !l.p.find && !c.Has("-exec", "-execdir", "-ok", "-okdir", "-files0-from") {
		l.p.out[at].ignores = true // its input
	}
	for i := range l.docs {
		if l.docs[i].cmd < 0 {
			l.docs[i].cmd = at
		}
	}
	switch c.Name() {
	case "export", "declare", "local", "readonly", "typeset":
		for _, a := range c.Args[1:] {
			if n, v, ok := strings.Cut(a.Text, "="); ok && isName(n) {
				l.p.set(n, v)
				if v == "" && a.used != "" {
					l.p.from(n, a, "$")
				}
			}
		}
	case "cd", "pushd", "chdir":
		l.dir = "~"
		for _, a := range c.Args[1:] {
			if !strings.HasPrefix(a.Text, "-") {
				l.dir = Join(c.Dir, a.Text)
				break
			}
		}
		if len(l.p.dirs) <= maxGiven && !slices.Contains(l.p.dirs, l.dir) {
			l.p.dirs = append(l.p.dirs, l.dir)
		}
	}
	if l.p.follow {
		l.p.changed(&c)
	}
	if c.Name() == "read" {
		for _, a := range c.Args[1:] {
			if c.Input != "" && isName(a.Text) { // every line, for a loop
				l.p.set(a.Text, strings.TrimSuffix(c.Input, "\n"))
			} else if v, ok := l.p.vars[a.Text]; ok && v == "" {
				delete(l.p.vars, a.Text) // no longer empty
			}
		}
	}
	for _, w := range all { // env x=/ sh
		if n, v, ok := strings.Cut(w.Text, "="); ok && isName(n) {
			if v != "" {
				l.p.may(n, v)
			}
			if w.used != "" && w.used != n {
				l.p.sure[n] = false
			}
		}
	}
	for i, w := range all { // for x in a b
		if w.Text == "in" && i > 1 && (all[i-2].Text == "for" || all[i-2].Text == "select") {
			for _, v := range all[i+1:] {
				l.p.may(all[i-1].Text, v.Text)
			}
		}
	}
	if c.Name() == "alias" {
		for _, a := range c.Args[1:] {
			if n, v, ok := strings.Cut(a.Text, "="); ok && len(v) <= maxValue {
				l.p.alias[n] = v
			}
		}
	}
	if len(c.Args) > 0 && !c.Args[0].Quoted {
		if v, ok := l.p.alias[c.Args[0].Text]; ok {
			delete(l.p.alias, c.Args[0].Text) // an alias does not expand itself
			_ = l.p.script(v+" "+quoted(c.Args[1:]), l.depth+1, c.spot())
			l.p.alias[c.Args[0].Text] = v
		}
	}
	out, loose := scripts(&c, all)
	l.runAll(c.spot(), out, loose)
	l.given(&c)
	if both {
		l.p.second(func() {
			out, loose := scripts(&again, again.Args)
			l.runAll(c.spot(), out, loose)
			l.given(&again)
		})
	}
	return nil
}

// reWide is a value that makes a command reach far: /, a home folder or one that
// holds logins.
var reWide = regexp.MustCompile(`^(?:~|/|\.\.?|/(?:Users|home|root)(?:/[^/]*)?)/?\*?$|/\.(?:ssh|gnupg|aws|azure|kube|docker|password-store|config/(?:gcloud|gh|op))(?:/[*.]?)?$|(?i:/library/keychains/?)$`)

// keyword notes where a block starts and ends.
func (p *parser) keyword(word string) {
	switch word {
	case "{", "then", "do":
		p.blocks++
		return
	case "}", "fi", "done", "else", "elif":
	default:
		return
	}
	p.blocks = max(0, p.blocks-1)
	for n := len(p.inBlock) - 1; n >= 0 && p.inBlock[n].block > p.blocks; n-- {
		// The block may not run, so what reaches further is back behind it, and
		// what the first reading does not know.
		if b := p.inBlock[n]; (reWide.MatchString(b.was) || b.fromBlock) && !reWide.MatchString(p.vars[b.name]) {
			p.vars[b.name] = b.was
		}
		p.inBlock = p.inBlock[:n]
	}
	if word == "else" {
		p.blocks++
	}
}

// blockSets follows A=b that stands behind a keyword or {, as in then A=b. The
// shell sets A there, while the lexer sees one more word. all is the command
// as written, args the same behind its keywords, and here that it runs in this
// shell. This happens in a reading of its own only: see withBlocks.
func (p *parser) blockSets(all, args []Word, here bool) {
	if len(args) == 0 || len(args) == len(all) || !here {
		return
	}
	for _, w := range all[:len(all)-len(args)] {
		if w.Quoted || !keywords[w.Text] && w.Text != "time" {
			return // env A=b
		}
	}
	for _, w := range args {
		if _, _, ok := assignment(w.Src, w.Text); !ok {
			return // A=b x sets A for x only
		}
	}
	if p.setsInBlock = true; !p.follow {
		return
	}
	for _, w := range args {
		name, v, _ := assignment(w.Src, w.Text)
		if strings.HasPrefix(w.Src, name+"+") {
			if _, ok := p.vars[name]; !ok {
				continue
			}
			v = p.vars[name] + v
		}
		if v == "" {
			_, raw, _ := strings.Cut(w.Src, "=")
			p.from(name, w, raw)
		}
		p.inBlock = append(p.inBlock, blockVar{name, p.vars[name], p.fromBlock[name], p.blocks})
		p.set(name, v)
		if p.fromBlock == nil {
			p.fromBlock = map[string]bool{}
		}
		p.fromBlock[name] = true
	}
}

// changed drops the value of a variable that c gives another one, which cannot
// be known. Commands that may change any variable, such as eval, change none
// here: the first reading is there for them.
func (p *parser) changed(c *Command) {
	switch c.Name() {
	case "read", "mapfile", "readarray", "getopts", "vared", "unset", "for", "select":
		for _, a := range c.Args[1:] {
			if a.Text == "in" || a.Text == "-f" {
				return
			}
			delete(p.vars, a.Text)
		}
	case "printf":
		if len(c.Args) > 2 && c.Args[1].Text == "-v" {
			delete(p.vars, c.Args[2].Text)
		}
	}
}

// withBlocks reads src again if it sets a variable behind a keyword or {, and
// this time follows that. What differs in the second reading comes behind the
// commands of the first, which stay as they are: the block may not run, or
// something else may set the variable, so the value must not hide what the
// first says.
func (p *parser) withBlocks(src string) {
	if !p.setsInBlock {
		return
	}
	q, _ := readText(src, p.input, p.commands, true, p.namesIn)
	// A pipeline is compared as a whole, with all that runs within it.
	seed := maphash.MakeSeed()
	was, now := units(p.out, seed), units(q.out, seed)
	known := map[uint64]bool{}
	for _, u := range was {
		known[u] = true
	}
	redone := map[int]bool{}
	first := len(p.out)
	for i, u := range now {
		if known[u] {
			continue
		}
		c := q.out[i]
		redone[c.At] = true
		c.Second = true
		c.Pipe += p.pipe + 1
		c.Subs = slices.Clone(c.Subs)
		for k := range c.Subs {
			c.Subs[k] += p.pipe + 1
		}
		p.out = append(p.out, c)
	}
	for i := range p.out[:first] {
		p.out[i].Redone = redone[p.out[i].At]
	}
}

// units gives for each command a sum over all commands that belong together:
// those of its pipeline, of what is substituted into it, and nested in it.
func units(cmds []Command, seed maphash.Seed) []uint64 {
	of := make([]int, len(cmds)) // the first command of the same unit
	var root func(i int) int
	root = func(i int) int {
		for of[i] != i {
			of[i] = of[of[i]]
			i = of[i]
		}
		return i
	}
	byPipe, byAt := map[int]int{}, map[int]int{}
	join := func(m map[int]int, key, i int) {
		if k, ok := m[key]; !ok {
			m[key] = i
		} else if a, b := root(k), root(i); a != b {
			of[max(a, b)] = min(a, b)
		}
	}
	for i := range cmds {
		of[i] = i
		join(byPipe, cmds[i].Pipe, i)
		join(byAt, cmds[i].At, i)
	}
	for i := range cmds {
		for _, s := range cmds[i].Subs {
			join(byPipe, s, i)
		}
	}
	all := map[int]*maphash.Hash{}
	for i := range cmds {
		r := root(i)
		h := all[r]
		if h == nil {
			h = &maphash.Hash{}
			h.SetSeed(seed)
			all[r] = h
		}
		cmds[i].sum(h)
	}
	out := make([]uint64, len(cmds))
	for i := range cmds {
		out[i] = all[root(i)].Sum64()
	}
	return out
}

// sum adds what the rules read of a command to h.
func (c *Command) sum(h *maphash.Hash) {
	add := func(ss ...string) {
		for _, s := range ss {
			_, _ = h.WriteString(s)
			_ = h.WriteByte(0)
		}
	}
	word := func(w *Word) {
		add(w.Text, w.From, strconv.Itoa(len(w.Values)), strconv.Itoa(len(w.May)))
		if n := len(w.Values); n > 0 {
			add(w.Values[n-1])
		}
	}
	add(strconv.Itoa(c.At), strconv.Itoa(c.Stage), strconv.Itoa(c.Depth), strconv.Itoa(len(c.Args)))
	for i := range c.Args {
		word(&c.Args[i])
	}
	add(strconv.Itoa(len(c.Redirs)))
	for i := range c.Redirs {
		add(c.Redirs[i].Op)
		word(&c.Redirs[i].Target)
	}
	add(c.Assign...)
	add(c.Heredoc, c.Input, c.Dir, c.Folder)
}

// behindAssign is the command behind A=b where a keyword, { or time stands in
// front, as in time A=b x. The shell sets A there, while unwrap takes A=b for
// the command. Both are kept: some rules find what is hidden in A only in the
// words of the first, and so a second reading can only add answers.
func behindAssign(c *Command) (Command, bool) {
	n := 0
	for ; n+1 < len(c.Args) && c.Args[n+1].Text != XArgs; n++ {
		if _, _, ok := assignment(c.Args[n].Src, c.Args[n].Text); !ok {
			break
		}
	}
	if n == 0 {
		return Command{}, false
	}
	d := *c
	d.Assign, d.Subs = slices.Clone(c.Assign), slices.Clone(c.Subs)
	for _, w := range c.Args[:n] {
		d.Assign = append(d.Assign, w.Text)
	}
	args, assign := unwrap(c.Args[n:])
	d.Args, d.Assign, d.Later, d.Front = args, append(d.Assign, assign...), later(c.Args[n:], args), front(c.Args[n:], args)
	return d, true
}

// Join resolves p against dir without touching the disk.
func Join(dir, p string) string {
	if p == "" || dir == "" || strings.HasPrefix(p, "/") || strings.HasPrefix(p, "~") || strings.HasPrefix(p, "$") {
		return p
	}
	if p == "." {
		return dir
	}
	return dir + "/" + p
}

// Substitutions lists the commands in the $(...) of a word's text. more
// reports that there are others.
func Substitutions(text string) (out []string, more bool) {
	for i := 0; i < len(text); i++ {
		if len(out) == maxAll {
			return out, strings.Contains(text[i:], "$(")
		}
		if n := strings.Index(text[i:], "$("); n >= 0 {
			i += n + 1
			if e, err := closing(text, i); err == nil {
				out = append(out, text[i+1:e])
				i = e
			}
			continue
		}
		break
	}
	return out, false
}
