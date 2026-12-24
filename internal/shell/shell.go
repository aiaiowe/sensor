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
	"errors"
	"path"
	"strings"
)

// Limits keep a crafted command from using much time or memory.
const (
	maxInput    = 64 << 10
	maxCommands = 512
	maxDepth    = 6
	maxValue    = 8 << 10
	maxDocs     = 256 // unmatched < inside one substitution

	// Script files are longer than command lines.
	maxScript         = 256 << 10
	maxScriptCommands = 8192
)

// ErrTooComplex means the input is over a limit or not valid shell.
var ErrTooComplex = errors.New("shell: cannot parse")

// UnreadError is returned with the commands that could be read. A real shell
// runs those too, so the caller must judge them, and must not treat the rest
// as harmless.
type UnreadError struct{ Near string } // the text where reading stopped

func (e *UnreadError) Error() string { return ErrTooComplex.Error() }
func (e *UnreadError) Unwrap() error { return ErrTooComplex }

// Word is one argument with its quotes removed. $HOME becomes ~.
type Word struct {
	Text   string
	Quoted bool   // some part was quoted, so spaces in Text are literal
	Glob   bool   // holds an unquoted *, ? or [
	proc   string // what the <(...) in it is known to print
	into   string // the script in a >(...) in it
}

// Redir is a redirection such as > file.
type Redir struct {
	Op     string // ">", ">>", "<", "<>", ">|", "&>", ">&", "<&"
	Target Word
}

// Command is one simple command.
type Command struct {
	Args   []Word // Args[0] is the command, after wrappers such as sudo
	Redirs []Redir
	Assign []string // NAME=value words before the command
	// Heredoc is the body of a << or <<< redirection.
	Heredoc string
	// Input is the known text on its standard input: Heredoc, or what an
	// earlier stage of the pipeline prints.
	Input string
	// body is the source of the loop or group that this word closes, and
	// prints what its commands are known to print.
	body, prints string
	// Pipe identifies the pipeline; Stage is the position in it.
	Pipe, Stage int
	// Dir is the last directory a preceding `cd` moved to, "" if none.
	Dir string
	// Subs are the pipelines substituted into this command, by Pipe.
	Subs []int
	// Depth is how deep in nested strings and substitutions it was found.
	Depth int
	// At is where in the source the command starts, or the outer command it
	// was found in.
	At int
}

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

// ParseScript is Parse for the text of a script file.
func ParseScript(src string) ([]Command, error) { return parse(src, maxScript, maxScriptCommands) }

func parse(src string, input, commands int) ([]Command, error) {
	p := &parser{vars: map[string]string{}, alias: map[string]string{}, input: input, commands: commands}
	if len(src) > input {
		p.unread(src[input:])
		src = src[:input]
	}
	_ = p.script(src, 0, "")
	for i := range p.out {
		feedXArgs(&p.out[i])
	}
	if p.failed != nil {
		return p.out, p.failed
	}
	return p.out, nil
}

// unread notes the first text that could not be read.
func (p *parser) unread(s string) {
	if p.failed == nil && p.loose == 0 {
		s, _, _ = strings.Cut(strings.TrimSpace(s), "\n")
		p.failed = &UnreadError{Near: s[:min(len(s), 200)]}
	}
}

type parser struct {
	out   []Command
	vars  map[string]string
	alias map[string]string
	pipe  int
	work  int // bytes read, over all nested scripts
	// failed is set if any part could not be read.
	failed *UnreadError
	loose  int // above 0 while reading text that need not be shell
	at     int // where the outermost command being read starts
	// Limits on the length of the source and on len(out).
	input, commands int
}

// lexer reads one script.
type lexer struct {
	p     *parser
	s     string
	i     int
	depth int
	dir   string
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
}

type group struct {
	paren, choice bool // opened by ( or by case
	at, out       int  // start in the source, and in p.out
	pipe, stage   int
	body          string
}

type pendingDoc struct {
	delim  string
	strip  bool
	quoted bool
	cmd    int // index in p.out, or -1 for the command being read
}

func (p *parser) script(src string, depth int, dir string) error {
	return p.scriptIn(src, "", depth, dir)
}

// scriptIn reads a script whose standard input is known.
func (p *parser) scriptIn(src, in string, depth int, dir string) error {
	p.work += len(src)
	if depth > maxDepth || p.work > 4*p.input {
		p.unread(src)
		return ErrTooComplex
	}
	l := &lexer{p: p, s: src, depth: depth, dir: dir, in: in, pipe: p.newPipe()}
	err := l.run()
	if err != nil {
		at := min(l.i, len(src))
		p.unread(src[strings.LastIndexByte(src[:at], '\n')+1:])
		// Keep the command that was being read.
		if args, assign := unwrap(l.cur.Args); len(args)+len(assign)+len(l.cur.Assign) > 0 && len(p.out) < p.commands {
			c := l.cur
			c.Args, c.Assign = args, append(c.Assign, assign...)
			c.Pipe, c.Stage, c.Dir, c.Depth, c.At = l.pipe, l.stage, l.dir, l.depth, p.at
			p.out = append(p.out, c)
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
			if err := l.readDocs(); err != nil {
				return err
			}
		case c == '#':
			for l.i < len(l.s) && l.s[l.i] != '\n' {
				l.i++
			}
		case c == '(' && len(l.cur.Args)+len(l.cur.Assign)+len(l.cur.Redirs) == 0 && l.closed == nil:
			l.open(group{paren: true, at: l.i})
			l.i++
		case c == ';' || c == '(' || c == ')':
			at := l.i
			l.i++
			if err := l.end(false); err != nil {
				return err
			}
			if n := len(l.groups); c == ')' && n > 0 && !l.groups[n-1].choice {
				l.close(true, at)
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
			if l.i < len(l.s) && l.s[l.i] == '&' {
				l.i++
			}
			if err := l.end(false); err != nil {
				return err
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
		case (c == '<' || c == '>') && !strings.HasPrefix(l.s[l.i+1:], "("):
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

// operator reads a redirection that starts at < or >.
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
	case strings.HasPrefix(rest, "<<"):
		l.i += 2
		strip := strings.HasPrefix(l.s[l.i:], "-")
		if strip {
			l.i++
		}
		w, _, err := l.nextWord()
		if err != nil || w.Text == "" {
			return ErrTooComplex
		}
		l.docs = append(l.docs, pendingDoc{delim: w.Text, strip: strip, quoted: w.Quoted, cmd: -1})
		return nil
	}
	for _, op := range []string{">>", ">|", ">&", "<>", "<&", ">", "<"} {
		if strings.HasPrefix(rest, op) {
			l.i += len(op)
			return l.redir(op)
		}
	}
	return ErrTooComplex
}

func (l *lexer) redir(op string) error {
	w, _, err := l.nextWord()
	if err != nil {
		return err
	}
	l.cur.Redirs = append(l.cur.Redirs, Redir{Op: op, Target: w})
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
	if raw := l.s[start:l.i]; l.i < len(l.s) && (l.s[l.i] == '<' || l.s[l.i] == '>') && len(raw) > 2 && raw[0] == '{' && raw[len(raw)-1] == '}' && isName(raw[1:len(raw)-1]) {
		return nil // {fd}>file
	}
	if len(l.cur.Args) == 0 && len(extra) == 0 {
		if name, val, ok := assignment(l.s[start:l.i], w.Text); ok {
			l.cur.Assign = append(l.cur.Assign, name+"="+val)
			if len(val) <= maxValue {
				l.p.vars[name] = val
			}
			return nil
		}
	}
	l.cur.Args = append(l.cur.Args, w)
	l.cur.Args = append(l.cur.Args, extra...)
	if len(l.cur.Args) > 4096 {
		return ErrTooComplex
	}
	return nil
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
	flush := func() {
		w.Text = b.String()
		words = append(words, w)
		w = Word{}
		b.Reset()
	}
	begin := l.i
loop:
	for l.i < len(l.s) {
		if b.Len() > maxInput {
			return w, nil, ErrTooComplex
		}
		c := l.s[l.i]
		switch c {
		case ' ', '\t', '\r', '\n', ';', '&', '|', ')':
			break loop
		case '(':
			break loop
		case '<', '>':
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
	for l.i < len(l.s) {
		if b.Len() > maxInput {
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
		end, err := closingBrace(rest)
		if err != nil {
			return "", err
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
		if !known {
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
	sub := &lexer{p: l.p, s: s, depth: l.depth, dir: l.dir}
	var b strings.Builder
	err := sub.doubleQuoted(&b, 0)
	l.cur.Subs = append(l.cur.Subs, sub.cur.Subs...)
	return b.String(), err
}

// closingBrace finds the } that ends ${...}; s starts at the {.
func closingBrace(s string) (int, error) {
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

// closing finds the ) that matches the ( at i.
func closing(s string, i int) (int, error) {
	depth, docs := 0, 0
	for ; i < len(s); i++ {
		switch s[i] {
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
					e, err := closing(s, i+1)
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
				return 0, ErrTooComplex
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
	if l.p.script(src, l.depth+1, l.dir) != nil {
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
			sub := &lexer{p: l.p, s: text, depth: l.depth, dir: l.dir}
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
		l.given(&c)
	}
}

// given reads what c runs of its input, or passes on to scripts inside it.
func (l *lexer) given(c *Command) {
	if c.Input == "" && output(c) == "" {
		return
	}
	out, loose := inputScripts(c)
	l.runAll(c.Dir, out, loose)
	if c.body != "" && c.Input != "" {
		_ = l.p.scriptIn(c.body, c.Input, l.depth+1, c.Dir)
	}
	for _, w := range c.Args {
		if w.into != "" {
			_ = l.p.scriptIn(w.into, output(c), l.depth+1, c.Dir)
		}
	}
	for _, r := range c.Redirs {
		if r.Target.into != "" {
			_ = l.p.scriptIn(r.Target.into, output(c), l.depth+1, c.Dir)
		}
	}
}

func (l *lexer) open(g group) {
	g.out, g.pipe, g.stage = len(l.p.out), l.pipe, l.stage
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
}

// openers and closers of loops and groups.
var openers = map[string]bool{"{": true, "while": true, "until": true, "for": true, "foreach": true, "select": true, "if": true, "case": true}
var closers = map[string]bool{"}": true, "done": true, "end": true, "fi": true, "esac": true}

// nest follows the groups that the first words of a command open and close.
func (l *lexer) nest(words []Word) {
	for _, w := range words {
		switch {
		case w.Quoted:
			return
		case closers[w.Text]:
			l.close(false, l.from)
		case openers[w.Text]:
			l.closed = nil
			l.open(group{choice: w.Text == "case", at: l.from})
		case !keywords[w.Text]:
			return
		}
	}
}

// runAll reads scripts that a command in dir runs.
func (l *lexer) runAll(dir string, out, loose []string) {
	for _, s := range out {
		if strings.TrimSpace(s) != "" {
			_ = l.p.script(s, l.depth+1, dir) // notes a failure itself
		}
	}
	l.p.loose++
	for _, s := range loose {
		_ = l.p.script(s, l.depth+1, dir)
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
	c.Args, c.Assign = args, append(c.Assign, assign...)
	if len(c.Args) == 0 && len(c.Redirs) == 0 && len(c.Subs) == 0 && len(c.Assign) == 0 && c.Heredoc == "" && len(l.docs) == 0 && c.body == "" {
		return nil
	}
	if len(l.p.out) >= l.p.commands {
		return ErrTooComplex
	}
	c.Pipe, c.Stage, c.Dir, c.Depth, c.At = l.pipe, l.stage, l.dir, l.depth, l.p.at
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
			c.Input = output(p)
			break
		}
	}
	l.p.out = append(l.p.out, c)
	at := len(l.p.out) - 1
	for i := range l.docs {
		if l.docs[i].cmd < 0 {
			l.docs[i].cmd = at
		}
	}
	switch c.Name() {
	case "export", "declare", "local", "readonly", "typeset":
		for _, a := range c.Args[1:] {
			if n, v, ok := strings.Cut(a.Text, "="); ok && isName(n) && len(v) <= maxValue {
				l.p.vars[n] = v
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
	}
	if c.Name() == "read" && c.Input != "" && len(c.Input) <= maxValue {
		for _, a := range c.Args[1:] {
			if isName(a.Text) { // every line, for a loop
				l.p.vars[a.Text] = strings.TrimSuffix(c.Input, "\n")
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
			_ = l.p.script(v+" "+quoted(c.Args[1:]), l.depth+1, c.Dir)
			l.p.alias[c.Args[0].Text] = v
		}
	}
	out, loose := scripts(&c, all)
	l.runAll(c.Dir, out, loose)
	l.given(&c)
	return nil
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
