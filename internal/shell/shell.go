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
)

// ErrTooComplex means the input is over a limit or not valid shell. The
// caller must fall back to matching the raw text.
var ErrTooComplex = errors.New("shell: cannot parse")

// Word is one argument with its quotes removed. $HOME becomes ~.
type Word struct {
	Text   string
	Quoted bool // some part was quoted, so spaces in Text are literal
	Glob   bool // holds an unquoted *, ? or [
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
	// Pipe identifies the pipeline; Stage is the position in it.
	Pipe, Stage int
	// Dir is the last directory a preceding `cd` moved to, "" if none.
	Dir string
	// Subs are the pipelines substituted into this command, by Pipe.
	Subs []int
	// Depth is how deep in nested strings and substitutions it was found.
	Depth int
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
func Parse(src string) ([]Command, error) {
	if len(src) > maxInput {
		return nil, ErrTooComplex
	}
	p := &parser{vars: map[string]string{}}
	if err := p.script(src, 0, ""); err != nil {
		return nil, err
	}
	return p.out, nil
}

type parser struct {
	out  []Command
	vars map[string]string
	pipe int
	work int // bytes read, over all nested scripts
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
}

type pendingDoc struct {
	delim  string
	strip  bool
	quoted bool
	cmd    int // index in p.out, or -1 for the command being read
}

func (p *parser) script(src string, depth int, dir string) error {
	p.work += len(src)
	if depth > maxDepth || p.work > 4*maxInput {
		return ErrTooComplex
	}
	l := &lexer{p: p, s: src, depth: depth, dir: dir, pipe: p.newPipe()}
	return l.run()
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
		case c == ';' || c == '(' || c == ')':
			l.i++
			if err := l.end(false); err != nil {
				return err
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
	w, extra, err := l.word()
	if err != nil {
		return err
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
	if eq <= 0 || !isName(strings.TrimSuffix(raw[:eq], "+")) {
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
			if _, err := l.substitution(); err != nil {
				return w, nil, err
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
		case c == 'x':
			b.WriteByte(l.number(16, 2, 0))
		case c >= '0' && c <= '7':
			b.WriteByte(l.number(8, 2, int(c-'0')))
		default:
			b.WriteByte(c)
		}
	}
	return ErrTooComplex
}

func (l *lexer) number(radix, digits, v int) byte {
	for ; digits > 0 && l.i < len(l.s); digits-- {
		d := strings.IndexByte("0123456789abcdef", l.s[l.i]|0x20)
		if d < 0 || d >= radix {
			break
		}
		v = v*radix + d
		l.i++
	}
	return byte(v)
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
		end := strings.Index(rest, "))")
		if end < 0 {
			return "", ErrTooComplex
		}
		l.i += end + 2
		return "0", nil
	case strings.HasPrefix(rest, "("):
		return l.substitution()
	case strings.HasPrefix(rest, "{"):
		end := strings.IndexByte(rest, '}')
		if end < 0 {
			return "", ErrTooComplex
		}
		body := rest[1:end]
		l.i += end + 1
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
	if err := l.p.script(src, l.depth+1, l.dir); err != nil {
		return "", err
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
			if runsStdin(t) {
				if err := l.p.script(text, l.depth+1, t.Dir); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// end finishes the current command. piped is true at a | operator.
func (l *lexer) end(piped bool) error {
	c := l.cur
	l.cur = Command{}
	defer func() {
		if piped {
			l.stage++
		} else {
			l.stage, l.pipe = 0, l.p.newPipe()
		}
	}()
	c.Args = unwrap(c.Args)
	if len(c.Args) == 0 && len(c.Redirs) == 0 && len(c.Subs) == 0 && len(c.Assign) == 0 && c.Heredoc == "" && len(l.docs) == 0 {
		return nil
	}
	if len(l.p.out) >= maxCommands {
		return ErrTooComplex
	}
	c.Pipe, c.Stage, c.Dir, c.Depth = l.pipe, l.stage, l.dir, l.depth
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
	for _, s := range l.scripts(&c) {
		if err := l.p.script(s, l.depth+1, c.Dir); err != nil {
			return err
		}
	}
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

var shells = map[string]bool{"sh": true, "bash": true, "zsh": true, "dash": true, "ksh": true, "ash": true, "fish": true}

// IsShell reports whether name is a command interpreter.
func IsShell(name string) bool { return shells[name] }

// runsStdin reports whether c reads commands from its standard input.
func runsStdin(c *Command) bool {
	if c.Name() == "ssh" {
		return true
	}
	if !shells[c.Name()] {
		return false
	}
	for _, a := range c.Args[1:] {
		if a.Text == "-s" || a.Text == "-" {
			return true
		}
		if !strings.HasPrefix(a.Text, "-") || strings.HasPrefix(a.Text, "-c") {
			return false
		}
	}
	return true
}

// RunsStdin reports whether c executes what is piped into it.
func (c *Command) RunsStdin() bool { return runsStdin(c) }

// scripts returns the strings that c would itself run as shell commands.
func (l *lexer) scripts(c *Command) []string {
	var out []string
	name := c.Name()
	texts := func(ws []Word) string {
		t := make([]string, len(ws))
		for i, w := range ws {
			t[i] = w.Text
		}
		return strings.Join(t, " ")
	}
	if name == "eval" {
		return []string{texts(c.Args[1:])}
	}
	for i, a := range c.Args {
		// sh -c '...', also behind docker exec, su, nsenter and the like.
		if shells[base(a.Text)] || (i == 0 && name == "su") {
			for j := i + 1; j < len(c.Args); j++ {
				t := c.Args[j].Text
				if !strings.HasPrefix(t, "-") && name != "su" {
					break
				}
				if t == "--command" || strings.HasPrefix(t, "-") && !strings.HasPrefix(t, "--") && strings.HasSuffix(t, "c") {
					if j+1 < len(c.Args) {
						out = append(out, c.Args[j+1].Text)
					}
					break
				}
			}
			break
		}
	}
	if name == "ssh" {
		skip := false
		for i, a := range c.Args[1:] {
			switch {
			case skip:
				skip = false
			case strings.HasPrefix(a.Text, "-"):
				skip = len(a.Text) == 2 && strings.Contains("bcDEeFIiJLlmOopQRSWw", a.Text[1:])
			default:
				if rest := c.Args[i+2:]; len(rest) > 0 {
					out = append(out, texts(rest))
				}
				return out
			}
		}
	}
	if c.Heredoc != "" && runsStdin(c) { // sh <<< '...'
		out = append(out, c.Heredoc)
	}
	// echo '...' | sh
	if l.stage > 0 && runsStdin(c) {
		for i := range l.p.out {
			prev := &l.p.out[i]
			if prev.Pipe == l.pipe && prev.Stage == l.stage-1 {
				if n := prev.Name(); n == "echo" || n == "printf" {
					out = append(out, texts(prev.Args[1:]))
				}
				out = append(out, prev.Heredoc)
			}
		}
	}
	return out
}

// wrappers run the command that follows them. The value lists the flags
// that take an argument.
var wrappers = map[string]string{
	"sudo": "ugpCThrtRDU", "doas": "uC", "env": "uCS", "command": "", "builtin": "", "exec": "a", "nohup": "",
	"time": "fo", "nice": "n", "ionice": "cnp", "timeout": "ks", "gtimeout": "ks", "stdbuf": "ioe", "setsid": "",
	"caffeinate": "tw", "xargs": "IiLnPsdEa", "busybox": "", "toybox": "", "unbuffer": "", "chroot": "",
}

var keywords = map[string]bool{"if": true, "then": true, "elif": true, "else": true, "do": true, "while": true, "until": true, "!": true, "{": true, "}": true, "fi": true, "done": true, "esac": true}

// unwrap drops keywords and wrappers, so Args[0] is what really runs. xargs
// is kept as a trailing marker because its input matters: see XArgs.
func unwrap(args []Word) []Word {
	viaXargs := false
	for len(args) > 0 {
		if keywords[args[0].Text] && !args[0].Quoted {
			args = args[1:]
			continue
		}
		name := base(args[0].Text)
		flags, ok := wrappers[name]
		if !ok || len(args) == 1 {
			break
		}
		rest := args[1:]
		for len(rest) > 0 {
			t := rest[0].Text
			if n, _, ok := strings.Cut(t, "="); ok && isName(n) && (name == "env" || name == "sudo") {
				rest = rest[1:]
				continue
			}
			if !strings.HasPrefix(t, "-") || t == "-" {
				break
			}
			rest = rest[1:]
			if t == "--" {
				break
			}
			if len(t) == 2 && strings.Contains(flags, t[1:]) && len(rest) > 0 {
				rest = rest[1:]
			}
		}
		if (name == "timeout" || name == "gtimeout" || name == "chroot") && len(rest) > 0 {
			rest = rest[1:] // the duration, or the new root
		}
		if len(rest) == 0 {
			break
		}
		if name == "xargs" {
			viaXargs = true
		}
		args = rest
	}
	if viaXargs {
		args = append(append([]Word{}, args...), Word{Text: XArgs})
	}
	return args
}

// XArgs is appended to a command that xargs runs: more arguments arrive from
// the previous stage of the pipeline.
const XArgs = "\x00xargs"
