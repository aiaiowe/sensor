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

// pyFlow follows a value through Python code: from where it comes in, through
// variables, attributes, the code's own functions and what they return, to the
// calls that use it. It stands beside pyRunsDecoded and takes nothing from it.
// Where it cannot tell, it says no, because its answers refuse a command.
type pyFlow struct {
	exact     map[string]bool // see exactly
	src, code string          // code is src with comments and strings blanked, byte for byte
	enters    *regexp.Regexp
	names     map[string]bool // ".x" for an attribute, "x" for anything else, "3:x" for one of the function at 3
	*pyShape
	in      *pyScope // where the text stands that is looked at
	sets    map[string][]pySet
	sockets []string       // names of connections
	into    *regexp.Regexp // calls that put a value into a list or a dictionary
	left    int            // bytes that may still be looked at
	own     bool           // the file is in a folder that the code made
}

const maxFlow = 256 << 10 // bytes of code that are followed

var (
	rePyCast  = regexp.MustCompile(`\b(?:len|int|float|bool|ord|hash|type|isinstance)\s*\([^()]*\)`)
	rePyIndex = regexp.MustCompile(`([\w\])])\s*(?:\.\s*get\s*\([^()\[\]]*\)|\[[^()\[\]]*\])`)
	rePyKey   = regexp.MustCompile(`([(,]\s*)[A-Za-z_]\w*\s*=([^=]|$)`)
	rePyDef   = regexp.MustCompile(`^([ \t]*)(?:async\s+)?def\s+(\w+)\s*\(`)
	rePyLead  = regexp.MustCompile(`^\s*`)
	rePyParam = regexp.MustCompile(`^\s*\**\s*([A-Za-z_]\w*)`)
)

// newPyFlow follows what matches enters. ok is false if the code cannot be read.
func newPyFlow(src string, enters *regexp.Regexp) (f *pyFlow, ok bool) {
	if len(src) > maxFlow {
		return nil, false
	}
	code, ok := pyCode(src)
	if !ok {
		return nil, false
	}
	f = &pyFlow{src: src, code: code, enters: enters, into: rePyInto, names: map[string]bool{}, left: 2 << 20, pyShape: newPyShape(code)}
	if enters.MatchString(code) {
		f.follow()
	}
	return f, true
}

// holds reports text that carries the value. A length, a comparison with a
// number or the entry of a fixed table that the value picks is not the value.
func (f *pyFlow) holds(s string) bool {
	if f.left -= len(s); f.left < 0 {
		return false
	}
	if f.enters.MatchString(s) && f.enters.MatchString(bareTables(s)) {
		return true
	}
	if !f.named(s) { // most statements, so this comes before the slow part
		return false
	}
	if strings.Contains(s, "(") {
		s = rePyCast.ReplaceAllString(s, "0")
	}
	s = bareTables(s)
	if strings.ContainsAny(s, "(,") && strings.Contains(s, "=") {
		s = rePyKey.ReplaceAllString(s, "$1$2")
	}
	return f.named(s)
}

var rePyTable = regexp.MustCompile(`[\w\])](?:\s*\.\s*get\s*\(|\[)`)

var rePyWhich = regexp.MustCompile(`\bif\b[^,;\[\]{}]*\belse\b`)

// bareTables takes out what only picks a value: x in TABLE[x], and in
// "a if x else b".
func bareTables(s string) string {
	for from := 0; from < len(s) && hasAny(s[from:], "[", "get"); {
		m := rePyTable.FindStringIndex(s[from:])
		if m == nil {
			break
		}
		open := from + m[1] - 1
		n := len(inBrackets(s, open))
		s = s[:from+m[0]+1] + s[min(len(s), open+n+2):]
		from += m[0]
		if from > 1<<12 { // long statements: the rest as it is
			break
		}
	}
	if !strings.Contains(s, "else") {
		return s
	}
	return rePyWhich.ReplaceAllString(s, "else")
}

// named reports one of the names in s.
func (f *pyFlow) named(s string) bool {
	for i := 0; len(f.names) > 0 && i < len(s); i++ {
		if !inName(s[i]) {
			continue
		}
		at := i
		for i < len(s) && inName(s[i]) {
			i++
		}
		if n := attribute(s, at) + s[at:i]; f.names[f.key(n)] {
			return true
		}
	}
	return false
}

// attribute is "." if the name at at belongs to something else.
func attribute(s string, at int) string {
	if strings.HasSuffix(strings.TrimRight(s[:at], " \t"), ".") {
		return "."
	}
	return ""
}

// take marks the names on the left of an assignment.
func (f *pyFlow) take(to string) {
	for _, n := range pyNames(to) {
		f.mark(n)
	}
}

// pyNames are the names in a, self.b, (c, d).
func pyNames(to string) (out []string) {
	to, _, _ = strings.Cut(to, ":") // x: str = ...
	for _, t := range strings.Split(strings.Trim(strings.TrimSpace(to), "()[]"), ",") {
		if hasAny(t, "[", "get") {
			t = rePyIndex.ReplaceAllString(t, "$1")
		}
		if m := rePyWord.FindAllStringIndex(t, -1); m != nil {
			last := m[len(m)-1]
			out = append(out, attribute(t, last[0])+t[last[0]:last[1]])
		}
	}
	return out
}

// pyScope is a function: a name that it sets or takes as an argument is
// another one than the same name outside.
// pyShape is what does not depend on the value: worked out once for a text.
type pyShape struct {
	cuts   []pyCut
	places []*pyScope // the functions, by where they start
	lines  []pyLine
}

// pyCut is a statement. in is the function around it, and def the one that it
// starts.
type pyCut struct {
	from, to int
	in, def  *pyScope
}

// pyLine is a line and how deep it is indented, or -1 inside a loop.
type pyLine struct{ from, depth int }

type pyScope struct {
	id       string
	from, to int
	depth    int
	outer    *pyScope
	own      map[string]bool
}

// pySet is an assignment to a name.
type pySet struct {
	at, depth int
	holds     bool
}

// key is the name as it is kept in names, seen from f.in.
func (f *pyFlow) key(n string) string {
	if n[0] == '.' {
		return n
	}
	for p := f.in; p != nil; p = p.outer {
		if p.own[n] {
			return p.id + n
		}
	}
	return n
}

// at says where in the code the text stands that is looked at next.
func (f *pyFlow) at(i int) {
	k, ok := slices.BinarySearchFunc(f.cuts, i, func(c pyCut, at int) int { return c.from - at })
	if !ok {
		k--
	}
	f.in = nil
	if k < 0 {
		return
	}
	if c := f.cuts[k]; c.def != nil && i >= c.def.from {
		f.in = c.def
	} else {
		f.in = c.in
	}
}

func (f *pyFlow) mark(n string) { f.names[f.key(n)] = true }

// gone reports that the names in s are something else where the call at i
// stands: set to it before, in the same block, or set to the value only
// after. In a loop, before and after mean nothing.
func (f *pyFlow) gone(s string, i int) bool {
	if f.enters.MatchString(s) {
		return false
	}
	depth := f.block(i)
	if depth < 0 {
		return false
	}
	some := false
	for _, w := range rePyWord.FindAllStringIndex(s, -1) {
		n := attribute(s, w[0]) + s[w[0]:w[1]]
		k := f.key(n)
		if !f.names[k] {
			continue
		}
		some = true
		if n[0] == '.' || f.in != nil && k == n || len(f.sets[k]) == 0 {
			return false // set in another place
		}
		still := f.sets[k][0].at < 0 // an argument
		for _, t := range f.sets[k] {
			if t.at < 0 || t.at > i {
				continue
			}
			if t.holds {
				still = true
			} else if t.depth <= depth {
				still = false
			}
		}
		if still {
			return false
		}
	}
	return some
}

// block is how deep the line at i is indented, or -1 inside a loop.
func (f *pyFlow) block(i int) int {
	k, ok := slices.BinarySearchFunc(f.lines, i, func(l pyLine, at int) int { return l.from - at })
	if !ok {
		k--
	}
	if k < 0 {
		return 0
	}
	return f.lines[k].depth
}

// blocks fills lines.
func (p *pyShape) blocks(code string) {
	type open struct {
		depth int
		loop  bool
	}
	var in []open
	for from := 0; from <= len(code); {
		l, _, _ := strings.Cut(code[from:], "\n")
		if t := strings.TrimLeft(l, " \t"); strings.TrimSpace(t) != "" {
			d := len(l) - len(t)
			for len(in) > 0 && in[len(in)-1].depth >= d {
				in = in[:len(in)-1]
			}
			loop := len(in) > 0 && in[len(in)-1].loop
			if strings.HasPrefix(t, "for ") || strings.HasPrefix(t, "while ") || strings.HasPrefix(t, "while(") || strings.HasPrefix(t, "async for ") {
				loop = true
			}
			depth := d
			if loop {
				depth = -1
			}
			p.lines = append(p.lines, pyLine{from, depth})
			in = append(in, open{d, loop && !strings.HasPrefix(t, "def ") && !strings.HasPrefix(t, "async def ")})
		}
		from += len(l) + 1
	}
}

// scopes finds the functions and the names that each one sets.
func newPyShape(code string) *pyShape {
	f := &pyShape{}
	f.blocks(code)
	var open []*pyScope
	i := 0
	for _, p := range pyStatements(code) {
		from := i
		i += len(p) + 1
		f.cuts = append(f.cuts, pyCut{from: from, to: from + len(p)})
		line := strings.TrimLeft(p, "\r\n")
		if strings.TrimSpace(line) == "" {
			continue
		}
		depth := len(rePyLead.FindString(line))
		follows := from > 0 && code[from-1] == ';'
		for len(open) > 0 && !follows && depth <= open[len(open)-1].depth {
			open[len(open)-1].to = from
			open = open[:len(open)-1]
		}
		var in *pyScope
		if len(open) > 0 {
			in = open[len(open)-1]
		}
		f.cuts[len(f.cuts)-1].in = in
		if rePyDef.MatchString(line) {
			d := &pyScope{id: strconv.Itoa(from) + ":", from: from + strings.IndexByte(p, '('), to: len(code), depth: depth, outer: in, own: map[string]bool{}}
			for _, a := range pyList(inBrackets(p, strings.IndexByte(p, '('))) {
				if n := rePyParam.FindStringSubmatch(a); n != nil {
					d.own[n[1]] = true
				}
			}
			f.places = append(f.places, d)
			open = append(open, d)
			f.cuts[len(f.cuts)-1].def = d
			continue
		}
		if in == nil {
			continue
		}
		t := strings.TrimSpace(line)
		if strings.HasPrefix(t, "global ") || strings.HasPrefix(t, "nonlocal ") {
			for _, n := range rePyWord.FindAllString(t, -1)[1:] {
				in.own[n] = false
			}
			continue
		}
		for _, n := range pyTargets(p) {
			if _, set := in.own[n]; !set && n[0] != '.' {
				in.own[n] = true
			}
		}
	}
	return f
}

// pyTargets are the names that a statement gives a value.
func pyTargets(p string) (out []string) {
	if m := rePyFor.FindStringSubmatch(p); m != nil {
		out = pyNames(m[1])
	} else if at := assignment(p); at > 0 {
		for {
			out = append(out, pyNames(strings.TrimRight(p[:at], "+-*/|&%"))...)
			p = p[at+1:]
			if at = assignment(p); at <= 0 { // a = b = c
				break
			}
		}
	}
	for _, m := range rePyWalrus.FindAllStringSubmatch(p, -1) {
		out = append(out, m[1])
	}
	for _, m := range rePyAs.FindAllStringSubmatch(p, -1) {
		out = append(out, m[1])
	}
	return out
}

type pyDef struct {
	name   string
	params []string
	in     *pyScope
	calls  *regexp.Regexp // made when it is needed
}

func (f *pyFlow) follow() {
	if f.pyShape == nil {
		f.pyShape = newPyShape(f.code)
	}
	parts := make([]string, len(f.cuts))
	for i, c := range f.cuts {
		parts[i] = f.code[c.from:c.to]
	}
	var defs []*pyDef
	for _, p := range parts {
		m := rePyDef.FindStringSubmatch(strings.TrimLeft(p, "\r\n"))
		if m == nil {
			continue
		}
		d := &pyDef{name: m[2], in: f.places[len(defs)]}
		for i, a := range pyList(inBrackets(p, strings.IndexByte(p, '('))) {
			if n := rePyParam.FindStringSubmatch(a); n != nil {
				if i == 0 && (n[1] == "self" || n[1] == "cls") {
					continue
				}
				d.params = append(d.params, n[1])
			}
		}
		defs = append(defs, d)
	}
	defer f.settle(parts)
	for range 24 {
		n := len(f.names)
		def, depth := "", 0
		i := 0
		for _, p := range parts {
			from := i
			i += len(p) + 1
			line := strings.TrimLeft(p, "\r\n")
			if m := rePyDef.FindStringSubmatch(line); m != nil {
				def, depth = m[2], len(m[1])
				k := strings.LastIndex(line, "):")
				if k < 0 || strings.TrimSpace(line[k+2:]) == "" {
					continue
				}
				f.at(from + len(p) - 1) // def f(x): return x
			} else {
				if strings.TrimSpace(line) != "" && len(rePyLead.FindString(line)) <= depth {
					def = ""
				}
				f.at(from + len(p) - len(line))
			}
			if !f.holds(p) {
				continue
			}
			for _, re := range []*regexp.Regexp{rePyWalrus, f.into} {
				for _, m := range re.FindAllStringSubmatchIndex(p, -1) {
					if f.holds(p[m[1]:]) {
						f.mark(attribute(p, m[2]) + p[m[2]:m[3]])
					}
				}
			}
			for _, m := range rePyAs.FindAllStringSubmatch(p, -1) {
				f.mark(m[1])
			}
			if def != "" && strings.HasPrefix(strings.TrimSpace(line), "return") {
				f.names[def], f.names["."+def] = true, true
			}
			if m := rePyFor.FindStringSubmatch(p); m != nil {
				if _, over, _ := strings.Cut(p, " in "); f.holds(over) {
					f.take(m[1])
				}
			} else if at := assignment(p); at > 0 && f.holds(p[at:]) {
				f.take(strings.TrimRight(p[:at], "+-*/|&%"))
			}
			for _, d := range defs {
				if !strings.Contains(p, d.name) {
					continue
				}
				if d.calls == nil {
					d.calls = regexp.MustCompile(`\b` + d.name + `\s*\(`)
				}
				for _, m := range d.calls.FindAllStringIndex(p, -1) {
					if strings.HasSuffix(strings.TrimRight(p[:m[0]], " \t"), "def") {
						continue
					}
					for i, a := range pyList(inBrackets(p, m[1]-1)) {
						name := ""
						if k := assignment(a); k > 0 {
							name = strings.TrimSpace(a[:k])
						} else if i < len(d.params) {
							name = d.params[i]
						}
						if slices.Contains(d.params, name) && f.holds(a) {
							f.names[d.in.id+name] = true
						}
					}
				}
			}
		}
		if len(f.names) == n {
			return
		}
	}
}

// settle notes which assignments give a name the value, and which another.
func (f *pyFlow) settle(parts []string) {
	f.sets = map[string][]pySet{}
	for _, d := range f.places {
		for n := range d.own {
			if f.names[d.id+n] {
				head := f.code[d.from:]
				if slices.ContainsFunc(pyList(inBrackets(head, 0)), func(a string) bool { m := rePyParam.FindStringSubmatch(a); return m != nil && m[1] == n }) {
					f.sets[d.id+n] = []pySet{{at: -1, holds: true}}
				}
			}
		}
	}
	i := 0
	for _, p := range parts {
		line := strings.TrimLeft(p, "\r\n")
		at := i + len(p) - len(line)
		i += len(p) + 1
		if rePyDef.MatchString(line) {
			continue
		}
		f.at(at)
		for _, n := range pyTargets(p) {
			if k := f.key(n); f.names[k] {
				// Added to what it held, it still holds it.
				holds := f.holds(p) || strings.Contains(p, "+=")
				if a := assignment(p); a > 0 && !strings.Contains(p, "+=") && !rePyWalrus.MatchString(p) {
					holds = f.holds(p[a:])
				}
				f.sets[k] = append(f.sets[k], pySet{at: at, depth: max(0, f.block(at)), holds: holds})
			}
		}
		for _, m := range f.into.FindAllStringSubmatch(p, -1) {
			if k := f.key(m[1]); f.names[k] && f.holds(p) {
				f.sets[k] = append(f.sets[k], pySet{at: at, holds: true})
			}
		}
	}
	f.in = nil
}

// pyList splits the arguments of a call.
func pyList(s string) (out []string) {
	for len(s) > 0 {
		a := firstOf(s)
		out = append(out, a)
		if len(a) >= len(s) {
			break
		}
		s = s[len(a)+1:]
	}
	return out
}

// pyArg is one argument, and where it starts in the code.
type pyArg struct {
	name, text string
	at         int
}

// args are the arguments of the call whose bracket is at at.
func (f *pyFlow) args(at int) (out []pyArg) {
	in := inBrackets(f.code, at)
	if f.left -= len(in); f.left < 0 {
		return nil
	}
	at++
	for _, a := range pyList(in) {
		next := at + len(a) + 1
		x := pyArg{text: a, at: at}
		if k := assignment(a); k > 0 && rePyWord.FindString(a) == strings.TrimSpace(a[:k]) {
			x = pyArg{name: strings.TrimSpace(a[:k]), text: a[k+1:], at: at + k + 1}
		}
		lead := len(x.text) - len(strings.TrimLeft(x.text, " \t\r\n"))
		x.text, x.at = strings.TrimSpace(x.text), x.at+lead
		out = append(out, x)
		at = next
	}
	return out
}

// written is how the source spells an argument, with its strings.
func (f *pyFlow) written(a pyArg) string { return f.src[a.at:min(len(f.src), a.at+len(a.text))] }

// ---- a shell on the other end of a connection ----

var (
	rePyNetwork = regexp.MustCompile(`\bsocket\b|\bsocketserver\b|\basyncio\b|\btelnetlib\b`)
	rePyJoined  = regexp.MustCompile(`\.\s*(?:connect|connect_ex|accept|listen|makefile)\s*\(|\bcreate_connection\s*\(|\bcreate_server\s*\(|\bopen_connection\s*\(|\bstart_server\s*\(|\b\w*RequestHandler\b|\bTelnet\s*\(`)
	rePyReceive = regexp.MustCompile(`\.\s*(?:recv|recv_into|read_until|read_some|read_very_eager|recvfrom|recvmsg|sock_recv|sock_recvfrom|makefile)\s*\(|\bopen_connection\s*\(|\brfile\s*\.\s*read\w*\s*\(|\breader\s*\.\s*read\w*\s*\(`)
	rePyProgram = regexp.MustCompile(`\b(?:system|popen|Popen|getoutput|getstatusoutput|check_call|check_output|exec[lv]p?e?|posix_spawnp?|spawn[lv]p?e?|create_subprocess_(?:shell|exec))\s*\(`)
	rePyRunCall = regexp.MustCompile(`\b(\w+)\s*\.\s*(?:run|call|spawn)\s*\(`)
	rePySubAs   = regexp.MustCompile(`\bimport\s+(?:[\w., ]+,\s*)?(?:subprocess|pexpect|pty)\s+as\s+(\w+)`)
	rePyBare    = regexp.MustCompile(`\bfrom\s+(?:subprocess|os)\s+import\s+([^\n;]+)`)
	rePyOther   = regexp.MustCompile(`\b(\w+)\s*=\s*(?:os|subprocess)\s*\.\s*(?:system|popen|Popen|run|call|check_call|check_output|getoutput)\s*(?:[\n;]|$)`)
	rePyIsShell = regexp.MustCompile(`^[a-zA-Z]{0,2}["']{1,3}(?:/[\w./-]*/)?(?:(?:ba|z|da|k|fi)?sh|cmd(?:\.exe)?|powershell(?:\.exe)?|pwsh|python[\d.]*|node|perl|ruby|php)["']{1,3}$`)
	rePyCodeOpt = regexp.MustCompile(`^[a-zA-Z]{0,2}["'](?:-\w*[ce]|/[cCkK]|-[Cc]ommand)["']$`)
	rePyWraps   = regexp.MustCompile(`^[a-zA-Z]{0,2}["'](?:/[\w./-]*/)?(?:env|timeout|sudo|doas|nohup|setsid|nice|stdbuf|script|busybox)["']$`)
	// The value starts a command of its own: "cd /tmp; " + x, f"timeout 9 {x}".
	rePyOwnPart   = regexp.MustCompile(`(?:[;&|(]\s*|\n\s*|\b(?:timeout\s+\S+|nohup|env|sudo|exec|eval|-c)\s+)["']{0,3}(?:["']\s*[+%]|\{[^{}]*\}|%s)`)
	rePySockets   = regexp.MustCompile(`\b(\w+)\s*(?:,\s*\w+\s*)?=\s*[\w.]*\b(?:socket\s*\.\s*socket|create_connection|accept|wrap_socket|socket)\s*\(`)
	rePyInto1     = regexp.MustCompile(`\.\s*recv_into\s*\(\s*(\w+)`)
	rePyOwnReader = regexp.MustCompile(`\breader\s*=[^\n]*\.\s*std(?:out|err)\b`)
	rePyPrefix    = regexp.MustCompile(`^[a-zA-Z]{0,2}["']{1,3}(?:\{|["']|\s*(?:/[\w./-]*/)?(?:(?:ba|z|da|k)?sh\s+-\w*c|cmd(?:\.exe)?\s+/[cCkK]|powershell(?:\.exe)?|pwsh|eval|sudo|exec)\b)`)
	rePyShellIn   = regexp.MustCompile(`\bstdin\s*\.\s*write(?:lines)?\s*\(|\bcommunicate\s*\(|\bsendline\s*\(`)
	rePyAnyShel   = regexp.MustCompile(`["'](?:/[\w./-]*/)?(?:(?:ba|z|da|k)?sh|cmd(?:\.exe)?|powershell(?:\.exe)?)["' ]`)
)

// pyRemoteShell finds Python code that runs what arrives over a connection as
// a command, whatever happens to the output: the lines
//
//	c = s.recv(1024)
//	p = subprocess.Popen(c.decode(), shell=True, stdout=subprocess.PIPE)
//
// give the other side this machine as well as dup2 does. at is where the
// command starts. A program that is named in the code and only gets the data
// as an argument or as input is no shell.
func pyRemoteShell(src string) (at int, found bool) {
	if !rePyNetwork.MatchString(src) || !hasAny(src, "recv", "makefile", "rfile", "reader", "open_connection", "read", "stdin") {
		return 0, false
	}
	f, ok := newPyFlow(src, pyReceives(src))
	if !ok || !rePyJoined.MatchString(f.code) {
		return 0, false
	}
	for _, m := range rePySockets.FindAllStringSubmatch(f.code, 16) {
		f.sockets = append(f.sockets, m[1])
	}
	for _, m := range rePyRunsText.FindAllStringIndex(f.code, -1) {
		i := m[1] + len(rePyLead.FindString(f.code[m[1]:]))
		if i < len(f.code) && f.code[i] == '(' {
			f.at(m[0])
			if a := f.args(i); len(a) > 0 && f.holds(a[0].text) && !f.gone(a[0].text, m[0]) {
				return m[0], true
			}
		}
	}
	for _, c := range f.programCalls() {
		f.at(c[0])
		if a := f.args(c[1] - 1); f.runsValue(a) {
			var all []string
			for _, x := range a {
				all = append(all, x.text)
			}
			if f.shellInput(a) || !f.gone(strings.Join(all, ","), c[0]) {
				return c[0], true
			}
		}
	}
	if rePyAnyShel.MatchString(src) {
		for _, m := range rePyShellIn.FindAllStringIndex(f.code, -1) {
			f.at(m[0])
			if a := f.args(m[1] - 1); len(a) > 0 && f.holds(a[0].text) && !f.gone(a[0].text, m[0]) {
				return m[0], true
			}
		}
	}
	return 0, false
}

// pyReceives matches what reads from a connection. A name that is only a file
// elsewhere counts if the code itself makes it a connection.
func pyReceives(src string) *regexp.Regexp {
	extra, usual := "", rePyReceive.String()
	if rePyOwnReader.MatchString(src) { // reader = child.stdout
		usual = strings.Replace(usual, `|\breader\s*\.\s*read\w*\s*\(`, "", 1)
	}
	seen := map[string]bool{}
	for _, m := range rePySockets.FindAllStringSubmatch(src, 16) {
		if !seen[m[1]] {
			seen[m[1]] = true
			extra += `|\b` + m[1] + `\s*\.\s*read\s*\(|\bos\s*\.\s*read\s*\(\s*` + m[1] + `\b`
		}
	}
	for _, m := range rePyInto1.FindAllStringSubmatch(src, 4) {
		extra += `|\b` + m[1] + `\b`
	}
	if extra == "" && usual == rePyReceive.String() {
		return rePyReceive
	}
	return regexp.MustCompile(usual + extra)
}

// shellInput reports a shell that reads its commands from the connection:
// run(["sh"], input=x), Popen("sh", stdin=s).
func (f *pyFlow) shellInput(args []pyArg) bool {
	if len(args) == 0 {
		return false
	}
	first := strings.TrimLeft(f.written(args[0]), "[( ")
	if first, _, _ = strings.Cut(first, ","); !rePyIsShell.MatchString(strings.TrimRight(first, "]) ")) {
		return false
	}
	return slices.ContainsFunc(args, func(a pyArg) bool {
		if a.name == "stdin" {
			w := rePyWord.FindString(a.text)
			return slices.Contains(f.sockets, w)
		}
		return a.name == "input" && f.holds(a.text)
	})
}

// programCalls are the calls that start a program, also under another name.
func (f *pyFlow) programCalls() (out [][]int) {
	out = rePyProgram.FindAllStringIndex(f.code, -1)
	modules := []string{"subprocess", "sp", "pexpect", "pty"}
	for _, m := range rePySubAs.FindAllStringSubmatch(f.code, -1) {
		modules = append(modules, m[1])
	}
	for _, m := range rePyRunCall.FindAllStringSubmatchIndex(f.code, -1) {
		if slices.Contains(modules, f.code[m[2]:m[3]]) {
			out = append(out, m[:2])
		}
	}
	var bare []string
	for _, m := range rePyBare.FindAllStringSubmatch(f.code, -1) {
		for _, n := range strings.Split(strings.Trim(m[1], "() "), ",") {
			w := strings.Fields(n)
			if len(w) == 0 || !slices.Contains([]string{"run", "call", "system", "popen", "Popen", "check_call", "check_output", "getoutput"}, w[0]) {
				continue
			}
			bare = append(bare, w[len(w)-1])
		}
	}
	for _, m := range rePyOther.FindAllStringSubmatch(f.code, -1) {
		bare = append(bare, m[1])
	}
	for _, n := range bare[:min(len(bare), 16)] {
		if rePyWord.FindString(n) != n {
			continue
		}
		for _, m := range regexp.MustCompile(`\b`+n+`\s*\(`).FindAllStringIndex(f.code, -1) {
			if attribute(f.code, m[0]) == "" {
				out = append(out, m)
			}
		}
	}
	return out
}

// runsValue reports a call that starts a program and takes the program, or the
// code for a shell, from the value.
func (f *pyFlow) runsValue(args []pyArg) bool {
	if f.shellInput(args) {
		return true
	}
	i := slices.IndexFunc(args, func(a pyArg) bool { return a.name == "args" || a.name == "cmd" || a.name == "command" })
	if i < 0 {
		i = 0
	}
	if len(args) == 0 || i == 0 && args[0].name != "" && args[0].name != "args" && args[0].name != "cmd" && args[0].name != "command" {
		return false
	}
	a := args[i]
	list := args[i:] // create_subprocess_exec("sh", "-c", x)
	if strings.HasPrefix(a.text, "[") || strings.HasPrefix(a.text, "(") {
		list = nil
		at := a.at + 1
		for _, e := range pyList(inBrackets(a.text, 0)) {
			lead := len(e) - len(strings.TrimLeft(e, " \t\r\n"))
			list = append(list, pyArg{text: strings.TrimSpace(e), at: at + lead})
			at += len(e) + 1
		}
		if len(list) == 0 {
			return false
		}
		a = list[0]
	}
	if len(list) > 1 && rePyWraps.MatchString(f.written(a)) { // ["timeout", "9", "sh", "-c", x]
		k := slices.IndexFunc(list, func(e pyArg) bool { return rePyIsShell.MatchString(f.written(e)) })
		if k < 0 {
			return f.holds(list[1].text)
		}
		list = list[k:]
		a = list[0]
	}
	if !rePyQuoted.MatchString(a.text) {
		return f.holds(a.text)
	}
	if rePyIsShell.MatchString(f.written(a)) {
		code := false
		for _, e := range list[1:] {
			if code && f.holds(e.text) {
				return true
			}
			code = code || rePyCodeOpt.MatchString(f.written(e))
		}
		return false
	}
	// "sh -c " + x and f"{x} 2>&1", but not "ping " + x.
	w := f.written(a)
	return f.holds(a.text) && !strings.Contains(w, "shlex") && (rePyPrefix.MatchString(w) || rePyOwnPart.MatchString(w))
}

// ---- the same in other languages ----

var (
	reNodeGets  = regexp.MustCompile(`\.(?:on|once|addListener|prependListener)\(\s*['"\x60]data['"\x60]\s*,\s*(?:async\s+)?(?:function\s*[\w$]*\s*)?\(?\s*([\w$]+)\s*(\))?|\bfor\s+await\s*\(\s*(?:const|let|var)\s+([\w$]+)\s+of\b`)
	reNodeStart = regexp.MustCompile(`(?:^|[^.\w$])(?:exec|execSync|execFile|execFileSync|spawn|spawnSync|eval)\(\s*([^\n]{1,120})|(?:child_process['"\x60]\s*\)|\bcp|\bchild_?[pP]rocess|\bproc)\s*\.\s*(?:exec|execSync|execFile|execFileSync|spawn|spawnSync)\(\s*([^\n]{1,120})`)
	reNodeSet   = regexp.MustCompile(`([\w$]+)\s*=\s*([^=\n;][^\n;]{0,200})`)
	reNodeLeads = regexp.MustCompile("^(?:String\\(\\s*|\\(\\s*|`\\$\\{\\s*|['\"]{2}\\s*\\+\\s*|['\"][^'\"\\n]*[;&|]\\s*['\"]\\s*\\+\\s*|`[^`\\n]*[;&|]\\s*\\$\\{\\s*)*([\\w$]+)")
	reNodeShC   = regexp.MustCompile("^['\"`](?:/[\\w./-]*/)?(?:ba|z|da|k)?sh['\"`]\\s*,\\s*\\[\\s*['\"`]-\\w*c['\"`]\\s*,\\s*([\\w$]+)")
	reNodeChild = regexp.MustCompile(`(?:\.std(?:out|err)|\bprocess\.stdin)\s*$`)
	reRubyGets  = regexp.MustCompile(`\b(\w+)\s*=\s*(\w+)\.(?:gets|recv|readline|readpartial|read|sysread)\b|\b()(\w+)\.(?:each_line|each)\s*(?:\{|do)\s*\|\s*(\w+)`)
	rePerlLoop  = regexp.MustCompile(`(?s)(?:<\s*\$\w+\s*>|->\s*(?:recv|getline|sysread|read)\b).{0,400}?(?:\b(?:system|exec|eval|qx)\b[\s({]*\$|\x60\s*\$|\bopen\b[^;\n]{0,60}\$_)`)
)

// otherRemoteShell is pyRemoteShell for the common forms in Node, Ruby and Perl.
func otherRemoteShell(s string) (at int, found bool) {
	switch {
	case hasAny(s, "TCPSocket", "Socket.tcp"):
		sockets, seen := map[string]bool{}, map[string]bool{}
		for _, m := range reRubySocket.FindAllStringSubmatch(s, -1) {
			sockets[m[1]] = true
		}
		for _, m := range reRubyGets.FindAllStringSubmatchIndex(s, -1) {
			k, v := 4, 2
			if m[4] < 0 {
				k, v = 8, 10
			}
			if !sockets[s[m[k]:m[k+1]]] {
				continue
			}
			if seen[s[m[v]:m[v+1]]] { // looked for behind the first one
				continue
			}
			seen[s[m[v]:m[v+1]]] = true
			n := regexp.QuoteMeta(s[m[v]:m[v+1]])
			if loc := regexp.MustCompile(`(?:\b(?:system|exec|eval|popen|capture2e?|capture3|spawn)\b[\s(]*["']?(?:#\{\s*)?|(?:\x60|%x[({\[])\s*#\{\s*)` + n + `\b`).FindStringIndex(s[m[1]:]); loc != nil {
				return m[1] + loc[0], true
			}
		}
	case strings.Contains(s, "IO::Socket"):
		code, _ := blanked("perl", s)
		from := strings.Index(code, "IO::Socket")
		if loc := rePerlLoop.FindStringIndex(code[max(0, from):]); from >= 0 && loc != nil {
			return from + loc[0], true
		}
	case hasAny(s, "data", "await") && reNodeModule.MatchString(s):
		left := 256 << 10
		for _, m := range reNodeGets.FindAllStringSubmatchIndex(s, 64) {
			if reNodeChild.MatchString(s[max(0, m[0]-60):m[0]]) { // what a program of this machine prints
				continue
			}
			at, name := m[1], ""
			if m[6] >= 0 {
				name = s[m[6]:m[7]]
			} else {
				name = s[m[2]:m[3]]
				if _, h, _ := strings.Cut(s[m[0]:m[1]], ","); m[4] >= 0 && !strings.Contains(h, "(") { // on('data', f): f is a function
					h := regexp.MustCompile(`(?:function\s+` + regexp.QuoteMeta(name) + `\s*\(\s*|\b` + regexp.QuoteMeta(name) + `\s*=\s*(?:async\s*)?(?:function\s*[\w$]*\s*)?\(?\s*)([\w$]+)`).FindStringSubmatchIndex(s)
					if h == nil {
						continue
					}
					at, name = h[1], s[h[2]:h[3]]
				}
			}
			if left <= 0 {
				break
			}
			body := s[at:min(len(s), at+(64<<10))]
			left -= len(body)
			names := map[string]bool{name: true}
			for range 3 {
				for _, a := range reNodeSet.FindAllStringSubmatch(body, 2048) {
					if l := reNodeLeads.FindStringSubmatch(a[2]); l != nil && names[l[1]] {
						names[a[1]] = true
					}
				}
			}
			for _, c := range reNodeStart.FindAllStringSubmatchIndex(body, 512) {
				arg := ""
				for _, k := range []int{2, 4} {
					if c[k] >= 0 {
						arg = body[c[k]:c[k+1]]
					}
				}
				for _, re := range []*regexp.Regexp{reNodeLeads, reNodeShC} {
					if l := re.FindStringSubmatch(arg); l != nil && names[l[1]] {
						return at + c[0], true
					}
				}
			}
		}
	}
	return 0, false
}

// remoteShell finds code that runs what arrives over a connection.
func remoteShell(lang, s string) (at int, found bool) {
	if lang == "python" {
		return pyRemoteShell(s)
	}
	return otherRemoteShell(s)
}

// codeGiven is the code that c hands to an interpreter, without the words that
// follow it.
func codeGiven(c *shell.Command) (code, lang string) {
	code, lang = inlineCode(c)
	if l := launched(c); code != "" {
		for i := 1; i+1 < len(l.Args); i++ {
			if isCodeFlag(lang, l.Args[i].Text) {
				code = l.Args[i+1].Text
				break
			}
		}
	}
	return code, lang
}
