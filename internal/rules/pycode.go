// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package rules

import (
	"regexp"
	"slices"
	"strings"

	"github.com/aiaiowe/sensor/internal/shell"
)

// reOddCoding finds a first line that makes Python read the file as something
// else than it looks like: # coding: rot13.
var (
	reCoding    = regexp.MustCompile(`^(?:[^\r\n]*\r?\n)?[ \t\f]*#[^\r\n]*coding[:=][ \t]*([-\w.]+)`)
	rePlainText = regexp.MustCompile(`(?i)^(?:utf-?_?8(?:-sig)?|ascii|us-ascii|latin-?1|iso-?8859-\d+|cp125\d|windows-125\d)$`)
)

// pyCode returns Python code with its comments and the content of its strings
// blanked. Everything else keeps its place. What stands in the braces of an
// f-string is code and stays. ok is false if the text ends inside a string, or
// does not read as Python.
func pyCode(s string) (code string, ok bool) {
	if m := reCoding.FindStringSubmatch(s); m != nil && !rePlainText.MatchString(m[1]) {
		return s, false
	}
	b := []byte(s)
	i, ok := pyLex(b, 0, false)
	return string(b), ok && i == len(b)
}

// pyLex blanks b from i on. In the braces of an f-string it stops at the
// closing one.
func pyLex(b []byte, i int, braces bool) (end int, ok bool) {
	depth := 0
	for i < len(b) {
		switch c := b[i]; {
		case c == '#':
			for i < len(b) && b[i] != '\n' && b[i] != '\r' {
				b[i] = ' '
				i++
			}
		case c == '\\':
			i += 2
		case c == '{' && braces:
			depth++
			i++
		case c == '}' && braces:
			if depth == 0 {
				return i, true
			}
			depth--
			i++
		case c == '"' || c == '\'':
			k := i // the letters before it
			for k > 0 && inName(b[k-1]) {
				k--
			}
			f := i-k <= 2 && strings.ContainsAny(string(b[k:i]), "fFtT")
			if i, ok = pyString(b, i, f); !ok {
				return i, false
			}
		default:
			i++
		}
	}
	return min(i, len(b)), !braces
}

// pyString blanks the string whose quote is at i, and returns its end.
func pyString(b []byte, i int, f bool) (end int, ok bool) {
	q, n := b[i], 1
	if i+2 < len(b) && b[i+1] == q && b[i+2] == q {
		n = 3
	}
	for i += n; i < len(b); {
		switch c := b[i]; {
		case c == q && (n == 1 || i+2 < len(b) && b[i+1] == q && b[i+2] == q):
			return i + n, true
		case (c == '\n' || c == '\r') && n == 1:
			return i, false
		case c == '\\' && i+1 < len(b):
			for _, k := range []int{i, i + 1} {
				if b[k] != '\n' && b[k] != '\r' {
					b[k] = ' '
				}
			}
			i += 2
		case f && c == '{' && i+1 < len(b) && b[i+1] == '{':
			b[i], b[i+1] = ' ', ' '
			i += 2
		case f && c == '{':
			if i, ok = pyLex(b, i+1, true); !ok {
				return i, false
			}
			i++
		default:
			if c != '\n' && c != '\r' {
				b[i] = ' '
			}
			i++
		}
	}
	return i, false
}

var (
	rePyRunsText = regexp.MustCompile(`(?:^|[^.\w])(?:eval|exec)\b`)
	rePyStarts   = regexp.MustCompile(`(?:\b(?:exec[lv]\w*|\w*spawn\w*|system|popen|Popen|run|call|check_call|check_output|getoutput|getstatusoutput|create_subprocess\w*|communicate)|\b(?:subprocess|sp)\s*\.\s*\w+)\s*\(`)
	// A call that starts programs, under another name or handed on.
	rePyNamed   = regexp.MustCompile(`\bgetattr\s*\(\s*(?:os|subprocess|sp|builtins|__import__)\b|\b(?:system|popen|Popen|run|call|check_call|check_output|getoutput|getstatusoutput)\s+as\b|\b(?:(?:os|subprocess|sp)\s*\.\s*(?:popen|run|call|check_call|check_output|getoutput|getstatusoutput)|(?:system|Popen))\s*(?:$|[\])},;=:]|\n\s*\S|\s(?:if|else|or|and|for)\b)`)
	rePyFrom    = regexp.MustCompile(`(?m)^[ \t]*from[ \t]+[\w.]+[ \t]+import[ \t]+(?:\([^)]*\)|[^\n;]*)`)
	rePyInto    = regexp.MustCompile(`([A-Za-z_]\w*)\s*\.\s*(?:append|extend|insert|add|update|setdefault)\s*\(`)
	rePyDecodes = regexp.MustCompile(`\bb64decode\b|\bfromhex\b|\bunhexlify\b|\bdecode64\b|\bmarshal\s*\.\s*loads\b|\bzlib\s*\.\s*decompress\b`)
	rePyShell   = regexp.MustCompile(`["'](?:[\w./]*/)?(?:sh|bash|zsh|dash|ksh|fish|python[\d.]*|node|perl|ruby|php|osascript|pwsh|env|sudo|xargs|ssh)["']`)
	rePyQuoted  = regexp.MustCompile(`^[a-zA-Z]{0,2}["']`)
	rePyWord    = regexp.MustCompile(`[A-Za-z_]\w*`)
	rePyWalrus  = regexp.MustCompile(`([A-Za-z_]\w*)\s*:=`)
	rePyAs      = regexp.MustCompile(`\bas\s+([A-Za-z_]\w*)`)
	rePyDefName = regexp.MustCompile(`^\s*(?:async\s+)?def\s+(\w+)`)
	rePyFor     = regexp.MustCompile(`^\s*(?:async\s+)?for\s+(.+?)\s+in\b`)
)

// pyRunsDecoded reports whether Python code runs a text that it has decoded,
// right away or through a variable, also when the call has another name. If that cannot be told, it says yes. It
// follows assignments, and not what a function does with its arguments or what
// is written to a file and started.
func pyRunsDecoded(src string) bool {
	code, ok := pyCode(src)
	if !ok {
		return true
	}
	if rePyNamed.MatchString(rePyFrom.ReplaceAllStringFunc(code, func(l string) string {
		if strings.Contains(l, " as ") {
			return l
		}
		return ""
	})) {
		return true
	}
	from := map[string]bool{} // names that hold decoded text
	holds := func(s string) bool {
		return rePyDecodes.MatchString(s) || len(from) > 0 && slices.ContainsFunc(rePyWord.FindAllString(s, -1), func(w string) bool { return from[w] })
	}
	parts := pyStatements(code)
	for range 8 {
		n, def := len(from), ""
		for _, p := range parts {
			if m := rePyDefName.FindStringSubmatch(p); m != nil {
				def = m[1]
			}
			if !holds(p) {
				continue
			}
			for _, re := range []*regexp.Regexp{rePyWalrus, rePyAs, rePyInto} {
				for _, m := range re.FindAllStringSubmatch(p, -1) {
					from[m[1]] = true
				}
			}
			if strings.HasPrefix(strings.TrimSpace(p), "return") && def != "" {
				from[def] = true
			}
			to, value := "", ""
			if m := rePyFor.FindStringSubmatch(p); m != nil {
				to, value = m[1], p
			} else if at := assignment(p); at > 0 {
				to, value = p[:at], p[at:]
			}
			if to != "" && holds(value) {
				for _, w := range rePyWord.FindAllString(to, -1) {
					from[w] = true
				}
			}
		}
		if len(from) == n {
			break
		}
	}
	// Calls in calls make us read the same text again and again.
	left := 1 << 20
	for _, m := range rePyRunsText.FindAllStringIndex(code, -1) {
		at := m[1]
		for at < len(code) && (code[at] == ' ' || code[at] == '\t') {
			at++
		}
		// Another name for it could run anything.
		if at == len(code) || code[at] != '(' {
			return true
		}
		in := inBrackets(code, at)
		if left -= len(in); left < 0 || holds(in) {
			return true
		}
	}
	for _, m := range rePyStarts.FindAllStringIndex(code, -1) {
		if strings.HasSuffix(code[:m[0]], "asyncio.") {
			continue // runs a coroutine, not a program
		}
		in := inBrackets(code, m[1]-1)
		if left -= len(in); left < 0 {
			return true
		}
		if !holds(in) {
			continue
		}
		// A decoded word may be an argument of a program that is named here:
		// run(["curl", "-H", token]).
		l := strings.TrimSpace(in)
		if !strings.HasPrefix(l, "[") {
			return true
		}
		first := strings.TrimSpace(firstOf(l[1:]))
		if holds(first) || !rePyQuoted.MatchString(first) && rePyShell.MatchString(src) || rePyShell.MatchString(src[m[1]:min(len(src), m[1]+len(in))]) {
			return true
		}
	}
	return false
}

// pyStatements splits code at line ends and semicolons outside brackets.
func pyStatements(s string) (out []string) {
	depth, from := 0, 0
	for i := range len(s) {
		switch s[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth = max(0, depth-1)
		case '\n', ';':
			if depth == 0 && (i == 0 || s[i-1] != '\\') {
				out = append(out, s[from:i])
				from = i + 1
			}
		}
	}
	return append(out, s[from:])
}

// assignment returns where the first = outside brackets stands, or -1.
func assignment(s string) int {
	depth := 0
	for i := range len(s) {
		switch s[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
		case '=':
			if depth == 0 && i > 0 && !strings.ContainsRune("=!<>:", rune(s[i-1])) && (i+1 == len(s) || s[i+1] != '=') {
				return i
			}
		}
	}
	return -1
}

// inBrackets is what stands in the brackets that open at at.
func inBrackets(s string, at int) string {
	depth := 0
	for i := at; i < len(s); i++ {
		switch s[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			if depth--; depth == 0 {
				return s[at+1 : i]
			}
		}
	}
	return s[at+1:]
}

// firstOf is the part of a list before its first comma.
func firstOf(s string) string {
	depth := 0
	for i := range len(s) {
		switch s[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			if depth--; depth < 0 {
				return s[:i]
			}
		case ',':
			if depth == 0 {
				return s[:i]
			}
		}
	}
	return s
}

// withoutSelfKey takes self.key out of the code given to python -c, where it
// is a value that an object holds and no file. In quotes it may be the name of
// a file, so there it stays, and in anything that is not read to its end. It
// also stays if line makes a program or function of its own called python.
func withoutSelfKey(c *shell.Command, w, line string) string {
	if !strings.Contains(w, "self.key") || strings.TrimSpace(w) == "self.key" || ownPython(strings.ReplaceAll(line, w, "")) || !strings.HasPrefix(c.Name(), "python") || !rePyInstalled.MatchString(c.Args[0].Text) {
		return w
	}
	i := 1 // of the -c, with only Python's own options before it
	for i < len(c.Args) && rePyOption.MatchString(c.Args[i].Text) {
		if t := c.Args[i].Text; t == "-W" || t == "-X" {
			i++
		}
		i++
	}
	if i+1 >= len(c.Args) || !rePyCode.MatchString(c.Args[i].Text) || c.Args[i+1].Text != w || rePyFormat.MatchString(w) {
		return w
	}
	var out strings.Builder
	for at := 0; at < len(w); {
		switch b := w[at]; {
		case b == '#':
			end := strings.IndexByte(w[at:], '\n')
			if end < 0 {
				end = len(w) - at
			}
			out.WriteString(w[at : at+end])
			at += end
		case b == '"' || b == '\'':
			end := pyStringEnd(w, at)
			if end < 0 {
				return w
			}
			out.WriteString(w[at:end])
			at = end
		case strings.HasPrefix(w[at:], "self.key") && (at == 0 || !isWordByte(w[at-1]) && !strings.ContainsRune("./~$-", rune(w[at-1]))) &&
			(at+8 == len(w) || !isWordByte(w[at+8])):
			out.WriteString("self")
			at += 8
		default:
			out.WriteByte(b)
			at++
		}
	}
	return out.String()
}

// ownPython reports a line that may put something else in the place of python.
func ownPython(line string) bool {
	if rePyFunction.MatchString(line) {
		return true
	}
	for _, m := range rePyPath.FindAllStringSubmatch(line, -1) {
		if slices.ContainsFunc(strings.Split(m[1], ":"), func(p string) bool { return !rePyPathPart.MatchString(p) }) {
			return true
		}
	}
	return false
}

var (
	rePyOption   = regexp.MustCompile(`^-(?:[bBdEiIOPqsSuvx]+|[WX].*)$`)
	rePyFunction = regexp.MustCompile(`\bpython[\w.]*\s*\(\s*\)|\bfunction\s+python|\balias\b|\bhash\s+-|\b(?:ln|cp|mv|install)\s[^;&|\n]*python`)
	rePyPath     = regexp.MustCompile(`\bPATH=(\S*)`)
	rePyPathPart = regexp.MustCompile(`^["']*(?:\$PATH|\$\{PATH\}|.*/(?:s?bin|shims|Scripts))?["';]*$`)
	// python3, /usr/bin/python3 or .venv/bin/python, but not ./python3
	rePyInstalled = regexp.MustCompile(`^(?:.*/(?:bin|shims|Scripts)/)?[^/]*$`)
	rePyCode      = regexp.MustCompile(`^-[bBdEiIOPqsSuvx]*c$`)
	// A string that may hold code, with strings of its own in it.
	rePyFormat = regexp.MustCompile(`(?i)\b(?:r?[ft]|[ft]r)['"]`)
)

// pyStringEnd returns where the Python string that starts at s[at] ends, or -1.
func pyStringEnd(s string, at int) int {
	q := s[at : at+1]
	if strings.HasPrefix(s[at:], q+q+q) {
		q += q + q
	}
	for i := at + len(q); i < len(s); i++ {
		switch {
		case s[i] == '\\':
			i++
		case strings.HasPrefix(s[i:], q):
			return i + len(q)
		case s[i] == '\n' && len(q) == 1:
			return -1
		}
	}
	return -1
}
