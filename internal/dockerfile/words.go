// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package dockerfile

import (
	"regexp"
	"strings"
	"unicode"
)

// words finds the words of a line in the way BuildKit does when it looks for
// here-documents. It has its own rules: always a backslash as the escape
// character, whatever the file says, and no words at all if a quote or a
// ${...} is left open. dockerfile_test.go holds cases where a simpler reading
// would take instructions for the text of a here-document.
type words struct {
	in  []rune
	i   int
	raw bool // keep escapes
	// quotes: keep these.
	quotes bool

	word strings.Builder
}

const end = rune(-1)

func (w *words) peek() rune {
	if w.i < len(w.in) {
		return w.in[w.i]
	}
	return end
}

func (w *words) next() rune {
	r := w.peek()
	if r != end {
		w.i++
	}
	return r
}

// until reads up to stop, and returns the text and its words. An inner call
// drops the word that an outer one has begun, as in BuildKit.
func (w *words) until(stop rune, depth int) (text string, out []string, ok bool) {
	if depth > 50 {
		return "", nil, false
	}
	var b strings.Builder
	w.word.Reset()
	in1 := false
	raw := func(s string) { w.word.WriteString(s); in1 = true }
	char := func(r rune) {
		switch {
		case !unicode.IsSpace(r):
			raw(string(r))
		case in1 && w.word.Len() > 0:
			out = append(out, w.word.String())
			w.word.Reset()
			in1 = false
		}
	}
	for {
		r := w.peek()
		switch {
		case r == stop:
			w.next()
			if w.word.Len() > 0 {
				out = append(out, w.word.String())
				w.word.Reset()
			}
			return b.String(), out, true
		case r == end:
			return "", nil, false
		case r == '$':
			t, ok := w.dollar(depth)
			if !ok {
				return "", nil, false
			}
			b.WriteString(t)
			for _, c := range t {
				char(c)
			}
		case r == '\'' || r == '"':
			t, ok := w.quoted(depth)
			if !ok {
				return "", nil, false
			}
			b.WriteString(t)
			raw(t)
		case r == '<':
			w.next()
			t := "<"
			if w.peek() == '<' {
				w.next()
				t = "<<"
				for c := w.peek(); c == ' ' || c == '\t' || c == '\r'; c = w.peek() {
					t += string(w.next())
				}
			}
			b.WriteString(t)
			raw(t)
		case r == '\\':
			w.next()
			if w.raw {
				raw(`\`)
				b.WriteString(`\`)
			}
			if c := w.next(); c != end {
				raw(string(c))
				b.WriteRune(c)
			}
		default:
			w.next()
			char(r)
			b.WriteRune(r)
		}
	}
}

func (w *words) quoted(depth int) (string, bool) {
	var b strings.Builder
	quote := w.next()
	if w.quotes {
		b.WriteRune(quote)
	}
	for {
		switch r := w.peek(); {
		case r == end:
			return "", false
		case r == quote:
			w.next()
			if w.quotes {
				b.WriteRune(r)
			}
			return b.String(), true
		case r == '$' && quote == '"':
			t, ok := w.dollar(depth)
			if !ok {
				return "", false
			}
			b.WriteString(t)
		case r == '\\' && quote == '"':
			w.next()
			switch w.peek() {
			case end:
				continue
			case '"', '$', '\\':
				if w.raw {
					b.WriteRune(r)
				}
				r = w.next()
			}
			b.WriteRune(r)
		default:
			b.WriteRune(w.next())
		}
	}
}

// dollar reads a variable, none of which has a value here.
func (w *words) dollar(depth int) (string, bool) {
	w.next()
	if w.peek() != '{' {
		return "$" + w.name(), true
	}
	w.next()
	if r := w.peek(); r == end || r == '{' || r == '}' || r == ':' {
		return "", false
	}
	name := w.name()
	op := string(w.next())
	switch op {
	case "}":
		return "${" + name + "}", true
	case ":":
		r := w.next()
		if r != '+' && r != '-' && r != '?' {
			return "", false
		}
		op += string(r)
	case "+", "-", "?", "#", "%":
	case "/":
		if w.peek() == '/' {
			w.next()
		}
		from, _, ok := w.inner('/', true, depth)
		if !ok {
			return "", false
		}
		to, _, ok := w.inner('}', true, depth)
		return "${" + name + "/" + from + "/" + to + "}", ok
	default:
		return "", false
	}
	t, _, ok := w.inner('}', op == "#" || op == "%", depth)
	return "${" + name + op + t + "}", ok
}

func (w *words) inner(stop rune, raw bool, depth int) (string, []string, bool) {
	was := w.raw
	w.raw = raw
	defer func() { w.raw = was }()
	return w.until(stop, depth+1)
}

func (w *words) name() string {
	from := w.i
	switch r := w.peek(); {
	case unicode.IsDigit(r):
		for unicode.IsDigit(w.peek()) {
			w.next()
		}
	case strings.ContainsRune("@*#?-$!", r):
		w.next()
	default:
		for r := w.peek(); unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_'; r = w.peek() {
			w.next()
		}
	}
	return string(w.in[from:w.i])
}

var reHeredoc = regexp.MustCompile(`^\d*<<(-?)\s*([^<]*)$`)

type heredoc struct {
	end  string // the line that ends it
	tabs bool   // which may have tabs in front
}

// heredocs finds the here-documents that a line starts.
func heredocs(line string) (out []heredoc) {
	if !strings.Contains(line, "<<") {
		return nil
	}
	ws, ok := wordsOf(line, true)
	if !ok {
		return nil
	}
	for _, w := range ws {
		if m := reHeredoc.FindStringSubmatch(w); m != nil {
			if name, ok := wordsOf(m[2], false); ok && len(name) == 1 {
				out = append(out, heredoc{name[0], m[1] == "-"})
			}
		}
	}
	return out
}

func wordsOf(s string, raw bool) ([]string, bool) {
	w := words{in: []rune(s), raw: raw, quotes: raw}
	_, out, ok := w.until(end, 0)
	return out, ok
}
