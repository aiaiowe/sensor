// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package notice

import (
	"cmp"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/aiaiowe/sensor/internal/rules"
)

// The agent, or whoever wrote what it read, chose the text of a trigger.
// Nothing here is dropped silently: a hidden character is spelled out, and a
// long name keeps both ends, since the end of a host name says who owns it.

const maxShown = 8

// lead is the first line for a hit: what set the rule off, by kind.
func lead(h rules.Hit) (kind, text string) {
	var out []string
	sep, room := ", ", maxLetter
	if len(h.Found) > 0 && h.Found[0].Kind == rules.KindTarget {
		sep = "; "
	}
	for i, t := range h.Found {
		if i == 0 {
			kind = t.Kind
		}
		if t.Kind != kind {
			continue
		}
		if len(out) == maxShown {
			out = append(out, fmt.Sprintf("and %d more", len(h.Found)-i))
			break
		}
		if n := utf8.RuneCountInString(t.Text); h.RuleID == rules.EgressUpload && reLink.MatchString(t.Text) && n > maxLine && room > 0 {
			out = append(out, letter(t.Text, room))
			sep, room = "\n", room-n
			continue
		}
		out = append(out, Exact(t.Kind, t.Text))
	}
	return kind, strings.Join(out, sep)
}

// target is a line of its own for a script that changes something live: lead
// shows the command in it.
func target(h rules.Hit) string {
	if len(h.Found) == 0 || h.Found[0].Kind == rules.KindTarget {
		return ""
	}
	return ofKind(h, rules.KindTarget)
}

// besides are the lines for triggers of other kinds than the first: a file and
// a command can set off the same rule, and neither may hide the other.
func besides(h rules.Hit) (out [][2]string) {
	seen := map[string]bool{rules.KindTarget: true}
	for i, t := range h.Found {
		if i > 0 && !seen[t.Kind] {
			out = append(out, [2]string{t.Kind, ofKind(h, t.Kind)})
		}
		seen[t.Kind] = true
	}
	return out
}

func ofKind(h rules.Hit, kind string) string {
	h.Found = slices.DeleteFunc(slices.Clone(h.Found), func(t rules.Trigger) bool { return t.Kind != kind })
	_, t := lead(h)
	return t
}

const (
	maxLine   = 120  // runes of agent-written text that are shown on one line
	maxLetter = 2400 // runes of the links in one question
	maxWhole  = 8000 // bytes: the rules may have cut a longer text
)

// reLink is a link for another app, decoded. It can hold a whole letter.
var reLink = regexp.MustCompile(`^[A-Za-z][\w.+-]*:\S`)

// letter shows a long link in full, since the person is asked to read it. If
// it is too long for that, a line of ours says how much is missing.
func letter(s string, room int) string {
	r := []rune(s)
	if len(r) <= room {
		return "\n" + strings.Join(Quote(atSpaces(s)), "\n")
	}
	head, tail := r[:room*2/3], r[len(r)-room/3:]
	left := fmt.Sprintf("%d characters are", len(r)-len(head)-len(tail))
	if len(s) >= maxWhole {
		head, tail, left = r[:room], nil, "The rest is"
	}
	out := append(Quote(atSpaces(string(head))), "NOT SHOWN: "+left+" missing here. Say no, or read the whole link first.")
	if tail != nil {
		out = append(out, Quote(atSpaces(string(tail)))...)
	}
	return "\n" + strings.Join(out, "\n")
}

// atSpaces breaks lines between words where Quote would break inside one.
func atSpaces(s string) string {
	var b strings.Builder
	width := 0
	for i, w := range strings.Split(s, " ") {
		n := utf8.RuneCountInString(w)
		switch {
		case i == 0:
		case width+1+n > quoteWidth:
			b.WriteByte('\n')
			width = 0
		default:
			b.WriteByte(' ')
			width++
		}
		b.WriteString(w)
		width += n
	}
	return b.String()
}

// Exact shows agent-written text on one line without letting it mislead.
func Exact(kind, s string) string {
	switch kind {
	case rules.KindHost, rules.KindPackage, rules.KindServer:
		// Real names here are plain ASCII, so anything else stands out.
		plain := s
		if kind == rules.KindHost && s != rules.Unreadable {
			plain = spellSpaces(s)
		}
		t, odd := spell(plain, func(r rune) bool { return r > ' ' && r < 0x7f || r == ' ' && kind != rules.KindServer })
		odd = odd || plain != s
		t = middle(t, 90, 60)
		switch {
		case odd:
			t += " (look-alike or hidden characters)"
		case kind == rules.KindHost && slices.ContainsFunc(strings.Split(strings.ToLower(s), "."), func(l string) bool { return strings.HasPrefix(l, "xn--") }):
			t += " (non-English letters in encoded form)"
		case kind == rules.KindHost && reFilledIn.MatchString(s):
			t += " (may be filled in when the command runs)"
		}
		return t
	}
	s = strings.Join(strings.FieldsFunc(s, func(r rune) bool { return r == '\n' || r == '\r' || r == '\t' }), " ")
	words := strings.Split(s, " ")
	odd := false
	for i, w := range words {
		mixed := strings.ContainsFunc(w, func(r rune) bool { return r < 0x80 && unicode.IsLetter(r) })
		t, o := spell(w, func(r rune) bool { return unicode.IsPrint(r) && !(mixed && lookAlike(r)) })
		words[i], odd = t, odd || o
	}
	t := middle(strings.Join(words, " "), maxLine, 50)
	if odd {
		t += " (look-alike or hidden characters)"
	}
	return t
}

// reFilledIn finds what a shell or a script puts a value for.
var reFilledIn = regexp.MustCompile(`\$[({\w]`)

// reVar is a variable in braces, with nothing else there.
var reVar = regexp.MustCompile(`^\{\w+\}`)

// spellSpaces spells out the spaces of a host, except inside $(...): there
// they are part of code, such as $(hostname -I). Anywhere else they could pass
// off a sentence as part of the address. Where it is not certain where the
// code ends, every space is spelled out.
func spellSpaces(s string) string {
	const space = "<U+0020>"
	all := strings.ReplaceAll(s, " ", space)
	var b strings.Builder
	open := 0 // brackets
	var quote byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		dollar := i > 0 && s[i-1] == '$'
		switch {
		case dollar && c == '$':
			return all // $$ is a number, and a bracket after it no code
		case open == 0:
			if c == ' ' {
				b.WriteString(space)
				continue
			}
			if c == '\\' {
				return all // it may take the meaning from a $
			}
			if dollar && c == '(' {
				open++
			}
		case c == '`' || dollar && c == '\'' || dollar && quote == '"' && c == '(':
			return all // quotes in quotes: not followed here
		case dollar && c == '{' && quote != '\'' && !reVar.MatchString(s[i:]):
			return all // its brackets need not match
		case c == '\\' && quote != '\'' && i+1 < len(s) && s[i+1] < 0x80 && s[i+1] != ' ':
			b.WriteByte(c)
			i++
			c = s[i]
		case quote != 0:
			if c == quote {
				quote = 0
			}
		case c == '"' || c == '\'':
			quote = c
		case c == ')':
			open--
		case c == '(':
			open++
		}
		b.WriteByte(c)
	}
	if open > 0 {
		return all
	}
	return b.String()
}

// lookAlike covers the scripts whose letters pass for Latin ones.
func lookAlike(r rune) bool {
	return unicode.In(r, unicode.Cyrillic, unicode.Greek, unicode.Armenian, unicode.Cherokee) ||
		r >= 0xff01 && r <= 0xff5e || r >= 0x1d400 && r <= 0x1d7ff
}

func spell(s string, ok func(rune) bool) (string, bool) {
	var b strings.Builder
	odd := false
	for _, r := range s {
		if ok(r) {
			b.WriteRune(r)
			continue
		}
		odd = true
		fmt.Fprintf(&b, "<U+%04X>", r)
	}
	return b.String(), odd
}

// middle shortens s to about limit runes, keeping the last tail of them. The
// end starts at a whole word or folder if it can, so that the two parts don't
// read as one.
func middle(s string, limit, tail int) string {
	r := []rune(s)
	if len(r) <= limit {
		return s
	}
	end := r[len(r)-tail:]
	if i := slices.IndexFunc(end, func(c rune) bool { return c == ' ' || c == '/' }); i >= 0 && i < tail/2 {
		end = end[i:]
	}
	return strings.TrimSpace(string(r[:limit-tail])) + " [...] " + strings.TrimSpace(string(end))
}

// bySeverity puts the most serious hit first.
func bySeverity(hits []rules.Hit) []rules.Hit {
	slices.SortStableFunc(hits, func(a, b rules.Hit) int { return cmp.Compare(b.Severity, a.Severity) })
	return hits
}

const quoteWidth = 62 // with a label and the bar, under 80 columns

// Quote lays out text someone else wrote for reading in a terminal. Hidden
// and look-alike characters are spelled out, and every line on screen starts
// with a bar: long lines are broken here, because one the terminal wrapped
// itself could start with text that looks like ours.
func Quote(s string) []string {
	var out []string
	for _, line := range strings.Split(strings.ReplaceAll(s, "\r\n", "\n"), "\n") {
		var b strings.Builder
		width := 0
		for _, r := range Plain(line) {
			n := 1
			if r >= 0x1100 {
				n = 2 // may take two columns
			}
			if width+n > quoteWidth {
				out = append(out, "| "+b.String())
				b.Reset()
				width = 0
			}
			b.WriteRune(r)
			width += n
		}
		out = append(out, "| "+b.String())
	}
	return out
}

// Plain is one line of text that someone else wrote, with hidden and look-alike
// characters spelled out and nothing left away.
func Plain(line string) string {
	words := strings.Split(strings.ReplaceAll(line, "\t", "    "), " ")
	for i, w := range words {
		mixed := strings.ContainsFunc(w, func(r rune) bool { return r < 0x80 && unicode.IsLetter(r) })
		words[i], _ = spell(w, func(r rune) bool { return unicode.IsPrint(r) && !unicode.Is(unicode.Mn, r) && !(mixed && lookAlike(r)) })
	}
	return strings.Join(words, " ")
}
