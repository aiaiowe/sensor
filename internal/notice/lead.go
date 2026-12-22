// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package notice

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
	"unicode"

	"github.com/aiaiowe/sensor/internal/rules"
)

// The agent, or whoever wrote what it read, chose the text of a trigger.
// Nothing here is dropped silently: a hidden character is spelled out, and a
// long name keeps both ends, since the end of a host name says who owns it.

const maxShown = 8

// lead is the first line for a hit: what set the rule off, by kind.
func lead(h rules.Hit) (kind, text string) {
	var out []string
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
		out = append(out, Exact(t.Kind, t.Text))
	}
	return kind, strings.Join(out, ", ")
}

// Exact shows agent-written text on one line without letting it mislead.
func Exact(kind, s string) string {
	switch kind {
	case rules.KindHost, rules.KindPackage, rules.KindServer:
		// Real names here are plain ASCII, so anything else stands out.
		t, odd := spell(s, func(r rune) bool { return r > ' ' && r < 0x7f || r == ' ' && kind == rules.KindPackage })
		t = middle(t, 90, 60)
		switch {
		case odd:
			t += " (look-alike or hidden characters)"
		case kind == rules.KindHost && slices.ContainsFunc(strings.Split(strings.ToLower(s), "."), func(l string) bool { return strings.HasPrefix(l, "xn--") }):
			t += " (non-English letters in encoded form)"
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
	t := middle(strings.Join(words, " "), 120, 50)
	if odd {
		t += " (look-alike or hidden characters)"
	}
	return t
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

// middle shortens s to about limit runes, keeping the last tail of them.
func middle(s string, limit, tail int) string {
	r := []rune(s)
	if len(r) <= limit {
		return s
	}
	return string(r[:limit-tail]) + " [...] " + string(r[len(r)-tail:])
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
		words := strings.Split(strings.ReplaceAll(line, "\t", "    "), " ")
		for i, w := range words {
			mixed := strings.ContainsFunc(w, func(r rune) bool { return r < 0x80 && unicode.IsLetter(r) })
			words[i], _ = spell(w, func(r rune) bool { return unicode.IsPrint(r) && !unicode.Is(unicode.Mn, r) && !(mixed && lookAlike(r)) })
		}
		var b strings.Builder
		width := 0
		for _, r := range strings.Join(words, " ") {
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
