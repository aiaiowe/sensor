// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package watch

import (
	"fmt"
	"strings"
	"unicode"
)

// Colour is a role in the Solarized palette (https://ethanschoonover.com/solarized/).
type Colour int

const (
	Text Colour = iota
	Dim
	Strong
	Red
	Orange
	Yellow
	Green
	Cyan
	Blue
	Violet
	ground
	raised
)

// Theme is how the screen is painted.
type Theme struct {
	Light, Plain, True bool // Plain: no colour at all. True: 24-bit colour
}

// Each colour as Solarized gives it: 24 bits, and its number among 256.
var accents = map[Colour][2]int{
	Red: {0xdc322f, 160}, Orange: {0xcb4b16, 166}, Yellow: {0xb58900, 136}, Green: {0x859900, 64},
	Cyan: {0x2aa198, 37}, Blue: {0x268bd2, 33}, Violet: {0x6c71c4, 61},
}

var dark = map[Colour][2]int{
	ground: {0x002b36, 234}, raised: {0x073642, 235}, Dim: {0x586e75, 240}, Text: {0x839496, 244}, Strong: {0x93a1a1, 245},
}

var light = map[Colour][2]int{
	ground: {0xfdf6e3, 230}, raised: {0xeee8d5, 254}, Dim: {0x93a1a1, 245}, Text: {0x657b83, 241}, Strong: {0x586e75, 240},
}

func (t Theme) code(layer int, c Colour) string {
	v, ok := accents[c]
	if !ok {
		if v = dark[c]; t.Light {
			v = light[c]
		}
	}
	if t.True {
		return fmt.Sprintf("%d;2;%d;%d;%d", layer, v[0]>>16, v[0]>>8&255, v[0]&255)
	}
	return fmt.Sprintf("%d;5;%d", layer, v[1])
}

// Span is text in one colour. Tag paints it as a solid label.
type Span struct {
	Colour Colour
	Text   string
	Bold   bool
	Tag    bool
}

// Row is one line of the screen.
type Row struct {
	Spans  []Span
	Chosen bool // the line that the cursor is on
	Raised bool // a title or a bar
}

func row(s ...Span) Row { return Row{Spans: s} }

// paint is r in exactly w columns.
func (t Theme) paint(r Row, w int) string {
	var b strings.Builder
	under := ground
	if r.Chosen || r.Raised {
		under = raised
	}
	left := w
	put := func(s Span) {
		text := fit(s.Text, left)
		left -= width(text)
		var sgr []string
		if s.Bold || s.Tag || r.Chosen {
			sgr = append(sgr, "1")
		}
		switch {
		case t.Plain && (s.Tag || r.Chosen):
			sgr = append(sgr, "7")
		case t.Plain:
		case s.Tag:
			sgr = append(sgr, t.code(38, ground), t.code(48, s.Colour))
		default:
			sgr = append(sgr, t.code(38, s.Colour), t.code(48, under))
		}
		b.WriteString("\x1b[0")
		for _, c := range sgr {
			b.WriteString(";" + c)
		}
		b.WriteString("m" + text)
	}
	for _, s := range r.Spans {
		if left > 0 {
			put(s)
		}
	}
	if left > 0 {
		put(Span{Text: strings.Repeat(" ", left)})
	}
	b.WriteString("\x1b[0m")
	return b.String()
}

// width is how many columns a terminal takes for s, erring on the wide side.
func width(s string) (n int) {
	for _, r := range s {
		n += runeWidth(r)
	}
	return n
}

func runeWidth(r rune) int {
	switch {
	case unicode.In(r, unicode.Mn, unicode.Me, unicode.Cf):
		return 0
	case r >= 0x1100 && r <= 0x115f, r >= 0x2e80 && r <= 0xa4cf, r >= 0xac00 && r <= 0xd7a3, r >= 0xf900 && r <= 0xfaff,
		r >= 0xfe30 && r <= 0xfe6f, r >= 0xff00 && r <= 0xff60, r >= 0x1f000:
		return 2
	}
	return 1
}

// fit cuts s to at most w columns, and marks the cut.
func fit(s string, w int) string {
	if width(s) <= w {
		return s
	}
	n := 0
	for i, r := range s {
		if n += runeWidth(r); n > w-1 {
			if w < 1 {
				return ""
			}
			return s[:i] + "…"
		}
	}
	return s
}

// fitEnd does the same and keeps the end, which names the file in a path.
func fitEnd(s string, w int) string {
	if width(s) <= w {
		return s
	}
	r := []rune(s)
	n, i := 1, len(r)
	for i > 0 && n+runeWidth(r[i-1]) <= w {
		i--
		n += runeWidth(r[i])
	}
	return "…" + string(r[i:])
}

// pad makes s exactly w columns wide. A negative w aligns it to the right.
func pad(s string, w int) string {
	right := w < 0
	if right {
		w = -w
	}
	s = fit(s, w)
	fill := strings.Repeat(" ", w-width(s))
	if right {
		return fill + s
	}
	return s + fill
}
