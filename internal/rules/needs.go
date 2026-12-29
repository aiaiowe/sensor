// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package rules

import (
	"regexp"
	"regexp/syntax"
	"slices"
	"strings"
)

// needed is a pattern with the pieces of text that each match holds one of.
// Looking for those first is many times faster than the pattern on a long
// text, and they are worked out from it, so the two can't drift apart.
type needed struct {
	*regexp.Regexp
	words []string // none: the pattern has no such pieces
}

func needs(re *regexp.Regexp) needed {
	p, err := syntax.Parse(re.String(), syntax.Perl)
	if err != nil {
		return needed{Regexp: re}
	}
	return needed{re, reNeeds(p)}
}

// in reports whether s may match.
func (n needed) in(s string) bool {
	return len(n.words) == 0 || hasAny(s, n.words...)
}

const maxPieces = 64

// textsOf are all texts that the pattern matches, or nil if that is no short
// list of them.
func textsOf(p *syntax.Regexp) []string {
	switch p.Op {
	case syntax.OpLiteral:
		if p.Flags&syntax.FoldCase == 0 {
			return []string{string(p.Rune)}
		}
	case syntax.OpCapture:
		return textsOf(p.Sub[0])
	case syntax.OpCharClass:
		var out []string
		for i := 0; i < len(p.Rune); i += 2 {
			for r := p.Rune[i]; r <= p.Rune[i+1]; r++ {
				if out = append(out, string(r)); len(out) > 8 {
					return nil
				}
			}
		}
		return out
	case syntax.OpAlternate:
		var out []string
		for _, s := range p.Sub {
			t := textsOf(s)
			if out = append(out, t...); t == nil || len(out) > maxPieces {
				return nil
			}
		}
		return out
	case syntax.OpConcat:
		return joinedTexts(p.Sub)
	}
	return nil
}

// joinedTexts are the texts of parts that follow one another.
func joinedTexts(ps []*syntax.Regexp) []string {
	out := []string{""}
	for _, p := range ps {
		t := textsOf(p)
		if t == nil || len(out)*len(t) > maxPieces {
			return nil
		}
		var next []string
		for _, a := range out {
			for _, b := range t {
				next = append(next, a+b)
			}
		}
		out = next
	}
	return out
}

// reNeeds are texts one of which stands in each match, the longest there are,
// or nil.
func reNeeds(p *syntax.Regexp) []string {
	var best []string
	shortest := 0
	try := func(t []string) {
		if len(t) == 0 {
			return
		}
		if n := len(slices.MinFunc(t, func(a, b string) int { return len(a) - len(b) })); n > shortest {
			best, shortest = t, n
		}
	}
	switch p.Op {
	case syntax.OpCapture, syntax.OpPlus:
		return reNeeds(p.Sub[0])
	case syntax.OpRepeat:
		if p.Min > 0 {
			return reNeeds(p.Sub[0])
		}
	case syntax.OpAlternate:
		var out []string
		for _, s := range p.Sub {
			t := reNeeds(s)
			if t == nil {
				return nil
			}
			out = append(out, t...)
		}
		slices.Sort(out)
		out = slices.Compact(out)
		// A text that holds another one says nothing more.
		return slices.DeleteFunc(slices.Clone(out), func(a string) bool {
			return slices.ContainsFunc(out, func(b string) bool { return a != b && strings.Contains(a, b) })
		})
	case syntax.OpConcat:
		for i := range p.Sub {
			try(reNeeds(p.Sub[i]))
			for j := i + 1; j <= len(p.Sub); j++ {
				t := joinedTexts(p.Sub[i:j])
				if t == nil {
					break
				}
				try(t)
			}
		}
		return best
	default:
		try(textsOf(p))
		return best
	}
	return nil
}
