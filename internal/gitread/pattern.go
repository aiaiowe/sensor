// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package gitread

import (
	"path"
	"strings"
)

// A list of ignored files must hide here what it hides for git, and no more: a
// file that only the sensor leaves out is one that nobody looked at. So this
// follows git step by step (dir.c and wildmatch.c), byte by byte, and does not
// go through another kind of pattern.

// pattern is one line of a .gitignore or .gitattributes file.
type pattern struct {
	text  string
	plain int  // how much of it, from the start, has no wildcard
	fold  bool // case does not count
	base  bool // compare the name only
	dirs  bool
	not   bool
	from  string   // the folder of the file, with a slash at the end, or ""
	attrs []string // of a line in .gitattributes
}

const maxSteps = 200000 // for one name and one pattern

func newPattern(l, from string, noCase bool) (p pattern, ok bool) {
	p.from, p.fold = from, noCase
	if l == "" || l[0] == '#' {
		return p, false
	}
	if l[0] == '!' {
		p.not, l = true, l[1:]
	}
	if s, ok := strings.CutSuffix(l, "/"); ok {
		p.dirs, l = true, s
	}
	p.base = !strings.Contains(l, "/")
	if !p.base {
		l = strings.TrimPrefix(l, "/")
	}
	if l == "" {
		return p, false
	}
	if p.plain = strings.IndexAny(l, `*?[\`); p.plain < 0 {
		p.plain = len(l)
	}
	p.text = l
	return p, true
}

// ignoreLine is a line of a .gitignore as git takes it: without one carriage
// return, and without spaces at the end that have no backslash before them.
func ignoreLine(l string) string {
	l = strings.TrimSuffix(strings.TrimSuffix(l, "\n"), "\r")
	l, _, _ = strings.Cut(l, "\x00")
	end := -1
	for i := 0; i < len(l); i++ {
		switch l[i] {
		case ' ':
			if end < 0 {
				end = i
			}
			continue
		case '\\':
			if i++; i == len(l) {
				return l
			}
		}
		end = -1
	}
	if end >= 0 {
		return l[:end]
	}
	return l
}

// answer says if a name fits a pattern. Versions of git differ about ** behind
// other letters, as in a**/key.pem: before 2.52 it goes through folders, and
// since then it is a single *.
type answer int

const (
	no answer = iota
	yes
	byVersion // of git
	tooLong   // to work out
)

// match compares a name with the pattern.
func (p *pattern) match(name string, dir bool) answer {
	old, sure := p.matchFrom(name, dir, p.plain)
	now := old
	if sure && !p.base && p.plain > 0 && p.text[p.plain-1] != '/' && strings.HasPrefix(p.text[p.plain:], "**") {
		now, sure = p.matchFrom(name, dir, p.plain-1)
	}
	switch {
	case !sure:
		return tooLong
	case old != now:
		return byVersion
	case old:
		return yes
	}
	return no
}

// matchFrom leaves the first letters, up to from, out of the reading of
// wildcards. They have none, and git does the same.
func (p *pattern) matchFrom(name string, dir bool, from int) (fits, sure bool) {
	rest, ok := strings.CutPrefix(name, p.from)
	if !ok || p.dirs && !dir {
		return false, true
	}
	if p.base {
		rest = path.Base(rest)
	}
	if len(rest) < p.plain || !same(rest[:p.plain], p.text[:p.plain], p.fold) {
		return false, true
	}
	if p.plain == len(p.text) {
		return len(rest) == p.plain, true
	}
	w := wild{fold: p.fold, paths: !p.base, left: maxSteps}
	fits = w.match(p.text[from:], rest[from:]) == wildYes
	return fits, w.left > 0
}

func same(a, b string, fold bool) bool {
	if !fold {
		return a == b
	}
	for i := range len(a) {
		if lower(a[i]) != lower(b[i]) {
			return false
		}
	}
	return true
}

func lower(c byte) byte {
	if c >= 'A' && c <= 'Z' {
		c += 'a' - 'A'
	}
	return c
}

const (
	wildYes  = iota
	wildNo   // not from here
	wildEnd  // nor from any later place
	wildPath // nor before the next slash
)

type wild struct {
	fold, paths bool
	left        int
}

// match is dowild of git's wildmatch.c.
func (w *wild) match(pat, text string) int {
	at := func(s string, i int) byte { // 0 is the end, as in C
		if i < len(s) {
			return s[i]
		}
		return 0
	}
	i, t := 0, 0
	for ; i < len(pat); i, t = i+1, t+1 {
		if w.left--; w.left <= 0 {
			return wildEnd
		}
		c, x := pat[i], at(text, t)
		if x == 0 && c != '*' {
			return wildEnd
		}
		if w.fold {
			c, x = lower(c), lower(x)
		}
		switch c {
		case '?':
			if w.paths && x == '/' {
				return wildNo
			}
		case '*':
			slashes := !w.paths
			if i++; at(pat, i) == '*' {
				before := i - 2
				for at(pat, i) == '*' {
					i++
				}
				if w.paths && (before < 0 || pat[before] == '/') && (i >= len(pat) || pat[i] == '/' || strings.HasPrefix(pat[i:], `\/`)) {
					if at(pat, i) == '/' && w.match(pat[i+1:], text[t:]) == wildYes {
						return wildYes
					}
					slashes = true
				}
			}
			if i >= len(pat) {
				if !slashes && strings.Contains(text[t:], "/") {
					return wildPath
				}
				return wildYes
			}
			if !slashes && pat[i] == '/' {
				n := strings.IndexByte(text[t:], '/')
				if n < 0 {
					return wildEnd
				}
				t += n
				continue
			}
			for ; t < len(text); t++ {
				if w.left--; w.left <= 0 {
					return wildEnd
				}
				if r := w.match(pat[i:], text[t:]); r != wildNo {
					if !slashes || r != wildPath {
						return r
					}
				} else if !slashes && text[t] == '/' {
					return wildPath
				}
			}
			return wildEnd
		case '[':
			end, in := w.set(pat, i+1, x)
			if end < 0 {
				return wildEnd
			}
			if !in || w.paths && x == '/' {
				return wildNo
			}
			i = end
		case '\\':
			i++
			if x != at(pat, i) {
				return wildNo
			}
		default:
			if x != c {
				return wildNo
			}
		}
	}
	if t < len(text) {
		return wildNo
	}
	return wildYes
}

// set reads what stands in brackets from i on, and says where they end and if x
// is in it. end is -1 if git would find nothing with such a pattern.
func (w *wild) set(pat string, i int, x byte) (end int, in bool) {
	not := i < len(pat) && (pat[i] == '!' || pat[i] == '^')
	if not {
		i++
	}
	upper := x
	if w.fold && x >= 'a' && x <= 'z' {
		upper -= 'a' - 'A'
	}
	last := byte(0) // where a range may start
	for first := true; ; i, first = i+1, false {
		if i >= len(pat) {
			return -1, false
		}
		c := pat[i]
		if c == ']' && !first {
			return i, in != not
		}
		switch {
		case c == '\\':
			if i++; i >= len(pat) {
				return -1, false
			}
			c = pat[i]
			in = in || x == c
		case c == '-' && last != 0 && i+1 < len(pat) && pat[i+1] != ']':
			if i++; pat[i] == '\\' {
				i++
			}
			if i >= len(pat) {
				return -1, false
			}
			in = in || last <= x && x <= pat[i] || last <= upper && upper <= pat[i]
			c = 0
		case c == '[' && strings.HasPrefix(pat[i+1:], ":"):
			n := strings.IndexByte(pat[i+2:], ']')
			if n < 0 {
				return -1, false
			}
			name, ok := strings.CutSuffix(pat[i+2:i+2+n], ":")
			if !ok {
				in = in || x == '['
				break
			}
			yes, known := inClass(name, x, w.fold)
			if !known {
				return -1, false
			}
			in = in || yes
			i += 2 + n
			c = 0
		default:
			in = in || x == c
		}
		last = c
	}
}

func inClass(name string, x byte, fold bool) (yes, known bool) {
	low, up, digit := x >= 'a' && x <= 'z', x >= 'A' && x <= 'Z', x >= '0' && x <= '9'
	seen := x > ' ' && x < 0x7f
	switch name {
	case "alnum":
		return low || up || digit, true
	case "alpha":
		return low || up, true
	case "blank":
		return x == ' ' || x == '\t', true
	case "cntrl":
		return x < ' ' || x == 0x7f, true
	case "digit":
		return digit, true
	case "graph":
		return seen, true
	case "lower":
		return low, true
	case "print":
		return seen || x == ' ', true
	case "punct":
		return seen && !low && !up && !digit, true
	case "space":
		return x == ' ' || x >= '\t' && x <= '\r', true
	case "upper":
		return up || fold && low, true
	case "xdigit":
		return digit || x >= 'a' && x <= 'f' || x >= 'A' && x <= 'F', true
	}
	return false, false
}
