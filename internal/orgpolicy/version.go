// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package orgpolicy

import (
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// A version range is one or more alternatives joined by "||"; each
// alternative is comparators joined by commas or spaces, all of which must
// hold: "<4.17.21", ">=1.0, <2", "<1.2 || >=3.0.0-rc.1", "!=2.0.1", "*".
// A bare version means "=". This is a common subset of npm semver and
// PEP 440 ranges, enough for pins and known-bad windows; caret and tilde
// ranges are refused rather than guessed.
//
// Version order: leading dot-separated numbers compare numerically
// (missing parts are 0); then a version with no suffix sorts after one
// with a pre-release suffix (-rc.1, a1, b2, rc1, .dev0) and before one with
// a post-release suffix (.post1, -post1); suffixes compare segment by
// segment, numbers numerically. Build metadata after "+" is ignored.

// Range is a parsed version range.
type Range struct{ alts [][]cmp }

type cmp struct {
	op string
	v  version
}

var (
	ops        = []string{"<=", ">=", "==", "!=", "<", ">", "="}
	reWildcard = regexp.MustCompile(`(^|\.)[xX*](\.|$)`)
)

// ParseRange parses a range expression.
func ParseRange(s string) (Range, error) {
	var r Range
	if strings.TrimSpace(s) == "" {
		return r, errors.New("empty version range")
	}
	for _, alt := range strings.Split(s, "||") {
		var cs []cmp
		fields := strings.FieldsFunc(alt, func(c rune) bool { return c == ',' || c == ' ' })
		for i := 0; i < len(fields); i++ {
			f := fields[i]
			if f == "*" {
				cs = append(cs, cmp{op: "*"})
				continue
			}
			op := ""
			for _, o := range ops {
				if strings.HasPrefix(f, o) {
					op = o
					break
				}
			}
			rest := strings.TrimPrefix(f, op)
			if rest == "" && i+1 < len(fields) { // "< 1.2"
				i++
				rest = fields[i]
			}
			if op == "" || op == "==" {
				op = "="
			}
			if reWildcard.MatchString(rest) || (rest != "" && !isPlainVersion(rest)) {
				return r, fmt.Errorf("version range %q: unsupported comparator %q", s, f)
			}
			v, ok := parseVersion(rest)
			if !ok {
				return r, fmt.Errorf("version range %q: bad version %q", s, rest)
			}
			cs = append(cs, cmp{op, v})
		}
		if len(cs) == 0 {
			return r, fmt.Errorf("version range %q: empty alternative", s)
		}
		r.alts = append(r.alts, cs)
	}
	return r, nil
}

// Contains reports whether an exact version is in the range. ok is false
// when v is not an exact version (empty, "latest", "^1.2"), so the caller
// cannot tell.
func (r Range) Contains(v string) (in, ok bool) {
	pv, ok := parseVersion(v)
	if !ok || !isPlainVersion(v) {
		return false, false
	}
	for _, alt := range r.alts {
		all := true
		for _, c := range alt {
			if !c.holds(pv) {
				all = false
				break
			}
		}
		if all {
			return true, true
		}
	}
	return false, true
}

// Overlaps reports whether some version could be in both ranges.
func (r Range) Overlaps(o Range) bool {
	// Ranges change only at the versions that they name, so it is enough to
	// try each of those, and what is just below and just above it.
	try := func(v version) bool {
		for near := -1; near <= 1; near++ {
			if r.holdsNear(v, near) && o.holdsNear(v, near) {
				return true
			}
		}
		return false
	}
	for _, alts := range [][][]cmp{r.alts, o.alts} {
		for _, alt := range alts {
			for _, c := range alt {
				if try(c.v) {
					return true
				}
			}
		}
	}
	return false
}

func (r Range) holdsNear(v version, near int) bool {
	for _, alt := range r.alts {
		all := true
		for _, c := range alt {
			all = all && c.holdsNear(v, near)
		}
		if all {
			return true
		}
	}
	return false
}

func (c cmp) holds(v version) bool { return c.holdsNear(v, 0) }

// holdsNear is holds for v, or for what is just below (-1) or above it (1).
func (c cmp) holdsNear(v version, near int) bool {
	if c.op == "*" {
		return true
	}
	d := compare(v, c.v)
	if d == 0 {
		d = near
	}
	switch c.op {
	case "<":
		return d < 0
	case "<=":
		return d <= 0
	case ">":
		return d > 0
	case ">=":
		return d >= 0
	case "!=":
		return d != 0
	}
	return d == 0
}

type version struct {
	release []int
	suffix  []string // segments after the release numbers
	post    bool
}

func isPlainVersion(s string) bool {
	if s == "" || strings.ContainsAny(s, "^~*<>=! ,|") {
		return false
	}
	s = strings.TrimPrefix(strings.TrimPrefix(s, "v"), "V")
	return s != "" && s[0] >= '0' && s[0] <= '9'
}

func parseVersion(s string) (version, bool) {
	var v version
	if !isPlainVersion(s) {
		return v, false
	}
	s = strings.TrimPrefix(strings.TrimPrefix(s, "v"), "V")
	s, _, _ = strings.Cut(s, "+")
	i := 0
	for {
		j := i
		for j < len(s) && s[j] >= '0' && s[j] <= '9' {
			j++
		}
		if j == i {
			break
		}
		n, err := strconv.Atoi(s[i:j])
		if err != nil {
			return v, false
		}
		v.release = append(v.release, n)
		i = j
		if i+1 < len(s) && s[i] == '.' && s[i+1] >= '0' && s[i+1] <= '9' {
			i++
			continue
		}
		break
	}
	if len(v.release) == 0 {
		return v, false
	}
	rest := strings.ToLower(strings.TrimLeft(s[i:], ".-_"))
	if rest == "" {
		return v, true
	}
	v.post = strings.HasPrefix(rest, "post") || strings.HasPrefix(rest, "r") && !strings.HasPrefix(rest, "rc")
	v.suffix = splitSegments(rest)
	return v, true
}

// splitSegments splits "rc.1" or "rc1" into ["rc","1"].
func splitSegments(s string) []string {
	var out []string
	cur := ""
	isDigit := func(c byte) bool { return c >= '0' && c <= '9' }
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '.' || c == '-' || c == '_' {
			if cur != "" {
				out = append(out, cur)
				cur = ""
			}
			continue
		}
		if cur != "" && isDigit(c) != isDigit(cur[len(cur)-1]) {
			out = append(out, cur)
			cur = ""
		}
		cur += string(c)
	}
	if cur != "" {
		out = append(out, cur)
	}
	return out
}

func compare(a, b version) int {
	for i := 0; i < max(len(a.release), len(b.release)); i++ {
		x, y := 0, 0
		if i < len(a.release) {
			x = a.release[i]
		}
		if i < len(b.release) {
			y = b.release[i]
		}
		if x != y {
			if x < y {
				return -1
			}
			return 1
		}
	}
	ra, rb := suffixRank(a), suffixRank(b)
	if ra != rb {
		if ra < rb {
			return -1
		}
		return 1
	}
	for i := 0; i < min(len(a.suffix), len(b.suffix)); i++ {
		if d := segCompare(a.suffix[i], b.suffix[i]); d != 0 {
			return d
		}
	}
	switch {
	case len(a.suffix) < len(b.suffix):
		return -1
	case len(a.suffix) > len(b.suffix):
		return 1
	}
	return 0
}

// suffixRank: pre-release 0, final 1, post-release 2.
func suffixRank(v version) int {
	switch {
	case len(v.suffix) == 0:
		return 1
	case v.post:
		return 2
	}
	return 0
}

func segCompare(x, y string) int {
	nx, ex := strconv.Atoi(x)
	ny, ey := strconv.Atoi(y)
	switch {
	case ex == nil && ey == nil:
		return cmpInt(nx, ny)
	case ex == nil:
		return -1 // numeric segments sort before text, as in semver
	case ey == nil:
		return 1
	}
	return strings.Compare(preOrder(x), preOrder(y))
}

// preOrder maps PEP 440 and common pre-release words onto one order:
// dev < alpha < beta < rc.
func preOrder(s string) string {
	switch s {
	case "dev":
		return "0"
	case "a", "alpha":
		return "1"
	case "b", "beta":
		return "2"
	case "c", "rc", "pre", "preview":
		return "3"
	}
	return "4" + s
}

func cmpInt(a, b int) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}
