// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package manifest

import (
	"regexp"
	"strconv"
	"strings"

	"github.com/aiaiowe/sensor/internal/orgpolicy"
)

// style is how an ecosystem writes versions.
type style int

const (
	exact     style = iota // one version
	npm                    // ^ ~ 1.x "1 - 2" ||
	pep440                 // == ~= >=,<
	poetry                 // like npm, with commas
	cargo                  // a bare version means ^
	gem                    // ~>
	elsewhere              // not from a registry, so no version is known
)

// Spec is what a file says about the version of a package.
type Spec struct {
	style style
	Text  string
}

var (
	reComparator = regexp.MustCompile(`^(\^|~>|~=|===?|!=|<=|>=|~|<|>|=)?\s*[vV]?((?:\d+|[xX*])(?:\.(?:\d+|[xX*]))*)([-+._a-zA-Z][\w.+-]*)?(?:\s*,\s*|\s+|$)`)
	reHyphen     = regexp.MustCompile(`^\s*(\S+)\s+-\s+(\S+)\s*$`)
)

// Range is the versions that the text allows. It may be wider than what the
// package manager allows, never narrower. ok is false if the text can't be
// read as versions, such as "latest", or if it names none.
func (s Spec) Range() (r orgpolicy.Range, ok bool) {
	if s.style == elsewhere {
		return r, false
	}
	var alts []string
	text := s.Text
	if s.style == poetry {
		text = strings.ReplaceAll(text, "||", "|")
		text = strings.ReplaceAll(text, "|", "||")
	}
	for _, alt := range strings.Split(text, "||") {
		if m := reHyphen.FindStringSubmatch(alt); m != nil && s.style == npm {
			alt = ">=" + m[1] + " <=" + m[2]
		}
		var out []string
		for rest := strings.TrimSpace(alt); rest != ""; {
			m := reComparator.FindStringSubmatch(rest)
			if m == nil {
				return r, false
			}
			rest = rest[len(m[0]):]
			c, ok := s.comparator(m[1], m[2], m[3])
			if !ok {
				return r, false
			}
			if c != "" {
				out = append(out, c)
			}
		}
		if len(out) == 0 {
			return r, false // any version
		}
		alts = append(alts, strings.Join(out, ","))
	}
	r, err := orgpolicy.ParseRange(strings.Join(alts, "||"))
	return r, err == nil
}

// comparator writes one condition with < <= > >= = and != only. An empty one
// sets no limit.
func (s Spec) comparator(op, num, suffix string) (string, bool) {
	parts := strings.Split(num, ".")
	var n []int
	wild := false
	for _, p := range parts {
		v, err := strconv.Atoi(p)
		if err != nil {
			if wild = strings.ContainsAny(p, "xX*"); !wild {
				return "", false
			}
			break
		}
		n = append(n, v)
	}
	if s.style == exact {
		if wild || op != "" && op != "=" && op != "==" {
			return "", false
		}
		op = "="
	}
	if len(n) == 0 {
		return "", true
	}
	low := join(n) + suffix
	// up is the first version after all that start with the first i parts.
	up := func(i int) string {
		m := append([]int(nil), n[:i]...)
		m[i-1]++
		return join(m)
	}
	if op == "" {
		switch s.style {
		case cargo:
			op = "^"
		case npm, poetry, pep440, gem:
			op = "="
		}
	}
	partial := wild || s.style == npm && len(n) < 3 && suffix == ""
	switch op {
	case "^":
		i := 1
		for i < len(n) && n[i-1] == 0 {
			i++
		}
		return ">=" + low + ",<" + up(i), true
	case "~":
		return ">=" + low + ",<" + up(min(2, len(n))), true
	case "~>", "~=":
		return ">=" + low + ",<" + up(max(1, len(n)-1)), true
	case "=", "==", "===":
		if partial {
			return ">=" + low + ",<" + up(len(n)), true
		}
		return "=" + low, true
	case "!=":
		if partial {
			return "", true
		}
		return "!=" + low, true
	case "<=":
		if partial {
			return "<" + up(len(n)), true
		}
		return "<=" + low, true
	case ">":
		if partial {
			return ">=" + low, true
		}
		return ">" + low, true
	}
	return op + low, true // < >=
}

func join(n []int) string {
	var p []string
	for _, v := range n {
		p = append(p, strconv.Itoa(v))
	}
	return strings.Join(p, ".")
}

// Allows reports whether an install could fetch version v: also if that can't
// be told.
func (s Spec) Allows(v string) bool {
	if s.style == elsewhere { // only a name that is bad in every version counts
		return false
	}
	if s.Text == v {
		return true
	}
	r, ok := s.Range()
	if !ok {
		return true
	}
	in, ok := r.Contains(v)
	return in || !ok
}

// Shown is the text if it reads as versions. Anything else could be a secret
// that stands where a version belongs.
func (s Spec) Shown() string {
	if _, ok := s.Range(); ok || s.Text == "latest" || s.Text == "*" {
		return s.Text
	}
	return ""
}

// Exact is the version if the text names a single one.
func (s Spec) Exact() string {
	t := strings.TrimSpace(s.Text)
	switch s.style {
	case exact:
		return t
	case elsewhere:
		return ""
	case pep440:
		if !strings.HasPrefix(t, "=") {
			return ""
		}
	case cargo:
		if !strings.HasPrefix(t, "=") {
			return ""
		}
	}
	t = strings.TrimSpace(strings.TrimLeft(t, "="))
	m := reComparator.FindStringSubmatch(t)
	if m == nil || len(m[0]) != len(t) || m[1] != "" || strings.ContainsAny(m[2], "xX*") || s.style == npm && strings.Count(m[2], ".") < 2 {
		return ""
	}
	return strings.TrimLeft(t, "vV")
}

// Lowest is the version that a simple range starts with: 1.2.3 for ^1.2.3.
func (s Spec) Lowest() string {
	m := reComparator.FindStringSubmatch(strings.TrimSpace(s.Text))
	if m == nil || m[1] == "<" || m[1] == "<=" || m[1] == "!=" || m[1] == ">" || strings.ContainsAny(m[2], "xX*") {
		return ""
	}
	return m[2] + m[3]
}

// Named is the package that a word of an install command names together with a
// version: axios@1.15.0, litellm>=1.83. ok is false without one.
func Named(eco, word string) (d Dep, ok bool) {
	c := Contents{seen: map[any]bool{}, eco: eco}
	i := strings.LastIndexByte(word, '@')
	switch {
	case eco == "pypi":
		if i > 0 && !strings.Contains(word, "://") { // poetry add name@version
			c.add(word[:i], Spec{poetry, word[i+1:]})
		} else {
			c.pep508(word)
		}
	case i < 1 || i == len(word)-1:
	case eco == "npm":
		c.npm(word[:i], word[i+1:])
	case eco == "go":
		c.add(word[:i], Spec{exact, word[i+1:]})
	case eco == "cargo":
		c.add(word[:i], Spec{cargo, word[i+1:]})
	}
	if len(c.Deps) != 1 || c.Deps[0].Spec.Text == "" {
		return d, false
	}
	return c.Deps[0], true
}

// Eco is the ecosystem whose packages a file names.
func (k Kind) Eco() string { return k.eco() }
