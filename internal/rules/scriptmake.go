// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package rules

import (
	"regexp"
	"slices"
	"strings"

	"github.com/aiaiowe/sensor/internal/shell"
)

// makeArgs returns the makefiles make is told to read, none for the usual one,
// and the targets. -C changes dir.
func makeArgs(c *shell.Command, dir *string) (files, goals []string) {
	for i := 1; i < len(c.Args); i++ {
		t := c.Args[i].Text
		next := ""
		if i+1 < len(c.Args) {
			next = c.Args[i+1].Text
		}
		switch {
		case t == "-C" || t == "--directory":
			*dir = shell.Join(*dir, next)
			i++
		case strings.HasPrefix(t, "-C"):
			*dir = shell.Join(*dir, t[2:])
		case strings.HasPrefix(t, "--directory="):
			*dir = shell.Join(*dir, t[len("--directory="):])
		case t == "-f" || t == "--file" || t == "--makefile":
			files = append(files, next)
			i++
		case strings.HasPrefix(t, "-f"):
			files = append(files, t[2:])
		case strings.HasPrefix(t, "--file="), strings.HasPrefix(t, "--makefile="):
			_, f, _ := strings.Cut(t, "=")
			files = append(files, f)
		case t == "-j" || t == "-l" || t == "--jobs" || t == "--load-average" || t == "--max-load": // the number may be left out
			if reNumber.MatchString(next) {
				i++
			}
		case reMakeFlags.MatchString(t): // -sf x.mk, -kC dir
			if strings.HasSuffix(t, "f") {
				files = append(files, next)
			} else {
				*dir = shell.Join(*dir, next)
			}
			i++
		case t == "-I" || t == "-o" || t == "-W":
			i++
		case strings.HasPrefix(t, "-") || strings.Contains(t, "=") || t == shell.XArgs:
		default:
			goals = append(goals, t)
		}
	}
	return files, goals
}

const maxMakeTargets = 256

var (
	reNumber     = regexp.MustCompile(`^\d+(?:\.\d+)?$`)
	reMakeFlags  = regexp.MustCompile(`^-[bBdeikmnpqrRsStvw]+[fC]$`)
	reMakeSet    = regexp.MustCompile(`^(?:export\s+|override\s+)*([\w.-]+)\s*(:{0,3}|\?|\+|!)=\s*(.*)$`)
	reMakeVar    = regexp.MustCompile(`\$[({]([\w.-]+)[)}]`)
	reMakeDollar = regexp.MustCompile(`\$[$<]`)
	reMakeShell  = regexp.MustCompile(`\$[({]shell\s+`)
)

type makeRule struct {
	needs   []string
	recipes []piece
}

// makeRecipes returns the recipes that make runs for goals, or for the first
// target, and the $(shell ...) calls, which run whatever the target. It does
// not follow include, pattern rules or conditions.
func makeRecipes(src string, goals []string) (out []piece) {
	vars := map[string]string{}
	rules := map[string]*makeRule{}
	var now []*makeRule
	first := ""
	for at := 0; at < len(src); {
		start := at
		line, next := makeLine(src, start)
		at = next
		if strings.HasPrefix(line, "\t") {
			t := strings.TrimLeft(line, "\t @+-")
			for _, r := range now {
				r.recipes = append(r.recipes, piece{"sh", t, start})
			}
			continue
		}
		t := strings.TrimSpace(line)
		if t == "" || t[0] == '#' {
			continue
		}
		for _, m := range reMakeShell.FindAllStringIndex(t, 32) {
			body := t[m[1]:]
			if n := closeParen(body); n >= 0 {
				body = body[:n]
			}
			out = append(out, piece{"sh", body, start})
		}
		if m := reMakeSet.FindStringSubmatch(t); m != nil {
			switch m[2] {
			case "+":
				vars[m[1]] = strings.TrimSpace(vars[m[1]] + " " + m[3])
			case "!":
				out = append(out, piece{"sh", m[3], start})
				vars[m[1]] = "$$(" + m[3] + ")"
			default:
				vars[m[1]] = m[3]
			}
			continue
		}
		targets, needs, ok := strings.Cut(t, ":")
		if !ok || strings.HasPrefix(needs, "=") {
			continue
		}
		needs, inline, _ := strings.Cut(strings.TrimPrefix(needs, ":"), ";")
		now = nil
		for _, n := range strings.Fields(makeExpand(targets, vars)) {
			if first == "" && n[0] != '.' && !strings.Contains(n, "%") {
				first = n
			}
			r := rules[n]
			if r == nil {
				r = &makeRule{}
				rules[n] = r
			}
			r.needs = append(r.needs, strings.Fields(makeExpand(needs, vars))...)
			if inline != "" {
				r.recipes = append(r.recipes, piece{"sh", inline, start})
			}
			now = append(now, r)
		}
	}
	if len(goals) == 0 {
		goals = []string{first}
		if g := strings.Fields(makeExpand(vars[".DEFAULT_GOAL"], vars)); len(g) > 0 {
			goals = g
		}
	}
	var done []string
	for todo := slices.Clone(goals); len(todo) > 0 && len(done) < maxMakeTargets; todo = todo[1:] {
		r := rules[todo[0]]
		if r == nil || slices.Contains(done, todo[0]) {
			continue
		}
		done = append(done, todo[0])
		out = append(out, r.recipes...)
		todo = append(todo, r.needs...)
	}
	for i := range out {
		out[i].text = makeExpand(out[i].text, vars)
	}
	return out
}

// makeLine returns the logical line at start, and where the next one begins.
func makeLine(src string, start int) (string, int) {
	at := start
	for {
		end := strings.IndexByte(src[at:], '\n')
		if end < 0 {
			return src[start:], len(src)
		}
		at += end + 1
		if end == 0 || src[at-2] != '\\' {
			return src[start : at-1], at
		}
	}
}

func closeParen(s string) int {
	depth := 0
	for i, c := range s {
		switch c {
		case '(':
			depth++
		case ')':
			if depth == 0 {
				return i
			}
			depth--
		}
	}
	return -1
}

// makeExpand fills in the variables of a makefile. An unknown one becomes a
// shell variable of the same name, which the rules treat as unknown too.
func makeExpand(s string, vars map[string]string) string {
	for range 5 {
		if !strings.Contains(s, "$(") && !strings.Contains(s, "${") || len(s) > 16<<10 {
			break
		}
		t := reMakeVar.ReplaceAllStringFunc(s, func(v string) string {
			if x, ok := vars[v[2:len(v)-1]]; ok {
				return x
			}
			return "$${" + v[2:len(v)-1] + "}"
		})
		if t == s {
			break
		}
		s = t
	}
	// $< is a file that make fills in. The shell would read a < there.
	return reMakeDollar.ReplaceAllStringFunc(s, func(v string) string {
		if v == "$<" {
			return "${MAKE_FIRST}"
		}
		return "$"
	})
}
