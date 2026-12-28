// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package rules

import (
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/aiaiowe/sensor/internal/shell"
)

// A script says "--region $3", and the command that runs it says what $3 is.
// The question shows both: "$3 (given as eu-west-1)". It never shows the value
// alone, because the script may change it in ways that we don't see. It is for
// display only: no rule reads it, and it is worked out only for a script in
// which a live change was found.

// scriptRun is one way in which the command line runs a script. Passwords are
// taken out.
type scriptRun struct {
	args []string          // $1 and on, as far as they are known
	vars map[string]string // what the command line sets for it
}

// maxRuns are the runs of one script that are looked at.
const maxRuns = 8

var (
	reFill = regexp.MustCompile(`\$(?:([A-Za-z_]\w*|[1-9])|\{([A-Za-z_]\w*|[1-9][0-9]?)(?::?-[^{}$` + "`" + `"'\\]*)?\})`)
	// Programs that start another with other variables.
	reOtherEnv = regexp.MustCompile(`(?:^|[^\w-])(?:sudo|doas|su|runuser|env|chroot|launchctl|systemd-run)(?:$|[^\w-])`)
	reComment  = regexp.MustCompile(`(?m)^[ \t]*#.*$`)
	reJoined   = regexp.MustCompile(`\w\\\n\w`) // a name over two lines
	reFillName = regexp.MustCompile(`^[A-Za-z_]\w*$`)
	// How the source spells a word that means what it says.
	rePlainWord = regexp.MustCompile("^(?:'[^']*'|(?:[^\\s$`*?\\[\\]{}'\"\\\\<>~]|\"[^$`\\\\\"]*\")*)$")
)

// setsVars reports a command that can change variables without naming them in
// a way that onlyRead sees, or that moves $1.
func setsVars(c *shell.Command) bool {
	var args []string
	for _, a := range c.Args {
		args = append(args, a.Text)
	}
	if len(args) == 0 {
		return false
	}
	switch n := c.Name(); n {
	case "eval", "source", ".", "shift", "read", "mapfile", "readarray", "getopts":
		return true
	case "set":
		return slices.ContainsFunc(args[1:], func(a string) bool {
			return a == "--" || a == "-" || !strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "+") && a != "pipefail"
		})
	case "printf":
		return len(args) > 1 && strings.HasPrefix(args[1], "-v")
	case "export", "declare", "typeset", "local", "readonly":
		return slices.ContainsFunc(args[1:], func(a string) bool {
			k, _, _ := strings.Cut(a, "=")
			return strings.ContainsAny(k, "$`") || strings.HasPrefix(k, "-") && strings.Contains(k, "n")
		})
	default:
		return strings.ContainsAny(n, "$`")
	}
}

// setsVar reports a command that sets this variable, however it is quoted.
func setsVar(c *shell.Command, name string) bool {
	sets := func(a string) bool {
		k, _, _ := strings.Cut(a, "=")
		return strings.TrimSuffix(k, "+") == name
	}
	switch c.Name() {
	case "export", "declare", "typeset", "local", "readonly", "unset":
		return slices.ContainsFunc(c.Args[1:], func(w shell.Word) bool { return sets(w.Text) })
	}
	return len(c.Args) == 0 && slices.ContainsFunc(c.Assign, sets)
}

// runsOf is how the command line runs a script, for each command that does:
// by is its place in cmds, and name how it calls the script. exported is what
// exportsOf says of the line.
func runsOf(cmds []shell.Command, refs []scriptRef, line string, exported func() map[string]string) (out []scriptRun) {
	if len(refs) > maxRuns {
		return nil
	}
	other := reOtherEnv.MatchString(line)
	for _, s := range refs {
		r := scriptRun{vars: map[string]string{}}
		whole := &cmds[s.by]
		c := launched(whole)
		secrets := secretsOf([]*shell.Command{&cmds[0], whole, c})
		// With its name, which may say that it is a password.
		clean := func(name, v string) string {
			return strings.TrimPrefix(HidePasswords(hideThese(name+"="+v, secrets)), name+"=")
		}
		at := 0
		if shell.IsShell(c.Name()) {
			at = slices.IndexFunc(c.Args, func(w shell.Word) bool { return w.Text == s.name })
		}
		if at < 0 || at >= len(c.Args) || c.Args[at].Text != s.name {
			out = append(out, r)
			continue
		}
		for _, w := range c.Args[at+1:] {
			// Any other word may be none, or several.
			if len(r.args) == 99 || w.Text == shell.XArgs || w.Src == "" || !rePlainWord.MatchString(w.Src) {
				break
			}
			r.args = append(r.args, clean("arg", w.Text))
		}
		if !other {
			for k, v := range exported() {
				r.vars[k] = clean(k, v)
			}
			for i, a := range whole.Assign {
				k, v, _ := strings.Cut(a, "=")
				same := func(b string) bool { return strings.HasPrefix(b, k+"=") }
				if r.vars[k] = clean(k, v); strings.Contains(line, k+"+=") || strings.Contains(line, k+"[") || slices.ContainsFunc(whole.Assign[:i], same) {
					r.vars[k] = "$" + k // it adds to a value
				}
			}
		}
		out = append(out, r)
	}
	return out
}

// exportsOf is what `export A=b` at the start of the line sets. It counts only
// as the first command, so that no subshell and no condition is around it, and
// if nothing later touches the name.
func exportsOf(cmds []shell.Command, line string) map[string]string {
	line = strings.TrimSpace(line)
	if len(cmds) < 2 || cmds[0].Name() != "export" || !strings.HasPrefix(line, "export ") ||
		slices.ContainsFunc(cmds[1:], func(c shell.Command) bool { return c.Pipe == cmds[0].Pipe || setsVars(&c) }) {
		return nil
	}
	end := strings.IndexAny(line, ";&\n")
	if end <= 0 || line[end] == '&' && !strings.HasPrefix(line[end:], "&&") {
		return nil
	}
	out := map[string]string{}
	for _, w := range cmds[0].Args[1:] {
		if k, v, ok := strings.Cut(w.Text, "="); ok && reFillName.MatchString(k) && onlyRead(line[end:], k) &&
			!slices.ContainsFunc(cmds[1:], func(c shell.Command) bool { return setsVar(&c, k) }) {
			out[k] = v
		}
	}
	return out
}

// onlyRead reports whether text names a variable only to read it.
func onlyRead(text, name string) bool {
	word := func(b byte) bool {
		return b == '_' || b >= '0' && b <= '9' || b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z'
	}
	for from := 0; ; {
		at := strings.Index(text[from:], name)
		if at < 0 {
			return true
		}
		at += from
		before, after := text[:at], text[at+len(name):]
		from = at + len(name)
		if before != "" && word(before[len(before)-1]) || after != "" && word(after[0]) {
			continue // part of a longer name
		}
		if !strings.HasSuffix(before, "$") && !strings.HasSuffix(before, "${") && !strings.HasSuffix(before, "${#") ||
			strings.HasSuffix(before, "${") && (strings.HasPrefix(after, "=") || strings.HasPrefix(after, ":=")) {
			return false
		}
	}
}

// filler returns what the command line gives for the variables of a command
// at an offset of a script, as "$3" to "eu-west-1". Several runs give all
// values. cmds are the commands of the script.
func filler(runs func() []scriptRun, cmds []shell.Command, text string, funcs []shell.Func) func(v string, at int) string {
	if slices.ContainsFunc(cmds, func(c shell.Command) bool { return setsVars(&c) }) {
		return nil
	}
	// Comments are left out: many scripts explain their variables there.
	code := sync.OnceValue(func() string { return reComment.ReplaceAllString(text, "") })
	sure := map[string]bool{}
	joined := reJoined.MatchString(text)
	return func(v string, at int) string {
		// In a function, $1 is the function's own, and so may be a name.
		if !strings.Contains(v, "$") || slices.ContainsFunc(funcs, func(f shell.Func) bool { return f.From <= at && at < f.To }) {
			return ""
		}
		var all []string
		for _, r := range runs() {
			missing := false
			x := reFill.ReplaceAllStringFunc(v, func(m string) string {
				name := strings.Trim(m, "${}")
				if i := strings.IndexAny(name, ":-"); i > 0 {
					name = name[:i] // ${1:-staging}
				}
				val, ok := r.vars[name]
				if n, err := strconv.Atoi(name); err == nil {
					if ok = n <= len(r.args); ok {
						val = r.args[n-1]
					}
				} else if ok {
					if _, seen := sure[name]; !seen {
						sure[name] = !joined && onlyRead(code(), name) && !slices.ContainsFunc(cmds, func(c shell.Command) bool { return setsVar(&c, name) })
					}
					ok = sure[name]
				}
				missing = missing || !ok || val == "" || strings.ContainsAny(val, "$`")
				return val
			})
			if missing || strings.ContainsAny(x, "$`") {
				return ""
			}
			if !slices.Contains(all, x) {
				all = append(all, x)
			}
		}
		if len(all) > 3 {
			return ""
		}
		return strings.Join(all, " and ")
	}
}
