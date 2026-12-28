// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package rules

import (
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/aiaiowe/sensor/internal/shell"
)

var (
	// A function that pipes in the background, or any function named with a
	// colon, which nothing honest defines.
	reForkBomb = regexp.MustCompile(`\b\w+\s*\(\s*\)\s*\{\s*\w+\s*\|\s*\w+\s*&\s*\}\s*;|:\s*\(\s*\)\s*\{|\bfunction\s+:`)
	// The same without the last semicolon, or with the word function. The
	// names are compared, because a function may well pipe other programs.
	reSelfPipe = regexp.MustCompile(`(?:\bfunction\s+(\w+)\s*(?:\(\s*\)\s*)?|\b(\w+)\s*\(\s*\)\s*)\{\s*(\w+)\s*\|\s*(\w+)\s*&\s*\}`)
	// Any function, up to where its body starts.
	reFuncHead = regexp.MustCompile(`(?:\bfunction[ \t]+([\w-]+)\s*(?:\(\s*\)\s*)?|\b([\w-]+)[ \t]*\([ \t]*\)\s*)[{(]`)
	reNoJob    = regexp.MustCompile(`&&|[<>]&|&>`) // an & that starts nothing in the background
	reBlanks   = regexp.MustCompile(`\s{2,}`)
	reGoExec   = regexp.MustCompile(`"(?:os/exec|syscall|plugin|C)"|go:generate`)
)

// forkBomb returns the line of s with a function that starts itself twice,
// or "".
func forkBomb(s string) string {
	if strings.Contains(s, "{") {
		if l := lineAt(s, reForkBomb); l != "" {
			return l
		}
	}
	if !strings.Contains(s, "&") {
		return ""
	}
	for _, m := range reSelfPipe.FindAllStringSubmatch(s, -1) {
		if n := m[1] + m[2]; n == m[3] || n == m[4] { // one of the two is empty
			return m[0]
		}
	}
	s = reBlanks.ReplaceAllString(s, " ") // they would push the calls out of maxBombBody
	for at := 0; ; {
		m := reFuncHead.FindStringSubmatchIndex(s[at:])
		if m == nil {
			return ""
		}
		name := ""
		for _, i := range []int{2, 4} {
			if m[i] >= 0 {
				name = s[at+m[i] : at+m[i+1]]
			}
		}
		from, to := at+m[0], at+m[1]
		body, _, _ := strings.Cut(s[to:min(len(s), to+maxBombBody)], "}")
		if strings.Count(body, name) > 1 && doubles(body, name) {
			return s[from : to+len(body)]
		}
		at = to
	}
}

const maxBombBody = 200

// doubles reports a function body that does nothing but start the function
// name again, twice or more and in the background. With anything else in it,
// it may be honest: source code in C or Rust has functions and an & too, and
// so does a menu that starts a program and then shows itself again.
func doubles(body, name string) bool {
	calls, redirect := 0, false
	for w := range strings.FieldsFuncSeq(body, func(r rune) bool { return strings.ContainsRune(" \t\r\n;&|(){}", r) }) {
		if redirect { // the file in > file, the 1 in 2>&1
			redirect = false
			continue
		}
		if i := strings.IndexAny(w, "<>"); i >= 0 {
			redirect = strings.HasSuffix(w, ">") || strings.HasSuffix(w, "<")
			if w = strings.TrimRight(w[:i], "0123456789"); w == "" {
				continue
			}
		}
		switch {
		case strings.Trim(w, `\"'`) == name:
			calls++
		case w != "wait" && w != "sleep" && w != "true" && w != ":" && strings.Trim(w, "0123456789.") != "":
			return false
		}
	}
	return calls > 1 && strings.Contains(reNoJob.ReplaceAllString(body, ""), "&")
}

// addBomb records a fork bomb, which has its own wording unless the command
// is destructive in another way too.
func (f *bashFacts) addBomb(line string) {
	only := f.bomb || !slices.Contains(f.ids, BashDestructive)
	f.addFound(BashDestructive, KindCommand, line)
	f.bomb = only
}

// besideText are commands that do not run a file which the same line wrote.
var besideText = []string{"cd", "cat", "tee", "echo", "printf", "mkdir", "ls", "pwd", "true", "head", "tail", "wc", "diff", "gofmt"}

// bombIsText reports whether every fork bomb in cmd is only text: a commit
// message, a search pattern, or a document or source file being written. So
// many programs run their input, sooner or later, that this lists what is
// known to be harmless, and any other place counts as a fork bomb.
func bombIsText(cmd, cwd string, cmds []shell.Command) bool {
	rest := cmd
	for i := range cmds {
		c := &cmds[i]
		if len(c.Assign) > 0 { // GIT_EDITOR=..., PROMPT_COMMAND=...
			return false
		}
		name := c.Name()
		if hasPrefix(c, "-O", "--open-files-in-pager", "--receive-pack", "--exec", "--ext-diff", "--pre", "-exec", "-toolexec", "--toolexec", "-vettool", "--vettool", "--config-env") {
			return false // options of git, rg and go that name a program to run
		}
		if c.Depth > 0 { // only the usual -m "$(cat <<'EOF' ...)"
			if name != "cat" || len(c.Args) != 1 || len(c.Redirs) > 0 || c.Stage > 0 || i+1 < len(cmds) && cmds[i+1].Pipe == c.Pipe {
				return false
			}
			continue
		}
		j := judge{c: c, cwd: cwd}
		message := false // its message flags and standard input are prose
		switch {
		case name == "git":
			sub, _ := gitSub(c)
			if slices.Contains(texts(c.Args), "-c") { // pager.log, diff.external and more name a program
				return false
			}
			message = slices.Contains([]string{"commit", "tag"}, sub)
			if !message && !slices.Contains([]string{"add", "diff", "grep", "log", "push", "show", "status"}, sub) {
				return false
			}
		case name == "gh":
			message = len(c.Args) > 1 && slices.Contains([]string{"issue", "pr", "release"}, c.Args[1].Text)
			if !message {
				return false
			}
		case name == "go":
			if len(c.Args) < 2 || !slices.Contains([]string{"build", "test", "vet"}, c.Args[1].Text) {
				return false
			}
		case name != "" && !j.isSearch() && !slices.Contains(besideText, name):
			return false
		}
		files := j.written()
		for _, w := range files {
			if w.Text != "/dev/null" && !textFile(w, c, cwd) {
				return false
			}
		}
		var prose []string
		if message || name == "git" || j.isSearch() {
			seen := j.visibleWords()
			for _, a := range c.Args[1:] {
				if !slices.Contains(seen, a.Text) {
					prose = append(prose, a.Text)
				}
			}
		}
		alone := c.Stage == 0 && (i+1 == len(cmds) || cmds[i+1].Pipe != c.Pipe)
		if alone && (message || (name == "cat" || name == "tee") && len(files) > 0) {
			prose = append(prose, strings.TrimSuffix(c.Heredoc, "\n"))
		}
		for _, t := range prose {
			if forkBomb(t) != "" {
				rest = strings.Replace(rest, t, "\x00", 1)
			}
		}
	}
	return forkBomb(rest) == ""
}

// textFile reports whether w is a document, or source code that a compiler
// or a later command must be told to run and that cannot start a process.
// Hidden files and folders are out: programs read those by themselves.
func textFile(w shell.Word, c *shell.Command, cwd string) bool {
	p, _ := normal(w.Text, c.Dir, cwd)
	if w.Glob || strings.ContainsAny(p, "$`") || strings.Contains("/"+p, "/.") || pathRules(p) != "" {
		return false
	}
	switch path.Ext(p) {
	case ".md", ".txt", ".rst", ".adoc":
		return true
	case ".go":
		return !reGoExec.MatchString(c.Heredoc)
	case ".py":
		return cannotRunShell("python3", c.Heredoc)
	case ".js", ".mjs", ".ts":
		return cannotRunShell("node", c.Heredoc)
	}
	return false
}
