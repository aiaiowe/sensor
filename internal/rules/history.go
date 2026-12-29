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

// The record of typed commands.
const (
	historyGone = "This changes, deletes or empties the record of the commands typed on this computer."
	historyOff  = "This stops the shell from keeping a record of its commands."
)

var (
	reHistoryFile = regexp.MustCompile(`^~/\.(?:bash_history|zsh_history|zhistory|zsh_sessions|sh_history|ash_history|local/share/fish/fish_history)(?:/|$)|^~/\.history$|^(?:.*/)?\$\{?histfile\}?$`)
	rePlusO       = regexp.MustCompile(`^\+[a-zA-Z]*?o(history)?$`) // set +eo history
	reHistoryOff  = regexp.MustCompile(`^(?:(?:HISTSIZE|HISTFILESIZE|SAVEHIST)=["']?0+["']?|HISTFILE=["']?(?:/dev/null)?["']?|HISTIGNORE=["']?\??\*["']?)$`)
)

func (j *judge) hidesHistory() {
	c := j.c
	n := c.Name()
	gone := func(w shell.Word) {
		if !mayBeHistory(w.Text) && !mayBeHistory(c.Dir) {
			return
		}
		if p, _ := normal(w.Text, c.Dir, j.cwd); reHistoryFile.MatchString(p) || strings.ContainsAny(p, "*?") && matchesHistory(p) {
			j.f.addSaysFound(HostDefenceOff, historyGone, KindFile, shell.Join(c.Dir, w.Text))
		}
	}
	for _, r := range c.Redirs {
		if strings.Contains(r.Op, ">") && r.Op != ">>" && !copiesStream(r) {
			gone(r.Target)
		}
	}
	adds := n == "tee" && (shortFlag(c, "a") || c.Has("--append"))
	named := mayBeHistory(c.Dir) || slices.ContainsFunc(c.Args, func(w shell.Word) bool { return mayBeHistory(w.Text) })
	if named && !adds && !slices.Contains([]string{"touch", "chmod", "chown", "nano", "vim", "vi"}, n) {
		bare := *c
		bare.Redirs = nil
		alone := *j
		alone.c = &bare
		for _, w := range alone.written() {
			gone(w)
		}
	}
	sets := c.Assign
	if n != "" { // HISTFILE= bash: only for that one command
		sets = nil
	}
	switch n {
	case "", "export", "declare", "typeset", "readonly", "local", "env":
		sets = append(sets[:len(sets):len(sets)], texts(c.Args)...)
	case "set":
		for i := 1; i < len(c.Args); i++ {
			if m := rePlusO.FindStringSubmatch(c.Args[i].Text); m != nil && (m[1] == "history" || m[1] == "" && i+1 < len(c.Args) && c.Args[i+1].Text == "history") {
				j.f.addSays(HostDefenceOff, historyOff)
			}
		}
	case "shopt":
		if shortFlag(c, "u") && shortFlag(c, "o") && c.Has("history") {
			j.f.addSays(HostDefenceOff, historyOff)
		}
	}
	if i := slices.IndexFunc(sets, reHistoryOff.MatchString); i >= 0 {
		j.f.addSaysFound(HostDefenceOff, historyOff, KindCommand, sets[i])
	}
}

// mayBeHistory is the quick look before a name is worked out: a command can
// hold thousands of them.
func mayBeHistory(s string) bool { return hasAny(strings.ToLower(s), "hist", "zsh_sessions") }

// matchesHistory reports a pattern that finds one of the files: ~/.*_history.
func matchesHistory(p string) bool {
	return slices.ContainsFunc([]string{"~/.bash_history", "~/.zsh_history"}, func(n string) bool {
		ok, _ := path.Match(p, n)
		return ok && strings.Contains(p, "hist")
	})
}
