// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package rules

import (
	"regexp"
	"slices"
	"strings"

	"github.com/aiaiowe/sensor/internal/shell"
)

// More places from which something starts by itself, beside rePersistPath: old
// ones that macOS and BSD still read, and Python's own.
var reStartPlace = regexp.MustCompile(`^~/\.(?:shrc|kshrc|mkshrc|cshrc|tcshrc|login)$|^/etc/(?:rc\.common$|rc\.conf\.d/|rc\.d/|emond\.d/|zprofile$|zlogin$|csh\.(?:cshrc|login)$|launchd\.conf$)|^/usr/local/etc/rc\.d/|^/var/db/emondclients/|^/library/startupitems/` +
	`|^~/library/preferences/(?:byhost/)?com\.apple\.loginwindow[^/]*\.plist$|(?:^|/)usercustomize\.py$|(?:(?:site|dist)-packages|^(?:.*/)?\$\{?\w+\}?)/sitecustomize\.py$|^/etc/python[\d.]*/sitecustomize\.py$|^\$\(.*\)/sitecustomize\.py$`)

var startPlaceWords = []string{"rc", "/etc/", "emond", "startupitems", "loginwindow", "customize.py", "/.login"}

var (
	// A .pth file holds paths, but a line in it that starts with import runs.
	// Machine learning models have the same ending, so the folder counts too.
	rePthPlace = regexp.MustCompile(`(?:(?:site|dist)-packages|^(?:.*/)?\$\{?\w+\}?|^\$\(.*\))/[^/]*\.pth$`)
	rePthRuns  = regexp.MustCompile(`(?:^|["'\s;])import[ \t]`)
	rePthLine  = regexp.MustCompile(`(?m)^import[ \t]`) // in the file itself
	rePlistSet = regexp.MustCompile(`(?i)^\s*(?:add|set|merge|import|copy|delete|clear)\b`)
	reLogHook  = regexp.MustCompile(`(?i)^(?:LoginHook|LogoutHook)$`)
	reLogItem  = regexp.MustCompile(`(?i)\bmake\s+(?:new\s+)?login item\b|\blogin items?\b[^\n]{0,40}\bmake\b|\bloginItems\.push\b`)
)

// plistFiles are the files that macOS's own tools for settings change.
func plistFiles(c *shell.Command) (out []shell.Word) {
	ops := operands(c)
	if len(ops) == 0 {
		return nil
	}
	switch c.Name() {
	case "plistbuddy":
		if slices.ContainsFunc(c.Args[1:], func(w shell.Word) bool { return rePlistSet.MatchString(w.Text) }) || !c.Has("-c") {
			return ops[len(ops)-1:]
		}
	case "plutil":
		if c.Has("-insert", "-replace", "-remove", "-create") || c.Has("-convert") && !c.Has("-o") {
			return ops[len(ops)-1:]
		}
	case "defaults":
		// The settings of an app pass. The file of a job is named by its path.
		if c.Has("write", "import") && len(ops) > 1 && strings.Contains(strings.ToLower(ops[1].Text), "/launch") {
			return []shell.Word{{Text: strings.TrimSuffix(ops[1].Text, ".plist") + ".plist"}}
		}
	case "ditto":
		if !c.Has("-c") {
			return ops[len(ops)-1:]
		}
	}
	return nil
}

func hasPth(w shell.Word) bool { return strings.Contains(w.Text, "pth") }

// startsLaterToo finds more commands that make something start by itself.
func (j *judge) startsLaterToo() {
	c := j.c
	for _, w := range plistFiles(c) {
		if p, _ := normal(w.Text, c.Dir, j.cwd); pathRules(p) != "" {
			j.f.addFound(pathRules(p), KindFile, shell.Join(c.Dir, w.Text))
		}
	}
	if c.Name() == "defaults" && c.Has("import") && hasAny(strings.ToLower(c.Text()), "com.apple.loginwindow") {
		j.f.add(HostPersistence)
	}
	if c.Later {
		j.f.addFound(HostPersistence, KindCommand, "systemd-run "+c.Text())
	}
	switch c.Name() {
	case "defaults":
		if c.Has("write") && slices.ContainsFunc(texts(c.Args), reLogHook.MatchString) {
			j.f.add(HostPersistence)
		}
	case "update-rc.d":
		if c.Has("defaults", "enable") {
			j.f.add(HostPersistence)
		}
	}
	if !slices.ContainsFunc(c.Args, hasPth) && !slices.ContainsFunc(c.Redirs, func(r shell.Redir) bool { return hasPth(r.Target) }) {
		return
	}
	for _, w := range j.written() {
		p, _ := normal(w.Text, c.Dir, j.cwd)
		if strings.HasSuffix(p, ".pth") && rePthPlace.MatchString(p) && slices.ContainsFunc(append(texts(c.Args), c.Heredoc, c.Input), rePthRuns.MatchString) ||
			strings.HasSuffix(p, ".pth") && strings.Contains(p, "-packages/") && slices.Contains([]string{"cp", "mv", "ln", "install", "curl", "wget"}, c.Name()) {
			j.f.addFound(HostPersistence, KindFile, shell.Join(c.Dir, w.Text))
		}
	}
}
