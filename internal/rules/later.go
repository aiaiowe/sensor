// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package rules

import (
	"path"
	"strings"
)

// What aiw.host.persistence found is one thing out of many, so the question
// names that one. The words are fixed text, chosen by the path or the command.

// startsBy are the files that make something run by itself, as the words that
// follow "This changes" or "This removes".
var startsBy = []struct{ part, what string }{
	{".git/hooks/", "a git hook, which runs by itself when git is used in this project"},
	{".git/config", "this project's git settings, which can name programs for git to run"},
	{"/library/launchagents", "the file of a job that macOS starts by itself"},
	{"/library/launchdaemons", "the file of a job that macOS starts by itself, as administrator"},
	{"/systemd/", "the file of a service that Linux starts by itself"},
	{"/etc/init.d/", "a program that starts with the computer"}, {"/etc/rc.local", "a file that runs when the computer starts"},
	{"/autostart/", "a program that starts when you log in"},
	{"/etc/cron", "a job that runs at set times"}, {"/var/spool/cron", "a job that runs at set times"},
	{"/.bash_logout", "a file that your shell runs when it closes"}, {"/.zlogout", "a file that your shell runs when it closes"},
	{"/.xinitrc", "a file that runs when your desktop starts"}, {"/.xprofile", "a file that runs when your desktop starts"},
	{"/.ssh/authorized_keys", "the list of SSH keys that can log in to this computer"},
	{"/.ssh/rc", "a file that runs at each SSH login to this computer"},
	{"/.ssh/config", "the SSH settings, which can name commands to run when you connect"},
	{"/startupitems/", "a program that starts with the computer"}, {"/etc/rc.common", "a file that runs when the computer starts"}, {"/etc/rc.d/", "a program that starts with the computer"}, {"/etc/rc.conf.d/", "the programs that start with the computer"},
	{"/etc/launchd.conf", "a file that runs when the computer starts"}, {"/emond", "the rules by which a macOS service starts programs"}, {"/com.apple.loginwindow", "the apps that open again when you log in"},
	{"customize.py", "a file that Python runs each time it starts"}, {".pth", "a file that Python runs each time it starts"},
	{"/etc/ld.so.preload", "a list of code that is loaded into every program"},
}

var startsByCommand = map[string]string{
	"crontab": "This changes the jobs that run at set times.", "at": "This plans a command to run later.", "batch": "This plans a command to run later.",
	"launchctl": "This sets up a job that macOS starts by itself.", "systemctl": "This sets up a service that Linux starts by itself.",
	"schtasks": "This sets up a task that Windows starts by itself.", "reg": "This sets up a program that starts when you log in to Windows.",
	"osascript": "This changes the programs that start when you log in.", "systemd-run": "This plans a command to run later.", "defaults": "This makes a program run at each login or logout.", "update-rc.d": "This sets up a service that Linux starts by itself.",
	"git": "This changes a git setting that can make git run a program.",
}

const removesAdvice = "Say no if you did not ask for this, or if you still need it."

// mayPutBack keeps a harmless delete from hiding what the rest of the command
// does with the same file, which may be out of sight: in a script, say.
const mayPutBack = " AIAIOWE can't rule out that something else in this command puts another in its place."

// saysWhatRuns puts the one thing that was found in place of the list of
// everything that the rule covers. If it found several kinds, the list stays.
func (r *Result) saysWhatRuns() {
	for i := range r.Hits {
		h := &r.Hits[i]
		if h.RuleID != HostPersistence || h.Reason != Registry[HostPersistence].Reason {
			continue
		}
		why := ""
		for n, t := range h.Found {
			w := whatRuns(t)
			if w == "" || n > 0 && w != why || n+1 == maxFound { // there may be more, not kept
				why = ""
				break
			}
			why = w
		}
		h.Shown = why
		if strings.HasPrefix(why, "This removes ") {
			if h.removes = r.onlyRemoves; !h.removes {
				h.Shown += mayPutBack
			}
			if h.Advice == "" {
				h.Advice = removesAdvice
			}
		}
	}
}

func whatRuns(t Trigger) string {
	switch t.Kind {
	case KindCommand:
		name, _, _ := strings.Cut(t.Text, " ")
		return startsByCommand[path.Base(name)]
	case KindFile, KindRemoved:
		// A script's name and line follow the path.
		file := t.Text
		if i := strings.LastIndex(file, "  ("); i > 0 {
			file = file[:i]
		}
		p, _ := normal(file, "", "/")
		verb, what := "This changes ", ""
		if t.Kind == KindRemoved {
			verb = "This removes "
		}
		for _, s := range startsBy {
			if strings.Contains(p, s.part) {
				what = s.what
				break
			}
		}
		if what == "" && (rePersistPath.MatchString(p) || reStartPlace.MatchString(p)) {
			what = "a file that your shell runs each time it starts"
		}
		if what != "" {
			return verb + what + "."
		}
	}
	return ""
}
