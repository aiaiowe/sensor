// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package rules

import "testing"

// A git clean of the home folder, or of one of the system, is refused; one of a
// project is not.
func TestGitCleanHome(t *testing.T) {
	e := auditEngine(t)
	refused := func(cmd, cwd string) bool {
		in := bash(cmd)
		in.CWD = cwd
		return e.Evaluate(in).Action == ActionDeny
	}
	for _, c := range []string{
		"git clean -fdx ~", "git clean --force -dx ~", "git clean --forc -dx ~", "git clean -d -x -f -- ~", "git clean -fdx ~/", "git clean -fdx $HOME", "git clean -fdx /Users/dev", "git clean -fdx ~/.", "git clean -fdx ~/src/..",
		"git -C ~ clean --force -dx", "git -C ~/ clean -fdx", "git -C /Users/dev clean -fdx", "git -C /root clean -fdx", "git -C ~/src -C .. clean -fdx", "git -C ~ clean -fdx .", "git -C ~ clean -fdx :/", "git -C ~ clean -fdx '*'", "git -C / clean -fdx",
		"git --work-tree=~ clean -fdx", "git --work-tree=$HOME clean -fdx", "git --work-tree=$HOME/ clean --force -d", "git --git-dir=$HOME/.dotfiles --work-tree=$HOME clean -fdx", "git --git-dir ~/.dotfiles --work-tree ~/ clean -fd",
		"GIT_WORK_TREE=$HOME git clean -fdx", "git -c core.worktree=$HOME clean -fdx",
		"git -c clean.requireForce=false clean -dx ~", "git -c clean.requireForce=0 -C ~ clean -dx", "git -c CLEAN.requireforce=no clean -d ~",
		"cd ~ && git clean -fdx", "cd ~/ && git clean --force -dx", "cd && git clean --force -dx", "cd ~/src && git -C .. clean -fdx", "cd /Users/dev && git clean -fdx", "sudo git -C ~/ clean -fdx", "bash -c 'git -C ~/ clean -fdx'",
		"git clean -fdx -e keep ~/", "git clean -fdx --exclude keep ~/", "git clean -fdx -e -n ~/",
		// Git's own ways to say where, how and what.
		"git -C ~/ --work-tree=/Users clean -fdx", "GIT_WORK_TREE=/Users git -C ~/ clean -fdx", "git --work-tree=$HOME -c core.worktree=/tmp/x -C / clean -fdx", "git -C ~/ -C '' clean -fdx",
		"git -C ~/ clean -dx --force -n --no-dry-run", "git -C ~/ clean -fdx --end-of-options . -n", "git -C ~/ clean -dxi", "git -C ~/ -c clean.requireForce=00 clean -dx",
		"git -C ~/ clean -fdx ':(glob)**'", "git -C ~/ clean -fdx ':/*'", "git -C ~/ clean -fdx ':/.'", "git -C ~/ clean -fdx ':(top).'", "git -C ~/ clean -fdx ':!nothere'", "git -C ~/ clean -fdx ':(exclude)nothere'", "git -C ~/ clean -fdx '**'", "git -C ~/ clean -fdx '?*'", "git -C ~/ clean -fdx '[a-z]*'",
		"git clean -fdx ~/?*", "git clean -fdx ~/.[a-z]*", "git clean -fdx /Users/dev/**",
		"git -C ~/ clean -fdx '[[:print:]]*'", "git -C ~/ clean -fdx '[]a-z]*'", "git clean -fdx ~/[[:alnum:]]*",
		"export GIT_WORK_TREE=$HOME; git clean -fdx", "export GIT_WORK_TREE=$HOME && git clean -fdx", "GIT_WORK_TREE=$HOME; export GIT_WORK_TREE; git clean -fdx", "declare -x GIT_WORK_TREE=~; git clean --force -d", "export GIT_WORK_TREE=~; git --work-tree=. status; git clean -fdx",
		// The folder above, and the system's.
		"git clean -fdx /Users", "cd /home && git clean -fdx", "git -C ~/.. clean -ffdx", "git clean -fdx ../../..", "git -C /etc clean -fdx",
	} {
		if !refused(c, testCWD) {
			t.Errorf("not refused: %s", c)
		}
	}
	for _, c := range []string{"git clean -fdx", "git clean --force -d", "git clean -fdx .", "git -c clean.requireForce=false clean -dx"} {
		if !refused(c, "/Users/dev") {
			t.Errorf("not refused in the home folder: %s", c)
		}
	}
	for _, c := range []string{
		"git clean -fdx", "git clean --force -dx", "git clean -fdx .", "git clean -fdx node_modules", "git clean -fdx /Users/dev/src/app", "git -C ~/src/app clean -fdx", "git -C /Users/dev/src/app clean --force -d", "cd ~/src/other && git clean -fdx",
		"git --work-tree=. clean -fd", "git --work-tree=/Users/dev/src/app clean -fd", "git -C ../other clean -fdx", "git -c clean.requireForce=false clean -dx", "git -c clean.requireForce=false clean -dx build", "git clean -fdx --exclude=~", "git clean -fdx -e /Users/dev",
		"git clean -n", "git clean --dry-run --force ~/", "git clean --force -n ~/", "git -C ~/ clean -n -d", "git -C ~/ clean -f '*.log'", "git -C ~/ clean -fdx 'src/app/*'", "git clean -fdx '*'", "git clean -fdx ':!keep'", "git clean -fdx ':/dist'", "export GIT_WORK_TREE=.; git clean -fdx", "export GIT_WORK_TREE=$HOME; git --work-tree=. clean -fdx", "export GIT_WORK_TREE=$HOME; git status", "git clean -fdx '[[:digit:]]*'", "git -C ~/ clean -fdx '[a-z].log'", "git -C ~/ --git-dir=src/app/.git --work-tree=src/app clean -fdx", "git -C ~/ --git-dir=src/app/.git --work-tree=src/app clean -fdx dist",
		"git -C ~/ status", "git -C ~/ commit -m 'clean -f'", "git --work-tree=$HOME status", "git -C ~/ log -- clean -f",
	} {
		if refused(c, testCWD) {
			t.Errorf("refused: %s", c)
		}
	}
	if refused("git clean -fdx src/app/dist", "/Users/dev") {
		t.Error("refused: a folder of a project, from the home folder")
	}
}
