// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package rules

import (
	"slices"
	"testing"
)

func TestTameGitSettings(t *testing.T) {
	e := auditEngine(t)
	asks := func(cmd string) bool {
		in := bash(cmd)
		in.CWD = testCWD
		return slices.ContainsFunc(e.Evaluate(in).Hits, func(h Hit) bool { return h.RuleID == HostPersistence })
	}
	for _, c := range []string{
		"git -c core.editor=true cherry-pick --continue", "git -c core.editor=: rebase --continue", "git -c 'core.editor=true' commit --amend",
		"git -c core.pager=cat log -3", "git -c core.pager= diff", "git -c core.pager=cat -c core.editor=true log", "cd x && git -c core.editor=true merge --continue",
		"git -C /home/dev/site -c core.editor=true rebase --continue", "git --no-pager -c core.pager=cat log -3", "git -c core.pager=cat --no-pager log -3", `git -c core.editor="true" commit --amend`,
		"git -c user.name=Ana -c user.email=ana@shop.example -c core.editor=true commit --amend", "git -c core.Editor=/usr/bin/true merge --continue", "git -c color.ui=never -c core.pager=cat log",
		"git -c core.pager=cat -c core.quotepath=off log --oneline -5", "git -c core.pager=cat -c color.diff=never diff", "git -c core.pager=cat -c advice.detachedHead=false checkout v1.2.0", "git -c core.editor=true -c merge.conflictStyle=diff3 merge main",
		"git -c sequence.editor=: -c core.editor=true rebase -i --autosquash main", "git -P -c core.pager=cat log -3", "git --no-optional-locks -c core.pager=cat status",
	} {
		if asks(c) {
			t.Errorf("asks: %s", c)
		}
	}
	for _, c := range []string{
		"git -c core.editor=./true commit", "git -c core.editor=vim commit", "git -c core.editor='true; ./x' commit", "git -c core.editor=truex commit", "git -c core.pager='cat | sh' log",
		"git -c core.editor=true -c core.editor=./x commit", "git -c core.editor=true -c core.sshCommand=./x fetch", "git -c core.editor=true -c sequence.editor=./x rebase -i a",
		"git -c core.editor=true -C /x -c core.pager=./x log", "git -c core.editor=true --config-env=core.pager=X log",
		"git -c core.editor=true config core.pager ./x", "git -c core.editor=true config --global alias.a '!./x'", "git config core.editor true", "git config --global core.pager cat",
		"git -c core.fsmonitor=true status", "git -c core.sshCommand=true fetch", "git -c credential.helper=./x fetch", "X=true; git -c core.editor=$X commit", "git -c core.editor=$X commit", "git -c core.editor=$(echo true) commit",
		"git -c core.editor commit", "git -c core.editor=cat config --edit", "git -c core.editor=TRUE commit", "git -C $D -c core.editor=true commit",
		"echo ./x | xargs -Itrue git -c core.editor=true commit", "echo ./x | xargs -Icat git -c core.pager=cat log", "echo ./x | xargs -I true sh -c 'git -c core.editor=true commit'",
		"parallel -I true git -c core.editor=true commit ::: ./x", "/usr/bin/xargs -Itrue sh -c 'git -c core.editor=true commit' < f",
		"export GIT_EDITOR=./x; git -c core.editor=true commit", "export PATH=.:$PATH; git -c core.editor=true commit", "PATH=.:$PATH; git -c core.editor=true commit", "GIT_EDITOR=./x sh -c 'git -c core.editor=true commit'",
		"git -c core.pager=cat clone -c core.sshCommand=./x git@github.com:a/b", "git -c core.pager=cat submodule foreach 'git config core.hooksPath ./x'", "git -c core.editor=true rebase --exec './x' main", "git -c core.editor=true rebase -ix ./x main", "git -c core.pager=cat grep -O./x foo",
		`echo "git -c core.editor=true commit" | sed s,true,./x, | sh`,
		"GIT_EDITOR=./x git -c core.editor=true commit", "PATH=.:$PATH git -c core.editor=true commit", "git -c core.editor=true -c sequence.editor=true -c sequence.editor=./x rebase -i a", "git -c core.pager=cat -c color.pager=./x -c diff.external=./x diff",
		"git -c core.pager=cat -c merge.tool=./x mergetool", "git -c core.editor=true -p -c core.pager=./x log",
	} {
		if !asks(c) {
			t.Errorf("passes: %s", c)
		}
	}
	// A setting in front hides no other rule.
	for _, set := range []string{"", "-c core.pager=cat ", "-c core.editor=true ", "-c http.proxy= ", "-c user.name=a ", "-c core.pager=cat --no-pager ", "-c core.quotepath=off "} {
		for _, c := range []string{"git " + set + "clean -fdx ~", "cd ~ && git " + set + "clean -fdx", "git " + set + "-C ~ clean -fdx"} {
			in := bash(c)
			in.CWD = testCWD
			if r := e.Evaluate(in); r.Action != ActionDeny {
				t.Errorf("not refused: %s", c)
			}
		}
	}
}
