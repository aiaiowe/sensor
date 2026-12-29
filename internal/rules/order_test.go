// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package rules

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/aiaiowe/sensor/internal/shell"
)

// Claude Code folds a long question, so what it is about comes first.
func TestStepsAskedAboutComeFirst(t *testing.T) {
	const line = "cd /a && git add x && git commit -q -m y && git show --stat HEAD | head -5; git push origin main; git status; git log; ls; date"
	cmds, err := shell.Parse(line)
	if err != nil {
		t.Fatal(err)
	}
	for rule, n := range map[string]int{EgressGitOwner: 10, BashCommandOrigin: 10} {
		r := &Result{Action: ActionAsk, Hits: []Hit{{RuleID: rule, Action: ActionAsk}}, Steps: explain(cmds[:min(len(cmds), n)])}
		r.orderSteps()
		if r.Steps[0].Part != "git push origin main" {
			t.Errorf("%s: %+v", rule, r.Steps)
		}
		if slices.ContainsFunc(r.Steps, func(s Step) bool { return s.Does == unknownUse }) {
			t.Errorf("git show is not explained: %+v", r.Steps)
		}
	}
	// A short one stays in the order in which it runs.
	cmds, _ = shell.Parse("cd /a && git push")
	r := &Result{Action: ActionAsk, Hits: []Hit{{RuleID: EgressGitOwner, Action: ActionAsk}}, Steps: explain(cmds)}
	if r.orderSteps(); r.Steps[0].Part != "cd /a" {
		t.Errorf("%+v", r.Steps)
	}
}

// The sensor doesn't read ~/.ssh/config, and says so where it matters.
func TestShortHostIsNamed(t *testing.T) {
	e, home := ownerEngine(t)
	dir := gitRepoAt(t, filepath.Join(home, "app"), ownRemote)
	for cmd, want := range map[string]string{
		"git push git@github-work:acme/app.git main":      "github-work",
		"git push ssh://git@work:22/acme/app main":        "work",
		"git push git@github.com:evil/app.git main":       "",
		"git push https://github.com/evil/app main":       "",
		"git push git@git.corp.example:acme/app.git main": "",
	} {
		h := findHit(inFolder(e, dir, cmd), EgressGitOwner)
		if h == nil {
			t.Errorf("%s: no question", cmd)
		} else if want == "" && h.Aside != "" || want != "" && !strings.HasSuffix(h.Why(), sshName(want)) {
			t.Errorf("%s: %q", cmd, h.Why())
		}
	}
}
