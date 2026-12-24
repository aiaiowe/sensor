// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package rules

import (
	"slices"
	"testing"
)

// Cases found by running the engine on the scripts of public projects.
func TestScriptWrongDenials(t *testing.T) {
	e := auditEngine(t)
	for name, c := range map[string]struct {
		text string
		deny bool
	}{
		// Cut down from real projects; none deletes the project folder.
		"config.guess": {"tmp=\ntrap 'test -z \"$tmp\" || rm -fr \"$tmp\"' 0 1 2 13 15\n", false},
		"nats":         {"delete_list=\"\"\ntrap 'if test -n \"$delete_list\"; then rm -rfv $delete_list; fi' EXIT\n", false},
		"ollama":       {"tmpdir=\"\"\ncleanup() {\n  [ -z \"${tmpdir}\" ] || rm -rf \"${tmpdir}\"\n}\ntrap cleanup EXIT\n", false},
		"hgeditor":     {"HGTMP=\"\"\ncleanup_exit() {\n    rm -rf \"$HGTMP\"\n}\ntrap \"cleanup_exit\" 0\n", false},
		// The input of the loop is not the input of xargs: that is the pipe.
		"cilium": {"for version in 1 2; do\n  while read file; do\n    find \"$(dirname $(dirname \"${file}\"))\" -type d -regextype posix-extended -regex \".*/v${version}\" | xargs rm -r 2>/dev/null\n  done <<<$(find . -type f)\ndone\n", false},
		// These do delete it, and must stay denied.
		"dot":       {"x=.\nrm -rf \"$x\"\n", true},
		"star":      {"x=\nrm -rf \"$x\"*\n", true},
		"root":      {"x=\nrm -rf \"$x\"/*\n", true},
		"pwd":       {"rm -rf \"$PWD\"\n", true},
		"loop-here": {"while read file; do\n  xargs rm -r\ndone <<<$(find . -type f)\n", true},
		"find-here": {"find . | xargs rm -r\n", true},
	} {
		r := runScript(t, e, "a.sh", c.text)
		if got := slices.Contains(ruleIDs(r), "aiw.bash.destructive"); got != c.deny {
			t.Errorf("%s: denied %v, want %v", name, got, c.deny)
		}
	}
}
