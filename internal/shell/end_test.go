// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package shell

import (
	"slices"
	"strings"
	"testing"
)

// Text that stopped the reader although a shell runs it. The last command
// must be seen.
func TestReadsToTheEnd(t *testing.T) {
	for _, s := range []string{
		"case $a in\n  <->) b ;;\n  <1-9> | x) c ;;\nesac\nlast", "if [[ $p != <0-65535> || ( $p == 0 ) ]]; then b; fi\nlast", // zsh
		": >>| \"$f\"\nlast", "( umask 077; : >>| \"$f\" ) 2> /dev/null\nlast",
		"echo ${(%):-\"%F{yellow}a \\`b\\` c %f\"}\nlast", "echo ${x:-\"{a}\"}\nlast", "echo ${x#\\\"}\nlast", "echo ${x//\"/}\nlast",
		"a=$(\n# it's (\nb)\nlast", "a=$(b # it's (\n)\nlast", "a=$(b;# '\n)\nlast", "a=$(b #c)\nlast", "a=$(echo ${#b} x#y $#)\nlast",
		"body=${1:-'{}'}\nlast", "echo ${f:-'{{.Names}}'} ${j:-'{\"a\":{\"b\":1}}'} ${x//'}'/}\nlast", "echo \"${1:-'{}'}\"\nlast",
		"if (( n > (m + 1) )); then b; fi\nlast", "while (( i < (n - 1) )); do b; done\nlast", "for ((i = (($N - 1)); i > (($b + 1)); i--)); do b; done\nlast",
		"cat <<E\n${(%):-\"%B%F{yellow}\"}\nE\nlast", "a=( # it's\n b)\nlast", "cat > a <<\\EOF\nUse `npm\nEOF\nlast", "eval \"$1='${2//\\'/x}'\"\nlast", "cur=\"${cur}\\\\\"; eval \"compgen -f -- \\\"$cur\\\"\"\nlast",
		strings.Repeat("(", 10) + "b" + strings.Repeat(")", 10) + "\nlast",
	} {
		r := ParseScript(s)
		cmds, full, unread := r.Commands, r.Full, r.Unread
		if len(cmds) == 0 || cmds[len(cmds)-1].Text() != "last" || full || unread != "" {
			t.Errorf("%q: %+v, unread %q", s, cmds, unread)
		}
	}
	// A sum has no comments, so this one ends on its first line.
	if cmds, _ := Parse("echo $((1 # 2)); last\n))"); len(cmds) != 2 {
		t.Errorf("%+v", cmds)
	}
	// Nor do quotes in quotes, or the start of >&, hide what follows.
	for _, s := range []string{"y=${x//'\"'/}\nlast\necho \"}\" # \"", "y=${x#'\"'}\nlast\necho \"}\" # \"", "y=\"${x//'\"'/}\"\nlast\necho \"}\" # \"", "y=\"${x:-'}\"\nlast\necho '}'"} {
		if cmds, _ := Parse(s); !slices.ContainsFunc(cmds, func(c Command) bool { return c.Text() == "last" }) {
			t.Errorf("%q: %+v", s, cmds)
		}
	}
	for _, s := range []string{"sh <1-1>&2", "sh <->&2", "sh <1-1>|/dev/null", "sh <1-1>" + strings.Repeat(" ", 70) + "/dev/null"} {
		if cmds, _ := Parse(s); len(cmds) == 0 || len(cmds[0].Redirs) < 2 {
			t.Errorf("%q: %+v", s, cmds)
		}
	}
	// <1-2> before a word is two redirections.
	cmds, _ := Parse("sh <1-2> out")
	if len(cmds) != 1 || len(cmds[0].Redirs) != 2 || cmds[0].Redirs[0].Target.Text != "1-2" {
		t.Errorf("%+v", cmds)
	}
}
