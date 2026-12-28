// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package shell

import "testing"

// What a variable is in "tool $X" when A=b stands behind a keyword or {: in the
// first reading, which knows nothing of it, and in the second. If only one
// value is given, there is no second reading or it says the same.
func TestBlockSets(t *testing.T) {
	for _, c := range [][3]string{
		{"if a; then X=~; tool $X; fi", "$X", "~"}, {"for i in 1; do X=~; tool $X; done", "$X", "~"}, {"{ X=~; tool $X; }", "$X", "~"}, {"f() { X=~; tool $X; }; f", "$X", "~"},
		{"if a; then :; else X=~; tool $X; fi", "$X", "~"}, {"if a; then :; elif b; then X=~; tool $X; fi", "$X", "~"}, {"while X=~; do tool $X; done", "$X", "~"}, {"! X=~; tool $X", "$X", "~"},
		{"{ X=~ && tool $X; }", "$X", "~"}, {"{ X=~ Y=1; tool $X; }", "$X", "~"}, {"if a; then b=docker; tool $b; fi", "$b", "docker"},
		// What was there before still counts, and the last value too.
		{"X=~; if a; then X=b; fi; tool $X", "~"}, {"X=~; { X=b; tool $X; }", "~", "b"}, {"X=c; { X=b; tool $X; }", "c", "b"}, {"X=b; if a; then X=~; fi; tool $X", "b", "~"}, {"{ X=b; { X=c; tool $X; }; }", "$X", "c"},
		// What reaches further stays behind a block, as the next one may not run.
		{"if a; then X=/; else X=c; tool $X; fi", "$X", "c"}, {"if a; then X=/; else X=c; fi; tool $X", "$X", "/"}, {"if a; then X=~/.ssh; else X=c; fi; tool $X", "$X", "~/.ssh"},
		{"{ X=b; if a; then X=c; fi; tool $X; }", "$X", "b"}, {"X=d; if a; then X=c; fi; tool $X", "d", "c"},
		// Something that may set any variable takes nothing away.
		{"{ X=b; . ./env; tool $X; }", "$X", "b"}, {"{ X=b; eval \"$y\"; tool $X; }", "$X", "b"}, {"{ X=b; trap - INT; tool $X; }", "$X", "b"}, {"f() { X=c; }; { X=b; f; tool $X; }", "$X", "b"},
		// The variable does get another value.
		{"{ X=b; read X; tool $X; }", "$X"}, {"{ X=b; printf -v X %s c; tool $X; }", "$X"}, {"{ X=b; for X in c d; do tool $X; done; }", "$X"}, {"{ X=b; unset X; tool $X; }", "$X"}, {"{ X=b; unset -f X; tool $X; }", "$X", "b"}, {"if a; then X=b; X=/etc/x; fi; tool $X", "/etc/x"},
		{"{ X=b; read \"$n\"; tool $X; }", "$X", "b"}, {"{ X=b; X=(c); tool $X; }", ""},
		// A shell of its own, or for one command only.
		{"{ X=b & tool $X; }", "$X"}, {"{ X=b | c; tool $X; }", "$X"}, {"{ X=b c; tool $X; }", "$X"}, {"{ 'X=b'; tool $X; }", "$X"}, {"env X=b; tool $X", "$X"}, {"sudo X=b; tool $X", "$X"}, {"} } fi done; { X=~; tool $X; }", "$X", "~"},
	} {
		cs, _ := Parse(c[0])
		got := [3]string{c[0]}
		for _, x := range cs {
			if x.Name() != "tool" {
				continue
			}
			if v := x.Args[len(x.Args)-1].Text; !x.Second {
				got[1] = v
			} else if v != got[1] {
				got[2] = v
			}
		}
		if got != c {
			t.Errorf("%q, want %q", got, c)
		}
	}
}

// Pipelines and substitutions of the second reading refer to each other, and
// not to the first.
func TestSecondReadingStandsAlone(t *testing.T) {
	cs, _ := Parse("{ X=b; cat $(tool $X) | c; }")
	pipes := [2]map[int]bool{{}, {}}
	for i, x := range cs {
		n := 0
		if x.Second {
			n = 1
		} else if i > 0 && cs[i-1].Second {
			t.Error("mixed")
		}
		pipes[n][x.Pipe] = true
	}
	for _, x := range cs {
		n := 0
		if x.Second {
			n = 1
		}
		if pipes[1-n][x.Pipe] {
			t.Errorf("shared pipeline: %+v", x)
		}
		for _, s := range x.Subs {
			if pipes[1-n][s] || (s > cs[len(cs)-1].Pipe/2) != x.Second {
				t.Errorf("points elsewhere: %+v", x)
			}
		}
	}
	if len(pipes[1]) == 0 {
		t.Error("no second reading")
	}
}
