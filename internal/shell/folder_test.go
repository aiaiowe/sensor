// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package shell

import (
	"strings"
	"testing"
)

// Folder follows what leads back as well, Dir keeps its old answers.
func TestFolder(t *testing.T) {
	for src, want := range map[string]string{
		"cd a; x": "a", "cd a && cd - && x": "", "cd a; cd b; cd -; x": "a", "cd -; x": "$OLDPWD", "cd; x": "~", "cd -P a; x": "a", "cd -- a; x": "a",
		"(cd a && y) && x": "", "(cd a; x)": "a", "cd b; (cd a; y); x": "b", "if (cd a; y); then x; fi": "", "if (cd a; y); then cd c; (cd d); x; fi": "c", "( (cd a; y); x )": "",
		"pushd a; popd; x": "", "pushd a; x": "a", "pushd a; pushd b; popd; x": "a", "pushd a; pushd; x": "", "pushd +1; x": "$pushed", "popd; x": "$pushed", "pushd a >/dev/null && y && popd >/dev/null && x": "",
		"cd a && y & x": "", "cd a && y & cd b && x": "b", "cd c; cd a && y & x": "c", "cd a | y; x": "", "z | while read d; do cd $d; done; x": "", "for i in 1; do cd a; done; x": "a",
		"f() { cd a; }; x": "", "f() { cd a; }; f; x": "a", "f() { cd /a; }; cd b; f; x": "/a", "cd b; f() { cd a; }; cd c; f; x": "b/c/a", "f() { (cd a; y); }; f; x": "", "function f { cd a; }; f; x": "a",
		"case $1 in a) cd a; y;; b) x;; esac": "", "case $1 in (a) cd a; y;; (b) x;; esac": "", "if y; then cd a; else x; fi": "", "if y; then cd a; elif x; then z; fi": "", "(case $1 in a) cd a;; esac); x": "",
		"cd a; y $(cd b; pwd); x": "a", "cd a; bash -c 'cd b; x'": "a/b", "cd a; echo $(x)": "a", "(cd a) & x": "", "(cd a; cd b && y & x)": "a", "cd a\ny\ncd ..\nx": "a/..", "a=(1 2); (cd a); x": "", "echo $((1 + (2))); (cd a); x": "",
	} {
		found := false
		for _, c := range ParseScript(src).Commands {
			if c.Name() == "x" {
				if found = true; c.Folder != want {
					t.Errorf("%s: in %q, want %q", src, c.Folder, want)
				}
			}
		}
		if !found {
			t.Errorf("%s: x is not read", src)
		}
	}
	const s = "f() {\n cd a\n}\ncd b\nfor i in 1 2; do\n cd c\ndone\ng() { x; }\n"
	got := ParseScript(s)
	if len(got.Funcs) != 2 || got.Funcs[1].Folder != "b/c" || len(got.Loops) != 1 || got.Loops[0].Folder != "b/c" || !strings.HasPrefix(s[got.Loops[0].From:got.Loops[0].To], "for i in") {
		t.Errorf("%+v %+v", got.Funcs, got.Loops)
	}
}
