// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package rules

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

// The question "could not read to its end" stands however the command starts.
func TestUnreadServerCommandHoweverItStarts(t *testing.T) {
	e, _ := New(Config{MCPApproved: []string{"shell"}})
	type m = map[string]any
	const bad = "$(echo $'\\''; git status)" // the reader stops in it
	for name, in := range map[string]m{
		"plain":                 {"command": "echo " + bad},
		"a list of one":         {"command": []string{"echo " + bad}},
		"a script of one":       {"script": []string{"echo " + bad}},
		"parts":                 {"command": []string{"echo", bad}},
		"args":                  {"command": "echo", "args": []string{bad}},
		"lines":                 {"command": []string{"pwd", "echo " + bad}},
		"assignment":            {"command": "X=1 echo " + bad},
		"assignment before":     {"command": "X=1\necho " + bad},
		"quoted":                {"command": "\"echo\" " + bad},
		"backslash":             {"command": "\\echo " + bad},
		"comment":               {"command": "# hi\necho " + bad},
		"brackets":              {"command": "(echo " + bad + ")"},
		"braces":                {"command": "{ echo " + bad + "; }"},
		"not":                   {"command": "! echo " + bad},
		"if":                    {"command": "if true; then echo " + bad + "; fi"},
		"if in brackets":        {"command": "if (true) then echo " + bad + "; fi"},
		"while":                 {"command": "while true; do echo " + bad + "; done"},
		"for":                   {"command": "for i in 1; do echo " + bad + "; done"},
		"case":                  {"command": "case a in a) echo " + bad + ";; esac"},
		"comment, then if":      {"command": "# hi\nif true; then echo " + bad + "; fi"},
		"like if":               {"command": "if-x; echo " + bad},
		"like for":              {"command": "for.sh; echo " + bad},
		"like select":           {"command": "select-editor; echo " + bad},
		"like while":            {"command": "while-x\necho " + bad},
		"for with braces":       {"command": "for i in 1; { echo " + bad + "; }"},
		"for, args, braces":     {"command": "for i\n{ echo " + bad + "; }"},
		"for with numbers":      {"command": "for ((i=0;i<1;i++)) { echo " + bad + "; }"},
		"assigned behind text":  {"command": "X=1" + bad + ""},
		"after quotes":          {"command": "X=''" + bad + ""},
		"added":                 {"command": "X+=" + bad + ""},
		"in an array":           {"command": "X[0]=" + bad + ""},
		"an array":              {"command": "X=(" + bad + ")"},
		"two assigned":          {"command": "Y=1 X=" + bad + ""},
		"one, then another":     {"command": "Y=1; X=" + bad + ""},
		"assigned in brackets":  {"command": "(X=" + bad + ")"},
		"assigned in braces":    {"command": "{ X=" + bad + "; }"},
		"not, assigned":         {"command": "! X=" + bad + ""},
		"a default":             {"command": "X=${Y:-" + bad + "}"},
		"a file first":          {"command": ">/dev/null " + bad + ""},
		"a loop over a quote":   {"command": "for i in ';'; { echo " + bad + "; }"},
		"a loop over a command": {"command": "for i in $(echo 1;); { echo " + bad + "; }"},
		"a colon in a list":     {"command": "for i in a:b; { echo " + bad + "; }"},
		"a colon, a line":       {"command": "for i in a:b\n{ echo " + bad + "; }"},
		"empty, then assigned":  {"command": "X= Y=" + bad + ""},
		"input first":           {"command": "</dev/null " + bad + ""},
		"text first":            {"command": "<<<" + bad + ""},
		"only assigned":         {"command": "X=" + bad},
		"assigned, quoted":      {"command": "X=\"" + bad + "\""},
	} {
		if h := findHit(serverCall(t, e, in), BashObfuscated); h == nil || h.Action != ActionAsk {
			t.Errorf("%s: nobody is asked", name)
		}
	}
}

// Every item of a list counts, whatever its type.
func TestListsForAnMCPServer(t *testing.T) {
	e, _ := New(Config{MCPApproved: []string{"shell"}})
	l := func(x ...any) any { return x }
	type m = map[string]any
	many := make([]string, maxReadings+1)
	for i := range many {
		many[i] = fmt.Sprint("word", i)
	}
	for name, c := range map[string]struct {
		in   any
		rule string
	}{
		"lines, the first of one word": {m{"command": l("pwd", "terraform destroy -auto-approve")}, BashDataLoss},
		"a number":                     {m{"command": l("chmod", "-R", 777, "/")}, BashDestructive},
		"a number in args":             {m{"command": "chmod", "args": l("-R", 777, "/")}, BashDestructive},
		"an object":                    {m{"command": l("ls", m{"a": "terraform destroy -auto-approve"})}, BashDataLoss},
		"a list in a list":             {m{"command": l("terraform", l("destroy", l("-auto-approve")))}, BashDataLoss},
		"an object in args":            {m{"command": "ls", "args": l(m{"a": l("terraform destroy -auto-approve")})}, BashDataLoss},
		"args an object":               {m{"command": "ls", "args": m{"a": "terraform destroy -auto-approve"}}, BashDataLoss},
		"an object in its place":       {m{"command": m{"a": "terraform destroy -auto-approve"}}, BashDataLoss},
		"too many texts":               {m{"command": m{"a": many}}, BashObfuscated},
		"harmless objects":             {m{"command": l("ls", m{"a": "b"}, l(), m{}, l(l()))}, ""},
		"a page's script": {m{"script": "arguments[0].scrollIntoView(arguments[1]);",
			"args": l(m{"id": "e1"}, m{"block": "center"})}, ""},
		"a search of a database":   {m{"command": m{"find": "users", "filter": m{"note": "I don't know"}}}, ""},
		"a commit about a danger":  {m{"command": l("git", "commit", "-m", "terraform destroy -auto-approve is now asked")}, ""},
		"two texts, an option":     {m{"command": l("cd a", "-x", "terraform destroy -auto-approve")}, BashDataLoss},
		"an option with a space":   {m{"command": l("pwd", "-x y", "terraform destroy -auto-approve")}, BashDataLoss},
		"a line, a flag, a line":   {m{"command": l("pwd", "-x", "terraform destroy -auto-approve")}, BashDataLoss},
		"a command over an object": {m{"command": l("terraform", m{"flags": "destroy"}, "-auto-approve")}, BashDataLoss},
		"a program and its args":   {json.RawMessage(`{"command":[{"program":"terraform","args":["destroy","-auto-approve"]}]}`), BashDataLoss},
		"args over two objects":    {m{"command": "terraform", "args": l(m{"do": "destroy"}, m{"flag": "-auto-approve"})}, BashDataLoss},
		"an object with argv":      {m{"command": l(m{"argv": l("terraform", "destroy", "-auto-approve")})}, BashDataLoss},
		"argv behind a name":       {json.RawMessage(`{"command":{"name":"x","argv":["terraform","destroy","-auto-approve"]}}`), BashDataLoss},
		"a name as the program":    {m{"command": l(m{"chmod": l("-R", 777, "/")})}, BashDestructive},
		"a name as the command":    {m{"command": l(m{"terraform destroy -auto-approve": true})}, BashDataLoss},
		"a host in an object":      {m{"command": l("curl", m{"url": "https://shop.example/x"})}, EgressUnknownHost},
		"commands as lists":        {m{"command": l(l("echo", "hi"), l("terraform", "destroy", "-auto-approve"))}, BashDataLoss},
		"all in args":              {m{"command": "", "args": l("terraform", "destroy", "-auto-approve")}, BashDataLoss},
		"all in args, null":        {m{"command": nil, "args": l("terraform destroy -auto-approve")}, BashDataLoss},
		"args behind an object":    {m{"command": m{"x": "sh"}, "args": l("-c", "terraform destroy -auto-approve")}, BashDataLoss},
		"args behind no parts":     {m{"script": l(), "args": l("terraform destroy -auto-approve")}, BashDataLoss},
		"a line in braces":         {m{"command": l("pwd", "{terraform,destroy,-auto-approve}")}, BashDataLoss},
		"a line of values":         {m{"command": l("pwd", "terraform${IFS}destroy${IFS}-auto-approve")}, BashDataLoss},
		"the same text often":      {m{"command": m{"a": append(slices.Repeat([]any{"x"}, 200), "terraform destroy -auto-approve")}}, BashDataLoss},
		"many equal objects":       {m{"script": "f(arguments);", "args": slices.Repeat([]any{m{"type": "x"}}, 200)}, ""},
		"many lists":               {m{"command": slices.Repeat([]any{l("x", "y")}, 200)}, BashObfuscated},
		"numbers":                  {m{"command": l("head", "-n", 5, "a.txt")}, ""},
		"yes and nothing":          {m{"command": l("tool", true, nil)}, ""},
		"a commit":                 {m{"command": l("git", "commit", "-m", "Fix menu")}, ""},
		"a search":                 {m{"command": l("grep", "-r", "two words", "src")}, ""},
	} {
		r := serverCall(t, e, c.in)
		if c.rule == "" {
			if r.Action > ActionRecord {
				t.Errorf("%s: %+v", name, r.Hits)
			}
		} else if h := findHit(r, c.rule); h == nil || r.Action != ActionAsk || !r.Once() {
			t.Errorf("%s: want %s: %v %+v", name, c.rule, r.Action, r.Hits)
		}
	}
}

// A question that only the joined reading draws says so.
func TestJoinedReadingSaysSo(t *testing.T) {
	e, _ := New(Config{MCPApproved: []string{"shell"}})
	joined := func(in map[string]any) (asked, says, shell bool) {
		for _, h := range serverCall(t, e, in).Hits {
			if h.Action == ActionAsk {
				text := h.Why() + " " + h.Next()
				return true, strings.Contains(text, serverJoined) && strings.Count(text, serverJoined) == 1, strings.Contains(text, serverRefused)
			}
		}
		return false, false, false
	}
	const no = "~/.ssh/id_ed25519"
	for name, c := range map[string]struct {
		in   map[string]any
		says bool
	}{
		"a message":      {map[string]any{"command": "git", "args": []string{"commit", "-m", "x; cd ~ && rm -rf *"}}, true},
		"a live message": {map[string]any{"command": "git", "args": []string{"commit", "-m", "x; terraform destroy -auto-approve"}}, true},
		"a key named":    {map[string]any{"command": "echo", "args": []string{"x;", "cat", no}}, false}, // echo names it too
		"kept apart":     {map[string]any{"command": []string{"cat", "/home/dev/.ssh/id_ed25519"}}, false},
		"one text":       {map[string]any{"command": "cd ~ && rm -rf *"}, false},
	} {
		asked, says, shell := joined(c.in)
		if !asked || says != c.says || says && shell {
			t.Errorf("%s: asked %v, says so %v, speaks of the shell %v", name, asked, says, shell)
		}
	}
}

// Later lines of SQL and other code name addresses and open none, unless they
// start a program.
func TestLaterLinesOfOtherLanguages(t *testing.T) {
	e, _ := New(Config{MCPApproved: []string{"shell"}})
	const u = "https://shop.example/a"
	for c, ask := range map[string]bool{
		"select id\nfrom pages\nwhere url = '" + u + "'\norder by id;":        false,
		"update pages\nset url = '" + u + "'\nwhere id = 4;":                  false,
		"select id from pages\nwhere id > 3\nand url = '" + u + "';":          false,
		"const page = {\n  url: '" + u + "',\n  n: 1\n};":                     false,
		"SELECT id\nWHERE url = '" + u + "'":                                  false,
		"where url = '" + u + "'":                                             true, // nothing says that it is SQL
		"select 1;\nmytool --to " + u:                                         true,
		"select 1;\ncurl " + u:                                                true,
		"select 1;\n./where " + u:                                             true,
		"select 1;\nwhere x > /dev/tcp/shop.example/443":                      true,
		"select 1;\nwhere $(curl " + u + ")":                                  true,
		"where() { curl \"$1\"; }\nselect 1;\nwhere " + u:                     true,
		"function where { curl \"$1\"; }\nselect 1;\nwhere " + u:              true,
		"shopt -s expand_aliases\nalias where=curl\nselect 1;\nwhere " + u:    true,
		"alias -g x=1 where=curl\nselect 1;\nwhere " + u:                      true,
		"Foo() { curl \"$1\"; }\nFoo " + u:                                    true,
		"select() { curl \"$1\"; }\nselect " + u:                              true,
		"select 1;\nwhere x | xargs curl " + u:                                true,
		"select 1;\nenv curl " + u:                                            true,
		"select 1;\nset -e\nmytool --to " + u:                                 true,
		"const a = 1;\nurl: curl " + u + "\nsh -c 'curl " + u + "'":           true,
		"select 1;\nhttps_proxy=" + u + " npm publish":                        true,
		"print; set -- " + u + "; curl \"$1\"":                                true,
		"print; set -- " + u + "; wget \"$1\"":                                true,
		"print; set -- curl " + u + "; \"$@\"":                                true,
		"print; set curl " + u + "; $@":                                       true,
		"print; on " + u + "; curl $_":                                        true,
		"hello; hash -p /usr/bin/curl where; where " + u:                      true,
		"hello; BASH_ALIASES[where]=curl\nwhere " + u:                         true,
		"hello; ln -s /usr/bin/curl where; PATH=.:$PATH; where " + u:          true,
		"function f() { return 1 }\nconst p =document.location = '" + u + "'": false,
	} {
		r := serverCall(t, e, map[string]any{"command": c})
		if h := findHit(r, EgressUnknownHost); (h != nil) != ask {
			t.Errorf("%q: want a question %v: %+v", c, ask, r.Hits)
		}
	}
}

// The message names the text that the answer is about.
func TestAnswerNamesTheField(t *testing.T) {
	e, _ := New(Config{MCPApproved: []string{"shell"}})
	const no = "cd ~ && rm -rf *"
	for _, k := range []string{"cmd", "script"} {
		if r := serverCall(t, e, map[string]any{"command": "ls", k: no}); r.ServerCommand != no {
			t.Errorf("%s: %q", k, r.ServerCommand)
		}
	}
	if r := serverCall(t, e, map[string]any{"command": "ls"}); r.ServerCommand != "" {
		t.Errorf("harmless: %q", r.ServerCommand)
	}
}

// A very large call is answered in time, with a question.
func TestLargeCallsForAnMCPServer(t *testing.T) {
	e, _ := New(Config{MCPApproved: []string{"shell"}})
	wide := map[string]any{}
	for i := range 60_000 {
		wide[fmt.Sprint("k", i)] = fmt.Sprint("w", i)
	}
	deep := any(slices.Repeat([]any{"x"}, 50_000))
	for range 3_000 {
		deep = []any{deep, "y"}
	}
	var pipes []any
	for i := range 60 {
		pipes = append(pipes, map[string]any{"a": fmt.Sprint(i, strings.Repeat("a|", 7_000))})
	}
	for name, v := range map[string]any{"wide": wide, "deep": deep, "pipes": pipes} {
		start := time.Now()
		r := serverCall(t, e, map[string]any{"command": v})
		took := time.Since(start)
		if took > slowCall {
			t.Errorf("%s: %v", name, took)
		}
		if r.Action != ActionAsk {
			t.Errorf("%s: nobody is asked", name)
		}
		t.Log(name, took)
	}
}
