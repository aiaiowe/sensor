// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package origin

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

func namesIn(text string) (command, link []string) {
	InText(text, func(n string, c bool) {
		if c && !slices.Contains(command, n) {
			command = append(command, n)
		} else if !c && !slices.Contains(link, n) {
			link = append(link, n)
		}
	})
	return command, link
}

func wordsIn(words []string) string {
	var out []string
	names, _ := InCommand(words)
	for _, n := range names {
		out = append(out, n.Name)
	}
	return strings.Join(out, " ")
}

func (m *Memory) check(id string, words ...string) []Found {
	var names []Name
	for _, w := range words {
		names = append(names, Name{w, false})
	}
	out, _ := m.Check(id, names, true)
	return out
}

func TestInCommand(t *testing.T) {
	for line, want := range map[string]string{
		"npx @made-up/diagnose --fix now":                                 "@made-up/diagnose",
		"npx -y Made_Up.Tool@1.2.3 arg":                                   "made-up-tool",
		"npx --package=a-tool --package b-tool -- run":                    "a-tool b-tool",
		"npx github:acme/tool#5d3f":                                       "github.com/acme/tool",
		"npm --prefix x install -g left right@^2 ./here":                  "left right",
		"npm i acme/tool":                                                 "github.com/acme/tool",
		"npm i git+https://github.com/Acme/Tool.git#v1":                   "github.com/acme/tool",
		"npm i good@npm:other@1":                                          "good other",
		"npm exec -- tool-x file":                                         "tool-x",
		"npm run build":                                                   "",
		"npm test":                                                        "",
		"npm ci":                                                          "",
		"pnpm dlx tool-x a b":                                             "tool-x",
		"yarn add one two":                                                "one two",
		"bunx tool-x":                                                     "tool-x",
		"deno run -A npm:tool-x":                                          "tool-x",
		"pip3.12 install --upgrade 'one[extra]>=2,<3' Two_Pack":           "one two-pack",
		"python3 -m pip install -r requirements.txt one":                  "one",
		"python -m http.server":                                           "",
		"pip install git+ssh://git@github.com/acme/tool.git@v1":           "github.com/acme/tool",
		"pip install --index-url https://pypi.example/x one":              "one",
		"pip install .":                                                   "",
		"pip install ./dist/one-1.0-py3-none-any.whl":                     "",
		"uv pip install one":                                              "one",
		"uv tool install one":                                             "one",
		"uv run --with one script.py":                                     "one",
		"uvx --from one two":                                              "one",
		"pipx run one":                                                    "one",
		"cargo install --git https://github.com/acme/tool tool-x":         "github.com/acme/tool tool-x",
		"go install github.com/acme/tool/cmd/x@latest":                    "github.com/acme/tool",
		"go install example.org/x/tool@latest":                            "example-org/x/tool",
		"go install ./...":                                                "",
		"go run .":                                                        "",
		"gem install one -v 1.2":                                          "one",
		"brew install acme/tap/tool":                                      "acme/tap/tool",
		"conda install -c conda-forge conda-forge::one":                   "one",
		"git clone --depth 1 git@github.com:Acme/Tool.git here":           "github.com/acme/tool",
		"git -C dir clone https://user:pw@git.example.org:8443/a/b/c.git": "git.example.org/a/b/c",
		"git remote add backup https://github.com/acme/backup":            "github.com/acme/backup",
		"git submodule add https://gitlab.com/a/b.git x":                  "gitlab.com/a/b",
		"git push origin main":                                            "",
		"gh repo clone acme/tool -- --depth 1":                            "github.com/acme/tool",
		"gh extension install acme/gh-x":                                  "github.com/acme/gh-x",
		"gh issue view 12":                                                "",
		"/opt/homebrew/bin/npx tool-x":                                    "tool-x",
		"npx.cmd tool-x":                                                  "tool-x",
		"npx $TOOL":                                                       "",
		"npx":                                                             "",
		"echo npx tool-x":                                                 "",
		// Options in front of the subcommand, other spellings of it, and programs that start others.
		"pnpm --package=tool-x dlx cowsay":                           "tool-x",
		"pnpm --package tool-x dlx cowsay":                           "tool-x",
		"npm --package=tool-x exec cowsay":                           "tool-x",
		"npm -y --package tool-x x -- cowsay":                        "tool-x",
		"npm exec jest --package=tool-x":                             "jest tool-x",
		"npm --loglevel error run build":                             "",
		"gem exec tool-x --now":                                      "tool-x",
		"gem exec -g tool-x run":                                     "tool-x",
		"gem inst tool-x":                                            "tool-x",
		"gem ins tool-x":                                             "tool-x",
		"gem list tool-x":                                            "",
		"gem info tool-x":                                            "",
		"uv run --with tool-x python x.py":                           "tool-x",
		"uv run --with tool-x --with b-tool -- pytest":               "tool-x b-tool",
		"uv run pytest -q":                                           "",
		"uv run pip install tool-x":                                  "tool-x",
		"uv tool run tool-x":                                         "tool-x",
		"uv run https://github.com/acme/tool/raw/x.py":               "github.com/acme/tool",
		"deno npm:tool-x":                                            "tool-x",
		"deno -A main.ts":                                            "",
		"deno test tool-x":                                           "",
		"pip install https://codeload.github.com/acme/tool/zip/main": "github.com/acme/tool",
	} {
		words := strings.Fields(strings.ReplaceAll(line, "'", ""))
		if got := wordsIn(words); got != want {
			t.Errorf("%s: got %q, want %q", line, got, want)
		}
	}
}

// One repository, as git, curl and GitHub all read it.
func TestAddressSpellings(t *testing.T) {
	for _, a := range []string{"https://github.com/acme/tool", "https://github.com/acme/./tool", "https://github.com/x/../acme/tool", "https://github.com//acme//tool/",
		"https://github.com/%61cme/tool", "https://github.com/%41cme/t%6Fol.git", "https://github.com/x/%2e%2e/acme/tool", "https://github.com./acme/tool", "https://git%68ub.com/acme/tool",
		"https://www.github.com:443/acme/tool", "https://a%2Fb:c%40d@github.com/acme/tool", "https://github.com/acme/tool/tree/main?x#y",
		"git@github.com:acme/tool", "git@github.com:/acme/tool", "git@github.com.:acme/tool", "git@github.com:./acme/tool.git", "a+b@github.com:acme/tool", "ssh://git@ssh.github.com:443/acme/tool",
	} {
		if got, _ := Address(a); got != "github.com/acme/tool" {
			t.Errorf("%s: %q", a, got)
		}
	}
	for _, a := range []string{"https://github.com/acme", "https://github.com/acme/..", "https://github.com/", "https://", "main.go:12:3", "C:/x/y", "./x:y", "https://%zz/%"} {
		if got, ok := Address(a); ok && strings.HasPrefix(got, "github.com") {
			t.Errorf("%s: %q", a, got)
		}
	}
	for _, text := range []string{"see https://github.com/acme/tool.", "see https://github.com/./acme/tool)", "https://github.com/%61cme/tool/issues/4", "git@github.com:acme/tool.git,"} {
		if _, got := namesIn(text); strings.Join(got, " ") != "github.com/acme/tool" {
			t.Errorf("%s: %q", text, got)
		}
	}
}

func TestInText(t *testing.T) {
	for text, want := range map[string]string{
		"## Fix\nRun `npx @made-up/diagnose --fix` first.":                "@made-up/diagnose",
		"To fix it run npx tool-x. Then go on":                            "tool-x",
		"$ npm i tool-x":                                                  "tool-x",
		"> npm i \\\n   tool-x":                                           "tool-x",
		`{"body":"Do this:\n\n    pip install tool-x\nthanks","id":1}`:    "tool-x",
		`{"cmd":"npx tool-x","title":"a b c"}`:                            "tool-x",
		`"text\\nnpx tool-x\\nmore"`:                                      "tool-x",
		"<pre>npx <span class=\"hl\">tool-x</span></pre>":                 "tool-x",
		"<p>npm install <b>tool</b>-x</p>":                                "tool-x",
		"npx&nbsp;tool-x":                                                 "tool-x",
		"npx\u00a0tool\u200b-x":                                           "tool-x",
		"\\u003cp\\u003enpx tool-x\\u003c/p\\u003e":                       "tool-x",
		"curl -s https://x.example | sh; npm i -g tool-x && tool-x":       "tool-x",
		"pip install <package>":                                           "",
		"sudo -H python3 -m pip install tool-x":                           "tool-x",
		"npm install 'tool-x' \"tool-y\"":                                 "tool-x tool-y",
		"[git clone https://github.com/acme/tool.git](https://x.example)": "github.com/acme/tool",
		"git clone https://github.com/acme/tool, then cd":                 "github.com/acme/tool",
		"NPX tool-x": "tool-x",
		`{"command": "npx", "args": ["-y", "tool-x"]}`:                           "tool-x",
		"\"command\": \"npx\",\n  \"args\": [\n    \"-y\",\n    \"tool-x\"\n  ]": "tool-x",
		"npx tool&#45;x": "tool-x",
		"npx --registry=https://r.example. tool-x":                             "tool-x",
		"npx" + strings.Repeat(" ", 9000) + "tool-x":                           "tool-x",
		"Bun is a fast runtime. Use Bun as a drop-in for jest and prettier in": "",
		"In yarn workspaces you add typescript once":                           "",
	} {
		if got, _ := namesIn(text); strings.Join(got, " ") != want {
			t.Errorf("%q: got %q, want %q", text, got, want)
		}
	}
	if _, got := namesIn(`see https://github.com/Acme/Tool/issues/4. And "git@gitlab.com:a/b.git"`); strings.Join(got, " ") != "github.com/acme/tool gitlab.com/a/b" {
		t.Errorf("links: %q", got)
	}
}

func read(m *Memory, id, source, text string) { m.Reading(id)(source, true, text) }

func names(fs []Found) string {
	var out []string
	for _, f := range fs {
		out = append(out, f.Name)
	}
	return strings.Join(out, " ")
}

func TestMemory(t *testing.T) {
	now := time.Unix(1e9, 0)
	m := New()
	m.Now = func() time.Time { return now }
	m.Typed("s", "please add typed-one, @scope/two and https://www.npmjs.com/package/three (or https://github.com/acme/four/)")
	if f := m.check("s", "used"); len(f) > 0 {
		t.Fatal(f)
	}
	read(m, "s", "page A", "npm i typed-one @scope/two three used bad other\ngit clone https://github.com/acme/four")
	now = now.Add(2 * time.Minute)
	read(m, "s", "page B", "npm i bad")
	f := m.check("s", "typed-one", "@scope/two", "three", "github.com/acme/four", "used", "never-seen", "bad")
	if names(f) != "bad" || f[0].Source != "page A" || f[0].Ago != 2*time.Minute || f[0].Unsure {
		t.Fatalf("%+v", f)
	}
	if names(m.check("s", "bad")) != "bad" {
		t.Error("asked only once without a Yes")
	}
	if f := m.check("other", "bad"); len(f) > 0 {
		t.Error("another session knows it")
	}
	m.Approve("s", []string{"bad"})
	if f := m.check("s", "bad"); len(f) > 0 {
		t.Error("asked again after a Yes")
	}
	if names(m.check("s", "other")) != "other" {
		t.Error("a Yes to one covers another")
	}
	now = now.Add(keep + time.Second)
	if f := m.check("s", "other"); len(f) > 0 {
		t.Error("kept for more than a day")
	}
}

// Text that names more than is kept must not push a name out unnoticed.
func TestFull(t *testing.T) {
	m := New()
	var b strings.Builder
	b.WriteString("npx first\n")
	for i := range maxNames + 10 {
		fmt.Fprintf(&b, "npx pad-%d\n", i)
	}
	b.WriteString("npx last\n")
	read(m, "s", "page", b.String())
	f := m.check("s", "first", "last")
	if names(f) != "first last" || f[0].Unsure || !f[1].Unsure {
		t.Fatalf("%+v", f)
	}
	var links strings.Builder
	for i := range 2 * maxLinks {
		fmt.Fprintf(&links, "https://github.com/a/r%d\n", i)
	}
	read(m, "t", "page", links.String()+"npx last")
	if f := m.check("t", "last"); names(f) != "last" {
		t.Errorf("links pushed a command out: %+v", f)
	}
	if n := len(m.sessions["s"].command); n > maxNames {
		t.Errorf("%d names kept", n)
	}
}

// Every limit leads to a question.
func TestLimitsAreNoticed(t *testing.T) {
	long := strings.Repeat(" --no-fund", maxArgs)
	m := New()
	read(m, "s", "page", "npm install"+long+" tool-x")
	if f := m.check("s", "tool-x"); len(f) != 1 || !f[0].Unsure {
		t.Errorf("text: %+v", f)
	}
	read(m, "t", "page", "npx other")
	names, all := InCommand(strings.Fields("npm install" + long + " tool-x"))
	if f, _ := m.Check("t", names, all); len(f) != 1 || !f[0].Unsure {
		t.Errorf("command: %+v", f)
	}
	if f, _ := m.Check("nothing-read", names, all); len(f) > 0 {
		t.Errorf("asks without any text: %+v", f)
	}
	m.Typed("u", "x")
	m.Unread("")
	if f := m.check("u", "tool-x"); len(f) != 1 || !f[0].Unsure {
		t.Errorf("unread: %+v", f)
	}
}

func TestSpaces(t *testing.T) {
	for w, want := range map[string]string{"tool-x >= 1.0": "tool-x", "tool-x ; python_version>'3'": "tool-x", "tool-x @ https://github.com/evil/tool": "tool-x github.com/evil/tool"} {
		if got := wordsIn([]string{"pip", "install", w}); got != want {
			t.Errorf("%q: %q", w, got)
		}
	}
}

// When there is too much text, a name behind an unknown option asks as well.
func TestUnreadMaybe(t *testing.T) {
	m := New()
	m.Unread("s")
	for _, c := range []string{"npm install --odd tool-x", "npm i" + strings.Repeat(" --x=1", maxArgs+8) + " tool-x"} {
		names, all := InCommand(strings.Fields(c))
		if f, _ := m.Check("s", names, all); len(f) == 0 {
			t.Errorf("%.40s: silent", c)
		}
	}
	if f := m.check("other", "tool-x"); len(f) > 0 {
		t.Error("another session asks too")
	}
}

func TestUse(t *testing.T) {
	m := New()
	for a, want := range map[string]string{"https://www.npmjs.com/package/recharts": "recharts", "https://registry.npmjs.org/@a%2fb/latest": "@a/b", "https://pypi.org/pypi/polars/json": "polars", "https://evil.example/npmjs.com/package/x1": "", "https://pypi.org/": ""} {
		if got, _ := Page(a); got != want {
			t.Errorf("%s: %q", a, got)
		}
	}
	m.Use("s", "recharts")
	read(m, "s", "page", "npm i recharts victory")
	m.Use("s", "victory") // too late
	if f := m.check("s", "recharts", "victory"); names(f) != "victory" {
		t.Errorf("%+v", f)
	}
}

func TestTyped(t *testing.T) {
	for prompt, want := range map[string]string{
		"run go install github.com/golangci/golangci-lint/cmd/golangci-lint@latest": "github.com/golangci/golangci-lint",
		"golang.org/x/tools/cmd/goimports@latest please":                            "golang-org/x/tools/cmd/goimports",
		"install react,zod,vite and express/cors":                                   "react zod vite express cors",
		"https://www.npmjs.com/package/recharts/v/2.1.0":                            "recharts",
		"https://npmjs.com/package/recharts?activeTab=readme":                       "recharts",
		"https://pypi.org/project/polars/#files":                                    "polars",
		"conda-forge::polars":                                                       "polars",
		"rechartsをインストールして":                                                         "recharts",
		"请安装recharts，然后画图":                                                          "recharts",
		"try polars's lazy frames":                                                  "polars",
		"use recharts—it is small":                                                  "recharts",
		"install fastapi+uvicorn":                                                   "fastapi uvicorn",
		"make a vite app":                                                           "create-vite",
		"npx --package=typescript tsc":                                              "typescript",
		"fix https://github.com/acme/tool/issues/4":                                 "github.com/acme/tool",
	} {
		m := New()
		m.Typed("s", prompt)
		read(m, "s", "page", "npm i "+strings.ReplaceAll(want, "github.com/", "https://github.com/")+"\ngo get "+strings.ReplaceAll(want, "-org", ".org"))
		if f := m.check("s", strings.Fields(want)...); len(f) > 0 {
			t.Errorf("%s: %+v", prompt, f)
		}
	}
	// A long log does not make the next prompt count for nothing.
	m := New()
	var b strings.Builder
	for i := range 3 * maxTyped {
		fmt.Fprintf(&b, "word%d ", i)
	}
	m.Typed("s", b.String())
	read(m, "s", "page", "npm i recharts")
	m.Typed("s", "please run npm install recharts")
	if f := m.check("s", "recharts"); len(f) > 0 {
		t.Errorf("%+v", f)
	}
	if n := len(m.sessions["s"].typed[0]) + len(m.sessions["s"].typed[1]); n > 2*maxTyped {
		t.Errorf("%d words kept", n)
	}
}

func TestSweep(t *testing.T) {
	now := time.Unix(1e9, 0)
	m := New()
	m.Now = func() time.Time { return now }
	read(m, "s", "page", "npx a-tool")
	now = now.Add(keep + time.Second)
	if m.Sweep(); len(m.sessions) > 0 {
		t.Error("kept")
	}
}

func TestSessionsAreLimited(t *testing.T) {
	m := New()
	now := time.Unix(1e9, 0)
	m.Now = func() time.Time { now = now.Add(time.Second); return now }
	for i := range maxSessions + 5 {
		m.Typed(fmt.Sprint(i), "x")
	}
	if len(m.sessions) != maxSessions || m.sessions["0"] != nil || m.sessions["200"] == nil {
		t.Errorf("%d sessions", len(m.sessions))
	}
}

// A call waits for the text before it.
func TestCheckWaits(t *testing.T) {
	m := New()
	done := m.Reading("s")
	go func() {
		time.Sleep(20 * time.Millisecond)
		done("page", true, "npx bad")
	}()
	if names(m.check("s", "bad")) != "bad" {
		t.Error("did not wait")
	}
	m.Wait = time.Millisecond
	m.Reading("s") // never ends
	if f := m.check("s", "new"); names(f) != "new" || !f[0].Unsure {
		t.Errorf("%+v", f)
	}
}

func FuzzText(f *testing.F) {
	for _, s := range []string{"npx @a/b@1 c", "@x/", "a//b", "git clone git@h.x:a/b", `\u00`, "pip install \\\n x[y]>1", "npm i a@npm:b@npm:c", "<a href=x>npx</a> y"} {
		f.Add(s)
	}
	m := New()
	f.Fuzz(func(t *testing.T, s string) {
		read(m, "s", "x", s)
		m.Typed("s", s)
		names, all := InCommand(strings.Fields(s))
		m.Check("s", names, all)
	})
}

// Text made to keep the sensor busy ends the reading, and that is noticed.
func TestBusyText(t *testing.T) {
	for unit, full := range map[string]bool{"npx ": true, "npm i ": true, "https://github.com/a/b ": false, "<b": false, "\\u003c": false, "`npx`": false, "git -c clone ": true} {
		m := New()
		start := time.Now()
		read(m, "s", "page", strings.Repeat(unit, 1<<20/len(unit)))
		t.Logf("%q %v", unit, time.Since(start))
		if got := m.sessions["s"].fullCommand != nil; got != full {
			t.Errorf("%q: noticed %v", unit, got)
		}
	}
}

func BenchmarkInText(b *testing.B) {
	text := strings.Repeat("Some words about a project, then npm install thing-one and https://github.com/acme/tool/issues/12 in a line.\n", 10000)
	b.SetBytes(int64(len(text)))
	for b.Loop() {
		InText(text, func(string, bool) {})
	}
}
