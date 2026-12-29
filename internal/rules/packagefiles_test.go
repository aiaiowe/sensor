// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package rules

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aiaiowe/sensor/internal/hook"
	"github.com/aiaiowe/sensor/internal/intel"
	"github.com/aiaiowe/sensor/internal/orgpolicy"
)

func packageEngine(t *testing.T) *Engine {
	t.Helper()
	eng, err := New(Config{EgressAllow: []string{"github.com"}})
	if err != nil {
		t.Fatal(err)
	}
	bad := func(id, eco, name string, versions ...string) intel.Indicator {
		return intel.Indicator{ID: id, Type: intel.TypePackage, MatchForm: "plain", Action: "ask", Severity: 65, Match: intel.Match{Ecosystem: eco, Name: name, Versions: versions}}
	}
	eng.SetIntel(intel.NewSet(&intel.Feed{Type: intel.FeedType, Indicators: []intel.Indicator{
		bad("1", "npm", "evil"), bad("2", "npm", "axios", "1.14.1", "0.30.4"), bad("3", "pypi", "evil-py"), bad("4", "pypi", "litellm", "1.82.7"),
		bad("5", "cargo", "evil-rs"), bad("6", "rubygems", "evil-rb"), bad("7", "go", "evil.example/x"),
		{ID: "8", Type: intel.TypeDest, MatchForm: "plain", Match: intel.Match{Host: "bad.example"}, Action: "ask", Severity: 92},
	}}, time.Now()))
	return eng
}

func put(t *testing.T, dir, name, text string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func ruleNames(r Result) string {
	var out []string
	for _, h := range r.Hits {
		out = append(out, h.RuleID)
	}
	return strings.Join(out, " ")
}

func TestPackagesInWrittenFiles(t *testing.T) {
	eng := packageEngine(t)
	for _, c := range []struct{ file, before, after, want string }{
		{"package.json", "", `{"dependencies":{"evil":"^1.0.0"}}`, IntelPackage},
		{"package.json", "", `{"dependencies":{"fine":"^1.0.0"}}`, ""},
		{"package.json", "", `{"dependencies":{"fine":"npm:evil@1.0.0"}}`, IntelPackage},
		{"package.json", "", `{"dependencies":{"axios":"^1.7.0"}}`, IntelPackage},
		{"package.json", "", `{"dependencies":{"axios":"^1.15.0"}}`, ""},
		{"package.json", "", `{"dependencies":{"axios":"1.14.0"}}`, ""},
		{"package.json", "", `{"dependencies":{"axios":"latest"}}`, IntelPackage},
		// What was there before draws no question, a new version of it does.
		{"package.json", `{"dependencies":{"evil":"^1.0.0"}}`, `{"dependencies":{"evil":"^1.0.0","fine":"1"}}`, ""},
		{"package.json", `{"dependencies":{"evil":"^1.0.0"}}`, `{"devDependencies":{"evil":"^1.0.0"}}`, ""},
		{"package.json", `{"dependencies":{"axios":"1.14.0"}}`, `{"dependencies":{"axios":"1.14.1"}}`, IntelPackage},
		{"package.json", "", `{"dependencies":{"a":"https://bad.example/a.tgz"}}`, IntelDest + " " + EgressUnknownHost},
		{"package.json", "", `{"dependencies":{"a":"https://new.example/a.tgz"}}`, EgressUnknownHost},
		{"package.json", "", `{"dependencies":{"a":"github:u/a"},"homepage":"https://new.example"}`, ""},
		{"package-lock.json", "", `{"packages":{"node_modules/fine":{"version":"1.0.0","resolved":"https://registry.npmjs.org/evil/-/evil-1.0.0.tgz"}}}`, IntelPackage},
		{"yarn.lock", "", "axios@^1.7.0:\n  version \"1.14.0\"\n", ""},
		{"yarn.lock", "", "axios@^1.7.0:\n  version \"1.14.1\"\n", IntelPackage},
		{"requirements.txt", "", "evil_py\n", IntelPackage},
		{"requirements.txt", "", "litellm>=1.83\n", ""},
		{"requirements.txt", "", "litellm>=1.80\n", IntelPackage},
		{"requirements.txt", "", "# evil_py\n", ""},
		{"pyproject.toml", "", "[project]\ndependencies = ['evil-py>=1']\n", IntelPackage},
		{"go.mod", "", "module m\nrequire evil.example/x v1.0.0\n", IntelPackage},
		{"Cargo.toml", "", "[dependencies]\nevil-rs = '1'\n", IntelPackage},
		{"Gemfile", "", "source 'https://rubygems.org'\ngem 'evil-rb'\n", IntelPackage},
		{"pnpm-lock.yaml", "", "packages:\n  \"\\x65vil@1.0.0\":\n", BashObfuscated},
		{"notes.md", "", `"evil": "^1.0.0"`, ""},
	} {
		dir := t.TempDir()
		if c.before != "" {
			put(t, dir, c.file, c.before)
		}
		r := eng.Evaluate(tool("Write", written(dir, c.file, c.after)))
		if got := ruleNames(r); got != c.want {
			t.Errorf("Write %s %q: %q, want %q", c.file, c.after, got, c.want)
		}
		if len(r.DestHosts) != 0 {
			t.Errorf("%s: an edit reaches no host, but %v is noted", c.file, r.DestHosts)
		}
		// The same by a command.
		p := put(t, dir, c.file, c.before)
		if c.before == "" {
			os.Remove(p)
		}
		if c.want != BashObfuscated {
			r = eng.Evaluate(shellIn(dir, "cat > "+c.file+" <<'EOF'\n"+c.after+"\nEOF"))
			if got := ruleNames(r); got != c.want {
				t.Errorf("cat > %s %q: %q, want %q", c.file, c.after, got, c.want)
			}
		}
	}
}

func shellIn(dir, cmd string) *hook.Input {
	in := tool("Bash", map[string]any{"command": cmd})
	in.CWD = dir
	return in
}

func TestPackagesInEdits(t *testing.T) {
	eng, dir := packageEngine(t), t.TempDir()
	p := put(t, dir, "package.json", "{\n  \"dependencies\": {\n    \"axios\": \"1.14.0\"\n  }\n}\n")
	edit := func(from, to string) Result {
		return eng.Evaluate(tool("Edit", map[string]any{"file_path": p, "old_string": from, "new_string": to}))
	}
	r := edit(`"1.14.0"`, `"1.14.1"`) // the name is not in the call
	if h := findHit(r, IntelPackage); h == nil || h.Action != ActionAsk || !strings.Contains(h.Found[0].Text, "axios@1.14.1") {
		t.Errorf("%+v", r.Hits)
	}
	r = edit(`"1.14.0"`, `"^1.14.0"`)
	if h := findHit(r, IntelPackage); h == nil || !strings.Contains(h.Found[0].Text, "allows the bad 1.14.1") {
		t.Errorf("%+v", r.Hits)
	}
	if r = edit(`"1.14.0"`, `"1.15.0"`); len(r.Hits) != 0 {
		t.Errorf("%+v", r.Hits)
	}
	if r = edit(`"1.14.0"`, "\"1.14.0\",\n    \"evil\": \"1.0.0\""); ruleNames(r) != IntelPackage {
		t.Errorf("%+v", r.Hits)
	}
	// A file that the sensor may not read is judged by what is replaced.
	eng.SkipScript = func(string) bool { return true }
	if r = edit(`"axios": "1.14.0"`, "\"axios\": \"1.14.0\",\n    \"evil\": \"1.0.0\""); ruleNames(r) != IntelPackage {
		t.Errorf("%+v", r.Hits)
	}
	if r = edit("\"evil\": \"1.0.0\"", "\"evil\": \"1.0.0\", "); len(r.Hits) != 0 {
		t.Errorf("%+v", r.Hits)
	}
}

func TestPackagesByCommand(t *testing.T) {
	eng, dir := packageEngine(t), t.TempDir()
	put(t, dir, "package.json", `{"dependencies":{"axios":"1.14.0"}}`)
	put(t, dir, "other.json", `{"dependencies":{"evil":"1.0.0"}}`)
	put(t, dir, "requirements.txt", "requests\n")
	for cmd, want := range map[string]string{
		`sed -i 's/"axios":"1.14.0"/"axios":"1.14.1"/' package.json`:            IntelPackage,
		`npm pkg set dependencies.evil=1.0.0`:                                   IntelPackage,
		`npm pkg set dependencies.fine=1.0.0`:                                   "",
		`npm pkg get dependencies.evil`:                                         "",
		`jq '.dependencies.evil="1.0.0"' package.json > t && mv t package.json`: IntelPackage,
		`cp other.json package.json`:                                            IntelPackage,
		`echo evil-py >> requirements.txt`:                                      IntelPackage,
		`echo "evil-py==1.0" | tee -a requirements.txt`:                         IntelPackage,
		`go mod edit -require=evil.example/x@v1.0.0`:                            IntelPackage,
		"python3 - <<'E'\nimport json\np=json.load(open('package.json'))\np['dependencies'].update({'evil': '1.0.0'})\njson.dump(p, open('package.json', 'w'))\nE": IntelPackage,
		`grep '"evil": "1.0.0"' package.json`:              "",
		`cat package.json`:                                 "",
		`echo '{"dependencies":{"evil":"1"}}' > notes.txt`: "",
	} {
		if got := ruleNames(eng.Evaluate(shellIn(dir, cmd))); got != want {
			t.Errorf("%s: %q, want %q", cmd, got, want)
		}
	}
}

func TestProjectInstalls(t *testing.T) {
	eng := packageEngine(t)
	for _, c := range []struct {
		files map[string]string
		cmd   string
		want  string
	}{
		{map[string]string{"package.json": `{"dependencies":{"evil":"^1"}}`}, "npm install", IntelPackage},
		{map[string]string{"package.json": `{"dependencies":{"evil":"^1"}}`}, "npm test", ""},
		{map[string]string{"package.json": `{"dependencies":{"evil":"^1"}}`}, "yarn", IntelPackage},
		{map[string]string{"package.json": `{"dependencies":{"evil":"^1"}}`}, "yarn --version", ""},
		{map[string]string{"w/package.json": `{"dependencies":{"evil":"^1"}}`}, "npm --prefix w ci", IntelPackage},
		{map[string]string{"w/package.json": `{"dependencies":{"evil":"^1"}}`}, "cd w && npm ci", IntelPackage},
		// Many projects allow one bad version of a good package. Only the lockfile says which one they get.
		{map[string]string{"package.json": `{"dependencies":{"axios":"^1.7.0"}}`}, "npm install", ""},
		{map[string]string{"package.json": `{"dependencies":{"axios":"^1.14.1"}}`}, "npm install", IntelPackage},
		{map[string]string{"package.json": `{"dependencies":{"axios":"^1.14.1"}}`, "package-lock.json": `{"packages":{"node_modules/axios":{"version":"1.15.0"}}}`}, "npm ci", ""},
		{map[string]string{"package.json": `{"dependencies":{"axios":"^1.7.0"}}`, "package-lock.json": `{"packages":{"node_modules/axios":{"version":"1.14.1"}}}`}, "npm ci", IntelPackage},
		// A lockfile above counts for a workspace only.
		{map[string]string{"package.json": `{"workspaces":["w"]}`, "yarn.lock": "evil@1:\n  version \"1.0.0\"\n", "w/package.json": `{}`}, "cd w && yarn install", IntelPackage},
		{map[string]string{"package.json": `{"workspaces":["m/w"]}`, "package-lock.json": badLock, "m/package.json": `{"description":"workspaces"}`, "m/w/package.json": `{}`, "m/w/package-lock.json": `{}`}, "cd m/w && npm ci", IntelPackage},
		{map[string]string{"package.json": `{}`, "package-lock.json": "{\n<<<<<<< HEAD\n  \"a\": 1\n=======\n  \"a\": 2\n>>>>>>> b\n}\n"}, "npm install", BashObfuscated},
		{map[string]string{"pnpm-workspace.yaml": strings.Repeat("# x\n", maxManifest/4+1), "pnpm-lock.yaml": "packages:\n  evil@1.0.0:\n", "w/package.json": `{}`}, "cd w && pnpm install", IntelPackage},
		{map[string]string{"package.json": `{}`, "yarn.lock": "evil@1:\n  version \"1.0.0\"\n", "w/package.json": `{}`}, "cd w && yarn install", ""},
		{map[string]string{"reqs/a.txt": "-r b.txt\n", "reqs/b.txt": "evil-py\n"}, "pip install -r reqs/a.txt", IntelPackage},
		{map[string]string{"any.name": "evil-py\n"}, "python3 -m pip install -r any.name", IntelPackage},
		{map[string]string{"any.name": "fine\n"}, "uv pip install -rany.name", ""},
		{map[string]string{"Cargo.lock": "[[package]]\nname='evil-rs'\nversion='1.0.0'\nsource='registry+x'\n"}, "cargo build", IntelPackage},
		{map[string]string{"go.mod": "require evil.example/x v1.0.0\n"}, "go test ./...", IntelPackage},
		{map[string]string{"Gemfile": "gem 'evil-rb'\n"}, "bundle", IntelPackage},
	} {
		dir := t.TempDir()
		if err := os.Mkdir(filepath.Join(dir, ".git"), 0o755); err != nil {
			t.Fatal(err)
		}
		for n, text := range c.files {
			put(t, dir, n, text)
		}
		if got := ruleNames(eng.Evaluate(shellIn(dir, c.cmd))); got != c.want {
			t.Errorf("%v: %s: %q, want %q", c.files, c.cmd, got, c.want)
		}
	}
}

func TestPolicyInFiles(t *testing.T) {
	eng := packageEngine(t)
	p := &orgpolicy.Policy{Packages: orgpolicy.Packages{Mode: "enforce", Default: "ask", Rules: []orgpolicy.PackageRule{
		{Eco: "npm", Name: "lodash", Versions: "<4.17.21", Action: "deny"}, {Eco: "npm", Name: "banned", Action: "deny"}, {Eco: "npm", Name: "react", Action: "none"},
	}}}
	if err := eng.SetPolicy(orgpolicy.Compile(p, time.Now())); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		file, before, after, want string
		act                       Action
	}{
		{"package.json", "", `{"dependencies":{"banned":"1"}}`, PolicyPackage, ActionDeny},
		{"package.json", "", `{"dependencies":{"react":"^19.0.0"}}`, "", ActionRecord},
		{"package.json", "", `{"dependencies":{"new":"^1.0.0"}}`, PolicyPackageUnlisted, ActionAsk},
		{"package.json", `{"dependencies":{"new":"^1.0.0"}}`, `{"dependencies":{"new":"^2.0.0"}}`, "", ActionRecord},
		{"package.json", "", `{"dependencies":{"lodash":"4.17.20"}}`, PolicyPackage, ActionDeny},
		{"package.json", "", `{"dependencies":{"lodash":"^4.17.0"}}`, PolicyPackage, ActionAsk},
		{"package.json", "", `{"dependencies":{"lodash":"^4.17.21"}}`, PolicyPackageUnlisted, ActionAsk},
		{"yarn.lock", "", "banned@1:\n  version \"1.0.0\"\n", PolicyPackage, ActionDeny},
		{"yarn.lock", "", "new@1:\n  version \"1.0.0\"\n", PolicyPackageUnlisted, ActionRecord},
	} {
		dir := t.TempDir()
		if c.before != "" {
			put(t, dir, c.file, c.before)
		}
		if r := eng.Evaluate(tool("Write", written(dir, c.file, c.after))); ruleNames(r) != c.want || r.Action != c.act {
			t.Errorf("%s %s: %s %v, want %s %v", c.file, c.after, ruleNames(r), r.Action, c.want, c.act)
		}
	}
}

// With nothing to compare with, as in hook-eval, the files are left alone.
func TestPackageFilesWithoutLists(t *testing.T) {
	eng, err := New(Config{})
	if err != nil {
		t.Fatal(err)
	}
	if r := eng.Evaluate(tool("Write", written(t.TempDir(), "package.json", `{"dependencies":{"a":"https://new.example/a.tgz"}}`))); len(r.Hits) != 0 {
		t.Errorf("%+v", r.Hits)
	}
}

const badLock = `{"packages":{"node_modules/axios":{"version":"1.14.1"}}}`

// How the verb of an install may be written, and what is none.
func TestInstallVerbs(t *testing.T) {
	eng, dir := packageEngine(t), t.TempDir()
	put(t, dir, ".git/HEAD", "")
	put(t, dir, "package.json", `{"dependencies":{"axios":"^1.7.0"}}`)
	put(t, dir, "package-lock.json", badLock)
	put(t, dir, "yarn.lock", "axios@^1.7.0:\n  version \"1.14.1\"\n")
	put(t, dir, "pnpm-lock.yaml", "packages:\n  axios@1.14.1:\n")
	put(t, dir, "go.mod", "module m\nrequire evil.example/x v1.0.0\n")
	put(t, dir, "pyproject.toml", "[project]\ndependencies = ['evil-py']\n")
	put(t, dir, "sub/Cargo.toml", "[dependencies]\nevil-rs = '1'\n")
	put(t, dir, "deps.txt", "evil-py\n")
	put(t, dir, "gems/Gemfile", "eval_gemfile 'more/Gemfile.a'\n")
	put(t, dir, "gems/more/Gemfile.a", "eval_gemfile 'Gemfile.b'\n")
	put(t, dir, "gems/more/Gemfile.b", "gem 'evil-rb'\n")
	put(t, dir, "a/b/c/d/e/f/g/h/i/j/k/l/m/n/x", "")
	for cmd, want := range map[string]string{
		"npm isntall": IntelPackage, "npm upgrade": IntelPackage, "npm instal": IntelPackage, "npm --loglevel silent ci": IntelPackage, "npm --workspace a install": IntelPackage,
		"pnpm --filter a install": IntelPackage, "corepack yarn install": IntelPackage, "uv --color never sync": IntelPackage, "uv run pytest": IntelPackage, "env A=b uv run -- pytest -q": IntelPackage, "poetry run pytest": "", "cargo build --manifest-path sub/Cargo.toml": IntelPackage,
		"pip install -qr deps.txt": IntelPackage, "pip install -e .": IntelPackage, "pip install '.[dev]'": IntelPackage, "cd a/b/c/d/e/f/g/h/i/j/k/l/m/n && npm install": IntelPackage,
		"go mod download": IntelPackage, "npm install fine": IntelPackage, "npm install axios@1.14.1": IntelPackage,
		// Not an install of the project.
		"npm install -g typescript": "", "npm install --help": "", "npm install -h": "", "npm run install": "", "npm test": "",
		"go mod why x": "", "go mod graph": "", "go mod init m": "", "go install golang.org/x/tools/gopls@latest": "",
		// The way out, if it is sure to be one.
		"npm install axios@1.15.0": "", "npm install 'axios@^1.15.0'": "", "npm i -D axios@1.15.0": "", "rm package-lock.json && npm install axios@1.15.0": "", "npm uninstall axios": "",
		"yarn upgrade axios@^1.15.0": IntelPackage, "poetry add evil-py@1.0": IntelPackage, "go mod edit -droprequire=evil.example/x": "",
		"npm ci axios@1.15.0": IntelPackage, "npm dedupe axios@1.15.0": IntelPackage, "npm install --cache axios@1.15.0": IntelPackage, "npm install axios@1.14.1 axios@1.15.0": IntelPackage,
		// The last of several options counts.
		"npm ci --help false": IntelPackage, "npm i -g --global=false": IntelPackage, "npm i --location=global --location=project": IntelPackage, "npm i -g --no-global": IntelPackage,
		// The folder of the command counts, whatever an option says.
		"npm ci --dir empty": IntelPackage, "npm ci -- --prefix empty": IntelPackage, "go run . -C empty": IntelPackage, "npm --cache info ci": IntelPackage, "npm --workspace test ci": IntelPackage,
		"npm uninstall nothing": IntelPackage, "npm prune": IntelPackage, "npm audit fix": IntelPackage, "npm audit": "", "pnpm upgrade": IntelPackage, "pnpm ci": IntelPackage,
		"cd sub && cargo rustc": IntelPackage, "cd sub && cargo install --path .": IntelPackage, "cd sub && cargo install ripgrep": "",
		"uv run --with-requirements deps.txt x.py": IntelPackage, "uvx --with-requirements=deps.txt ruff": IntelPackage, "uv tool install x --with-requirements deps.txt": IntelPackage, "uv add -r deps.txt": IntelPackage,
		"PIP_REQUIREMENT=deps.txt pip install": IntelPackage, "export PIP_REQUIREMENT=deps.txt; pip install fine": IntelPackage, "pipx install x --pip-args='-r deps.txt'": IntelPackage, "PIP_REQUIREMENT=deps.txt pip list": "",
		"cd gems && bundle install": IntelPackage, "cd gems && bundle exec rake": "",
		"pip install --req deps.txt": IntelPackage, "pip install --requ=deps.txt": IntelPackage, "pip download -r deps.txt": IntelPackage, "echo evil-py | pip install -r /dev/stdin": IntelPackage,
		"pip install -r <(echo evil-py)": IntelPackage, "echo '-r e.txt' > d.txt; echo evil-py > e.txt; pip install -r d.txt": IntelPackage,
	} {
		if got := ruleNames(eng.Evaluate(shellIn(dir, cmd))); got != want {
			t.Errorf("%s: %q, want %q", cmd, got, want)
		}
	}
	// Another package may ask for the bad one, so that npm keeps a copy of it.
	put(t, dir, "package-lock.json", `{"packages":{"node_modules/axios":{"version":"1.14.1"},"node_modules/foo":{"version":"1.0.0","dependencies":{"axios":"1.14.1"}}}}`)
	if got := ruleNames(eng.Evaluate(shellIn(dir, "npm install axios@1.15.0"))); got != IntelPackage {
		t.Errorf("a copy for foo: %q", got)
	}
	for _, c := range []struct{ lock, cmd string }{
		{`{"packages":{"node_modules/axios":{"version":"1.14.1"},"w":{"devDependencies":{"axios":"1.14.1"}}}}`, "npm install axios@1.15.0"},
		{badLock, "npm install axios@1.15.0 -w w"},
		{`{"packages":{"node_modules/axios":{"version":"1.14.1"},"node_modules/a/node_modules/axios":{"version":"1.14.1"}}}`, "npm install axios@1.15.0"},
	} {
		put(t, dir, "package-lock.json", c.lock)
		if got := ruleNames(eng.Evaluate(shellIn(dir, c.cmd))); got != IntelPackage {
			t.Errorf("%s with %s: %q", c.cmd, c.lock, got)
		}
	}
	// Another copy of the package may stay bad.
	put(t, dir, "package-lock.json", `{"packages":{"node_modules/axios":{"version":"0.30.4"},"node_modules/a/node_modules/axios":{"version":"1.14.1"}}}`)
	if got := ruleNames(eng.Evaluate(shellIn(dir, "npm install axios@1.15.0"))); got != IntelPackage {
		t.Errorf("a second copy: %q", got)
	}
	// npm goes by package.json if the lockfile does not fit it.
	put(t, dir, "package-lock.json", `{"packages":{"node_modules/axios":{"version":"1.14.0"}}}`)
	put(t, dir, "package.json", `{"dependencies":{"axios":"1.14.1"}}`)
	if got := ruleNames(eng.Evaluate(shellIn(dir, "npm install"))); got != IntelPackage {
		t.Errorf("a lockfile that does not fit: %q", got)
	}
}

func TestLimitsAsk(t *testing.T) {
	eng, dir := packageEngine(t), t.TempDir()
	put(t, dir, ".git/HEAD", "")
	list := ""
	for i := range maxNamedFiles + 2 {
		n := fmt.Sprintf("f%d.txt", i)
		put(t, dir, n, "fine\n")
		list += "-r " + n + "\n"
	}
	put(t, dir, "all.txt", list)
	if got := ruleNames(eng.Evaluate(shellIn(dir, "pip install -r all.txt"))); got != BashObfuscated {
		t.Errorf("too many files: %q", got)
	}
	deep := put(t, dir, strings.Repeat("d/", maxFoldersUp+2)+"x", "")
	if got := ruleNames(eng.Evaluate(shellIn(filepath.Dir(deep), "npm install"))); got != BashObfuscated {
		t.Errorf("too deep: %q", got)
	}
	put(t, dir, "package.json", "{")
	r := eng.Evaluate(shellIn(dir, "npm install"))
	if h := findHit(r, BashObfuscated); h == nil || h.Advice != installAdvice {
		t.Errorf("a broken file: %+v", r.Hits)
	}
}

// Copies of what the project has already, and edits that take a bad version out.
func TestOrdinaryFileWork(t *testing.T) {
	eng, dir := packageEngine(t), t.TempDir()
	put(t, dir, ".git/HEAD", "")
	pkg := `{"dependencies":{"axios":"^1.7.0"}}`
	put(t, dir, "package.json", pkg)
	put(t, dir, "dist/package.json", pkg)
	put(t, dir, "packages/a/package.json", pkg)
	put(t, dir, "README.md", "")
	put(t, dir, "requirements.txt", "litellm==1.82.7\n")
	put(t, dir, "go.mod", "require evil.example/x v1.0.0\n")
	for _, cmd := range []string{
		"cp package.json package.json.bak", "cp package.json dist/package.json", "mkdir -p out && cp package.json README.md out/", "cat package.json > out.json", "cat package.json > new/package.json",
		"jq 'del(.devDependencies,.scripts)' package.json > new/package.json", "mkdir -p apps/web && mv package.json src apps/web/", "rsync -a package.json package-lock.json deploy@github.com:/srv/app/",
		"cp requirements.txt requirements.txt.orig", "cp go.mod go.mod.orig",
		`sed -i 's/"axios": "^1.7.0"/"axios": "^1.15.0"/' packages/*/package.json`, `sed -i 's/litellm==1.82.7/litellm==1.83.0/' requirements/*.txt`, `sed -i -e 's|"axios": "1.14.1"|"axios": "1.15.0"|g; s/a/b/' new/package.json`,
		"python3 - <<'E'\nimport json\nBAD={'axios':'1.14.1'}\nfor k,v in json.load(open('package.json'))['dependencies'].items():\n  if BAD.get(k)==v: print(k)\nE",
		"python3 - <<'E'\nimport json\nBAD={'axios':'1.14.1'}\nhits=[]\nfor k in json.load(open('package-lock.json')): hits.append(k)\nprint(json.dumps(hits))\nE",
		"node -e \"const s=require('fs').readFileSync('package-lock.json','utf8'); console.log(/axios/.exec(s), 'axios@1.14.1')\"",
		"python3 - <<'E'\ns=open('package.json').read()\ns=s.replace('\"axios\": \"1.14.1\"','\"axios\": \"1.15.0\"')\nopen('package.json','w').write(s)\nE",
		`python3 -c "print('axios@1.14.1 is bad')" > note.md; sed -i 's/1.0.0/1.0.1/' package.json`,
		"python3 - <<'E'\nimport json\np=json.load(open('package.json'))\np['homepage'] = 'https://new.example'\njson.dump(p, open('package.json','w'))\nE",
	} {
		if got := ruleNames(eng.Evaluate(shellIn(dir, cmd))); got != "" {
			t.Errorf("%s: %q", cmd, got)
		}
	}
}

func TestShellWritesOfRequirements(t *testing.T) {
	eng, dir := packageEngine(t), t.TempDir()
	put(t, dir, ".git/HEAD", "")
	put(t, dir, "requirements.txt", "requests\n")
	for _, cmd := range []string{
		`printf 'evil-py\n' >> requirements.txt`, `printf 'evil-py\n' | tee -a requirements.txt`, `printf 'a\nevil-py==1.0\n' | tee -a requirements.txt`, `sed -i '$a evil-py' requirements.txt`,
		`python3 -c "open('requirements.txt','a').write('evil-py\n')"`, `python3 -c "open('requirements.txt','a').write('\nevil-py')"`,
		`echo evil-py > d.txt && pip install -r d.txt`, `printf 'fine\nevil-py\n' > d.txt; pip install -qr d.txt`, `go -C . mod edit -require=evil.example/x@v1.0.0`, `bun pm pkg set dependencies.evil=1.0.0`,
	} {
		if got := ruleNames(eng.Evaluate(shellIn(dir, cmd))); got != IntelPackage {
			t.Errorf("%s: %q", cmd, got)
		}
	}
	for cmd, want := range map[string]string{
		"python3 -c \"import json;p=json.load(open('package.json'));bugs={'evil':'1.0.0'};p['dependencies'].update(bugs);json.dump(p,open('package.json','w'))\"": IntelPackage,
		"perl -e 'open(F,\">package.json\"); print F q({\"dependencies\":{\"evil\":\"1.0.0\"}})'":                                                                 IntelPackage,
		`node -e "require('fs').appendFileSync('requirements.txt','evil-py\n')"`:                                                                                  IntelPackage,
		`python3 -c "import os; os.execlp('sed','sed','-i','1i evil-py','requirements.txt')"`:                                                                     IntelPackage,
		`python3 -c "def replace(a,b): return a
open('package.json','w').write(replace('{'dependencies':{'evil':'1.0.0'}}',''))"`: IntelPackage,
		"python3 -c \"open('requirements.txt').read(); open('package.json','w').write('{\\\"evil\\\": \\\"1.0.0\\\"}')\"": IntelPackage,
	} {
		if got := ruleNames(eng.Evaluate(shellIn(dir, cmd))); got != want {
			t.Errorf("%s: %q, want %q", cmd, got, want)
		}
	}
	// An untrusted copy from outside the project is new to it.
	other := put(t, t.TempDir(), "package.json", `{"dependencies":{"evil":"1"}}`)
	if got := ruleNames(eng.Evaluate(shellIn(dir, "cp "+other+" package.json"))); got != IntelPackage {
		t.Errorf("a copy from elsewhere: %q", got)
	}
	if err := os.Symlink(filepath.Dir(other), filepath.Join(dir, "vend")); err != nil {
		t.Fatal(err)
	}
	if got := ruleNames(eng.Evaluate(shellIn(dir, "cp vend/package.json package.json"))); got != IntelPackage {
		t.Errorf("a copy through a link: %q", got)
	}
}

// The line that the sensor does not follow may hold a password from the disk.
func TestNoPasswordInOddLine(t *testing.T) {
	eng, dir := packageEngine(t), t.TempDir()
	for _, l := range []string{`gem x, source: "https://bob:%s@gems.corp.example"`, `gem x, password: "%s"`,
		`gem x, "` + strings.Repeat("1", 170) + `", source: "https://bob:%s@gems.corp.example"`} {
		l = fmt.Sprintf(l, "Canary"+"-91x")
		p := put(t, dir, "Gemfile", strings.Replace(l, "gem x", "gem 'x'", 1)+"\n")
		r := eng.Evaluate(tool("Edit", map[string]any{"file_path": p, "old_string": "'x'", "new_string": "x"}))
		if h := findHit(r, BashObfuscated); h == nil || !strings.Contains(fmt.Sprint(h.Found), "gem x") || strings.Contains(fmt.Sprint(r.Hits), "Canary") {
			t.Errorf("%s: %+v", l, r.Hits)
		}
	}
}

// The end of a line that is too long to read whole may be what shows that it
// holds a password, so none of it is shown.
func TestNoPartOfLongLine(t *testing.T) {
	eng, dir := packageEngine(t), t.TempDir()
	p := put(t, dir, "Gemfile", `gem 'x', source: "https://bob:Canary`+strings.Repeat("1", 20<<10)+`@gems.corp.example"`+"\n")
	r := eng.Evaluate(tool("Edit", map[string]any{"file_path": p, "old_string": "'x'", "new_string": "x"}))
	if findHit(r, BashObfuscated) == nil || strings.Contains(fmt.Sprint(r.Hits), "Canary") {
		t.Errorf("%.300s", fmt.Sprint(r.Hits))
	}
}

// Only what reads as a version is shown, because the message goes to the agent.
func TestNoSecretInQuestion(t *testing.T) {
	eng, dir := packageEngine(t), t.TempDir()
	if err := eng.SetPolicy(orgpolicy.Compile(&orgpolicy.Policy{Packages: orgpolicy.Packages{Mode: "enforce", Default: "deny"}}, time.Now())); err != nil {
		t.Fatal(err)
	}
	put(t, dir, "settings.txt", "lib==1.2\nDB_PASSWORD=CANARY\n")
	r := eng.Evaluate(shellIn(dir, "cp settings.txt requirements.txt"))
	if h := findHit(r, PolicyPackageUnlisted); h == nil || strings.Contains(fmt.Sprint(h.Found), "CANARY") {
		t.Errorf("%+v", r.Hits)
	}
}
