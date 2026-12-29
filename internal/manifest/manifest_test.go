// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package manifest

import (
	"slices"
	"strings"
	"testing"
	"time"
)

func deps(c Contents) string {
	var out []string
	for _, d := range c.Deps {
		out = append(out, strings.TrimSpace(d.Name+" "+d.Spec.Text))
	}
	for _, u := range c.URLs {
		out = append(out, u)
	}
	slices.Sort(out)
	return strings.Join(out, "|")
}

func TestParse(t *testing.T) {
	for _, c := range []struct{ file, text, want string }{
		{"package.json", `{"name":"x","dependencies":{"a":"^1.0.0"},"engines":{"node":">=20"}}`, "a ^1.0.0"},
		{"package.json", "\ufeff" + `{"devDependencies":{"\u0061":"1"},"packageManager":"pnpm@9.1.0+sha512.ab"}`, "a 1|pnpm 9.1.0"},
		{"package.json", `{"dependencies":{"a":"npm:evil@1.0.0","b":"npm:@s/evil"}}`, "@s/evil|evil 1.0.0"},
		{"package.json", `{"dependencies":{"a":"workspace:*","b":"file:../b","c":"./c","d":"catalog:","e":"link:x"}}`, ""},
		{"package.json", `{"dependencies":{"a":"git+https://h.example/a.git","b":"u/r","c":"git@g.example:a/b.git"}}`, "https://github.com|https://h.example|ssh://g.example"},
		{"package.json", `{"overrides":{"a":{".":"1.0.0","b@^2":"3.0.0"},"c":"$c"},"pnpm":{"overrides":{"x>y":"2.0.0"}},"resolutions":{"**/@s/z":"4.0.0"}}`, "@s/z 4.0.0|a 1.0.0|b 3.0.0|y 2.0.0"},
		{"package.json", `{"workspaces":{"catalog":{"a":"1.0.0"},"catalogs":{"t":{"b":"2.0.0"}}}}`, "a 1.0.0|b 2.0.0"},
		{"package.json", `{"resolutions":{"a@npm:^1":"patch:a@npm%3A1.2.3#x.patch"}}`, "a 1.2.3"},
		{"package.json", "{// bun\n\"dependencies\":{\"a\":\"^1.0.0\",}}", "a ^1.0.0"}, // read loosely
		{"package-lock.json", `{"packages":{"":{"name":"p"},"node_modules/a":{"version":"1.0.0","resolved":"https://registry.npmjs.org/a/-/a-1.0.0.tgz","funding":{"url":"https://x.example"}},"w":{"version":"1.0.0"},"node_modules/w":{"link":true,"resolved":"w"},"node_modules/a/node_modules/@s/b":{"name":"c","version":"2.0.0"}}}`, "a 1.0.0|c 2.0.0|https://registry.npmjs.org"},
		// The address decides what is fetched, not the name beside it.
		{"package-lock.json", `{"packages":{"node_modules/good":{"version":"1.0.0","resolved":"https://registry.npmjs.org/@s/evil/-/evil-6.6.6.tgz"}}}`, "@s/evil 6.6.6|good 1.0.0|https://registry.npmjs.org"},
		{"npm-shrinkwrap.json", `{"dependencies":{"a":{"version":"1.0.0","requires":{"b":"^2"},"dependencies":{"b":{"version":"2.0.0"}}}}}`, "a 1.0.0|b 2.0.0"},
		{"yarn.lock", "a@^1.0.0, a@^1.1.0:\n  version \"1.2.0\"\n  resolved \"https://registry.yarnpkg.com/a/-/a-1.2.0.tgz#ff\"\n  dependencies:\n    version \"^9\"\n\"z@npm:@s/b@^2\":\n  version \"2.0.0\"\n", "@s/b 2.0.0|a 1.2.0|https://registry.yarnpkg.com"},
		{"yarn.lock", "\"a@npm:^1.0.0\":\n  version: 1.2.0\n  resolution: \"a@npm:1.2.0\"\n\"p@workspace:.\":\n  version: 0.0.0-use.local\n  resolution: \"p@workspace:.\"\n", "a 1.2.0"},
		{"pnpm-lock.yaml", "packages:\n  /a/1.0.0:\n    dev: true\n  /@s/b@2.0.0(c@3.0.0):\n    resolution: {tarball: https://t.example/x.tgz}\n  '@s/d@4.0.0':\n", "@s/b 2.0.0|@s/d 4.0.0|a 1.0.0|c 3.0.0|https://t.example"},
		{"pnpm-workspace.yaml", "packages:\n  - 'x/*'\ncatalog:\n  a: ^1.0.0\n  '@s/b': 2.0.0 # note\noverrides: {c: 3.0.0, d: 4.0.0}\n", "@s/b 2.0.0|a ^1.0.0|c 3.0.0|d 4.0.0"},
		{"bun.lock", "{\n  \"packages\": {\n    \"a\": [\"a@1.0.0\", \"\", {}, \"sha512-x\"],\n  }\n}", "a 1.0.0"},
		{"requirements.txt", "# c\nA_b==1.0 \\\n  --hash=sha256:x\nc[x,y]>=1,<2 ; python_version<'4' # n\nd\n-r other.txt\n--extra-index-url https://i.example/simple\ne @ https://e.example/e.whl\n-e git+https://g.example/f#egg=f\n./local\n", "a-b 1.0|c >=1,<2|d|e|https://e.example|https://g.example|https://i.example"},
		{"pyproject.toml", "[project]\ndependencies=['a>=1', \"b\"]\n[project.urls]\nHomepage='https://home.example'\n[project.optional-dependencies]\nt=['c==2']\n[dependency-groups]\nd=['d~=3.0',{include-group='t'}]\n[build-system]\nrequires=['e']\n[tool.uv.sources]\nb={git='https://g.example/b'}\n[[tool.uv.index]]\nurl='https://i.example'\n", "a >=1|b|c 2|d ~=3.0|e|https://g.example|https://i.example"},
		{"pyproject.toml", "[tool.poetry.dependencies]\npython='^3'\na='^1.0'\nb={version='2.0',extras=['x']}\nc={path='../c'}\n[tool.poetry.group.dev.dependencies]\nd='*'\n", "a ^1.0|b 2.0|d *"},
		{"pyproject.toml", "[tool.poetry.dependencies]\na='^1.0'\n{% if x %}\nb='2.0'\n", "a ^1.0|b 2.0"}, // a template
		{"Pipfile", "[[source]]\nurl='https://i.example/simple'\n[packages]\na='==1.0'\n[requires]\npython_version='3.12'\n", "a 1.0|https://i.example"},
		{"Pipfile.lock", `{"_meta":{"sources":[{"url":"https://pypi.org/simple"}]},"default":{"a":{"version":"==1.0"}},"develop":{"b":{"version":"==2.0"}}}`, "a 1.0|b 2.0|https://pypi.org"},
		{"uv.lock", "[[package]]\nname='a'\nversion='1.0'\nsource={registry='https://pypi.org/simple'}\nwheels=[\n {url='https://w.example/a.whl'},\n]\n[[package]]\nname='me'\nversion='0'\nsource={editable='.'}\n", "a 1.0|https://pypi.org|https://w.example"},
		{"poetry.lock", "[[package]]\nname='a'\nversion='1.0'\n[package.dependencies]\nb='*'\n[package.source]\ntype='legacy'\nurl='https://m.example'\n[[package]]\nname='c'\nversion='2.0'\n", "a 1.0|c 2.0|https://m.example"},
		{"environment.yml", "dependencies:\n  - numpy=1.2\n  - pip:\n    - a==1.0\n    - b\n  - scipy\n", "a 1.0|b"},
		{"go.mod", "module x.example/m\ngo 1.27\nrequire a.example/a v1.0.0\nrequire (\n\tb.example/b v2.0.0+incompatible // indirect\n\t\"c.example/c\" v0.1.0\n)\nreplace a.example/a => d.example/d v3.0.0\nreplace b.example/b => ../b\nexclude e.example/e v1.0.0\n", "a.example/a v1.0.0|b.example/b v2.0.0+incompatible|c.example/c v0.1.0|d.example/d v3.0.0"},
		{"Cargo.toml", "[package]\nname='me'\nversion='1.0.0'\n[dependencies]\na='1.0'\nb={version='2',features=['x']}\nc={package='real',version='3'}\nd={path='../d',version='1'}\ne.git='https://g.example/e'\n[target.'cfg(unix)'.dev-dependencies.f]\nversion='=4.0.0'\n[workspace.dependencies]\ng='5'\n", "a 1.0|b 2|e|f 4.0.0|g 5|https://g.example|real 3"},
		{"Cargo.lock", "[[package]]\nname = \"a\"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n[[package]]\nname='me'\nversion='0.1.0'\n", "a 1.0.0|https://github.com"},
		{"Gemfile", "source 'https://rubygems.org'\ngem 'a', '~> 1.0', '>= 1.0.1', require: false\ngem 'b'\ngem(\"c\", \"2.0\")\ngroup :t do gem 'd' end\ngem 'e', path: '../e'\ngem 'f', git: 'https://g.example/f'\n# gem 'g'\ngem %q(h)\n", "a ~> 1.0, >= 1.0.1|b|c 2.0|d|f|h|https://g.example|https://rubygems.org"},
		{"x.gemspec", "Gem::Specification.new do |s|\n  s.add_dependency 'a', '~> 1'\n  spec.add_development_dependency(\"b\", [\">= 2\"])\nend\n", "a ~> 1|b >= 2"},
		{"Gemfile.lock", "PATH\n  remote: .\n  specs:\n    me (1.0)\n\nGEM\n  remote: https://rubygems.org/\n  specs:\n    a (1.0)\n      b (>= 2)\n    n (1.5.0-x86_64-linux)\n", "a 1.0|https://rubygems.org|n 1.5.0"},
	} {
		if got := deps(Parse(KindOf("/p/"+c.file), c.text)); got != c.want {
			t.Errorf("%s %q:\n got %s\nwant %s", c.file, c.text, got, c.want)
		}
	}
}

func TestInCommand(t *testing.T) {
	for _, c := range []struct{ file, text, want string }{
		{"package.json", `s/"a": ".*"/"a": "1.0.0"/`, "a 1.0.0"},
		{"package.json", `.dependencies.a="1.0.0"`, "a 1.0.0"},
		{"package.json", `.dependencies["@s/a"] = "^1.0.0"`, "@s/a ^1.0.0"},
		{"package.json", "dependencies.@s/a=1.0.0", "@s/a 1.0.0"},
		{"requirements.txt", "$ a evil==1.0", "evil|evil 1.0"},
		{"go.mod", "-require=a.example/x@v1.2.3", "a.example/x v1.2.3"},
		{"Cargo.toml", "/deps/a evil = \"1.0\"", ""},
		{"Cargo.toml", "x\nevil = \"1.0\"", "evil 1.0"},
	} {
		if got := deps(InCommand(KindOf(c.file), c.text)); got != c.want {
			t.Errorf("%s %q: %q, want %q", c.file, c.text, got, c.want)
		}
	}
}

func TestKindOf(t *testing.T) {
	for name, want := range map[string]Kind{"a/package.json": packageJSON, `C:\x\Package.json`: packageJSON, "dev-requirements.txt": requirements, "requirements/base.in": requirements,
		"requirements_test.txt": requirements, "constraints.txt": requirements, "pylock.dev.toml": pythonLock, "Gemfile": gemfile, "x.gemspec": gemspec, "Gemfile.shared": gemfile, "gemfiles/rails.gemfile": gemfile, "gemfiles/rails.gemfile.lock": gemfileLock, "uv.lock": uvLock, "pdm.lock": pdmLock,
		"notes.txt": None, "requirements.md": None, "tsconfig.json": None, "my-package.json": None, "go.sum": None} {
		if got := KindOf(name); got != want {
			t.Errorf("%s: %v, want %v", name, got, want)
		}
	}
}

func TestAllows(t *testing.T) {
	for _, c := range []struct {
		st        style
		spec      string
		yes, no   string
		exact, lo string
	}{
		{npm, "^1.2.3", "1.2.3 1.9.0", "1.2.2 2.0.0 0.9.0", "", "1.2.3"},
		{npm, "^0.2.3", "0.2.9", "0.3.0", "", "0.2.3"},
		{npm, "^0.0.3", "0.0.3", "0.0.4", "", "0.0.3"},
		{npm, "~1.2.3", "1.2.9", "1.3.0", "", "1.2.3"},
		{npm, "~1", "1.9.0", "2.0.0", "", "1"},
		{npm, "1.x", "1.9.0", "2.0.0", "", ""},
		{npm, "1.2", "1.2.9", "1.3.0", "", "1.2"},
		{npm, "1.2.3", "1.2.3", "1.2.4", "1.2.3", "1.2.3"},
		{npm, "=v1.2.3", "1.2.3", "1.2.4", "1.2.3", "1.2.3"},
		{npm, "1.0.0 - 1.4.0", "1.4.0", "1.4.1", "", "1.0.0"},
		{npm, "1.0.0 - 1.4", "1.4.9", "1.5.0", "", "1.0.0"},
		{npm, ">= 1.0.0 < 1.4.0 || ^3.0.0", "1.3.0 3.1.0", "1.4.0 2.0.0", "", "1.0.0"},
		{npm, "latest", "9.9.9", "", "", ""},
		{npm, "*", "9.9.9", "", "", ""},
		{npm, "", "9.9.9", "", "", ""},
		{pep440, "==1.0", "1.0 1.0.0", "1.0.1", "1.0", "1.0"},
		{pep440, "==1.2.*", "1.2.9", "1.3", "", ""},
		{pep440, "~=1.4.2", "1.4.9", "1.5 1.4.1", "", "1.4.2"},
		{pep440, ">=1,<2,!=1.5", "1.4", "1.5 2.0", "", "1"},
		{pep440, "", "1", "", "", ""},
		{poetry, "1.2.3", "1.2.3", "1.2.4", "1.2.3", "1.2.3"},
		{poetry, ">=1.2,<2.0 | ^3", "1.5 3.1", "2.0", "", "1.2"},
		{cargo, "1.2.3", "1.9.0", "2.0.0 1.2.2", "", "1.2.3"},
		{cargo, "=1.2.3", "1.2.3", "1.2.4", "1.2.3", "1.2.3"},
		{gem, "~> 1.2.3", "1.2.9", "1.3.0", "", "1.2.3"},
		{gem, "~> 1.2, >= 1.2.5", "1.9", "1.2.4 2.0", "", "1.2"},
		{gem, "1.2", "1.2", "1.3", "1.2", "1.2"},
		{exact, "v1.2.3", "v1.2.3", "v1.2.4", "v1.2.3", "1.2.3"},
	} {
		s := Spec{c.st, c.spec}
		for _, v := range strings.Fields(c.yes) {
			if !s.Allows(v) {
				t.Errorf("%q does not allow %s", c.spec, v)
			}
		}
		for _, v := range strings.Fields(c.no) {
			if s.Allows(v) {
				t.Errorf("%q allows %s", c.spec, v)
			}
		}
		if got := s.Exact(); got != c.exact {
			t.Errorf("%q: exact %q, want %q", c.spec, got, c.exact)
		}
		if got := s.Lowest(); got != c.lo {
			t.Errorf("%q: lowest %q, want %q", c.spec, got, c.lo)
		}
	}
}

func TestTOML(t *testing.T) {
	doc, err := parseTOML("a.b = 'x' # c\n[t]\n\"k\\u0061\" = \"\"\"\nl1\\\n   l2\"\"\"\nn = [1, 2,\n 3]\n[[l]]\nx=1\n[l.sub]\ny='2'\n[[l]]\nx={p='q', r=[{s='t'}]}\n")
	if err != nil {
		t.Fatal(err)
	}
	if doc["a"].(map[string]any)["b"] != "x" || doc["t"].(map[string]any)["ka"] != "l1l2" || len(items(doc["l"])) != 2 {
		t.Errorf("%v", doc)
	}
	for _, bad := range []string{"a", "a=", "a='x", "[a", "a=1\na=2", "a={b=1", "a=[1", "[[a]\n", "a='x' b='y'", strings.Repeat("[", 1000), "a=" + strings.Repeat("[", 1000), "a=1\n[a]\n"} {
		if _, err := parseTOML(bad); err == nil {
			t.Errorf("%.40q reads as TOML", bad)
		}
	}
}

// A person waits for the answer, and Claude Code goes on without one after a
// few seconds.
// Ways to hide a package from a reader that differs from the real one. Each was
// checked with the package manager itself.
func TestHiddenNames(t *testing.T) {
	utf16 := "\xff\xfee\x00v\x00i\x00l\x00"
	for _, c := range []struct{ file, text string }{
		{"package-lock.json", `{"packages":{"node_modules/evil":{"version":"1.0.0","Link":true}}}`},
		{"package-lock.json", `{"packages":{"node_modules/evil":{"version":"1.0.0"}},"Packages":null}`},
		{"package-lock.json", `{"packages":{"node_modules/evil":{"version":"1.0.0","Name":"fine","Resolved":"","Version":1}}}`},
		{"package-lock.json", `{"packages":{"node_modules/fine":{"version":"1.0.0","resolved":"https://registry.npmjs.org/ev%69l/-/ev%69l-1.0.0.tgz"}}}`},
		{"package.json", `{"dependencies":{"fine":"NPM:evil@1.0.0"}}`},
		{"pnpm-lock.yaml", "packages:\n  fine@1.0.0:\n    resolution: {tarball: https://registry.npmjs.org/evil/-/evil-1.0.0.tgz}\n"},
		{"bun.lock", `{"packages":{"fine":["fine@1.0.0","https://registry.npmjs.org/evil/-/evil-1.0.0.tgz",{}]}}`},
		{"pnpm-workspace.yaml", `{overrides: {fine: 'npm:evil@1.0.0'}}`},
		{"requirements.txt", "evil @ https://files.pythonhosted.org/packages/aa/x-1.0-py3-none-any.whl"},
		{"requirements.txt", "https://files.pythonhosted.org/packages/aa/evil-1.0-py3-none-any.whl"},
		{"requirements.txt", "# deps\x0cevil"}, {"requirements.txt", "# deps\revil"}, {"requirements.txt", "# deps\u2028evil"}, {"requirements.txt", utf16},
		{"requirements.txt", "evil==${V}"},
		{"uv.lock", "[[package]]\nname='fine'\nversion='1'\nwheels=[{url='https://files.pythonhosted.org/aa/evil-1.0-py3-none-any.whl'}]"},
		{"Pipfile", "[packages]\nevil = {git='https://github.com/u/evil'}"},
		{"Gemfile", "gem 'evil' # path: x"},
		{"environment.yml", "dependencies:\n  - pip: [fine, evil]\n"},
		{"go.mod", "require evil master"},
		{"package-lock.json", `{"packages":{"node_modules/fine":{"version":"1.0.0","resolved":"https://registry.npmjs.org/evil/./-/evil-1.0.0.tgz"}}}`},
		{"package-lock.json", `{"packages":{"node_modules/fine":{"version":"1.0.0","resolved":"https://registry.npmjs.org/evil/-/evil-1.0.0.tgz?/../../../x"}}}`},
		{"requirements.txt", "fine @ https://files.pythonhosted.org/packages/a/evil-1.0.tar.gz#/../x"},
		// Only the tool's own mark makes an entry a folder of the project.
		{"requirements.txt", `evil ; platform_version != "://"`}, {"requirements.txt", `evil;platform_version!="://"`}, {"requirements.txt", "evil -C a=/x"}, {"requirements.txt", "evil --config-settings a=/x"},
		{"requirements.txt", "evil[x]>=1 -C a=/x ; a"}, {"pyproject.toml", "[project]\ndependencies=['evil ; platform_version != \"://\"']"},
		{"Cargo.toml", `dependencies.evil = {version="1", file="x"}`}, {"Cargo.toml", `dependencies.evil = {version="1", workspace=false}`}, {"Pipfile", `packages.evil = {version="*", workspace="x"}`},
		{"Cargo.lock", "[[package]]\nname='evil'\nversion='1'\nsource='registry+x'\npath='x'"}, {"uv.lock", "[[package]]\nname='evil'\nversion='1'\npath='x'\nsource={registry='x'}"},
		{"uv.lock", "[[package]]\nname='evil'\nversion='1'\nsource={registry='x', type='directory'}"}, {"uv.lock", "[[package]]\nname='evil'\nversion='1'\nsource={registry='x', path='x'}"},
		{"poetry.lock", "[[package]]\nname='evil'\nversion='1'\npath='x'\ndirectory='x'"}, {"pylock.toml", "[[packages]]\nname='evil'\nversion='1'\npath='x'"},
		{"Gemfile", "self.gem 'evil'"}, {"Gemfile", "gem 'evil' if {path: 1}"}, {"Gemfile", "gem 'evil', path: nil"}, {"Gemfile", "gem 'evil', require: {path: 'x'}"}, {"Gemfile", "true and gem 'evil'"},
		{"Gemfile", "x = ?' ; gem 'evil' ; y = ?'"}, {"Gemfile", "x.split(/#/); gem 'evil'"}, {"Gemfile", "gem 'evil', # path: 'x'\n  '1.0'"}, {"Gemfile", "(gem 'evil')"}, {"Gemfile", "gem 'evil', '1' if x == 'path: 1'"},
		{"x.gemspec", `s.add_runtime_dependency(%q<evil>.freeze, ["~> 1.0".freeze])`}, {"x.gemspec", "s&.add_dependency 'evil'"},
		{"Gemfile", "gem 'fine'; gem 'evil'"}, {"Gemfile", "gem 'evil', require: ['path:']"},
		{"Gemfile", "%w[fine evil].each { |g| gem g }"}, {"Gemfile", "%w[evil].each do |g|\n  gem g\nend"},
	} {
		if d := Parse(KindOf(c.file), c.text).Deps; !slices.ContainsFunc(d, func(d Dep) bool { return d.Name == "evil" }) {
			t.Errorf("%s %q: %v", c.file, c.text, d)
		}
	}
	for _, c := range []struct{ file, text string }{
		{"pyproject.toml", "x=" + strings.Repeat("[", 66) + strings.Repeat("]", 66) + "\n[project]\ndependencies=['evil']"},
		{"package.json", `{"x":` + strings.Repeat("[", 10001) + strings.Repeat("]", 10001) + `,"dependencies":{"\u0065vil":"1.0.0"}}`},
		{"Gemfile", `gem "e#{v}il"`}, {"Gemfile", "gem 'ev' 'il'"}, {"Gemfile", "gem 'ev'+'il'"}, {"Gemfile", `gem "ev\x69l"`}, {"Gemfile", "gem(*%w[evil])"}, {"Gemfile", "send(:gem, 'evil')"}, {"x.gemspec", "s.add_dependency x"},
		{"Gemfile", "eval_gemfile 'notes.txt'"}, {"Gemfile", "instance_eval File.read('n')"}, {"Gemfile", "public_send('gem', 'evil')"}, {"Gemfile", "alias g gem"}, {"x.gemspec", "s.send(:add_dependency, 'x')"},
		{"Gemfile", "x = File.read('n')\n%w[a].each { |g| puts g }\ngem x"}, {"Gemfile", "%w[a].each { |g| gem x }"},
		{"Gemfile", `gem +"evil"`}, {"Gemfile", `gem ?e+"vil"`}, {"Gemfile", "gem <<~A.strip\nevil\nA"}, {"Gemfile", "n = 'evil'\nx = \"\n# \"; gem n"}, {"Gemfile", "x = %w[\n# ]; gem n"}, {"Gemfile", "x = <<A\n'\nA\ngem n; y = '\"'"},
		{"Gemfile", "x = \"#{gem n}\""}, {"Gemfile", "x = `'`; gem n; y = `'`"}, {"Gemfile", "x = /\"/; gem n; y = /\"/"}, {"Gemfile", "gem\\\n n"},
		{"Gemfile", `gem "evil", path: "x", path: nil`}, {"Gemfile", `gem "evil", path: "x", "path" => nil`}, {"Gemfile", `gem "evil", path: "x", **y`}, {"Gemfile", "gem 'evil', path: 'x',\n path: nil"}, {"Gemfile", `gem "evil", path: "x" && nil`}, {"Gemfile", "gem n, path: nil"},
		{"Gemfile", "eval x"}, {"Gemfile", "Kernel::eval(x)"}, {"Gemfile", "x.each(&:eval)"}, {"Gemfile", "send(:eval, x)"}, {"Gemfile", "x = \"#{eval(y)}\""},
		{"Gemfile", "eval_gemfile 'Gemfile.a' + x"}, {"Gemfile", "eval_gemfile 'Gemfile.a'; eval_gemfile x"}, {"Gemfile", "eval_gemfile File.expand_path('gemfiles/common.rb', __dir__)"}, {"Gemfile", "eval_gemfile \"#{x}/Gemfile.a\""},
		{"requirements.txt", "fine @ ${X}"}, {"requirements.txt", "fine ${X}"}, {"requirements.txt", "-r ${F}"}, {"requirements.txt", "--index-url ${F}"}, {"package.json", "{"},
		{"go.mod", `require "\x65vil.example/x" v1.0.0`},
		{"requirements.txt", "${NAME}==1"},
		{"yarn.lock", `"evil@npm:1": {version: 1.0.0, resolution: "evil@npm:1.0.0"}`},
		{"pnpm-lock.yaml", "a: \"\\x65vil@1\""},
	} {
		if len(Parse(KindOf(c.file), c.text).Odd) == 0 {
			t.Errorf("%s %.80q: read without a doubt", c.file, c.text)
		}
	}
	for _, c := range []struct{ file, text string }{
		{"Gemfile", "gem lib, :path => File.expand_path('../' + lib)\ngemspec\ngem 'a', '1' if x\ngem 'b', git: 'https://github.com/a/b' # c\n"},
		{"x.gemspec", "Gem::Specification.new do |gem|\n  gem.description = %q{This gem adds text to String}\n  gem.summary = \"A gem that isn't big\"\n  # a gem for you\n  gem.name = 'x'\n  s.add_runtime_dependency(%q<rake>.freeze, [\">= 1\".freeze, '< 3'])\n  s.add_dependency 'a', Foo::VERSION\nend\n"},
		{"Gemfile", "puts \"This gem adds text\"\nfor gem in list do\n gem = 1\nend\neval_gemfile('Gemfile.shared')\ndef gem(name, *args)\nend\ngem 'x', path: 'y' if z\n"},
		{"Gemfile", "group :gem do\n  gem('a')\nend\ngem 'c', require: false unless ENV['X']"},
		{"x.gemspec", "s.summary = 'Safe eval for Ruby'\ns.files = Dir['lib/eval/*.rb'] + `git ls-files`.split(\"\\n\")\n"}, {"Gemfile", "gem 'model-eval'\ngroup :eval do\n gem 'a', require: false, path: '../a'\nend\n# it's 5 % of a gem's \"x\ngem = 1\ngem ? 1 : 2\n"},
		{"requirements/billing.txt", "The invoice total is ${total}.\n"}, {"package.json", ""},
	} {
		if odd := Parse(KindOf(c.file), c.text).Odd; len(odd) != 0 {
			t.Errorf("%s %q: in doubt about %q", c.file, c.text, odd)
		}
	}
	for _, l := range []string{"'Gemfile.common'", "\"Gemfile.common\"", "File.join(__dir__, 'Gemfile.common')", `"#{__dir__}/Gemfile.common"`, "File.expand_path('Gemfile.common', __dir__)", "File.join(__dir__, 'Gemfile.common') # c"} {
		if c := Parse(gemfile, "eval_gemfile "+l+"\n"); len(c.Odd) != 0 || !slices.Equal(c.Includes, []string{"Gemfile.common"}) {
			t.Errorf("eval_gemfile %s: %+v", l, c)
		}
	}
	c := Parse(requirements, "-i https://a.example/simple -r inc.txt --extra-index-url=https://b.example")
	if !slices.Equal(c.Includes, []string{"inc.txt"}) || len(c.URLs) != 2 {
		t.Errorf("several options: %+v", c)
	}
	for _, u := range []string{"--index-u https://h.example/s", "--extra-index=https://h.example", "--pypi-url https://h.example", "-ihttps://h.example"} {
		if got := Parse(requirements, u).URLs; !slices.Equal(got, []string{"https://h.example"}) {
			t.Errorf("%s: %q", u, got)
		}
	}
}

// Links that people read are no place that packages come from.
func TestLinksToRead(t *testing.T) {
	for _, c := range []struct{ file, text string }{
		{"pnpm-lock.yaml", "packages:\n  a@1.0.0:\n    deprecated: see https://www.npmjs.com/x\n"},
		{"package.json", "{\n// see https://a.example\n\"$schema\":\"https://b.example/s.json\",\"homepage\":\"https://c.example\",\"repository\":{\"type\":\"git\",\"url\":\"https://d.example\"}}"},
		{"pyproject.toml", "# https://a.example\n{% if x %}\n[project]\n"},
		{"docs/system-requirements.txt", "https://a.example\n"},
	} {
		if got := Parse(KindOf(c.file), c.text).URLs; KindOf(c.file) != None && len(got) != 0 {
			t.Errorf("%s: %q", c.file, got)
		}
	}
}

func TestLongFiles(t *testing.T) {
	if testing.Short() {
		t.Skip()
	}
	for name, line := range map[string]string{
		"requirements.txt": "a==1.0\n", "Gemfile": "gem 'a', '1'\n", "yarn.lock": "a@^1:\n  version \"1.0.0\"\n", "pnpm-lock.yaml": "  /a@1.0.0:\n",
		"Cargo.lock": "[[package]]\nname='a'\nversion='1'\n", "go.mod": "require a.example/a v1.0.0\n", "package.json": "\"a\": \"1.0.0\",\n", "pyproject.toml": "a = \"1.0\n",
		"uv.lock": "\"\"\"\\\n", "Pipfile": "a = [\n", "bun.lock": "\"@a/", "environment.yml": "  - pip:\n    - a==1\n",
	} {
		text := strings.Repeat(line, (4<<20)/len(line))
		start := time.Now()
		Parse(KindOf(name), text)
		if d := time.Since(start); d > 4*time.Second*slower {
			t.Errorf("%s: %v for 4 MB", name, d)
		} else {
			t.Logf("%s: %v", name, d)
		}
	}
}

func FuzzParse(f *testing.F) {
	for n := range names {
		f.Add(n, `[a]\nb="1"`)
	}
	f.Fuzz(func(t *testing.T, name, text string) { Parse(KindOf(name), text); Loose(KindOf(name), text) })
}
