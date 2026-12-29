// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

// Package manifest reads the files that say which packages a project uses:
// manifests such as package.json, and the lockfiles beside them. It finds
// names, versions and addresses, and judges nothing.
package manifest

import (
	"encoding/binary"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"
	"unicode/utf16"

	"github.com/aiaiowe/sensor/internal/intel"
)

// Kind is a format of file.
type Kind int

// The formats, by the ecosystem whose packages they name.
const (
	None Kind = iota
	packageJSON
	npmLock
	yarnLock
	pnpmLock
	pnpmWorkspace
	bunLock
	requirements
	pyproject
	pipfile
	pipfileLock
	pythonLock // poetry.lock and pylock.toml
	uvLock
	pdmLock
	condaEnv
	goMod
	cargoToml
	cargoLock
	gemfile
	gemspec
	gemfileLock
)

var names = map[string]Kind{
	"package.json": packageJSON, "package-lock.json": npmLock, "npm-shrinkwrap.json": npmLock, "yarn.lock": yarnLock,
	"pnpm-lock.yaml": pnpmLock, "pnpm-workspace.yaml": pnpmWorkspace, "bun.lock": bunLock,
	"pyproject.toml": pyproject, "pipfile": pipfile, "pipfile.lock": pipfileLock, "poetry.lock": pythonLock, "uv.lock": uvLock, "pdm.lock": pdmLock,
	"environment.yml": condaEnv, "environment.yaml": condaEnv,
	"go.mod": goMod, "cargo.toml": cargoToml, "cargo.lock": cargoLock,
	"gemfile": gemfile, "gems.rb": gemfile, "gemfile.lock": gemfileLock, "gems.locked": gemfileLock,
}

var (
	reRequirements = regexp.MustCompile(`(?:^|/)(?:[^/]*[-_.])?(?:requirements?|constraints?|reqs)(?:[-_.][^/]*)?\.(?:txt|in|pip)$|(?:^|/)requirements/[^/]+\.(?:txt|in|pip)$`)
	rePylock       = regexp.MustCompile(`^pylock\.(?:[^.]+\.)?toml$`)
)

// KindOf tells the format of a file by its name.
func KindOf(name string) Kind {
	name = strings.ToLower(strings.ReplaceAll(name, `\`, "/"))
	b := path.Base(name)
	switch {
	case names[b] != None:
		return names[b]
	case strings.HasPrefix(b, "system-requirements") || strings.HasPrefix(b, "system_requirements"): // of a computer
		return None
	case strings.HasSuffix(b, ".gemspec"):
		return gemspec
	case strings.HasSuffix(b, ".gemfile.lock"):
		return gemfileLock
	case strings.HasSuffix(b, ".gemfile") || strings.HasPrefix(b, "gemfile.") && !strings.HasSuffix(b, ".lock"): // read with eval_gemfile
		return gemfile
	case rePylock.MatchString(b):
		return pythonLock
	case reRequirements.MatchString(name):
		return requirements
	}
	return None
}

// Requirements is the kind of a file that pip is told to read.
const Requirements = requirements

// Lock reports a lockfile, which names every package down to the last one.
func (k Kind) Lock() bool {
	switch k {
	case npmLock, yarnLock, pnpmLock, bunLock, pipfileLock, pythonLock, uvLock, pdmLock, cargoLock, gemfileLock:
		return true
	}
	return false
}

func (k Kind) eco() string {
	switch k {
	case packageJSON, npmLock, yarnLock, pnpmLock, pnpmWorkspace, bunLock:
		return "npm"
	case goMod:
		return "go"
	case cargoToml, cargoLock:
		return "cargo"
	case gemfile, gemspec, gemfileLock:
		return "rubygems"
	}
	return "pypi"
}

// Dep is one package that a file asks for.
type Dep struct {
	Eco, Name string
	Spec      Spec
}

// Contents is what a file asks for.
type Contents struct {
	Deps []Dep
	// URLs are the addresses that packages come from, up to the host.
	URLs []string
	// Includes are other files that a requirements file or a Gemfile names.
	Includes []string
	// Odd are the lines that this reader does not follow, or "" for a file that
	// it can't read as a whole.
	Odd []string
	// Wants are what the packages of an npm lockfile ask for themselves.
	Wants []Dep
	// Twice are the packages that such a lockfile holds in several places.
	Twice map[string]bool
	// Full: Wants is complete.
	Full bool
	// Cut: such a file was looked at only in part.
	Cut bool

	seen map[any]bool
	eco  string
}

// OddLength is how much of a line Odd holds. A line may hold a password, so
// one that is as long as this has perhaps lost the end of it.
const OddLength = 16 << 10

// odd notes a line that this reader does not follow.
func (c *Contents) odd(l string) {
	l = strings.TrimSpace(l)
	l = strings.ToValidUTF8(l[:min(len(l), OddLength)], "")
	if !c.seen[oddLine(l)] {
		c.seen[oddLine(l)] = true
		c.Odd = append(c.Odd, l)
	}
}

type oddLine string

// oddEscapes notes the lines of a YAML file that can hide a name.
func (c *Contents) oddEscapes(text string) {
	if strings.Contains(text, `\`) {
		for l := range strings.Lines(text) {
			if strings.Contains(l, `\`) {
				c.odd(l)
			}
		}
	}
}

func (c *Contents) add(name string, s Spec) {
	if name = strings.TrimSpace(name); name == "" || len(name) > 300 {
		return
	}
	if v := s.Exact(); v != "" { // one spelling, so that files can be compared
		s = Spec{exact, v}
	}
	d := Dep{c.eco, intel.NormalizePackage(c.eco, name), s}
	if !c.seen[d] {
		c.seen[d] = true
		c.Deps = append(c.Deps, d)
	}
}

var (
	reAddress = regexp.MustCompile(`^(?:[a-z]+\+)?[a-z][a-z0-9.-]*://[^/\s"'<>#?]+`)
	reSCP     = regexp.MustCompile(`^(?:git\+)?(?:ssh://)?[\w.-]+@([\w.-]+):[^/0-9]`)
	reInText  = regexp.MustCompile(`(?:[a-z]+\+)?(?:https?|ssh|git)://[^/\s"'<>#?]+`)
	// reTarball is a package in a registry of npm.
	reTarball = regexp.MustCompile(`/((?:@[^/]+/)?([^/@]+))/-/(?:@[^/]+/)?([^/#?]+)\.tgz`)
	// rePyFile is a wheel or a source archive of Python: name, then version.
	rePyFile = regexp.MustCompile(`(?i)/([a-z0-9][\w.]*(?:-[a-z][\w.]*)*)-(\d[\w.!+]*)(?:-[^/]*\.whl|\.tar\.\w+|\.tgz|\.zip)(?:[?#].*)?$`)
)

// url notes where a package comes from.
func (c *Contents) url(u string) {
	u = strings.TrimSpace(u)
	if c.eco == "pypi" {
		if m := rePyFile.FindStringSubmatch(unescape(u)); m != nil {
			c.add(m[1], Spec{exact, m[2]})
		}
	}
	host := ""
	if m := reSCP.FindStringSubmatch(u); m != nil {
		host = "ssh://" + m[1]
	} else if host = reAddress.FindString(strings.ToLower(u)); host == "" {
		return
	} else if i := strings.Index(host, "://"); true {
		if j := strings.IndexByte(host[:i], '+'); j >= 0 {
			host = host[j+1:] // git+https, registry+https
		}
		if strings.HasPrefix(host, "file:") {
			return
		}
	}
	if !c.seen[host] {
		c.seen[host] = true
		c.URLs = append(c.URLs, host)
	}
}

// tarball notes the address that npm fetches a package from. The name in it
// counts, whatever the lockfile calls the package.
func (c *Contents) tarball(u string) {
	c.url(u)
	if m := reTarball.FindStringSubmatch(unescape(u)); m != nil {
		if v, ok := strings.CutPrefix(m[3], m[2]+"-"); ok {
			c.add(m[1], Spec{exact, v})
		}
	}
}

// unescape writes an address as a server reads it.
func unescape(u string) string {
	if i := strings.IndexAny(u, "?#"); i >= 0 {
		u = u[:i]
	}
	if strings.Contains(u, "%") {
		if s, err := url.PathUnescape(u); err == nil {
			u = s
		}
	}
	if scheme, rest, ok := strings.Cut(strings.ReplaceAll(u, `\`, "/"), "://"); ok && (strings.Contains(rest, "/.") || strings.Contains(rest, "//")) {
		u = scheme + "://" + path.Clean(rest)
	}
	return u
}

// decode reads the byte order mark that says how a text is written, as pip does.
func decode(s string) string {
	var order binary.ByteOrder = binary.LittleEndian
	switch {
	case strings.HasPrefix(s, "\xfe\xff"):
		order = binary.BigEndian
	case !strings.HasPrefix(s, "\xff\xfe"):
		return strings.TrimPrefix(s, "\ufeff")
	}
	b := []byte(s[2:])
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = order.Uint16(b[2*i:])
	}
	return string(utf16.Decode(u))
}

// Parse reads a file.
func Parse(k Kind, text string) Contents {
	c := Contents{seen: map[any]bool{}, eco: k.eco()}
	text = decode(text)
	if strings.TrimSpace(text) == "" {
		return c
	}
	ok := true
	switch k {
	case packageJSON:
		ok = c.packageJSON(text)
	case npmLock:
		ok = c.npmLock(text)
	case yarnLock:
		c.yarnLock(text)
	case pnpmLock, bunLock:
		c.tokens(text)
	case pnpmWorkspace:
		c.pnpmWorkspace(text)
	case requirements:
		c.requirements(text)
	case condaEnv:
		c.condaEnv(text)
	case pyproject, pipfile, pythonLock, uvLock, pdmLock, cargoToml, cargoLock:
		var doc map[string]any
		var err error
		if doc, err = parseTOML(text); err != nil {
			ok = false
			break
		}
		switch k {
		case pyproject:
			c.pyproject(nil, doc)
		case pipfile:
			c.pipfile(doc)
		case cargoToml:
			c.cargoToml(nil, doc)
		default:
			c.lockTables(doc, k)
		}
	case pipfileLock:
		ok = c.pipfileLock(text)
	case goMod:
		c.goMod(text)
	case gemfile:
		c.gemfile(text, reGemCall)
	case gemspec:
		c.gemfile(text, reSpecCall)
	case gemfileLock:
		c.gemfileLock(text)
	}
	if !ok { // half written, or a dialect: look for what reads like a package
		// That a file can't be read is a question by itself, so what is found
		// here only makes it clearer, and the start of a long file will do.
		c = Loose(k, text[:min(len(text), 1<<20)])
		c.odd("")
		c.Cut = len(text) > 1<<20
	}
	return c
}

// items is a list, however TOML wrote it.
func items(v any) []any {
	switch v := v.(type) {
	case []any:
		return v
	case *[]any:
		return *v
	}
	return nil
}

func str(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if s, ok := m[k].(string); ok && s != "" {
			return s
		}
	}
	return ""
}

var (
	rePEP508  = regexp.MustCompile(`^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*(.*)$`)
	rePipFile = regexp.MustCompile(`^(?:-r|-c|--r[a-z]*|--c[a-z]*)(?:\s*=\s*|\s+)?["']?([^"'\s]+)`)
	rePipURL  = regexp.MustCompile(`^(?:-i|-f|-e|--index-url|--extra-index-url|--find-links|--editable)(?:\s*=\s*|\s+)?["']?(.*)$`)
)

// pep508 reads one requirement, such as: name[extra] >=1,<2 ; marker. As for
// pip, only the word in front tells an address or a path from a name: what
// follows in a marker or an option says nothing about it.
func (c *Contents) pep508(s string) {
	m := rePEP508.FindStringSubmatch(s)
	if m != nil && strings.HasPrefix(m[2], "@") { // name @ address
		c.add(m[1], Spec{elsewhere, ""})
		c.url(m[2][1:])
		return
	}
	first, _, _ := strings.Cut(strings.TrimSpace(s), ";")
	if f := strings.Fields(first); len(f) == 0 {
		return
	} else if first = f[0]; strings.Contains(first, "://") {
		if name, u, ok := strings.Cut(first, "@"); ok && !strings.Contains(name, ":") { // name@address
			c.add(name, Spec{elsewhere, ""})
			first = u
		}
		c.url(first)
		return
	}
	if m == nil || strings.ContainsAny(first, `/\`) {
		return // a path
	}
	spec, _, _ := strings.Cut(m[2], ";")
	if i := rePipOption.FindStringIndex(" " + spec); i != nil {
		spec = (" " + spec)[:i[0]]
	}
	c.add(m[1], Spec{pep440, strings.Trim(spec, "() \t")})
}

// rePipOption is an option behind a requirement.
var rePipOption = regexp.MustCompile(`\s-`)

func (c *Contents) requirements(text string) {
	// Python ends a line at more signs than a newline.
	text = strings.NewReplacer("\\\r\n", "", "\\\n", "", "\\\r", "", "\r", "\n", "\v", "\n", "\f", "\n", "\x1c", "\n", "\x1d", "\n", "\x1e", "\n", "\u0085", "\n", "\u2028", "\n", "\u2029", "\n").Replace(text)
	for l := range strings.Lines(text) {
		l = strings.TrimSpace(l)
		if i := strings.IndexByte(l, '#'); i == 0 || i > 0 && (l[i-1] == ' ' || l[i-1] == '\t') {
			l = l[:i]
		}
		if l != "" && l[0] == '-' { // options, perhaps several
			for f := strings.Fields(l); len(f) > 0; f = f[1:] {
				if i := strings.Index(f[0], "://"); i >= 0 { // of any option, which pip lets you cut short
					u := f[0][strings.LastIndexAny(f[0][:i], "=\"'")+1:]
					if u[0] == '-' && len(u) > 2 { // -ihttps://
						u = u[2:]
					}
					c.url(u)
				} else if m := rePipURL.FindStringSubmatch(f[0]); m != nil && m[1] == "" && len(f) > 1 {
					c.url(f[1]) // git@host:path
				} else if m := rePipFile.FindStringSubmatch(strings.Join(f[:min(3, len(f))], " ")); m != nil {
					c.Includes = append(c.Includes, m[1])
				}
			}
		}
		i := strings.Index(l, "${") // filled in from the environment
		if word, _, _ := strings.Cut(l, ";"); strings.Contains(word, "://") {
			i = -1
		}
		if l == "" || l[0] == '-' {
			if i >= 0 {
				c.odd(l)
			}
			continue
		}
		if i >= 0 {
			if j := strings.IndexAny(l[:i], "<>=~!"); j > 0 {
				l = l[:j] // any version of it
			} else {
				if !reProse.MatchString(l) {
					c.odd(l)
				}
				continue
			}
		}
		c.pep508(l)
	}
}

func (c *Contents) condaEnv(text string) {
	in := -1
	for l := range strings.Lines(text) {
		t := strings.TrimLeft(l, " ")
		at := len(l) - len(t)
		t = strings.TrimSpace(t)
		if t == "" || t[0] == '#' {
			continue
		}
		if in >= 0 && at > in {
			c.requirements(strings.Trim(strings.TrimPrefix(t, "-"), ` "'`))
			continue
		}
		in = -1
		if rest, ok := strings.CutPrefix(strings.TrimSpace(strings.TrimPrefix(t, "-")), "pip:"); ok {
			if in = at; strings.ContainsAny(rest, "[") { // all in one line
				for _, s := range strings.Split(strings.Trim(rest, " []"), ",") {
					c.requirements(strings.Trim(s, ` "'`))
				}
			}
		}
	}
}

// address reports a key whose value says where packages come from.
func address(k string) bool {
	return slices.Contains([]string{"url", "git", "index", "registry", "index-url", "extra-index-url", "find-links", "registry-index"}, k)
}

func (c *Contents) addresses(v any) {
	switch v := v.(type) {
	case string:
		c.url(v)
	case map[string]any:
		for k, x := range v {
			if _, s := x.(string); !s || address(k) {
				c.addresses(x)
			}
		}
	default:
		for _, x := range items(v) {
			c.addresses(x)
		}
	}
}

func (c *Contents) pyproject(at []string, v any) {
	key := func(back int) string {
		if len(at) < back {
			return ""
		}
		return at[len(at)-back]
	}
	last := key(1)
	deps := strings.HasSuffix(last, "dependencies")
	switch v := v.(type) {
	case string:
		if address(last) {
			c.url(v)
		}
	case map[string]any:
		if last == "urls" { // links to read, not to fetch from
			return
		}
		if deps && key(2) != "project" && slices.Contains(at, "poetry") {
			for name, x := range v {
				if !strings.EqualFold(name, "python") {
					c.table(name, x, poetry)
				}
			}
			return
		}
		for k, x := range v {
			c.pyproject(append(at[:len(at):len(at)], k), x)
		}
	default:
		for _, x := range items(v) {
			s, ok := x.(string)
			switch up := key(2); {
			case ok && (deps || last == "requires" || strings.HasSuffix(up, "dependencies") || up == "dependency-groups"):
				c.pep508(s)
			case ok && address(last):
				c.url(s)
			case !ok:
				c.pyproject(at, x)
			}
		}
	}
}

// table reads the value beside a name: a version, or a table that holds one.
func (c *Contents) table(name string, v any, st style) {
	switch v := v.(type) {
	case string:
		c.add(name, Spec{st, v})
	case map[string]any:
		for k, x := range v {
			if address(k) {
				c.addresses(x)
			}
		}
		name = cmpOr(str(v, "package"), name)
		// Only a key that the tool itself knows makes it a folder of the project.
		local := str(v, "path") != "" || st != cargo && str(v, "file") != "" || st == cargo && v["workspace"] == "true"
		switch {
		case local:
		case str(v, "git", "url") != "":
			c.add(name, Spec{elsewhere, ""})
		default:
			c.add(name, Spec{st, str(v, "version")})
		}
	default:
		for _, x := range items(v) {
			c.table(name, x, st)
		}
	}
}

func cmpOr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func (c *Contents) pipfile(doc map[string]any) {
	for k, v := range doc {
		switch k {
		case "source":
			c.addresses(v)
		case "requires", "scripts", "pipenv":
		default:
			if m, ok := v.(map[string]any); ok {
				for name, x := range m {
					c.table(name, x, pep440)
				}
			}
		}
	}
}

func (c *Contents) cargoToml(at []string, v map[string]any) {
	last := ""
	if len(at) > 0 {
		last = at[len(at)-1]
	}
	last = strings.ReplaceAll(last, "_", "-")
	if last == "dependencies" || last == "dev-dependencies" || last == "build-dependencies" ||
		len(at) == 2 && at[0] == "patch" || len(at) == 1 && last == "replace" {
		if len(at) == 2 && at[0] == "patch" {
			c.url(at[1])
		}
		for name, x := range v {
			name, _, _ = strings.Cut(name, ":") // [replace] names a version too
			c.table(name, x, cargo)
		}
		return
	}
	for k, x := range v {
		if m, ok := x.(map[string]any); ok && k != "metadata" {
			c.cargoToml(append(at[:len(at):len(at)], k), m)
		}
	}
}

// lockTables reads the lockfiles that hold a table for each package.
func (c *Contents) lockTables(doc map[string]any, kind Kind) {
	for _, k := range []string{"package", "packages"} {
		for _, x := range items(doc[k]) {
			p, _ := x.(map[string]any)
			if p == nil {
				continue
			}
			// Each tool marks a folder of the project in its own way, and passes
			// over the marks of the others.
			src, _ := p["source"].(map[string]any)
			local := false
			switch {
			case kind == cargoLock:
				local = p["source"] == nil
			case kind == uvLock:
				for _, key := range []string{"editable", "virtual", "directory", "path"} {
					local = local || src[key] != nil && src["registry"] == nil && src["url"] == nil && src["git"] == nil
				}
			case kind == pdmLock:
				local = str(p, "path") != ""
			case k == "packages": // pylock.toml
				local = p["directory"] != nil
			default: // poetry
				t := str(src, "type")
				local = t == "directory" || t == "file"
			}
			if s, ok := p["source"].(string); ok {
				c.url(s)
			}
			c.addresses(p)
			if !local {
				c.add(str(p, "name"), Spec{exact, str(p, "version")})
			}
		}
	}
}

func (c *Contents) goMod(text string) {
	block := ""
	for l := range strings.Lines(text) {
		if l, _, _ = strings.Cut(l, "//"); strings.Contains(l, `\`) {
			c.odd(l)
		}
		f := strings.Fields(strings.NewReplacer(`"`, "", "`", "", "(", " ( ", ")", " ) ").Replace(l))
		if len(f) == 0 {
			continue
		}
		if f[0] == ")" {
			block = ""
			continue
		}
		verb := block
		if verb == "" {
			verb, f = f[0], f[1:]
			if len(f) > 0 && f[0] == "(" {
				block = verb
				continue
			}
		}
		if verb == "replace" {
			i := slices.Index(f, "=>")
			if i < 0 {
				continue
			}
			f = f[i+1:]
		} else if verb != "require" {
			continue
		}
		if len(f) >= 2 && f[0][0] != '.' && f[0][0] != '/' {
			c.add(f[0], Spec{exact, f[1]})
		}
	}
}

var (
	// reGemCall and reSpecCall are the calls that name a gem, in a Gemfile and in
	// a gemspec. What stands in front does not matter to Ruby.
	reGemCall  = regexp.MustCompile(`(?:^|[^\w:$@-])gem(?:[ \t]+|[ \t]*\(\s*|["'\\])`)
	reSpecCall = regexp.MustCompile(`\badd_(?:runtime_|development_)?dependency(?:[ \t]+|[ \t]*\(\s*|["'\\])`)
	// reGemSend and reEval are code that can make such a call without showing it.
	// Quiet are only the symbol :eval and the key eval:, which run nothing.
	reGemSend = regexp.MustCompile(`\b(?:send|__send__|public_send|method|alias|alias_method)\b`)
	reSent    = regexp.MustCompile(`\bgem\b|\badd_\w*dependency\b|eval`)
	reEval    = regexp.MustCompile(`(?:^|[^\w:]|::|&:)(?:\w+_)?eval(?:[^\w:]|::|$)|\beval_gemfile\b`)
	// reEvalFile is a call that reads another file, whose name it shows.
	reEvalFile   = regexp.MustCompile(`^\s*eval_gemfile(?:[ \t]+|\()(?:"(?:#\{__dir__\}/)?([\w./-]+)"|'([\w./-]+)'|File\.join\(__dir__, ?["']([\w./-]+)["']\)|File\.expand_path\(["']([\w./-]+)["'], ?__dir__\))\)?\s*$`)
	reGemWords   = regexp.MustCompile(`%[wi][\[({<|]([\w.\s-]*)[\])}>|]\s*\.each\s*(?:do|\{)\s*\|\s*(\w+)\s*\|\s*gem[\s(]+(\w+)\s*[)}]*\s*$`)
	reGemEnd     = regexp.MustCompile(`^\s*(?:$|[,)}\];]|&&|\|\||(?:if|unless|end|and|or|while|until)\b)`)
	reGemCond    = regexp.MustCompile(`\s(?:if|unless|while|until|and|or)\b|&&|\|\||;`)
	reGemGroups  = regexp.MustCompile(`\([^()]*\)|\[[^\[\]]*\]|(?:=>|:)\s*\{[^{}]*\}`)
	reGemText    = regexp.MustCompile(`^(?:"([^"\\#\n]*)"|'([^'\\\n]*)'|%[qQ]?(?:<([^<>\\#\n]*)>|\(([^()\\#\n]*)\)|\[([^\[\]\\#\n]*)\]|\{([^{}\\#\n]*)\}|\|([^|\\#\n]*)\|))(?:\.freeze\b)?`)
	reGemQuoted  = regexp.MustCompile(`["']([^"']*)["']`)
	reGemAddress = regexp.MustCompile(`(?m)^[^#\n]*?(?:\bsource\b|\bgit\b|\bgit_source\b|\bremote\b)[\s:(=>]*["']([^"']+)["']`)
	// reGemPath is the option that says that a gem is a folder of the project.
	reGemPath = regexp.MustCompile(`\bpath\s*(?::|=>)\s*'x'`)
	rePathKey = regexp.MustCompile(`\bpath\s*(?::|=>)`)
	// reFolder is the only form of its options that is believed: plain values.
	reFolder  = regexp.MustCompile(`^(?:\s*,\s*(?:\w+:|:\w+\s*=>)\s*` + rubyPlain + `)+[\s)}]*(?:\s(?:if|unless)\s.*)?$`)
	reLockGem = regexp.MustCompile(`^    ([\w.-]+) \(([^)\s]+)\)$`)
)

// rubyPlain is a value that is written out.
const rubyPlain = `(?:"[^"\\#]*"|'[^'\\]*'|true|false|:\w+|\[[\w\s:,'"/.-]*\])`

// gemText reads a plain text of Ruby at the start of s, and what follows.
func gemText(s string) (text, rest string, ok bool) {
	m := reGemText.FindStringSubmatch(s)
	if m == nil {
		return "", s, false
	}
	return strings.Join(m[1:], ""), s[len(m[0]):], true
}

// rubyLine splits a line into the code in it, without a comment, and a copy in
// which the letters of quoted text are blank. It does so only for a line where
// each quote opens and closes; any other line is given back as it is. open: the
// line may end inside a text, so that nothing is sure about the lines after it.
func rubyLine(l string) (code, bare string, open bool) {
	if strings.HasPrefix(strings.TrimLeft(l, " \t"), "#") {
		return "\n", "\n", false
	}
	open = (has(l, "%", "<<") || strings.HasPrefix(l, "=begin")) && reOpenText.MatchString(reClosedText.ReplaceAllString(l, ""))
	if open || strings.Contains(l, "%") || strings.Contains(l, "?'") || strings.Contains(l, `?"`) || strings.Contains(l, "?`") || strings.Contains(l, "#{") {
		// The quotes of such a line can still show that it stays open.
		return l, l, open || strings.Count(l, `"`)%2+strings.Count(l, `'`)%2+strings.Count(l, "`")%2 > 0
	}
	b := []byte(l)
	quote, slash := byte(0), false
	for i := 0; i < len(b); i++ {
		switch ch := b[i]; {
		case quote == 0 && slash && (ch == '#' || ch == '"' || ch == '\'' || ch == '`'): // in a pattern, perhaps
			return l, l, strings.Count(l, `"`)%2+strings.Count(l, `'`)%2+strings.Count(l, "`")%2 > 0
		case quote == 0 && ch == '#':
			return l[:i] + "\n", string(b[:i]) + "\n", false
		case quote == 0 && (ch == '"' || ch == '\'' || ch == '`'):
			quote = ch
		case quote == 0 || ch == '\n':
			slash = slash || ch == '/'
		case ch == quote:
			quote = 0
		default:
			if b[i] = ' '; ch == '\\' && i+1 < len(b) && b[i+1] != '\n' {
				i++
				b[i] = ' '
			}
		}
	}
	if quote != 0 {
		return l, l, true
	}
	return l, string(b), false
}

var (
	// reClosedText is a % text that ends on its line, reOpenText the start of one
	// that does not, or of a text that begins on the next line.
	reClosedText = regexp.MustCompile(`%[qQwWiIrsx]?(?:<[^<>\\]*>|\([^()\\]*\)|\[[^\[\]\\]*\]|\{[^{}\\]*\}|\|[^|\\]*\|)`)
	reOpenText   = regexp.MustCompile("%[qQwWiIrsx]?[^\\w\\s=]|<<[~-]?[\"'`]?[A-Za-z_]|^=begin")
)

// has reports whether s holds one of the words. A pattern that needs one of
// them is slow to try on every line of a long file, and this is not.
func has(s string, words ...string) bool {
	return slices.ContainsFunc(words, func(w string) bool { return strings.Contains(s, w) })
}

// gemWords finds a list of names of which each is made a gem.
func gemWords(s string) []string {
	if !strings.Contains(s, "each") {
		return nil
	}
	if m := reGemWords.FindStringSubmatch(s); m != nil && m[2] == m[3] {
		return m
	}
	return nil
}

// gemfile reads the calls that name gems. It follows those with a plain name,
// and notes every other one.
func (c *Contents) gemfile(text string, call *regexp.Regexp) {
	if has(text, "source", "git", "remote") {
		for _, m := range reGemAddress.FindAllStringSubmatch(text, -1) {
			c.url(m[1])
		}
	}
	var all, shown strings.Builder
	before, open := "", false
	for l := range strings.Lines(text) {
		code, bare := l, l
		if !open {
			code, bare, open = rubyLine(l)
		}
		all.WriteString(code)
		shown.WriteString(bare)
		if has(bare, "eval") && reEval.MatchString(bare) || has(bare, "send", "method", "alias") && reGemSend.MatchString(bare) && reSent.MatchString(code) {
			name := strings.Join(append(reEvalFile.FindStringSubmatch(code), "", "")[1:], "")
			if name != "" && KindOf(name) == gemfile {
				c.Includes = append(c.Includes, name) // judged by its own name when it is written
			} else {
				c.odd(l)
			}
		}
		if m := gemWords(before + code); m != nil { // %w[a b].each { |g| gem g }
			for _, w := range strings.Fields(m[1]) {
				c.add(w, Spec{gem, ""})
			}
		}
		before = code
	}
	code, bare := all.String(), shown.String()
	for _, at := range call.FindAllStringIndex(code, -1) {
		rest := code[at[1]:]
		name, rest, ok := gemText(rest)
		if !ok {
			if said := bare[at[0]:at[1]]; !strings.Contains(said, "gem") && !strings.Contains(said, "add_") {
				continue // words in a text
			}
			if code[at[1]-1] == ' ' && reGemVar.MatchString(rest) {
				continue // a variable of that name
			}
			c.oddGem(code, at[1])
			continue
		}
		var specs []string
		for {
			next := strings.TrimLeft(rest, " \t\r\n")
			if next == "" || next[0] != ',' {
				break
			}
			next = strings.TrimLeft(next[1:], " \t\r\n[")
			s, after, ok := gemText(next)
			if !ok || reHashKey.MatchString(after) {
				break
			}
			specs = append(specs, s)
			rest = strings.TrimLeft(after, "] \t")
		}
		line, _, _ := strings.Cut(rest, "\n")
		whole := strings.TrimRight(line, " \t\r")
		if !reGemEnd.MatchString(line) { // 'na' 'me'
			c.oddGem(code, at[1])
		}
		if i := reGemCond.FindStringIndex(line); i != nil {
			line = line[:i[0]]
		}
		line = reGemQuoted.ReplaceAllStringFunc(line, func(q string) string {
			if len(q) == 2 {
				return "''"
			}
			return "'x'"
		})
		if !reGemPath.MatchString(reGemGroups.ReplaceAllString(line, "")) {
			c.add(name, Spec{gem, strings.Join(specs, ", ")})
		} else if !reFolder.MatchString(whole) || len(rePathKey.FindAllString(whole, 2)) > 1 {
			c.oddCall(code, at[1]) // another option can take the folder back
		}
	}
}

// reGemVar follows a variable, not a call.
var reGemVar = regexp.MustCompile(`^(?:[=.|),]|[?+<][ =]|(?:in|do|if|unless|and|or|then)\b)`)

// reHashKey follows the key of an option: 'path' => 'x', "path": 'x'.
var reHashKey = regexp.MustCompile(`^\s*(?:=>|:)`)

// oddGem notes the line around a call whose gem the reader can't tell, unless
// it is a folder, defines the call, or takes a name from the list beside it.
func (c *Contents) oddGem(code string, at int) {
	from := strings.LastIndexByte(code[:at], '\n') + 1
	l, _, _ := strings.Cut(code[from:], "\n")
	before := strings.LastIndexByte(code[:max(0, from-1)], '\n') + 1
	if gemWords(code[before:from]+l) != nil {
		return
	}
	args, _, _ := strings.Cut(code[at:], "\n")
	if reFolderGem.MatchString(args) || reDefGem.MatchString(l) {
		return
	}
	c.odd(l)
}

// oddCall notes the line around a call.
func (c *Contents) oddCall(code string, at int) {
	l, _, _ := strings.Cut(code[strings.LastIndexByte(code[:at], '\n')+1:], "\n")
	c.odd(l)
}

var (
	// reFolderGem is a variable, then a path that shows itself, and nothing more.
	reFolderGem = regexp.MustCompile(`^\w+, *(?::path *=>|path:) *(?:"[^"\\]+"|'[^'\\]+'|File\.(?:join|expand_path)\([^()]*\))\)?\s*$`)
	reDefGem    = regexp.MustCompile(`^\s*def\s+gem\b`)
)

func (c *Contents) gemfileLock(text string) {
	section := ""
	for l := range strings.Lines(text) {
		l = strings.TrimRight(l, "\r\n")
		switch {
		case l == "":
		case l[0] != ' ':
			section = l
		case strings.HasPrefix(l, "  remote: "):
			c.url(l[len("  remote: "):])
		case section == "GEM":
			if m := reLockGem.FindStringSubmatch(l); m != nil {
				v, _, _ := strings.Cut(m[2], "-") // 1.15.0-x86_64-linux
				c.add(m[1], Spec{exact, v})
			}
		}
	}
}

var (
	reTomlPair  = regexp.MustCompile(`(?m)^\s*["']?([\w.-]+)["']?\s*=\s*(?:\{[^}\n]*?\bversion\s*=\s*)?["']([^"'\n]*)["']`)
	reTomlLock  = regexp.MustCompile(`(?m)^\s*name\s*=\s*["']([^"'\n]+)["']\s*\r?\n\s*version\s*=\s*["']([^"'\n]+)["']`)
	reTomlItem  = regexp.MustCompile(`["']([A-Za-z0-9][\w.-]*(?:\[[^\]"']*\])?\s*(?:[<>=!~]=?[^"'\n]*)?)["']`)
	reGoToken   = regexp.MustCompile(`((?:[\w-]+\.)+[\w-]+(?:/[\w.~-]+)*)[@\s=]+(v\d[\w.+-]*)`)
	rePyToken   = regexp.MustCompile(`(?:^|[\s"'/|])([A-Za-z0-9][\w.-]*(?:\[[\w,-]*\])?\s*(?:===?|~=|>=|<=|!=|<|>)\s*[\w.*+!]+(?:\s*,\s*[<>=!~]+\s*[\w.*+!]+)*)`)
	reProse     = regexp.MustCompile(`^[\w.-]+\s+\w[\w.-]*\s`) // two words that nothing joins, which pip refuses
	reWord      = regexp.MustCompile(`\d*[A-Za-z][\w.-]*[A-Za-z0-9]`)
	reComment   = regexp.MustCompile(`(?m)^\s*(?:#|//)[^\n]*`)
	reReading   = regexp.MustCompile(`\b(?:homepage|repository|bugs|funding|documentation|\$schema)\\?["']?\]?\s*[:=]\s*(?:\{[^{}]*\}|\\?["'][^"'\n]*["'])|\$schema\\?["']\s*:\s*["'][^"'\n]*["']`) // links that nothing is fetched from
	reLooseSpec = regexp.MustCompile(`^(?:[\^~<>=! ]*v?\d|\*$)`)
)

// Loose looks for packages in text that is only a part of such a file, that
// does not read as one, or that is a command which changes one. It may take
// something for a package that is none.
func Loose(k Kind, text string) Contents { return loose(k, text, false) }

// InCommand is Loose for the words of a command that changes such a file.
func InCommand(k Kind, text string) Contents { return loose(k, text, true) }

func loose(k Kind, text string, command bool) Contents {
	c := Contents{seen: map[any]bool{}, eco: k.eco()}
	if command {
		text = strings.NewReplacer(`\n`, "\n", `\t`, "\t").Replace(text)
	} else {
		text = reComment.ReplaceAllString(text, "")
	}
	text = reReading.ReplaceAllStringFunc(text, func(m string) string {
		if strings.Contains(m, ".tgz") || strings.Contains(m, ".tar.") {
			return m
		}
		return reInText.ReplaceAllString(m, "")
	})
	for _, u := range reInText.FindAllString(text, -1) {
		c.url(u)
	}
	pairs := func(st style) {
		for _, m := range reTomlLock.FindAllStringSubmatch(text, -1) {
			c.add(m[1], Spec{exact, m[2]})
		}
		for _, m := range reTomlPair.FindAllStringSubmatch(text, -1) {
			if reLooseSpec.MatchString(m[2]) && !fields[m[1]] {
				c.add(m[1], Spec{st, m[2]})
			}
		}
	}
	switch c.eco {
	case "npm":
		c.looseNPM(text)
	case "go":
		for _, m := range reGoToken.FindAllStringSubmatch(text, -1) {
			c.add(m[1], Spec{exact, m[2]})
		}
	case "cargo":
		pairs(cargo)
	case "rubygems":
		c.gemfile(text, reGemCall)
		c.gemfile(text, reSpecCall)
		c.gemfileLock("GEM\n" + text)
	default:
		if k == requirements || k == condaEnv {
			if !command {
				c.requirements(text)
			} else { // which holds more than requirements, so only names of malware count
				for _, w := range reWord.FindAllString(text, -1) {
					c.add(w, Spec{elsewhere, ""})
				}
			}
		} else {
			pairs(poetry)
			for _, m := range reTomlItem.FindAllStringSubmatch(text, -1) {
				if !strings.Contains(m[1], "://") && strings.ContainsAny(m[1], "<>=!~") {
					c.pep508(m[1])
				}
			}
		}
		for _, m := range rePyToken.FindAllStringSubmatch(text, -1) {
			c.pep508(m[1])
		}
	}
	return c
}

// fields are names beside a version that are no package.
var fields = map[string]bool{"name": true, "version": true, "node": true, "npm": true, "yarn": true, "pnpm": true, "python": true, "requires-python": true,
	"lockfileVersion": true, "rust-version": true, "edition": true, "vscode": true, "revision": true, "lock-version": true, "main": true, "$schema": true, "type": true, "description": true}
