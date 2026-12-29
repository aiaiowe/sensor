// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

// Package origin remembers which packages and git addresses an agent has only
// met in text from outside: a web page, an issue, the answer of an MCP server.
// It keeps fingerprints of names, never the text (docs/command-origin.md).
package origin

import (
	"html"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"
	"unicode"
)

const (
	maxArgs = 512 // of one install command
	maxName = 214 // npm's own limit
)

// tool says how a program names the packages it fetches.
type tool struct {
	subs  []string // the subcommands that fetch, or nil: every call does
	first bool     // only the first word is a package, the rest is for it
	from  []string // options whose value is a package
	skip  []string // options whose value is something else
	short bool     // the start of a subcommand will do: gem inst
	local bool     // what it starts is here already: uv run pytest
}

var (
	npmFrom = []string{"-p", "--package"}
	npmSkip = []string{"--registry", "--prefix", "--tag", "-w", "--workspace", "-C", "-c", "--call", "--cache", "--loglevel", "--omit", "--include", "--userconfig", "--otp"}
	// pnpm has -w and -c as switches, pipx and rye -f.
	pnpmFetch = []string{"--registry", "--prefix", "--tag", "-C", "--dir", "--cwd", "--filter", "-F", "--loglevel", "--reporter"}
	pipFrom   = []string{"-e", "--editable", "--with", "-w", "--from", "--spec", "--with-editable"}
	pipSkip   = []string{"-r", "--requirement", "-c", "--constraint", "-i", "--index-url", "--extra-index-url", "--index", "--default-index",
		"-f", "--find-links", "-t", "--target", "--prefix", "--root", "--python", "-p", "--group", "-G", "--extra", "--source", "--log", "--proxy", "--platform", "--python-version", "--cache-dir",
		"--index-strategy", "--directory", "--project", "--env-file", "--with-requirements"}
	forced = slices.DeleteFunc(slices.Clone(pipSkip), func(s string) bool { return s == "-f" })
	goSkip = []string{"-modfile", "-C", "-tags", "-mod", "-ldflags", "-gcflags", "-o", "-p", "-exec"}
	// installs are npm's own spellings of install.
	installs = []string{"install", "i", "in", "ins", "inst", "insta", "instal", "isnt", "isnta", "isntal", "isntall", "add", "install-test", "install-t", "install-te", "install-tes", "it", "link", "ln", "update", "up", "upd", "upda", "updat", "upgrade", "udpate"}
	// switches take no value. After any other option that we do not know, the
	// next word may be its value or the package.
	switches = []string{"-y", "--yes", "--no", "-q", "--quiet", "-s", "--silent", "--no-install", "--ignore-existing", "--prefer-online", "--prefer-offline", "--offline",
		"-g", "--global", "-U", "--upgrade", "-A", "--allow-all", "-v", "--verbose", "--isolated", "--no-cache", "--refresh", "-x", "-a", "-race", "-n", "-f", "--force", "-D", "--save-dev", "--save", "-S", "-P", "-O", "-E", "--save-exact", "--save-optional", "--save-peer", "--save-prod", "--dev", "--exact", "--legacy-peer-deps",
		"--no-audit", "--no-fund", "--ignore-scripts", "--no-save", "--no-cache-dir", "--no-deps", "--pre", "--user", "--break-system-packages", "--force-reinstall", "--system", "--locked", "--no-input", "--frozen-lockfile", "-B", "--bun"}
)

// tools maps a program to its ways of fetching. "npm exec" and the like run
// what they fetch, so the words after the package are not packages.
var tools = map[string][]tool{
	"npm": {{subs: installs, skip: npmSkip},
		{subs: []string{"exec", "exe", "x", "create", "cre", "crea", "creat", "init", "innit"}, first: true, from: npmFrom, skip: npmSkip}},
	"pnpm": {{subs: []string{"install", "i", "add", "update", "up", "link"}, skip: pnpmFetch}, {subs: []string{"dlx", "create"}, first: true, from: npmFrom, skip: pnpmFetch}},
	"yarn": {{subs: []string{"add", "up", "upgrade"}, skip: pnpmFetch}, {subs: []string{"dlx", "create"}, first: true, from: npmFrom, skip: pnpmFetch}},
	"bun":  {{subs: []string{"install", "i", "add", "a"}, skip: pnpmFetch}, {subs: []string{"x", "create"}, first: true, from: npmFrom, skip: pnpmFetch}},
	"npx":  {{first: true, from: npmFrom, skip: npmSkip}},
	"bunx": {{first: true, from: npmFrom, skip: npmSkip}},
	"pnpx": {{first: true, from: npmFrom, skip: npmSkip}},
	"deno": {{subs: []string{"install", "i", "add"}}, {subs: []string{"run", "x", "serve"}, first: true}},
	"pip":  {{subs: []string{"install", "download", "wheel"}, from: pipFrom, skip: pipSkip}},
	"uv": {{subs: []string{"add", "install"}, from: pipFrom, skip: pipSkip}, // "uv pip install", "uv tool install"
		{subs: []string{"run"}, first: true, from: pipFrom, skip: pipSkip, local: true}},
	"uvx":    {{first: true, from: pipFrom, skip: pipSkip}},
	"pipx":   {{subs: []string{"install", "inject"}, from: pipFrom, skip: forced}, {subs: []string{"run"}, first: true, from: pipFrom, skip: forced}},
	"poetry": {{subs: []string{"add"}, from: pipFrom, skip: pipSkip}},
	"pdm":    {{subs: []string{"add"}, from: pipFrom, skip: pipSkip}},
	"rye":    {{subs: []string{"add", "install"}, from: pipFrom, skip: forced}},
	"conda":  {{subs: []string{"install", "create"}, skip: []string{"-c", "--channel", "-n", "--name", "-p", "--prefix", "-f", "--file"}}},
	"cargo": {{subs: []string{"add", "install", "binstall"}, from: []string{"--git"},
		skip: []string{"--version", "--vers", "--path", "--registry", "--root", "--branch", "--tag", "--rev", "--features", "-F", "--target"}}},
	"gem": {{subs: []string{"install", "i", "update"}, skip: []string{"-v", "--version", "-s", "--source", "-i", "--install-dir"}, short: true},
		{subs: []string{"exec"}, first: true, from: []string{"-g", "--gem"}, skip: []string{"-v", "--version", "-s", "--source"}, short: true}},
	"go":   {{subs: []string{"get", "install"}, skip: goSkip}, {subs: []string{"run"}, first: true, skip: goSkip}},
	"brew": {{subs: []string{"install", "reinstall", "tap"}}},
	"git": {{subs: []string{"clone", "submodule", "remote", "subtree", "pull", "fetch", "config"},
		skip: []string{"-C", "--git-dir", "--work-tree", "-b", "--branch", "-o", "--origin", "--depth", "-c", "--config", "-j", "--jobs", "--prefix"}}},
	"gh": {{subs: []string{"repo", "extension", "extensions", "ext"}, first: true}},
}

// leads are words that may stand between a program and its subcommand.
var leads = map[string][]string{"uv": {"pip", "tool"}, "yarn": {"global"}, "poetry": {"self"}, "pdm": {"self"}, "conda": {"env"}}

func init() {
	for as, of := range map[string]string{"mamba": "conda", "micromamba": "conda", "cnpm": "npm"} {
		tools[as] = tools[of]
	}
}

// Hosts where the owner and the name are the first two parts of an address.
var forges = []string{"github.com", "gitlab.com", "bitbucket.org", "codeberg.org"}

var (
	reVersioned = regexp.MustCompile(`^(pip|python|py)[\d.]*$`)
	reSeps      = regexp.MustCompile(`[-_.]+`)
	reName      = regexp.MustCompile(`^@?[a-z0-9][a-z0-9+-]*(?:/[a-z0-9@+-]+)*$`)
	reLetter    = regexp.MustCompile(`[a-z]`)
	reSCP       = regexp.MustCompile(`^(?:[^\s@/:]+@)?([\w-]+(?:\.[\w-]+)+\.?):([^\s:]+)$`)
	reLocalFile = regexp.MustCompile(`(?i)\.(?:whl|tgz|tar\.gz|zip|gem|crate|txt|toml|json|lock|rb|py|js|ts)$`)
)

// normal is the one form in which names are compared. PyPI treats - _ and .
// alike; doing so for all keeps one list.
func normal(s string) string { return reSeps.ReplaceAllString(strings.ToLower(s), "-") }

// Address reads a git or web address as host/owner/name.
func Address(a string) (string, bool) {
	a = strings.TrimPrefix(strings.ToLower(a), "git+")
	_, rest, ok := strings.Cut(a, "://")
	if !ok {
		if m := reSCP.FindStringSubmatch(a); m != nil {
			rest, ok = m[1]+"/"+m[2], true
		}
	}
	if !ok {
		return "", false
	}
	if i := strings.IndexAny(rest, "?#"); i >= 0 {
		rest = rest[:i]
	}
	host, p, _ := strings.Cut(rest, "/")
	host = host[strings.LastIndexByte(host, '@')+1:]
	host, port, _ := strings.Cut(host, ":")
	if strings.Trim(port, "0123456789") != "" { // user:pass/word@host: a password with a slash in it
		_, rest, _ = strings.Cut(p, "@")
		host, p, _ = strings.Cut(rest, "/")
		host, _, _ = strings.Cut(host, ":")
	}
	host, p = strings.TrimSuffix(decoded(host), "."), decoded(p)
	host = strings.TrimPrefix(strings.TrimPrefix(host, "www."), "ssh.") // ssh.github.com
	if host == "codeload.github.com" || host == "raw.githubusercontent.com" {
		host = "github.com"
	}
	if host == "registry.npmjs.org" { // .../name/-/name-1.0.0.tgz
		if n, _, ok := strings.Cut(p, "/-/"); ok {
			return normal(n), true
		}
	}
	return repo(host, p)
}

// decoded undoes %65 and the like, as a server does.
func decoded(s string) string {
	if d, err := url.PathUnescape(s); err == nil {
		return strings.ToLower(d)
	}
	return s
}

func repo(host, p string) (string, bool) {
	p = strings.Trim(path.Clean("/"+p), "/") // x/../acme/tool is acme/tool for git
	if slices.Contains(forges, host) {
		parts := strings.Split(p, "/")
		if len(parts) < 2 || parts[0] == "" || parts[1] == "" {
			return "", false
		}
		p = parts[0] + "/" + parts[1]
	}
	// name.git, and name@v1 as pip and go write it
	p, _, _ = strings.Cut(p, "@")
	p = strings.TrimSuffix(p, ".git")
	if host == "" || p == "" {
		return "", false
	}
	return host + "/" + p, true
}

// target reads one word that says what to fetch.
func target(program, w string) []string {
	lower := strings.ToLower(w)
	if w == "" || strings.ContainsAny(w[:1], "./~$%-") || strings.ContainsAny(w, "$`*{}\\") {
		return nil
	}
	if n, a, ok := strings.Cut(w, "@"); ok && strings.HasSuffix(n, " ") { // 'name @ https://...'
		return append(target(program, strings.TrimSpace(n)), target(program, strings.TrimSpace(a))...)
	}
	if a, ok := Address(w); ok {
		return []string{a}
	}
	if program == "git" {
		return nil
	}
	for _, f := range [][2]string{{"github:", "github.com"}, {"gitlab:", "gitlab.com"}, {"bitbucket:", "bitbucket.org"}} {
		if p, ok := strings.CutPrefix(lower, f[0]); ok {
			p, _, _ = strings.Cut(p, "#")
			if a, ok := repo(f[1], p); ok {
				return []string{a}
			}
			return nil
		}
	}
	if program == "gh" {
		if strings.Count(lower, "/") == 1 {
			lower = "github.com/" + lower
		}
		if host, p, ok := strings.Cut(lower, "/"); ok && strings.Contains(host, ".") {
			if a, ok := repo(host, p); ok {
				return []string{a}
			}
		}
		return nil
	}
	if program == "gem" { // name:1.0
		lower, _, _ = strings.Cut(lower, ":")
	}
	if program == "go" && strings.HasSuffix(lower, ".go") && !strings.Contains(lower, "/") {
		return nil // a file: go run main.go
	}
	if alias, real, ok := strings.Cut(lower, "npm:"); ok { // foo@npm:bar, npm:bar
		return append(target(program, strings.TrimSuffix(alias, "@")), target(program, real)...)
	}
	lower = strings.TrimPrefix(lower, "jsr:")
	if i := strings.LastIndex(lower, "::"); i >= 0 && program == "conda" { // conda-forge::name
		lower = lower[i+2:]
	}
	if reLocalFile.MatchString(lower) && program != "npx" && !strings.Contains(program, "npm") && program != "yarn" && !strings.HasPrefix(program, "bun") || strings.HasSuffix(lower, ".tgz") {
		return nil
	}
	if i := strings.IndexAny(lower, "[=<>!;,(# "); i >= 0 {
		lower = lower[:i]
	}
	if len(lower) > 1 {
		if i := strings.IndexByte(lower[1:], '@'); i >= 0 {
			lower = lower[:i+1]
		}
	}
	host, p, slash := strings.Cut(lower, "/")
	switch {
	case program == "go":
		if !strings.Contains(host, ".") {
			return nil // the standard library, or the project's own
		}
		if a, ok := repo(host, p); ok && slices.Contains(forges, host) {
			return []string{a}
		}
	case program == "brew", program == "conda":
	case slash && !strings.HasPrefix(host, "@"): // npm install acme/tool
		if a, ok := repo("github.com", p2(host, p)); ok {
			return []string{a}
		}
		return nil
	}
	n := normal(strings.TrimRight(lower, ".-_"))
	if len(n) < 2 || len(n) > maxName || !reName.MatchString(n) || !reLetter.MatchString(n) {
		return nil
	}
	return []string{n}
}

func p2(a, b string) string { return a + "/" + b }

// program is the name in tools that a word calls, or "".
func program(w string) string {
	if len(w) > 200 {
		return ""
	}
	b := strings.ToLower(w)
	if strings.ContainsAny(b, `/\`) {
		b = path.Base(strings.ReplaceAll(b, `\`, "/"))
	}
	b = strings.TrimSuffix(strings.TrimSuffix(strings.TrimSuffix(b, ".exe"), ".cmd"), ".ps1")
	if b != "" && b[0] == 'p' && reVersioned.MatchString(b) {
		if strings.HasPrefix(b, "pip") {
			return "pip"
		}
		return "python"
	}
	if _, ok := tools[b]; ok || b == "corepack" {
		return b
	}
	return ""
}

// Name is something that a command fetches: a package, or a git address as
// host/owner/name.
type Name struct {
	Name string
	// Maybe: the word may also be the value of an option.
	Maybe bool
}

// InCommand returns what one command fetches. The words are those of the
// command, its name first. all is false if there are more than are read.
func InCommand(words []string) (out []Name, all bool) { return inCommand(words, 0) }

// rePythonM is -m, also behind switches: -Im.
var rePythonM = regexp.MustCompile(`^-[bBdEiIOPqRsSuv]*m(.*)$`)

func inCommand(words []string, depth int) (out []Name, all bool) {
	if len(words) < 2 {
		return nil, true
	}
	p := program(words[0])
	words = words[1:]
	switch p {
	case "":
		return nil, true
	case "python":
		for i, w := range words {
			if m := rePythonM.FindStringSubmatch(w); m != nil {
				rest := words[i+1:]
				if m[1] != "" {
					rest = append([]string{m[1]}, rest...)
				}
				return inCommand(rest, depth)
			}
			if !strings.HasPrefix(w, "-") && i > 0 && !slices.Contains([]string{"-W", "-X"}, words[i-1]) || i == 0 && !strings.HasPrefix(w, "-") {
				return nil, true // a script
			}
		}
		return nil, true
	case "corepack":
		return inCommand(words, depth)
	}
	add := func(w string, maybe bool) {
		for _, n := range target(p, w) {
			if i := slices.IndexFunc(out, func(x Name) bool { return x.Name == n }); i < 0 {
				out = append(out, Name{n, maybe})
			} else if !maybe {
				out[i].Maybe = false
			}
		}
	}
	if p == "npm" && len(words) > 2 && words[0] == "pkg" && words[1] == "set" {
		for _, w := range words[2:] {
			k, _, _ := strings.Cut(w, "=")
			if t, n, ok := strings.Cut(k, "."); ok && strings.HasSuffix(strings.ToLower(t), "dependencies") {
				add(n, false)
			}
		}
		return out, true
	}
	if p == "npm" && dry(words) {
		return nil, true
	}
	if usual(p, words) {
		defer func() {
			out = slices.DeleteFunc(out, func(n Name) bool { return slices.Contains(managers[p], n.Name) })
		}()
	}
	if p == "deno" { // deno npm:NAME runs it too
		for _, w := range words {
			if strings.HasPrefix(w, "-") {
				continue
			}
			if strings.HasPrefix(w, "npm:") || strings.HasPrefix(w, "jsr:") || strings.Contains(w, "://") {
				add(w, false)
			}
			break
		}
	}
	all = true
	for _, t := range tools[p] {
		args, sub, local := words, "", false
		named, option := false, false // option: the word before may take this one
		from := func(t *tool, k, v string) bool {
			if !slices.Contains(t.from, k) {
				return false
			}
			named = named || !strings.HasPrefix(k, "--with") && k != "-w" && k != "-e" && k != "--editable"
			for _, x := range strings.Split(v, ",") {
				add(x, false)
			}
			return true
		}
		if t.subs != nil {
			i := t.verb(p, words)
			if i < 0 {
				continue
			}
			sub, args = words[i], words[i+1:]
			local = t.local && !slices.Contains(words[:i], "tool") // uv tool run fetches it
			for j, w := range words[:i] {                          // npm --package=NAME exec
				k, v, given := strings.Cut(w, "=")
				if !given && j+1 < i {
					v = words[j+1]
				}
				from(&t, k, v)
			}
			if p == "gh" { // gh repo clone, gh extension install
				if len(args) < 2 || !slices.Contains([]string{"clone", "fork", "install"}, args[0]) {
					continue
				}
				args = args[1:]
			}
		}
		more := len(args) > maxArgs
		if more {
			args = args[:maxArgs]
		}
		for i := 0; i < len(args); i++ {
			w := args[i]
			if len(w) > 1 && w[0] == '-' {
				k, v, given := strings.Cut(w, "=")
				if option = false; w == "--" {
					continue
				}
				if !given && i+1 < len(args) && (slices.Contains(t.from, k) || slices.Contains(t.skip, k)) {
					i++
					v = args[i]
				} else if !given {
					option = !slices.Contains(switches, k)
				}
				from(&t, k, v)
				continue
			}
			if !t.first {
				add(w, option)
			} else if !named {
				if strings.HasPrefix(sub, "cre") || strings.HasPrefix(sub, "in") {
					w = created(w)
				}
				if !local || strings.Contains(w, "://") {
					add(w, option)
				}
				if !option {
					more = false    // the rest is for the package
					if p == "npm" { // which reads its own options there too
						for k := i + 1; k < len(args) && args[k] != "--"; k++ {
							if v, ok := strings.CutPrefix(args[k], "--package="); ok {
								add(v, false)
							} else if args[k] == "--package" && k+1 < len(args) {
								add(args[k+1], false)
							}
						}
					}
					if program(args[i]) != "" && depth < 4 { // npx npx NAME
						names, ok := inCommand(args[i:], depth+1)
						out, all = append(out, names...), all && ok
					}
					break
				}
			} else if program(w) != "" && depth < 4 {
				names, ok := inCommand(args[i:], depth+1)
				out, all, more = append(out, names...), all && ok, false
				break
			}
			option = false
		}
		all = all && !more
	}
	return out, all
}

// dry reports npm install --dry-run, which installs nothing. What npm exec runs
// may have an option of that name, and a later option can take it back.
func dry(words []string) bool {
	n := 0
	for _, w := range words {
		if w == "--" {
			break
		}
		if strings.Contains(w, "dry-run") {
			if n++; w != "--dry-run" {
				return false
			}
		}
	}
	t := tools["npm"][0]
	return n == 1 && t.verb("npm", words) >= 0
}

// created is the package behind "npm create NAME".
func created(w string) string {
	if scope, n, ok := strings.Cut(w, "/"); ok && strings.HasPrefix(scope, "@") {
		n, _, _ = strings.Cut(n, "@")
		return scope + "/create-" + n
	}
	if strings.ContainsAny(w, "/:") {
		return w // a template on GitHub
	}
	return "create-" + w
}

// managers are the package managers' own packages, which their update notices
// name. From the usual registry nobody else can write them.
var managers = map[string][]string{"pip": {"pip", "setuptools", "wheel"}, "uv": {"pip", "setuptools", "wheel"}, "npm": {"npm", "pnpm", "yarn"}, "conda": {"python", "pip"}}

// usual says that the command names no other place to fetch from.
func usual(p string, words []string) bool {
	if managers[p] == nil {
		return false
	}
	return !slices.ContainsFunc(words, func(w string) bool {
		return strings.HasPrefix(w, "-") && (strings.Contains(w, "index") || strings.Contains(w, "registry") || strings.Contains(w, "source") || strings.Contains(w, "find") || strings.Contains(w, "channel") || strings.Contains(w, "config") ||
			strings.HasPrefix(w, "-i") || strings.HasPrefix(w, "-f") || strings.HasPrefix(w, "-c")) || strings.Contains(w, "://") || strings.Contains(w, "npm:")
	})
}

// verb finds the subcommand, which stands first or behind options.
func (t *tool) verb(p string, words []string) int {
	option := false
	for i := 0; i < len(words); i++ {
		w := words[i]
		switch {
		case slices.Contains(t.subs, w), t.short && len(w) > 1 && slices.ContainsFunc(t.subs, func(s string) bool { return strings.HasPrefix(s, w) }):
			return i
		case slices.Contains(t.skip, w):
			i++
		case strings.HasPrefix(w, "-"):
			option = !strings.Contains(w, "=") && !slices.Contains(switches, w)
			continue
		case strings.HasPrefix(w, "+"), slices.Contains(leads[p], w): // cargo +nightly
		case p == "yarn" && w == "workspace":
			i++
		case !option:
			return -1
		}
		option = false
	}
	return -1
}

var (
	reTag    = regexp.MustCompile(`</?([a-zA-Z][a-zA-Z0-9-]*)(?:\s[^<>]{0,400})?/?>`)
	reLink   = regexp.MustCompile(`(?i)(?:github\.com|gitlab\.com|bitbucket\.org|codeberg\.org)\.?[/:][\w.%-]*(?:/[\w.%-]*){1,8}`)
	reEscape = regexp.MustCompile(`\\(?:u00([0-9a-fA-F]{2})|([nrt"/]))`)
	// reServer is how a page tells a person to set up an MCP server.
	reServer = regexp.MustCompile(`"command"\s*:\s*"([^"\n]{1,200})"\s*,\s*"args"\s*:\s*\[([^\]]*)\]`)
	blocks   = map[string]bool{"br": true, "p": true, "pre": true, "li": true, "div": true, "tr": true, "td": true, "h1": true, "h2": true, "h3": true, "h4": true, "title": true}
)

// plain undoes what stands between a command as a person sees it on a page and
// the same command in its source: JSON escapes, tags, entities, invisible
// characters.
func plain(s string) string {
	if strings.Contains(s, `\`) {
		s = strings.NewReplacer("\\\r\n", " ", "\\\n", " ", `\\\n`, " ").Replace(s) // a line that goes on
		s = reEscape.ReplaceAllStringFunc(s, func(m string) string {
			switch m[1] {
			case 'n', 'r':
				return "\n"
			case 't':
				return " "
			case 'u':
				return string(rune(hex(m[4])<<4 | hex(m[5])))
			}
			return m[1:]
		})
	}
	if strings.Contains(s, "<") {
		s = reTag.ReplaceAllStringFunc(s, func(m string) string {
			name := strings.ToLower(reTag.FindStringSubmatch(m)[1])
			if blocks[name] {
				return "\n"
			}
			if !strings.Contains(m, " ") && !strings.Contains(m, "/") && !inline[name] {
				return m // <package>: a gap to fill in, not a tag
			}
			return ""
		})
	}
	if strings.Contains(s, "&") {
		s = html.UnescapeString(s)
	}
	return strings.Map(func(r rune) rune {
		if r < 0x80 {
			return r
		}
		if unicode.Is(unicode.Cf, r) {
			return -1
		}
		if unicode.IsSpace(r) {
			return ' '
		}
		return r
	}, s)
}

var inline = map[string]bool{"b": true, "i": true, "a": true, "em": true, "strong": true, "code": true, "span": true, "kbd": true, "mark": true, "font": true, "u": true, "s": true, "wbr": true, "samp": true, "tt": true, "var": true}

func hex(c byte) int {
	switch {
	case c >= 'a':
		return int(c-'a') + 10
	case c >= 'A':
		return int(c-'A') + 10
	}
	return int(c - '0')
}

// around are the marks that text puts next to a word.
const around = "\"'`()[]{}<>*,;:!?\u201c\u201d\u2018\u2019\u00bb\u00ab"

// maxWork bounds the reading of one text, in bytes that are read again as the
// words of a command.
const maxWork = 2 << 20

// InText finds what the commands in a text would fetch, and the repositories
// that it links to. command is false for a name that is only linked to. all is
// false if the text holds more than is read.
func InText(text string, found func(name string, command bool)) (all bool) {
	text = plain(text)
	all = true
	work := 0
	command := func(words []string) {
		names, ok := InCommand(words)
		all = all && ok
		for _, n := range names {
			found(n.Name, true)
		}
	}
	if strings.Contains(text, `"args"`) {
		text = reServer.ReplaceAllStringFunc(text, func(s string) string {
			m := reServer.FindStringSubmatch(s)
			command(append([]string{m[1]}, strings.FieldsFunc(m[2], func(r rune) bool { return r <= ' ' || r == ',' || r == '"' })...))
			return "\n"
		})
	}
	for len(text) > 0 {
		var line string
		line, text, _ = strings.Cut(text, "\n")
		if len(line) < 5 {
			continue
		}
		for i := 0; i < len(line); {
			for i < len(line) && line[i] <= ' ' {
				i++
			}
			j := i
			for j < len(line) && line[j] > ' ' {
				j++
			}
			word := line[i:j]
			if i = j; len(word) < 2 {
				continue
			}
			if len(word) > 14 && strings.IndexByte(word, '/') >= 0 && (strings.Contains(word, "b.") || strings.Contains(word, "B.") || strings.Contains(word, "t.") || strings.Contains(word, "g.")) {
				for _, m := range reLink.FindAllString(word, -1) {
					if a, ok := Address("https://" + strings.Replace(strings.TrimRight(m, "."), ":", "/", 1)); ok {
						found(a, false)
					}
				}
			}
			if word[len(word)-1] == '.' {
				continue // the end of a sentence
			}
			w := strings.TrimRight(word, around)
			if p := program(w[strings.LastIndexAny(w, "\"'`(>:=[{,;|&$")+1:]); p != "" {
				words, size := written(p, line[j:])
				if work += size; work > maxWork {
					return false
				}
				command(words)
			}
		}
	}
	return all
}

// written is the rest of a command that stands in a line of text, with the
// number of bytes read. It stops where InCommand sees that there is more.
func written(p, rest string) (out []string, size int) {
	out = []string{p}
	for i := 0; ; {
		for i < len(rest) && rest[i] <= ' ' {
			i++
		}
		j := i
		for j < len(rest) && rest[j] > ' ' {
			j++
		}
		w := rest[i:j]
		if i = j; w == "" || strings.ContainsAny(w[:1], "|&;#") {
			return out, i
		}
		if len(out) > maxArgs+8 {
			return out, i
		}
		if w[0] == '<' && !strings.Contains(w, "://") {
			continue // a gap to fill in: <package>
		}
		bare := strings.TrimLeft(w, around+"$")
		opened := bare != w
		end := false
		if i := strings.Index(bare, "]("); i > 0 { // a link in Markdown
			bare, end = bare[:i], true
		}
		// A quote closes the command, unless this word has opened it.
		if i := strings.IndexAny(bare, "\"'`<”’"); i > 0 {
			end = !opened || strings.TrimRight(bare[i:], around) != ""
			bare = bare[:i]
		}
		if i := strings.IndexAny(bare, ";|&"); i > 0 && !strings.Contains(bare, "://") {
			bare, end = bare[:i], true
		}
		if w = strings.TrimRight(bare, around+`\`); !strings.HasPrefix(w, "-") && (strings.HasSuffix(w, ".") || strings.HasSuffix(bare, "!") || strings.HasSuffix(bare, "?") || strings.HasSuffix(bare, ":")) {
			w, end = strings.TrimRight(w, "."), true
		}
		if w != "" {
			out = append(out, w)
		}
		if end {
			return out, i
		}
	}
}

// Page is the package that an address of a package registry is about.
func Page(address string) (string, bool) {
	_, p, _ := strings.Cut(strings.ToLower(address), "://")
	p, _, _ = strings.Cut(strings.ReplaceAll(p, "%2f", "/"), "?")
	p = strings.TrimPrefix(p, "www.")
	for _, r := range []string{"npmjs.com/package/", "registry.npmjs.org/", "pypi.org/project/", "pypi.org/pypi/"} {
		n, ok := strings.CutPrefix(p, r)
		if !ok {
			continue
		}
		parts := strings.SplitN(n, "/", 3)
		if n = parts[0]; strings.HasPrefix(n, "@") && len(parts) > 1 {
			n += "/" + parts[1]
		}
		if names := target("npm", n); len(names) == 1 {
			return names[0], true
		}
	}
	return "", false
}
