// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package rules

import (
	"cmp"
	"io"
	"iter"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/aiaiowe/sensor/internal/intel"
	"github.com/aiaiowe/sensor/internal/manifest"
	"github.com/aiaiowe/sensor/internal/orgpolicy"
	"github.com/aiaiowe/sensor/internal/shell"
)

// A package gets into a project by an install command, or by a line in a file
// such as package.json that the next install follows. The files are judged by
// the same lists as the command (docs/packages.md).

const (
	fileReason    = "This file would make the next install fetch a package that is on the list of malicious ones."
	fileAdvice    = "Check the name for a typo. If only some versions are bad, ask Claude to use another one. Say no unless you know the package."
	projectReason = "This installs what the project's files name, and one of those packages is on the list of malicious ones."
	projectAdvice = "Say yes if this command is what takes the package out, or puts a good version in its place. Otherwise say no, and ask Claude how the package got there."
	slowReason    = "This names the packages to install, and AIAIOWE ran out of time while it read the file, so part of it was not compared with the lists. That can happen if the machine is busy. Trying again may help."
	longReason    = "This file names the packages to install, and AIAIOWE could not read all of it, so part of it was not compared with the lists."
	longAdvice    = "Yes: write it. No: stop, and look at the file yourself first."
	oddReason     = "This file names the packages to install, and AIAIOWE does not follow part of it, such as a name that is worked out or written with escape signs. That part was not compared with the lists."
	installAdvice = "Yes: install anyway. No: stop, and look at the file yourself first."
)

// maxManifest is the longest manifest or lockfile that is read.
const maxManifest = 16 << 20

// registries are where packages come from when nobody says otherwise. A
// lockfile names them on every line.
var registries = []string{"registry.npmjs.org", "registry.yarnpkg.com", "pypi.org", "pypi.python.org", "files.pythonhosted.org",
	"proxy.golang.org", "crates.io", "index.crates.io", "static.crates.io", "rubygems.org", "index.rubygems.org"}

// readManifest reads a file whole. A lockfile is often longer than a script.
func (e *Engine) readManifest(st *engineState, p string, until time.Time) (text, state string) {
	type result struct{ text, state string }
	if !filepath.IsAbs(p) {
		return "", scriptSkipped
	}
	r, ok := onDisk(e, st, p, until, func() result {
		real, err := filepath.EvalSymlinks(p)
		if err != nil {
			if os.IsNotExist(err) {
				return result{"", scriptMissing}
			}
			return result{"", scriptUnreadable}
		}
		if e.SkipScript != nil && e.SkipScript(real) {
			return result{"", scriptSkipped}
		}
		i, err := os.Stat(real)
		if err != nil || !i.Mode().IsRegular() { // not a pipe, which could block
			return result{"", scriptUnreadable}
		}
		f, err := os.Open(real)
		if err != nil {
			return result{"", scriptUnreadable}
		}
		defer f.Close()
		b, err := io.ReadAll(io.LimitReader(f, maxManifest+1))
		switch {
		case err != nil:
			return result{"", scriptUnreadable}
		case len(b) > maxManifest:
			return result{string(b[:maxManifest]), scriptCut}
		}
		return result{string(b), scriptJudged}
	})
	if !ok {
		return "", scriptUnreadable
	}
	return r.text, r.state
}

// listed reports whether there is anything to compare packages with. Without
// it, as in hook-eval, the files are left alone.
func (e *Engine) listed(st *engineState) bool {
	return e.intel.Load() != nil || st.pol != nil
}

// parseTime bounds the reading of one call's files. Claude Code goes on without
// an answer after a few seconds, so a text that is slow to read has to ask.
const parseTime = 2 * time.Second

// reader parses files until its time is up.
type reader struct {
	until time.Time
	name  string // of the file being read
	slow  string // the first file that took too long
	late  bool
}

func (p *reader) read(parse func(manifest.Kind, string) manifest.Contents, k manifest.Kind, text string) manifest.Contents {
	if len(text) < 64<<10 { // no time to speak of
		return parse(k, text)
	}
	done := make(chan manifest.Contents, 1)
	go func() { done <- parse(k, text) }()
	t := time.NewTimer(time.Until(p.until))
	defer t.Stop()
	select {
	case c := <-done:
		return c
	case <-t.C:
		p.late, p.slow = true, cmp.Or(p.slow, p.name)
		return manifest.Contents{}
	}
}

// readWritten reads text that a command prints. printf, and echo in some shells,
// turn \n into a new line, so the text is read both ways.
func (p *reader) readWritten(k manifest.Kind, t string) manifest.Contents {
	c := p.read(manifest.Parse, k, t)
	if d := shell.Decoded(t); d != t {
		x := p.read(manifest.Parse, k, d)
		c.Deps, c.URLs = append(c.Deps, x.Deps...), append(c.URLs, x.URLs...)
		if len(x.Odd) == 0 {
			c.Odd = nil
		}
	}
	return c
}

// checkManifest judges what an edit tool adds to a file that names packages.
func (e *Engine) checkManifest(st *engineState, r *Result, ti map[string]any, name, cwd string) {
	k := manifest.KindOf(name)
	if k == manifest.None || !e.listed(st) {
		return
	}
	text, state := e.readManifest(st, scriptPath(name, "", cwd), time.Now().Add(scriptTime))
	after, whole := ti["content"].(string)
	parse, cut := manifest.Parse, false
	switch {
	case whole:
	case state == scriptJudged || state == scriptMissing:
		if after, cut = editedManifest(ti, text); cut {
			e.unread(st, r, name, longReason, longAdvice)
		}
	default:
		if state == scriptCut {
			e.unread(st, r, name, longReason, longAdvice)
		}
		// Out of sight, so the texts that are replaced stand for the file.
		olds, news := replaced(ti)
		text, after = strings.Join(olds, "\n"), strings.Join(news, "\n")
		parse = manifest.Loose
	}
	p := reader{until: time.Now().Add(parseTime)}
	now, was := p.read(parse, k, after), p.read(parse, k, text)
	if p.late {
		e.unread(st, r, name, slowReason, longAdvice)
	}
	e.oddLines(st, r, name, was, now, true)
	e.judgePackages(st, r, k, was, now)
}

// editedManifest is edited, without its limit for replacements everywhere:
// a lockfile may be longer than that already.
func editedManifest(ti map[string]any, text string) (string, bool) {
	out, cut := edited(ti, text)
	return out, cut || len(out) > maxManifest
}

// oddLines asks about lines that the reader does not follow and that were not
// there before. show: it is the edit of one file, so the question names the
// line. The rest of the file, and so a password in it, may not be in the call.
func (e *Engine) oddLines(st *engineState, r *Result, name string, was, now manifest.Contents, show bool) {
	if now.Cut {
		e.unread(st, r, name, longReason, longAdvice)
		return
	}
	for _, l := range now.Odd {
		if slices.Contains(was.Odd, l) {
			continue
		}
		// Hidden first and cut then, so that no half of a password is left over.
		if show && l != "" && len(l) < manifest.OddLength-utf8.UTFMax {
			l = HidePasswords(l)
			name += ": " + strings.ToValidUTF8(l[:min(len(l), 200)], "")
		}
		e.unread(st, r, name, oddReason, longAdvice)
		return
	}
}

// judgePackages compares what a file names now, and did not before, with the
// threat feed and the organisation's lists.
func (e *Engine) judgePackages(st *engineState, r *Result, k manifest.Kind, was, now manifest.Contents) {
	had, names := map[manifest.Dep]bool{}, map[string]bool{}
	for _, d := range was.Deps {
		had[d], names[d.Name] = true, true
	}
	for _, d := range now.Deps {
		if had[d] {
			continue
		}
		e.feedPackage(st, r, d, "", fileReason, fileAdvice)
		if st.pol != nil {
			e.policyPackage(st, r, d, names[d.Name], k.Lock())
		}
	}
	e.manifestHosts(st, r, was.URLs, now.URLs)
}

// feedPackage compares one package with the threat feed. in is the file that
// names it, if the question does not show that.
func (e *Engine) feedPackage(st *engineState, r *Result, d manifest.Dep, in, reason, advice string) {
	p := intel.Package{Ecosystem: d.Eco, Name: d.Name, Version: d.Spec.Text}
	m, bad := e.intel.Load().MatchVersions(p, d.Spec.Allows)
	if len(m) == 0 {
		return
	}
	n := len(r.Hits)
	if e.intelHit(st, r, IntelPackage, m); len(r.Hits) > n {
		r.Hits[n].Reason, r.Hits[n].Advice = reason, advice
	}
	p.Version = d.Spec.Shown()
	t := packageFound(p)
	if len(bad) > 0 && d.Spec.Exact() == "" {
		more := ""
		if len(bad) > 3 {
			bad, more = bad[len(bad)-3:], " and others"
		}
		t.Text += ", which allows the bad " + strings.Join(bad, ", ") + more
	}
	if in != "" {
		t.Text += ", in " + in
	}
	r.found(IntelPackage, t)
}

// policyPackage compares one package with the organisation's lists. known: the
// file named it before, in another version. An install command does not judge
// what a package brings along, so what only a lockfile names and no entry
// lists is recorded and no more.
func (e *Engine) policyPackage(st *engineState, r *Result, d manifest.Dep, known, lock bool) {
	p := intel.Package{Ecosystem: d.Eco, Name: d.Name, Version: d.Spec.Exact()}
	var allowed *orgpolicy.Range
	if p.Version == "" {
		if a, ok := d.Spec.Range(); ok {
			allowed = &a
		}
	}
	v, id := st.pol.PackageIn(p, allowed), PolicyPackage
	if !v.Explicit {
		id = PolicyPackageUnlisted
		if known {
			return
		}
		if a, ok := ParseAction(v.Action); ok && lock {
			v.Action = min(a, ActionRecord).String()
		}
	}
	if e.hitAction(r, id, v.Action) {
		p.Version = d.Spec.Shown()
		r.found(id, packageFound(p))
	}
}

// manifestHosts judges where packages come from. The edit itself reaches no
// host, so none is noted as a destination.
func (e *Engine) manifestHosts(st *engineState, r *Result, was, now []string) {
	var hosts []string
	for _, u := range now {
		if slices.Contains(was, u) {
			continue
		}
		for _, h := range urlHosts(u) {
			if !slices.Contains(registries, h) {
				hosts = appendUnique(hosts, h)
			}
		}
	}
	if len(hosts) == 0 {
		return
	}
	set := e.intel.Load()
	for _, h := range hosts {
		if m := set.MatchHost(h); len(m) > 0 {
			e.intelHit(st, r, IntelDest, m)
			r.found(IntelDest, Trigger{KindHost, h})
		}
	}
	dests := r.DestHosts
	e.checkHosts(st, r, hosts)
	r.DestHosts = dests
}

// changers are the programs whose words say how they change a file.
var changers = []string{"sed", "gsed", "jq", "yq", "awk", "gawk", "perl", "ruby", "node", "deno", "bun", "python", "python3", "envsubst", "npm", "pnpm", "yarn", "go", "patch", "ed"}

// checkManifestCommands judges commands that write such files, as far as the
// command shows the text, and installs that follow them.
func (e *Engine) checkManifestCommands(st *engineState, r *Result, cmds []shell.Command, cwd string) {
	if !e.listed(st) {
		return
	}
	until := time.Now().Add(scriptTime)
	project := time.Now().Add(parseTime + scriptTime/2)
	p := &reader{until: time.Now().Add(parseTime)}
	wrote, alias := map[string]string{}, map[string][]source{}
	for i := range cmds {
		c := &cmds[i]
		full := func(p string) string { return scriptPath(p, c.Dir, cwd) }
		noteWrites(cmds, i, full, wrote, alias)
		if slices.Contains([]string{"rm", "unlink", "shred", "chmod", "chown", "chflags", "touch"}, c.Name()) {
			continue
		}
		j := judge{c: c, cwd: cwd}
		var targets []string
		for _, w := range j.written() {
			if manifest.KindOf(w.Text) != manifest.None && !e.notInFolder(st, c, w.Text, full, until) {
				targets = appendUnique(targets, w.Text)
			}
		}
		if t := changedByVerb(c); t != "" {
			targets = append(targets, t)
		} else {
			for _, t := range namedInCode(c) {
				targets = appendUnique(targets, t)
			}
		}
		for _, t := range targets {
			e.checkManifestWrite(st, r, cmds, i, t, full(t), cwd, wrote, alias, p, until)
		}
	}
	e.checkProjectInstall(st, r, cmds, cwd, wrote, alias, p, project)
	if p.late {
		e.unread(st, r, p.slow, slowReason, installAdvice)
	}
}

// notInFolder reports that a copy does not go to the path at, which written
// lists in case the target is a folder: the target is a file, or a second name
// for the source, as in cp package.json package.json.bak.
func (e *Engine) notInFolder(st *engineState, c *shell.Command, at string, full func(string) string, until time.Time) bool {
	if !slices.Contains([]string{"cp", "mv", "ln", "install", "rsync", "scp"}, c.Name()) {
		return false
	}
	from, dst, folder := copyWords(c)
	if folder || len(from) != 1 || path.Dir(at) != path.Clean(dst) || strings.HasSuffix(dst, "/") {
		return false
	}
	is, known := e.isFolder(st, full(dst), until)
	if !known || is {
		return false
	}
	return fileOrFolder(full(dst)) || strings.HasPrefix(path.Base(dst), path.Base(at)+".")
}

// changedByVerb is the file that a package manager edits when told to.
func changedByVerb(c *shell.Command) string {
	a := texts(c.Args)
	switch {
	case len(a) > 2 && slices.Contains([]string{"npm", "pnpm", "yarn", "bun"}, c.Name()) && slices.Contains(a, "pkg") && slices.Contains(a, "set"):
		return "package.json"
	case len(a) > 4 && c.Name() == "go" && a[1] == "-C" && a[3] == "mod" && a[4] == "edit":
		return path.Join(a[2], "go.mod")
	case len(a) > 3 && c.Name() == "go" && a[1] == "mod" && a[2] == "edit":
		return "go.mod"
	}
	return ""
}

// reWrites is a sign that code may change a file, or start something that does.
// Code that only looks into a lockfile, for a bad version perhaps, has none.
var reWrites = regexp.MustCompile(`(?i)write|\bdump\s*\(|save|rename|copy|move|truncate|append_?file|outputsync|child_process|exec(?:sync|file|[lv])|kernel\.exec|(?:^|[^.\w])exec|eval|system|spawn|popen|subprocess|import_module|__import__|getattr|unlink|print\s*>|file=|["'][rb]*[wax][bt]?\+?["']|["']r[bt]?\+|["']>`)

// namedInCode is the first such file in the code that a command gives to an
// interpreter.
func namedInCode(c *shell.Command) (out []string) {
	n := strings.TrimRight(c.Name(), "0123456789.")
	if !slices.Contains([]string{"python", "node", "ruby", "perl", "deno", "bun"}, n) {
		return nil
	}
	for _, t := range append(texts(c.Args), c.Heredoc, c.Input) {
		if !strings.ContainsAny(t, " \n(") {
			continue // a file name, and no code
		}
		if !reWrites.MatchString(t) && !slices.ContainsFunc(texts(c.Args), func(a string) bool { return strings.HasPrefix(a, "-") && strings.Contains(a, "i") }) { // perl -pi
			continue
		}
		for _, w := range strings.FieldsFunc(t, func(r rune) bool { return strings.ContainsRune(" \t\r\n\"'`(),;=<>", r) }) {
			if manifest.KindOf(w) != manifest.None {
				out = appendUnique(out, w)
			}
		}
	}
	return out
}

func (e *Engine) checkManifestWrite(st *engineState, r *Result, cmds []shell.Command, i int, name, at string, cwd string, wrote map[string]string, alias map[string][]source, p *reader, until time.Time) {
	k := manifest.KindOf(name)
	p.name = name
	text, _ := e.readManifest(st, at, until)
	was := p.read(manifest.Parse, k, text)
	judge := func(now manifest.Contents) {
		e.oddLines(st, r, name, was, now, false)
		e.judgePackages(st, r, k, was, now)
	}
	if t, ok := wrote[at]; ok && at != "" {
		if len(t) >= maxScriptBytes {
			e.unread(st, r, name, longReason, longAdvice)
		}
		judge(p.readWritten(k, t))
	}
	if at != "" {
		for _, a := range alias[at] {
			if a.path == at || manifest.KindOf(a.path) == k && e.sameProject(st, a.path, cwd, until) {
				continue // the project has these packages already
			}
			if t, state := e.readManifest(st, a.path, until); state == scriptJudged {
				judge(p.read(manifest.Parse, k, t))
			} else if state == scriptCut {
				e.unread(st, r, name, longReason, longAdvice)
			}
		}
	}
	// What a program changes on the way shows in its words.
	for n := range cmds[:i+1] {
		c := &cmds[n]
		if n != i && !feeds(cmds, n, i, alias[at]) {
			continue
		}
		if !slices.Contains(changers, strings.TrimRight(c.Name(), "0123456789.")) && !slices.Contains(changers, c.Name()) {
			continue
		}
		for _, t := range append(texts(c.Args[1:]), c.Heredoc, c.Input) {
			if t != "" {
				if slices.Contains([]string{"sed", "gsed", "perl"}, c.Name()) {
					t = replacements(t)
				} else if !strings.Contains(t, "def replace") && !strings.Contains(t, "replace =") {
					t = reReplace.ReplaceAllString(t, ".replace($1")
				}
				e.judgePackages(st, r, k, was, p.read(manifest.InCommand, k, t))
			}
		}
	}
}

// feeds reports whether command n may have a part in what command i writes:
// through a pipe, a substitution, or a file that i copies from.
func feeds(cmds []shell.Command, n, i int, from []source) bool {
	c := &cmds[n]
	if c.Pipe == cmds[i].Pipe {
		return true
	}
	for k := range cmds {
		if slices.Contains(cmds[k].Subs, c.Pipe) {
			return true
		}
	}
	j := judge{c: c}
	words := append(texts(c.Args), c.Heredoc, c.Input)
	for _, w := range j.written() {
		words = append(words, w.Text)
	}
	for _, f := range from {
		b := path.Base(f.path)
		if slices.ContainsFunc(words, func(w string) bool { return strings.Contains(w, b) }) {
			return true
		}
	}
	return false
}

// replacements is what a script of sed or perl puts in, if it only replaces
// text: new for s/old/new/. It is the script itself if that is not sure.
func replacements(script string) string {
	var out []string
	rest := strings.TrimLeft(script, " \t\n;")
	for rest != "" {
		if len(rest) < 4 || rest[0] != 's' || !strings.ContainsRune("/|#,!@%:~+", rune(rest[1])) {
			return script
		}
		d := rest[1]
		var parts [2]string
		rest = rest[2:]
		for n := range parts {
			i := 0
			for i < len(rest) && rest[i] != d {
				if rest[i] == '\\' {
					i++
				}
				i++
			}
			if i >= len(rest) {
				return script
			}
			parts[n], rest = rest[:i], rest[i+1:]
		}
		if strings.ContainsAny(parts[1], "&$") || reBackRef.MatchString(parts[1]) {
			return script // it takes something along from the old text
		}
		out = append(out, strings.ReplaceAll(parts[1], `\`+string(d), string(d)))
		rest = strings.TrimLeft(rest, "gIi0123456789")
		if rest != "" && !strings.ContainsRune(" \t\n;", rune(rest[0])) {
			return script
		}
		rest = strings.TrimLeft(rest, " \t\n;")
	}
	return strings.Join(out, "\n")
}

// reReplace is replace('old', 'new') in Python or JavaScript, with plain texts.
var reReplace = regexp.MustCompile(`\.replace\(\s*(?:'[^'\\\n]*'|"[^"\\\n]*")\s*,\s*('[^'\\\n]*'|"[^"\\\n]*")`)

var reBackRef = regexp.MustCompile(`\\\d`)

// sameProject reports whether p is in the project that the agent works in.
func (e *Engine) sameProject(st *engineState, p, cwd string, until time.Time) bool {
	top := scriptPath(".", "", cwd)
	if top == "" {
		return false
	}
	for at := top; ; at = filepath.Dir(at) {
		if is, _ := onDisk(e, st, filepath.Join(at, ".git"), until, func() bool { return fileOrFolder(filepath.Join(at, ".git")) }); is {
			top = at
			break
		}
		if at == filepath.Dir(at) {
			break
		}
	}
	if top == "/" || !strings.HasPrefix(p, top+"/") {
		return false
	}
	type paths struct{ p, top string }
	real, _ := onDisk(e, st, p, until, func() (o paths) { // a link may lead out of it
		o.p, _ = filepath.EvalSymlinks(p)
		o.top, _ = filepath.EvalSymlinks(top)
		return
	})
	return real.top != "" && strings.HasPrefix(real.p, real.top+"/")
}

// installs are the commands that fetch what the files of a project name, and
// those files, lockfiles first. "" is the command without a verb.
var installs = map[string]struct{ verbs, locks, files []string }{
	"npm": {[]string{"ci", "i", "in", "ins", "inst", "add", "update", "up", "ic", "cit", "it", "sit", "ddp", "isnt", "isnta", "isntal", "isntall", "isntall-clean", "udpate",
		"install", "update", "upgrade", "dedupe", "clean-install", "clean-install-test", "install-clean", "install-ci-test", "install-test",
		"uninstall", "remove", "rm", "un", "unlink", "prune", "audit"}, []string{"npm-shrinkwrap.json", "package-lock.json"}, []string{"package.json"}},
	"yarn":   {[]string{"", "install", "add", "up", "upgrade", "remove"}, []string{"yarn.lock"}, []string{"package.json"}},
	"pnpm":   {[]string{"install", "i", "ci", "add", "update", "up", "upgrade", "fetch", "install-test", "it", "remove", "rm", "uninstall", "un", "prune"}, []string{"pnpm-lock.yaml"}, []string{"package.json"}},
	"bun":    {[]string{"install", "i", "ci", "add", "a", "update", "remove", "rm"}, []string{"bun.lock"}, []string{"package.json"}},
	"uv":     {[]string{"sync", "run", "add", "remove"}, []string{"uv.lock"}, []string{"pyproject.toml"}},
	"poetry": {[]string{"install", "sync", "update", "add"}, []string{"poetry.lock"}, []string{"pyproject.toml"}},
	"pdm":    {[]string{"install", "sync", "update", "add"}, []string{"pdm.lock"}, []string{"pyproject.toml"}},
	"pipenv": {[]string{"install", "sync", "update"}, []string{"Pipfile.lock"}, []string{"Pipfile"}},
	"bundle": {[]string{"", "install", "i", "update", "add"}, []string{"Gemfile.lock"}, []string{"Gemfile"}},
	"cargo":  {[]string{"build", "b", "run", "r", "test", "t", "check", "c", "clippy", "bench", "doc", "fetch", "add", "update", "rustc", "rustdoc", "package", "publish", "install"}, []string{"Cargo.lock"}, []string{"Cargo.toml"}},
	"go":     {[]string{"build", "run", "test", "vet", "get", "install", "generate", "mod"}, nil, []string{"go.mod"}},
}

// folderFlags say in which folder a package manager works.
var folderFlags = []string{"--prefix", "-C", "--cwd", "--dir", "--directory", "--project"}

const maxFoldersUp = 64

// installVerb finds the verb of a package manager and the words after it. A
// word behind an option may be its value, so it is the verb only if known.
func installVerb(name string, verbs, args []string) (verb string, rest []string, ok bool) {
	is := func(a string) bool {
		if slices.Contains(verbs, a) {
			return true
		}
		// npm takes a verb that is cut short.
		return name == "npm" && len(a) > 2 && slices.ContainsFunc(verbs, func(v string) bool { return len(v) > 5 && strings.HasPrefix(v, a) })
	}
	for n, a := range args {
		switch {
		case a == "" || a[0] == '-' || a[0] == '+':
		case is(a):
			return a, args[n+1:], true
		case n == 0 || args[n-1] == "" || args[n-1][0] != '-':
			return a, nil, false
		}
	}
	return "", nil, slices.Contains(verbs, "")
}

// skipsProject reports an install that leaves the project's packages alone: a
// question for help, a tool for the whole machine, a tool at a version of its
// own. The last of several options counts, so there may be only one.
func skipsProject(name, verb string, rest []string) bool {
	switch name {
	case "npm", "pnpm", "bun":
		var said []string
		for n, a := range rest {
			if a == "--" || a == "true" || a == "false" {
				return false
			}
			if a == "-h" || a == "-g" || strings.HasPrefix(a, "-") && (strings.Contains(a, "help") || strings.Contains(a, "glob") || strings.Contains(a, "loc") || strings.HasPrefix(a, "--no-")) {
				if n > 0 && rest[n-1] != "" && rest[n-1][0] == '-' { // it may be a value
					return false
				}
				said = append(said, a)
			}
		}
		return len(said) == 1 && slices.Contains([]string{"-h", "--help", "-g", "--global", "--location=global"}, said[0])
	case "cargo":
		return verb == "install" && !slices.ContainsFunc(rest, func(a string) bool { return strings.HasPrefix(a, "--path") })
	case "go":
		switch verb {
		case "mod":
			return len(rest) == 0 || !slices.Contains([]string{"download", "tidy", "vendor", "verify"}, rest[0])
		case "install", "run": // its first package decides
			for _, a := range rest {
				if a != "" && a[0] != '-' {
					return strings.Contains(a, "@")
				}
			}
		}
	}
	return false
}

// mends are the packages that a command surely puts right: it names a version
// that is not listed, or takes the package out, and nothing else in the lockfile
// asks for the old one. npm keeps a second copy for that, and its lockfile
// shows it. uv, poetry and pdm keep one version of each package. Of the others
// that can't be told.
func (e *Engine) mends(name, verb string, rest []string, lock manifest.Contents) map[string]bool {
	out := map[string]bool{}
	adds := slices.Contains([]string{"install", "i", "add"}, verb)
	removes := slices.Contains([]string{"uninstall", "remove", "rm", "un"}, verb)
	if !adds && !removes {
		return out
	}
	eco := manifest.KindOf(installs[name].files[0]).Eco()
	copies := map[string]int{}
	for _, d := range lock.Deps {
		copies[d.Name]++
	}
	switch name {
	case "npm":
		if len(lock.Deps) > 0 && !lock.Full {
			return out // an old lockfile, or that of another tool
		}
		if slices.ContainsFunc(rest, func(a string) bool { return strings.HasPrefix(a, "-w") || strings.HasPrefix(a, "--w") }) {
			return out // only a part of the project changes
		}
	case "uv", "poetry", "pdm":
		if removes { // it may stay for another package
			return out
		}
	default:
		return out
	}
	for n, a := range rest {
		if a == "" || a[0] == '-' || n > 0 && strings.HasPrefix(rest[n-1], "-") && !slices.Contains([]string{"-D", "-E", "-S", "-P", "--save-dev", "--save-exact", "--save", "--dev"}, rest[n-1]) {
			continue // an option, or perhaps its value
		}
		d, ok := manifest.Named(eco, a)
		if removes {
			d, ok = manifest.Dep{Eco: eco, Name: intel.NormalizePackage(eco, a)}, true
		} else if m, _ := e.intel.Load().MatchVersions(intel.Package{Ecosystem: d.Eco, Name: d.Name}, d.Spec.Allows); len(m) > 0 {
			continue
		}
		if !ok || copies[d.Name] > 1 || lock.Twice[d.Name] {
			continue
		}
		if !slices.ContainsFunc(lock.Wants, func(w manifest.Dep) bool {
			return w.Name == d.Name && (removes || d.Spec.Exact() == "" || !w.Spec.Allows(d.Spec.Exact()))
		}) {
			out[d.Name] = true
		}
	}
	return out
}

// installWords are the words of each command, and once more with uv in front
// where uv run starts it: that installs the project first.
func installWords(cmds []shell.Command) iter.Seq2[int, []string] {
	return func(yield func(int, []string) bool) {
		for i := range cmds {
			args, front := texts(cmds[i].Args), texts(cmds[i].Front)
			if n := slices.IndexFunc(front, func(w string) bool { return path.Base(w) == "uv" }); n >= 0 && !yield(i, append(front[n:len(front):len(front)], args...)) {
				return
			}
			if len(args) > 0 && !yield(i, args) {
				return
			}
		}
	}
}

// checkProjectInstall compares the files that an install follows with the
// threat feed. It is the net under the checks of edits, which do not see what
// a program writes or a git pull brings. Only versions that are sure to be bad
// count, so that a project which only allows one draws no question each time.
func (e *Engine) checkProjectInstall(st *engineState, r *Result, cmds []shell.Command, cwd string, wrote map[string]string, alias map[string][]source, p *reader, until time.Time) {
	if e.intel.Load() == nil {
		return
	}
	defer func() {
		if time.Now().After(until) { // then a file reads as missing
			e.unread(st, r, "", slowReason, installAdvice)
		}
	}()
	done := map[string]bool{}
	for i, args := range installWords(cmds) {
		c := &cmds[i]
		name := (&shell.Command{Args: []shell.Word{{Text: args[0]}}}).Name()
		if name == "corepack" && len(args) > 1 {
			args = args[1:]
			name = strings.TrimSuffix(path.Base(args[0]), ".exe")
		}
		files, folders := requirementFiles(name, args)
		if len(args) > 1 && (len(files) > 0 || slices.Contains(args, "install") || slices.Contains(args, "wheel") || slices.Contains(args, "download")) {
			files = append(files, pipVars(cmds[:i+1])...)
		}
		known := func(at string) (out []manifest.Contents) { // written earlier in this command
			if t, ok := wrote[at]; ok && at != "" {
				out = append(out, p.readWritten(manifest.Requirements, t))
			}
			return
		}
		for _, f := range files {
			if strings.HasPrefix(f, "/dev/") || strings.HasPrefix(f, "/proc/") || strings.Contains(f, "(") || len(c.Subs) > 0 { // a pipe
				text := c.Input
				for k := range cmds {
					if slices.Contains(c.Subs, cmds[k].Pipe) {
						text += "\n" + cmds[k].Output()
					}
				}
				e.sureBad(st, r, p.readWritten(manifest.Requirements, text), "its input", nil)
			}
			e.requirementsFile(st, r, scriptPath(f, c.Dir, cwd), done, known, alias, p, until)
		}
		for _, f := range folders {
			at := scriptPath(f, c.Dir, cwd)
			if at == "" || done["pip"+at] {
				continue
			}
			done["pip"+at] = true
			own, file := e.readFirst(st, r, at, []string{"pyproject.toml"}, p, until)
			e.sureBad(st, r, own, file, nil)
		}
		in, ok := installs[name]
		if !ok {
			continue
		}
		// An option names a folder. It may also belong to the program that is
		// run, so the folder of the command counts in any case.
		dirs, words := []string{"."}, []string(nil)
		for n := 1; n < len(args); n++ {
			a := args[n]
			if f, v, ok := strings.Cut(a, "="); ok && slices.Contains(folderFlags, f) {
				dirs = append(dirs, v)
			} else if slices.Contains(folderFlags, a) && n+1 < len(args) {
				n++
				dirs = append(dirs, args[n])
			} else if a == "--manifest-path" && n+1 < len(args) {
				n++
				dirs = append(dirs, path.Dir(args[n]))
			} else if f, ok := strings.CutPrefix(a, "--manifest-path="); ok {
				dirs = append(dirs, path.Dir(f))
			} else {
				words = append(words, a)
			}
		}
		verb, rest, ok := installVerb(name, in.verbs, words)
		asks := verb == "" && slices.ContainsFunc(words, func(a string) bool { return slices.Contains([]string{"--version", "-v", "--help", "-h"}, a) })
		if !ok || asks || skipsProject(name, verb, rest) || verb == "audit" && !slices.Contains(rest, "fix") {
			continue
		}
		for _, dir := range dirs {
			at := scriptPath(dir, c.Dir, cwd)
			if at == "" || done[name+at] {
				continue
			}
			done[name+at] = true
			var lock, own manifest.Contents
			var file string
			if in.files[0] == "package.json" {
				lock, own, file = e.npmProject(st, r, at, in.locks, p, until)
			} else {
				lock, _, _ = e.nearest(st, r, at, in.locks, p, until)
				own, file, _ = e.nearest(st, r, at, in.files, p, until)
			}
			locked := map[string][]string{}
			for _, d := range lock.Deps {
				locked[d.Name] = append(locked[d.Name], d.Spec.Exact())
			}
			own.Deps = slices.DeleteFunc(own.Deps, func(d manifest.Dep) bool { return slices.ContainsFunc(locked[d.Name], d.Spec.Allows) })
			mended := e.mends(name, verb, rest, lock)
			e.sureBad(st, r, lock, "the lockfile", mended)
			e.sureBad(st, r, own, file, mended)
			e.evalGemfiles(st, r, own.Includes, at, file, name, done, mended, p, until)
		}
	}
}

// evalGemfiles judges the files that a Gemfile reads as a part of itself.
func (e *Engine) evalGemfiles(st *engineState, r *Result, files []string, at, file, name string, done, mended map[string]bool, p *reader, until time.Time) {
	if name != "bundle" || file == "" {
		return
	}
	for up := range e.above(st, r, at, until) {
		if _, state := e.readManifest(st, filepath.Join(up, file), until); state == scriptJudged || state == scriptCut {
			at = up
			break
		}
	}
	for len(files) > 0 {
		f := scriptPath(files[0], at, at)
		if files = files[1:]; f == "" || done["gem"+f] {
			continue
		}
		if len(done) > maxNamedFiles {
			e.unread(st, r, filepath.Base(f), longReason, installAdvice)
			return
		}
		done["gem"+f] = true
		c, n := e.readFirst(st, r, filepath.Dir(f), []string{filepath.Base(f)}, p, until)
		e.sureBad(st, r, c, n, mended)
		for _, i := range c.Includes { // named from the folder of that file
			files = append(files, filepath.Join(filepath.Dir(f), i))
		}
	}
}

// npmProject reads the package.json that an install of the npm world follows,
// and the lockfile beside it. One above it counts only for a workspace.
func (e *Engine) npmProject(st *engineState, r *Result, at string, locks []string, p *reader, until time.Time) (lock, own manifest.Contents, file string) {
	own, file, dir := e.nearest(st, r, at, []string{"package.json"}, p, until)
	if file == "" {
		lock, _, _ = e.nearest(st, r, at, locks, p, until)
		return
	}
	lock, _ = e.readFirst(st, r, dir, locks, p, until)
	for up := range e.above(st, r, dir, until) {
		if up == dir {
			continue
		}
		text, _ := e.readManifest(st, filepath.Join(up, "package.json"), until)
		_, state := e.readManifest(st, filepath.Join(up, "pnpm-workspace.yaml"), until)
		if strings.Contains(text, "workspaces") || state == scriptJudged || state == scriptCut {
			more, _ := e.readFirst(st, r, up, locks, p, until)
			lock.Full = (lock.Full || len(lock.Deps) == 0) && more.Full
			lock.Deps, lock.Wants, lock.Odd = append(lock.Deps, more.Deps...), append(lock.Wants, more.Wants...), append(lock.Odd, more.Odd...)
			lock.Cut = lock.Cut || more.Cut
			for n := range more.Twice {
				if lock.Twice == nil {
					lock.Twice = map[string]bool{}
				}
				lock.Twice[n] = true
			}
		}
	}
	return
}

// requirementFiles are the files that a command of pip or uv reads.
// folders are the projects that it installs.
func requirementFiles(name string, args []string) (out, folders []string) {
	add := false // uv add -r file
	tool := strings.TrimRight(name, "0123456789.")
	switch tool {
	case "pip", "uv", "uvx", "python", "pipx", "pip-sync":
	default:
		return nil, nil
	}
	if tool == "uv" || tool == "uvx" {
		for n, a := range args[1:] { // also for run and tool install
			if v, ok := strings.CutPrefix(a, "--with-requirements"); ok {
				if v = strings.TrimPrefix(v, "="); v == "" && n+2 < len(args) {
					v = args[n+2]
				}
				out = append(out, strings.Split(v, ",")...)
			}
		}
		n := slices.Index(args, "add")
		add = n > 0 && !slices.Contains(args[:n], "run")
	}
	if tool == "pipx" {
		for n, a := range args[1:] { // --pip-args='-r file'
			if v, ok := strings.CutPrefix(a, "--pip-args"); ok {
				if v = strings.TrimPrefix(v, "="); v == "" && n+2 < len(args) {
					v = args[n+2]
				}
				more, _ := requirementFiles("pip", append([]string{"pip", "install"}, strings.Fields(v)...))
				out = append(out, more...)
			}
		}
	}
	if !add && name != "pip-sync" && !slices.ContainsFunc(args, func(a string) bool { return slices.Contains([]string{"install", "sync", "wheel", "download"}, a) }) {
		return out, nil
	}
	for n, a := range args[1:] {
		next := ""
		if n+2 < len(args) {
			next = args[n+2]
		}
		switch {
		case slices.Contains([]string{"-r", "--requirement", "--requirements", "-c", "--constraint"}, a):
			out = append(out, next)
		case strings.HasPrefix(a, "--req") && a != "--require-hashes" && a != "--require-virtualenv", strings.HasPrefix(a, "--cons"): // pip lets you cut it short
			_, v, ok := strings.Cut(a, "=")
			if !ok {
				v = next
			}
			out = append(out, v)
		case rePipShort.MatchString(a): // -qr file, -rfile
			out = append(out, cmp.Or(rePipShort.FindStringSubmatch(a)[1], next))
		case a == "." || strings.HasPrefix(a, "./") || strings.HasPrefix(a, "../") || strings.HasPrefix(a, "/") || strings.HasPrefix(a, ".["):
			a, _, _ = strings.Cut(a, "[")
			folders = append(folders, a)
		case a == "sync" || name == "pip-sync" && manifest.KindOf(a) != manifest.None:
			out = append(out, strings.TrimPrefix(a, "sync"), next)
		}
	}
	return slices.DeleteFunc(out, func(f string) bool { return f == "" || f[0] == '-' }), folders
}

// pipVars are the files that pip reads because a variable names them, set in
// front of a command or by an earlier export.
func pipVars(cmds []shell.Command) (out []string) {
	for i := range cmds {
		for _, a := range append(slices.Clone(cmds[i].Assign), texts(cmds[i].Args)...) {
			if n, v, ok := strings.Cut(a, "="); ok && (n == "PIP_REQUIREMENT" || n == "PIP_CONSTRAINT") {
				out = append(out, strings.Fields(v)...)
			}
		}
	}
	return out
}

var rePipShort = regexp.MustCompile(`^-[qvUIe]*[rc](.*)$`)

func (e *Engine) requirementsFile(st *engineState, r *Result, at string, done map[string]bool, known func(string) []manifest.Contents, alias map[string][]source, p *reader, until time.Time) {
	if at == "" || done[at] {
		return
	}
	if len(done) > maxNamedFiles {
		e.unread(st, r, filepath.Base(at), longReason, installAdvice)
		return
	}
	done[at] = true
	p.name = filepath.Base(at)
	k := manifest.KindOf(at)
	if k == manifest.None {
		k = manifest.Requirements
	}
	text, state := e.readManifest(st, at, until)
	if state == scriptCut {
		e.unread(st, r, filepath.Base(at), longReason, installAdvice)
	}
	for _, a := range alias[at] {
		e.requirementsFile(st, r, a.path, done, known, alias, p, until)
	}
	for _, c := range append(known(at), p.read(manifest.Parse, k, text)) {
		e.sureBad(st, r, c, filepath.Base(at), nil)
		for _, f := range c.Includes {
			e.requirementsFile(st, r, scriptPath(f, filepath.Dir(at), ""), done, known, alias, p, until)
		}
	}
}

// above are the folder at and those above it, up to the top of the repository.
func (e *Engine) above(st *engineState, r *Result, at string, until time.Time) iter.Seq[string] {
	return func(yield func(string) bool) {
		for range maxFoldersUp {
			if !yield(at) {
				return
			}
			up := filepath.Dir(at)
			top, _ := onDisk(e, st, filepath.Join(at, ".git"), until, func() bool { return fileOrFolder(filepath.Join(at, ".git")) })
			if top || up == at {
				return
			}
			at = up
		}
		e.unread(st, r, at, longReason, installAdvice)
	}
}

// nearest reads the first of names in the folder at, or in one above it, and
// tells in which.
func (e *Engine) nearest(st *engineState, r *Result, at string, names []string, p *reader, until time.Time) (c manifest.Contents, file, dir string) {
	for up := range e.above(st, r, at, until) {
		if c, file = e.readFirst(st, r, up, names, p, until); file != "" {
			return c, file, up
		}
	}
	return
}

// readFirst reads the first of names that is in the folder at.
func (e *Engine) readFirst(st *engineState, r *Result, at string, names []string, p *reader, until time.Time) (manifest.Contents, string) {
	for _, n := range names {
		text, state := e.readManifest(st, filepath.Join(at, n), until)
		if state == scriptCut {
			e.unread(st, r, n, longReason, installAdvice)
		}
		if state == scriptJudged || state == scriptCut {
			p.name = n
			return p.read(manifest.Parse, manifest.KindOf(n), text), n
		}
	}
	return manifest.Contents{}, ""
}

func fileOrFolder(p string) bool {
	_, err := os.Lstat(p)
	return err == nil
}

// sureBad asks about listed packages in the file in. mended are names that the
// command itself puts right.
func (e *Engine) sureBad(st *engineState, r *Result, c manifest.Contents, in string, mended map[string]bool) {
	// A lockfile is written by a program, which neither breaks it nor hides names.
	if c.Cut || slices.Contains(c.Odd, "") || in == "the lockfile" && len(c.Odd) > 0 {
		e.unread(st, r, in, oddReason, installAdvice)
	}
	for _, d := range c.Deps {
		if mended[d.Name] {
			continue
		}
		if v := d.Spec.Exact(); v == "" {
			// A range counts if the version that it starts with is bad.
			low := d.Spec.Lowest()
			if _, bad := e.intel.Load().MatchVersions(intel.Package{Ecosystem: d.Eco, Name: d.Name}, func(v string) bool { return v == low }); len(bad) == 0 {
				// or if all versions of it are
				all, _ := e.intel.Load().MatchVersions(intel.Package{Ecosystem: d.Eco, Name: d.Name}, func(string) bool { return false })
				if len(all) == 0 {
					continue
				}
			}
		}
		e.feedPackage(st, r, d, in, projectReason, projectAdvice)
	}
}
