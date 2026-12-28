// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package rules

import (
	"cmp"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"syscall"
)

// Reading git's settings without running git. In a folder that somebody else
// made, git itself can start programs that its settings name.

// gitPair is one setting. The name of a section and of a key are in lower
// case, what stands in quotes between them is as written.
type gitPair struct{ section, sub, key, value string }

const (
	maxGitConfig   = 1 << 20
	maxGitIncludes = 32
)

var (
	reGitSection = regexp.MustCompile(`^\[\s*([A-Za-z0-9-]+)(?:\.([^\]"\s]*))?(?:\s+"((?:[^"\\]|\\.)*)")?\s*\]`)
	reGitKey     = regexp.MustCompile(`^([A-Za-z][A-Za-z0-9-]*)[ \t]*(=?)`)
)

// parseGitConfig reads the text of a git config file. git stops at a line that
// it cannot read, so ok is false then.
func parseGitConfig(s string) (out []gitPair, ok bool) {
	s = strings.TrimPrefix(s, "\ufeff")
	section, sub := "", ""
	for s != "" {
		s = strings.TrimLeft(s, " \t\r\n\v\f")
		if s == "" {
			break
		}
		if s[0] == '#' || s[0] == ';' {
			_, s, _ = strings.Cut(s, "\n")
			continue
		}
		if s[0] == '[' {
			m := reGitSection.FindStringSubmatch(s)
			if m == nil {
				return out, false
			}
			section, sub = strings.ToLower(m[1]), strings.ToLower(m[2])
			if m[3] != "" {
				sub = regexp.MustCompile(`\\(.)`).ReplaceAllString(m[3], "$1")
			}
			s = s[len(m[0]):]
			continue
		}
		m := reGitKey.FindStringSubmatch(s)
		if m == nil || section == "" {
			return out, false
		}
		s = s[len(m[0]):]
		value := "true"
		if m[2] != "" {
			if value, s, ok = gitValue(s); !ok {
				return out, false
			}
		} else {
			_, s, _ = strings.Cut(s, "\n")
		}
		out = append(out, gitPair{section, sub, strings.ToLower(m[1]), value})
	}
	return out, true
}

// gitValue reads what follows the = up to the end of the line.
func gitValue(s string) (v, rest string, ok bool) {
	var b strings.Builder
	quoted := false
	keep := 0 // spaces at the end do not count, except in quotes
	i := 0
	for ; i < len(s) && (s[i] != '\n' || quoted); i++ {
		c := s[i]
		switch {
		case c == '\n':
			return "", "", false
		case c == '\r' && i+1 < len(s) && s[i+1] == '\n' && !quoted:
			continue
		case c == '"':
			quoted = !quoted
			keep = b.Len()
			continue
		case c == '\\':
			if i++; i < len(s) && s[i] == '\r' {
				i++
			}
			if i >= len(s) {
				return "", "", false
			}
			switch s[i] {
			case '\n':
				continue
			case 'n':
				b.WriteByte('\n')
			case 't':
				b.WriteByte('\t')
			case 'b':
				b.WriteByte('\b')
			case '\\', '"':
				b.WriteByte(s[i])
			default:
				return "", "", false
			}
			keep = b.Len()
			continue
		case (c == '#' || c == ';') && !quoted:
			_, rest, _ = strings.Cut(s[i:], "\n")
			return b.String()[:keep], rest, true
		case (c == ' ' || c == '\t') && !quoted:
			if b.Len() > 0 {
				b.WriteByte(c)
			}
			continue
		}
		b.WriteByte(c)
		keep = b.Len()
	}
	if quoted {
		return "", "", false
	}
	return b.String()[:keep], s[min(len(s), i+1):], true
}

// gitRepo is what the settings say about where a push from a folder goes.
type gitRepo struct {
	found   bool // there is a repository
	missing bool // the folder is not there (yet)
	broken  bool // a file could not be read, or not all of it
	guarded bool // the sensor must not open files there
	nowhere bool // the folder is only known when the command runs
	dir     string
	top     string // the folder with the files
	branch  string
	pairs   []gitPair
	own     []string // remotes whose address only the repository's own config names
}

// gitFiles reads the settings that git uses in a folder.
type gitFiles struct {
	git  string   // the .git folder, for settings under a condition
	urls []string // of its remotes, for the same
	skip func(string) bool
	left int // files that may still be read
}

func (g *gitFiles) read(p string, r *gitRepo) (string, bool) {
	if strings.Contains(p, "~") && reUserHome.MatchString(filepath.ToSlash(p)) {
		r.broken = true // the home folder of somebody else
		return "", false
	}
	if strings.HasPrefix(filepath.Base(p), "%(") || strings.Contains(p, "%(prefix)") { // where git is installed
		r.broken = true
		return "", false
	}
	if g.skip != nil && g.skip(p) {
		r.guarded = true
		return "", false
	}
	p, ok := follow(p, g.skip)
	if !ok {
		r.guarded = true
		return "", false
	}
	if p == os.DevNull {
		return "", false
	}
	fi, err := os.Stat(p)
	if err != nil {
		if !os.IsNotExist(err) && !isNotDir(err) {
			r.broken = true
		}
		return "", false
	}
	if !fi.Mode().IsRegular() || fi.Size() > maxGitConfig || g.left <= 0 {
		r.broken = true
		return "", false
	}
	g.left--
	f, err := os.Open(p)
	if err != nil {
		r.broken = true
		return "", false
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxGitConfig+1))
	if err != nil || len(b) > maxGitConfig {
		r.broken = true
		return "", false
	}
	return string(b), true
}

// load reads one config file and what it includes. Files that count only under
// a condition are read as well, unless it is about another folder: the caller
// looks at every address that they could lead to.
func (g *gitFiles) load(p string, r *gitRepo) {
	s, ok := g.read(p, r)
	if !ok {
		return
	}
	ps, ok := parseGitConfig(s)
	if !ok {
		r.broken = true
	}
	for _, x := range ps {
		r.pairs = append(r.pairs, x)
		if isInclude(x) && (x.section == "include" || g.holds(x.sub, filepath.Dir(p))) {
			g.load(includePath(x.value, filepath.Dir(p)), r)
		}
	}
}

func isInclude(x gitPair) bool {
	return (x.section == "include" || x.section == "includeif") && x.key == "path"
}

func includePath(p, from string) string {
	if rest, ok := strings.CutPrefix(p, "~/"); ok && homeDir != "" {
		return filepath.Join(homeDir, rest)
	}
	if filepath.IsAbs(p) || strings.HasPrefix(p, "~") {
		return p
	}
	return filepath.Join(from, p)
}

// readIncludes reads the files that settings of the command line include.
func readIncludes(ps []gitPair, from string, skip func(string) bool) (r gitRepo) {
	g := &gitFiles{skip: skip, left: maxGitIncludes}
	for _, x := range ps {
		if !isInclude(x) {
			continue
		}
		p := includePath(x.value, from)
		if real, ok := follow(p, skip); ok {
			if _, err := os.Stat(real); err != nil { // the line may make it
				r.broken = true
			}
		}
		g.load(p, &r)
	}
	return r
}

// holds says whether settings under a condition may count. Only one about the
// folder can be ruled out.
func (g *gitFiles) holds(cond, from string) bool {
	if pat, ok := strings.CutPrefix(cond, "hasconfig:remote.*.url:"); ok && !strings.ContainsAny(pat, `[]\\`) {
		m, err := regexp.Compile("(?s)^" + globText(pat) + "$")
		return err != nil || slices.ContainsFunc(g.urls, m.MatchString)
	}
	pat, ok := strings.CutPrefix(cond, "gitdir:")
	fold := ""
	if !ok {
		if pat, ok = strings.CutPrefix(cond, "gitdir/i:"); !ok {
			return true
		}
		fold = "(?i)"
	}
	if g.git == "" {
		return true
	}
	slash := strings.HasSuffix(pat, "/")
	home, _ := filepath.EvalSymlinks(homeDir)
	switch {
	case strings.HasPrefix(pat, "~/") && home != "":
		pat = filepath.ToSlash(home) + pat[1:]
	case strings.HasPrefix(pat, "./"):
		pat = filepath.ToSlash(from) + pat[1:]
	case !strings.HasPrefix(pat, "/"):
		pat = "**/" + pat
	}
	if slash {
		pat += "**"
	}
	if strings.ContainsAny(pat, `[]\\`) || runtime.GOOS != "linux" && fold == "" && strings.Contains(pat, ":") {
		return true
	}
	m, err := regexp.Compile("(?s)" + fold + "^" + globText(pat) + "$")
	if err != nil {
		return true
	}
	real, err := filepath.EvalSymlinks(g.git)
	return err != nil || m.MatchString(filepath.ToSlash(g.git)) || m.MatchString(filepath.ToSlash(real))
}

// globText is a pattern of git's as a regular expression.
func globText(pat string) string {
	return strings.NewReplacer(`/\*\*/`, `/(?:.*/)?`, `\*\*/`, `(?:.*/)?`, `/\*\*`, `/.*`, `\*\*`, `.*`, `\*`, `[^/]*`, `\?`, `[^/]`).Replace(regexp.QuoteMeta(pat))
}

// gitSystemFiles are read before a person's own settings.
var gitSystemFiles = []string{"/etc/gitconfig", "/usr/local/etc/gitconfig", "/opt/homebrew/etc/gitconfig"}

// readGit finds the repository that dir is in and reads its settings. gitDir
// is --git-dir, or "".
func readGit(dir, gitDir string, skip func(string) bool) (r gitRepo) {
	g := &gitFiles{skip: skip, left: maxGitIncludes}
	at := g.find(dir, gitDir, &r)
	if r.guarded {
		return r
	}
	g.git = at
	if at != "" { // the addresses of the remotes, for conditions
		var own gitRepo
		first := &gitFiles{skip: skip, left: maxGitIncludes}
		first.load(filepath.Join(commonDir(first, at, &own), "config"), &own)
		for _, n := range own.remotes() {
			g.urls = append(g.urls, own.all("remote", n, "url")...)
		}
		var alone gitRepo // without what it includes
		(&gitFiles{skip: skip, left: 1}).load(filepath.Join(commonDir(&gitFiles{skip: skip, left: 1}, at, &alone), "config"), &alone)
		defer func() {
			for _, n := range alone.remotes() {
				of := func(ps []gitPair) (k int) {
					for _, p := range ps {
						if p.section == "remote" && p.sub == n && slices.Contains([]string{"url", "pushurl", "vcs"}, p.key) {
							k++
						}
					}
					return k
				}
				if of(alone.pairs) == of(r.pairs) {
					r.own = append(r.own, n)
				}
			}
		}()
	}
	for _, p := range gitSystemFiles {
		g.load(p, &r)
	}
	if homeDir != "" {
		g.load(filepath.Join(homeDir, ".config", "git", "config"), &r)
		g.load(filepath.Join(homeDir, ".gitconfig"), &r)
	}
	if at == "" {
		return r
	}
	r.found, r.dir = true, at
	common := commonDir(g, at, &r)
	g.load(filepath.Join(common, "config"), &r)
	if slices.ContainsFunc(r.pairs, func(x gitPair) bool { return x.section == "extensions" && x.key == "worktreeconfig" }) {
		g.load(filepath.Join(at, "config.worktree"), &r)
	}
	if to, err := os.Readlink(filepath.Join(at, "HEAD")); err == nil { // an old way to write it
		r.branch = strings.TrimPrefix(filepath.ToSlash(to), "refs/heads/")
	} else if s, ok := g.read(filepath.Join(at, "HEAD"), &r); ok {
		if s, ok = strings.CutPrefix(s, "ref:"); ok {
			s = strings.TrimPrefix(strings.TrimSpace(s), "refs/heads/")
		}
		r.branch = strings.TrimSpace(s)
	}
	// The way in which git named remotes long ago still works.
	for _, old := range []string{"remotes", "branches"} {
		if skip != nil && skip(filepath.Join(common, old, "x")) {
			break
		}
		fi, err := os.Lstat(filepath.Join(common, old))
		linked := err == nil && !fi.IsDir()
		es, _ := os.ReadDir(filepath.Join(common, old))
		for _, f := range es {
			// Through a link, the lines of any file would be taken for
			// addresses, and shown.
			if !f.Type().IsRegular() || linked {
				r.broken = true
				break
			}
			s, _ := g.read(filepath.Join(common, old, f.Name()), &r)
			for i, l := range strings.Split(s, "\n") {
				if i > 0 && old == "branches" {
					break
				}
				v, url := strings.CutPrefix(l, "URL:")
				if v, _, _ = strings.Cut(strings.TrimSpace(v), "#"); v != "" && (url || old == "branches") {
					r.pairs = append(r.pairs, gitPair{"remote", f.Name(), "url", v})
				}
			}
		}
	}
	return r
}

// find looks for the .git folder of the repository that dir is in. For a
// folder that is not there yet it looks from the one that will hold it.
func (g *gitFiles) find(dir, gitDir string, r *gitRepo) string {
	skip := func(d string) bool {
		_, ok := follow(filepath.Join(d, "x"), g.skip)
		r.guarded = r.guarded || !ok
		return r.guarded
	}
	if gitDir != "" {
		if skip(gitDir) || isGitDir(gitDir) {
			return gitDir
		}
		r.broken = true
		return ""
	}
	if skip(dir) {
		return ""
	}
	for {
		fi, err := os.Stat(dir)
		if err == nil && fi.IsDir() {
			break
		}
		r.missing = true
		if dir == filepath.Dir(dir) {
			return ""
		}
		dir = filepath.Dir(dir)
	}
	real, err := filepath.EvalSymlinks(dir)
	if err != nil {
		r.broken = true
		return ""
	}
	for d := real; !skip(d); d = filepath.Dir(d) {
		p := filepath.Join(d, ".git")
		if skip(p) {
			return ""
		}
		if fi, err := os.Stat(p); err == nil && fi.IsDir() && isGitDir(p) {
			r.top = d
			return p
		} else if err == nil && !fi.IsDir() { // a worktree or a submodule
			s, _ := g.read(p, r)
			to, ok := strings.CutPrefix(strings.TrimSpace(s), "gitdir: ")
			if !filepath.IsAbs(to) {
				to = filepath.Join(d, to)
			}
			if ok && skip(to) {
				return ""
			}
			if !ok || !isGitDir(to) {
				r.broken = true
				return ""
			}
			r.top = d
			return to
		}
		if isGitDir(d) {
			return d
		}
		if d == filepath.Dir(d) {
			break
		}
	}
	return ""
}

// commonDir is the folder that a worktree shares with its repository.
func commonDir(g *gitFiles, at string, r *gitRepo) string {
	s, ok := g.read(filepath.Join(at, "commondir"), r)
	if !ok {
		return at
	}
	if s = strings.TrimSpace(s); !filepath.IsAbs(s) {
		s = filepath.Join(at, s)
	}
	return s
}

// whoseBranch looks for a branch of the repository itself, and for the remotes
// that have one of that name. named: it is a tag, a branch of a remote such as
// origin/main, or a commit that has a name of its own.
func whoseBranch(at, name string, remotes []string, skip func(string) bool) (own, named bool, of []string) {
	g := &gitFiles{left: 2, skip: skip}
	at = commonDir(g, at, &gitRepo{})
	if skip != nil && skip(filepath.Join(at, "x")) {
		return false, false, nil
	}
	packed := ""
	if real, ok := follow(filepath.Join(at, "packed-refs"), skip); ok {
		if f, err := os.Open(real); err == nil {
			b, _ := io.ReadAll(io.LimitReader(f, 8*maxGitConfig))
			f.Close()
			packed = string(b)
		}
	}
	has := func(ref string) bool {
		_, err := os.Lstat(filepath.Join(at, filepath.FromSlash(ref)))
		return err == nil || strings.Contains(packed, " "+ref+"\n")
	}
	for _, r := range remotes {
		if has("refs/remotes/" + r + "/" + name) {
			of = append(of, r)
		}
	}
	named = slices.Contains([]string{"HEAD", "FETCH_HEAD", "ORIG_HEAD", "MERGE_HEAD", "REBASE_HEAD", "CHERRY_PICK_HEAD", "REVERT_HEAD"}, name) || has("refs/tags/"+name) || has("refs/remotes/"+name)
	return has("refs/heads/" + name), named, of
}

// follow resolves the links in a path one by one. ok is false if one of them
// leads to a place that must not be looked at.
func follow(p string, skip func(string) bool) (real string, ok bool) {
	p = filepath.Clean(p)
	for range 40 {
		if skip != nil && skip(p) {
			return p, false
		}
		i := len(filepath.VolumeName(p)) + 1
		to := ""
		for ; i <= len(p); i++ {
			if i < len(p) && !os.IsPathSeparator(p[i]) {
				continue
			}
			l, err := os.Readlink(p[:i])
			if err != nil {
				continue // no link, or nothing there
			}
			if !filepath.IsAbs(l) {
				l = filepath.Join(filepath.Dir(p[:i]), l)
			}
			to = filepath.Join(l, p[i:])
			break
		}
		if to == "" {
			return p, true
		}
		p = to
	}
	return p, true // a circle; opening it fails
}

var reMovedFrom = regexp.MustCompile(`checkout: moving from (\S+) to \S+$`)

// lastBranch is the one that "git checkout -" goes back to.
func lastBranch(at string, skip func(string) bool) string {
	if skip != nil && skip(filepath.Join(at, "x")) {
		return ""
	}
	f, err := os.Open(filepath.Join(at, "logs", "HEAD"))
	if err != nil {
		return ""
	}
	defer f.Close()
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		return ""
	} else if fi.Size() > maxGitConfig {
		f.Seek(-maxGitConfig, io.SeekEnd)
	}
	b, _ := io.ReadAll(io.LimitReader(f, maxGitConfig))
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	for _, l := range slices.Backward(lines) {
		if m := reMovedFrom.FindStringSubmatch(l); m != nil {
			return m[1]
		}
	}
	return ""
}

var reHead = regexp.MustCompile(`^(?:ref:\s*refs/|[0-9a-f]{40})`)

// isHead: without a HEAD that git can read, git looks for a repository further
// up.
func isHead(p string) bool {
	if to, err := os.Readlink(p); err == nil && strings.HasPrefix(filepath.ToSlash(to), "refs/") {
		return true
	}
	if fi, err := os.Stat(p); err != nil || !fi.Mode().IsRegular() {
		return false
	}
	f, err := os.Open(p)
	if err != nil {
		return true // the caller reads on, and says so
	}
	defer f.Close()
	b, _ := io.ReadAll(io.LimitReader(f, 256))
	return reHead.Match(b)
}

func isGitDir(p string) bool {
	if !isHead(filepath.Join(p, "HEAD")) {
		return false
	}
	if _, err := os.Stat(filepath.Join(p, "commondir")); err == nil {
		return true
	}
	for _, n := range []string{"objects", "refs"} {
		if _, err := os.Stat(filepath.Join(p, n)); err != nil {
			return false
		}
	}
	return true
}

// all lists the values of a setting, in order.
func (r *gitRepo) all(section, sub, key string) (out []string) {
	for _, x := range r.pairs {
		if x.section == section && x.sub == sub && x.key == key {
			out = append(out, x.value)
		}
	}
	return out
}

// remotes lists the names of the remotes, each once.
func (r *gitRepo) remotes() (out []string) {
	for _, x := range r.pairs {
		if x.section == "remote" && x.sub != "" && (x.key == "url" || x.key == "pushurl") {
			out = appendUnique(out, x.sub)
		}
	}
	return out
}

// defaults lists the remotes that a push without a name may go to from the
// branch that is checked out. More than one if the
// branch, or a setting that counts under a condition, decides.
func (r *gitRepo) defaults(anyBranch bool) (out []string) {
	on := r.branch
	anyBranch = anyBranch || on == ".invalid" || strings.ContainsAny(on, "$`") // reftable keeps it elsewhere
	branch := func(key string) (vs []string) {
		for _, x := range r.pairs {
			if x.section == "branch" && x.key == key && (anyBranch || x.sub == on) {
				vs = appendUnique(vs, x.value)
			}
		}
		return vs
	}
	if out = branch("pushremote"); len(out) > 0 && !anyBranch {
		return out
	}
	all := r.all("remote", "", "pushdefault")
	for _, v := range all {
		out = appendUnique(out, v)
	}
	if len(all) > 0 && !anyBranch {
		return out
	}
	up := branch("remote")
	for _, v := range up {
		out = appendUnique(out, v)
	}
	if len(up) > 0 && !anyBranch {
		return out
	}
	if n := r.remotes(); len(n) == 1 {
		return appendUnique(out, n[0])
	}
	return appendUnique(out, "origin")
}

// addresses lists where a push to the remote or address called name goes. If
// settings may have been taken away, every says to list all it could be.
func (r *gitRepo) addresses(name string, every bool) (out []string) {
	urls := r.all("remote", name, "url")
	if push := r.all("remote", name, "pushurl"); len(push) > 0 {
		for _, u := range push {
			out = appendUnique(out, r.instead(u, "insteadof"))
		}
		if !every {
			return out
		}
	}
	if len(urls) == 0 {
		urls = []string{name}
	}
	// As in git, an address from pushInsteadOf stands for the whole remote.
	for _, u := range urls {
		if v, ok := r.replaced(u, "pushinsteadof"); ok {
			out = appendUnique(out, v)
		}
	}
	if len(out) > 0 && !every {
		return out
	}
	for _, u := range urls {
		out = appendUnique(out, r.instead(u, "insteadof"))
	}
	return out
}

// instead replaces the start of an address as url.<base>.insteadOf says. The
// longest start wins.
func (r *gitRepo) instead(u, key string) string {
	v, _ := r.replaced(u, key)
	return v
}

func (r *gitRepo) replaced(u, key string) (string, bool) {
	// Of two that are as long, git takes the base that was named first.
	var bases []string
	for _, x := range r.pairs {
		if x.section == "url" && x.key == key {
			bases = appendUnique(bases, x.sub)
		}
	}
	best, base := -1, ""
	for _, b := range bases {
		for _, v := range r.all("url", b, key) {
			if strings.HasPrefix(u, v) && len(v) > best {
				best, base = len(v), b
			}
		}
	}
	if best < 0 {
		return u, false
	}
	return base + u[best:], true
}

func isNotDir(err error) bool { return errors.Is(err, syscall.ENOTDIR) }

// remoteAddress splits the address of a repository into its host and its path.
// local: it is on this computer. ok is false if the text can't be judged.
func remoteAddress(u string) (host, p string, local, ok bool) {
	u = strings.TrimSpace(u)
	// A login is often filled in by a variable: https://x:$TOKEN@host/...
	if m := reLoginURL.FindStringSubmatch(u); m != nil {
		u = m[1] + m[2]
	}
	if strings.ContainsAny(u, "$`\x00\n") || u == "" {
		return "", "", false, false
	}
	if scheme, rest, has := strings.Cut(u, "://"); has && !strings.ContainsAny(scheme, "/:") {
		switch strings.ToLower(scheme) {
		case "file":
			return "", "", true, true
		case "http", "https", "ssh", "git", "git+ssh", "ssh+git", "git+https", "git+http", "ftp", "ftps":
		default:
			return "", "", false, false
		}
		at, p, _ := strings.Cut(rest, "/")
		p, _, _ = strings.Cut(p, "?")
		p, _, _ = strings.Cut(p, "#")
		return at, p, false, true
	}
	if strings.Contains(u, "::") && !strings.HasPrefix(u, "[") { // a helper program: ext::sh -c ...
		return "", "", false, false
	}
	// user@host:path, unless a slash comes first.
	i := strings.IndexByte(u, ':')
	if j := strings.IndexByte(u, ']'); strings.HasPrefix(u[strings.IndexByte(u, '@')+1:], "[") && j > 0 {
		i = j + strings.IndexByte(u[j:]+":", ':')
	}
	if i < 0 || i >= len(u) || strings.Contains(u[:i], "/") || runtime.GOOS == "windows" && len(u) > 2 && i == 1 && (u[2] == '\\' || u[2] == '/') {
		return "", "", true, true
	}
	return u[:i], u[i+1:], false, true
}

var (
	reLoginURL = regexp.MustCompile("^((?i:https?|ssh)://)[^/\\s`]*@([^/@$]+(?:/.*)?)$")
	reOwner    = regexp.MustCompile(`^(?:~|~?[a-z0-9_.][a-z0-9_.-]*)$`)
	// reHiddenPath: a server may read such a path in another way.
	reHiddenPath = regexp.MustCompile(`(?i)\\\\|%(?:2[ef]|5c|[01][0-9a-f]|7f|25)`)
	reUserHome   = regexp.MustCompile(`^~`)
	reAwsGit     = regexp.MustCompile(`^git-codecommit(?:-fips)?\.[a-z0-9-]+\.amazonaws\.com(?:\.cn)?$`)
	reCodeCommit = regexp.MustCompile(`^codecommit:(?::[\w-]+:)?//(?:([\w.+-]+)@)?[\w.-]+/?$`)
	// sameHost are other names of a host, such as the one for port 443.
	sameHost = map[string]string{"www.github.com": "github.com", "ssh.github.com": "github.com", "altssh.gitlab.com": "gitlab.com", "altssh.bitbucket.org": "bitbucket.org", "ssh.dev.azure.com": "dev.azure.com", "vs-ssh.visualstudio.com": "dev.azure.com"}
	// beforeOwner stand in front of the owner in the path.
	beforeOwner = map[string][]string{"dev.azure.com": {"v3"}, "huggingface.co": {"datasets", "spaces"}, "hf.co": {"datasets", "spaces"}, "source.developers.google.com": {"p"},
		"github.com": {}, "gitlab.com": {}, "bitbucket.org": {}, "codeberg.org": {}, "": {"scm"}} // "" stands for all others
)

// ownerOf turns an address into the name under which it is approved:
// github.com/acme. It is empty for an address on this computer.
func ownerOf(u string) (owner string, ok bool) {
	// AWS gives no name: the profile decides whose repository it is.
	if m := reCodeCommit.FindStringSubmatch(u); m != nil {
		return "codecommit/" + strings.ToLower(cmp.Or(m[1], "default")), true
	}
	at, p, local, ok := remoteAddress(u)
	if !ok || local {
		return "", ok
	}
	if brokenLogin(u) {
		return "", false
	}
	hs := authorityHosts(at)
	if len(hs) != 1 || strings.ContainsAny(hs[0], "$*{}") {
		return "", false
	}
	host := hs[0]
	if isLoopback(host) {
		return "", true
	}
	if h := sameHost[host]; h != "" {
		host = h
	}
	if org, ok := strings.CutSuffix(host, ".visualstudio.com"); ok && reOwner.MatchString(org) {
		return "dev.azure.com/" + org, true
	}
	if reAwsGit.MatchString(host) {
		return "codecommit/default", true
	}
	if reHiddenPath.MatchString(p) {
		return "", false
	}
	parts := strings.Split(p, "/")
	if slices.Contains(parts, "..") {
		return "", false
	}
	parts = slices.DeleteFunc(parts, func(s string) bool { return s == "" || s == "." })
	before, ok := beforeOwner[host]
	if !ok {
		before = beforeOwner[""]
	}
	if len(parts) > 1 && slices.Contains(before, strings.ToLower(parts[0])) && (parts[0] != "scm" || len(parts) > 2) {
		parts = parts[1:]
	}
	if len(parts) == 0 {
		return "", false
	}
	name := parts[0]
	if len(parts) == 1 {
		name = strings.TrimSuffix(name, ".git")
	}
	if HidePasswords(name) != name { // a key: not to be shown, and not to be kept
		return "", false
	}
	name = strings.ToLower(name)
	if !reOwner.MatchString(name) {
		return "", false
	}
	return host + "/" + name, true
}

// shownAddress is an address for the person, without a login or a key in it. It
// may come from settings that the agent never saw.
func shownAddress(u string) string {
	if reHelper.MatchString(u) && !reCodeCommit.MatchString(u) {
		name, _, _ := strings.Cut(u, "::")
		return name + "::...  (a helper program decides)"
	}
	if brokenLogin(u) {
		scheme, _, _ := strings.Cut(u, "://")
		return scheme + "://...  (an address that can't be read)"
	}
	u, _, _ = strings.Cut(u, "?")
	u, _, _ = strings.Cut(u, "#")
	if scheme, rest, ok := strings.Cut(u, "://"); ok {
		at, p, slash := strings.Cut(rest, "/")
		_, at, _ = cutLogin(at)
		if slash {
			at += "/" + p
		}
		return HidePasswords(strings.ToLower(scheme) + "://" + at)
	}
	if strings.ContainsAny(u, "$`") && !strings.Contains(u, ":") || u == "" {
		return unknownPlace
	}
	if login, rest, ok := cutLogin(u); ok && login != "git" {
		u = rest
	}
	return HidePasswords(u)
}

// brokenLogin: a password with a /, ? or # in it, so that nobody can say where
// the host starts.
func brokenLogin(u string) bool {
	_, rest, ok := strings.Cut(u, "://")
	i := strings.IndexAny(rest, "/?#")
	if !ok || i < 0 || !strings.Contains(rest[i:], "@") || strings.Contains(rest[:i], "@") {
		return false
	}
	return !strings.Contains(rest[:i], ".") || strings.Contains(rest[:i], ":") // digits may be a port, and may not
}

var reHelper = regexp.MustCompile(`^[\w+-]+::`)

// cutLogin cuts what stands before the last @.
func cutLogin(s string) (login, rest string, ok bool) {
	if i := strings.LastIndexByte(s, '@'); i >= 0 {
		return s[:i], s[i+1:], true
	}
	return "", s, false
}
