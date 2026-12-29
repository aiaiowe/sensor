// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package rules

import (
	"cmp"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/aiaiowe/sensor/internal/shell"
)

// How a git command and the variables in it are read (docs/git-owners.md).

// The options that take the next word.
var (
	gitOwnValues   = []string{"-C", "-c", "--git-dir", "--work-tree", "--namespace", "--config-env", "--super-prefix", "--attr-source"}
	gitPushValues  = []string{"-o", "--push-option", "--receive-pack", "--exec", "--repo", "--recurse-submodules"}
	gitCloneValues = []string{"-b", "--branch", "-o", "--origin", "-c", "--config", "--depth", "--reference", "--reference-if-able", "--template", "-u", "--upload-pack", "-j", "--jobs", "--separate-git-dir", "--filter", "--server-option", "--shallow-since", "--shallow-exclude", "--bundle-uri", "--ref-format", "--revision"}
	gitConfValues  = []string{"-f", "--file", "--blob", "--type", "-t", "--default", "--comment", "--value", "--url"}
	ghValues       = map[string][]string{ // gh knows other options for each command
		"create": {"-d", "--description", "-g", "--gitignore", "-h", "--homepage", "-l", "--license", "-p", "--template", "-s", "--source", "-r", "--remote", "-t", "--team"},
		"edit":   {"-d", "--description", "-h", "--homepage", "--add-topic", "--remove-topic", "--default-branch", "--visibility", "--squash-merge-commit-message"},
		"clone":  {"-u", "--upstream-remote-name"},
		"fork":   {"--fork-name", "--org", "--remote-name"},
	}
)

// gitCall is a git command, taken apart.
type gitCall struct {
	verbs  []string     // more than one in a loop
	args   []shell.Word // after the verb
	dirs   []string     // where it runs, with -C
	gitDir string
	pairs  []gitPair    // -c
	env    bool         // settings that lead elsewhere
	hidden bool         // it has a setting whose value is not known
	fixed  bool         // the folder is given in full
	own    []shell.Word // git's own options, but not -C
}

func isGit(c *shell.Command) bool {
	return c.Name() == "git" || strings.HasPrefix(c.Name(), "git-")
}

func (l *gitLine) readGitCall(c *shell.Command) (g gitCall, ok bool) {
	g.dirs = l.folders(c)
	if v, ok := strings.CutPrefix(c.Name(), "git-"); ok { // /usr/lib/git-core/git-push
		g.verbs, g.args = []string{v}, c.Args[1:]
		return g, true
	}
	for i := 1; i < len(c.Args); i++ {
		w := c.Args[i]
		t := w.Text
		if !strings.HasPrefix(t, "-") {
			g.verbs, g.args = l.wordValues(w), c.Args[i+1:]
			return g, true
		}
		from := i
		name, v, given := strings.Cut(t, "=")
		values := []string{v}
		if !given && slices.Contains(gitOwnValues, name) {
			if i++; i == len(c.Args) {
				return g, false
			}
			v, values = c.Args[i].Text, l.wordValues(c.Args[i])
		}
		if name != "-C" {
			g.own = append(g.own, c.Args[from:i+1]...)
		}
		switch name {
		case "-C":
			var dirs []string
			for _, d := range g.dirs {
				for _, v := range values {
					if dirs = appendUnique(dirs, l.physical(shell.Join(d, v))); len(dirs) > maxPlaces {
						return g, false
					}
				}
			}
			g.dirs = dirs
			g.fixed = !slices.ContainsFunc(g.dirs, func(d string) bool { return !strings.HasPrefix(d, "/") && !strings.HasPrefix(d, "~") })
		case "-c":
			for _, v := range values {
				k, val, has := strings.Cut(v, "=")
				if !has {
					val = "true"
				}
				g.pairs = append(g.pairs, gitKey(k, val))
				g.env = g.env || leads(g.pairs[len(g.pairs)-1])
			}
		case "--git-dir":
			g.gitDir = v
		case "--bare":
			g.gitDir = cmp.Or(g.gitDir, ".")
		case "--config-env":
			g.env = true
			g.hidden = g.hidden || !reOnlyWhere.MatchString(v)
		case "--exec-path":
			g.env = g.env || given
		}
	}
	return g, false
}

// reOnlyWhere is a setting that says how to reach a remote, and nothing of what
// is sent.
var reOnlyWhere = regexp.MustCompile(`(?i)^(?:http\.(?:.*\.)?[a-z]+|credential\.(?:.*\.)?[a-z]+|core\.(?:sshcommand|gitproxy|askpass))=`)

// gitKey splits remote.origin.url.
func gitKey(k, v string) gitPair {
	i, j := strings.IndexByte(k, '.'), strings.LastIndexByte(k, '.')
	if i < 0 {
		return gitPair{key: strings.ToLower(k), value: v}
	}
	x := gitPair{section: strings.ToLower(k[:i]), key: strings.ToLower(k[j+1:]), value: v}
	if i < j {
		x.sub = k[i+1 : j]
	}
	return x
}

// leads says that a setting can take a push to another place than its address
// says.
func leads(p gitPair) bool {
	switch p.section + "." + p.key {
	case "core.sshcommand":
		return otherSSH(p.value)
	case "core.gitproxy", "http.proxy", "remote.proxy", "http.curloptresolve":
		return p.value != ""
	case "remote.receivepack":
		return otherReceiver(p.value)
	case "remote.vcs", "init.templatedir":
		return true
	}
	return false
}

// otherReceiver says that the program that takes a push is not git's own. For
// a folder on this computer git starts it here.
func otherReceiver(v string) bool {
	return path.Base(strings.Trim(v, `"' `)) != "git-receive-pack" && v != "git receive-pack"
}

// splitArgs takes options from operands. values are the options that take the
// next word. Like git, it knows a long one by its first letters and short ones
// written together.
func splitArgs(args []shell.Word, values []string) (ops []shell.Word, flags map[string]shell.Word) {
	return splitWords(args, values, true)
}

// splitWords is splitArgs, also for programs that know no shortened options.
func splitWords(args []shell.Word, values []string, shortened bool) (ops []shell.Word, flags map[string]shell.Word) {
	flags = map[string]shell.Word{}
	for i := 0; i < len(args); i++ {
		t := args[i].Text
		if t == "--" || t == "--end-of-options" && shortened {
			return append(ops, args[i+1:]...), flags
		}
		if !strings.HasPrefix(t, "-") || t == "-" {
			ops = append(ops, args[i])
			continue
		}
		name, v, given := strings.Cut(t, "=")
		if strings.HasPrefix(t, "--") {
			if shortened && len(name) > 3 && !slices.Contains(values, name) {
				if k := slices.IndexFunc(values, func(o string) bool { return strings.HasPrefix(o, name) }); k >= 0 {
					name = values[k]
				}
			}
		} else {
			for k := 1; k < len(t); k++ {
				name = "-" + t[k:k+1]
				if slices.Contains(values, name) {
					v, given = strings.TrimPrefix(t[k+1:], "="), k+1 < len(t)
					break
				}
				flags[name] = shell.Word{}
			}
		}
		w := shell.Word{Text: v}
		if _, src, ok := strings.Cut(args[i].Src, "="); given && ok {
			w.Src = src
		}
		if !given && slices.Contains(values, name) && i+1 < len(args) {
			i++
			w = args[i]
		}
		flags[name] = w
	}
	return ops, flags
}

var (
	// reAnyVar is a variable or an argument: $x, ${x:-default}, $1, "$@".
	reAnyVar    = regexp.MustCompile(`\$(?:\{(\w+|[@*])(?:(:?[-=+?])([^{}$]*))?\}|([A-Za-z_]\w*|\d|[@*]))`)
	reCutsVar   = regexp.MustCompile(`\$\{\w+[#%/^,@]`) // ${x##*/}
	reSomeList  = regexp.MustCompile(`\$\{!?(\w+)\[`)   // "${a[@]:1}"
	reArgument  = regexp.MustCompile(`^(?:[1-9][0-9]*|[@*])$`)
	reSetsVar   = regexp.MustCompile(`(?s)^([A-Za-z_]\w*)\+?=(.*)$`)
	reSetsUnset = regexp.MustCompile(`^"?\$\{([A-Za-z_]\w*):?=([^{}]*)\}"?$`)
	reVarOnly   = regexp.MustCompile(`^[A-Za-z_]\w*$`)
	reFuncName  = regexp.MustCompile(`(?:^|[\s;&|{}'"])([\w-]+)[ \t]*\([ \t]*\)`)
	// reOnlyTells is the body of a function that prints messages and does no more.
	reOnlyTells = regexp.MustCompile("^\\s*\\{\\s*(?:(?:echo|printf)\\b[^;&|<`(){}\n]*(?:>&2)?[ \t]*[;\n]\\s*)+(?:(?:exit|return)\\b[ \\w]*[;\n]\\s*)?\\}")
	reOwnArgs   = regexp.MustCompile(`^"?\$(?:\d|[@*]|\{[\d@*]+\})"?$`)
)

const (
	maxFills    = 64 // values that are tried for one word
	maxFillText = 1024
	maxFillVars = 4096
)

// fill puts in all that the variables of a text may have been given, also those
// in a value. What is not known stays as it is.
func (l *gitLine) fill(text string) []string {
	out := l.arguments(text)
	for range 3 {
		var next []string
		for _, t := range out {
			for _, t := range l.fillOnce(t) {
				next = appendUnique(next, t)
			}
		}
		if len(next) > maxFills {
			return []string{text}
		}
		if slices.Equal(next, out) {
			break
		}
		out = next
	}
	return out
}

func (l *gitLine) fillOnce(text string) []string {
	texts := []string{text}
	if len(text) > maxFillText || !strings.Contains(text, "$") {
		return texts
	}
	for _, m := range reAnyVar.FindAllStringSubmatch(text, 6) {
		if reArgument.MatchString(m[1] + m[4]) {
			continue
		}
		vs := l.set[m[1]+m[4]]
		if m[2] == "?" || m[2] == ":?" {
			m[3] = "" // a message
		}
		m[3] = strings.Trim(m[3], `"'`)
		if len(vs) == 0 && m[3] != "" {
			vs = []string{m[3]}
		}
		if len(vs) == 0 {
			continue
		}
		var next []string
		for _, t := range texts {
			for _, v := range vs {
				if strings.Contains(m[2], ":") && v == "" {
					v = m[3]
				}
				next = appendUnique(next, strings.Replace(t, m[0], strings.Trim(v, `"`), 1))
			}
		}
		if len(next) > maxFills {
			return []string{text}
		}
		texts = next
	}
	return texts
}

// wordValues are the values that a word can have: more than one in a loop, or
// if its variable is set in several places.
func (l *gitLine) wordValues(w shell.Word) (out []string) {
	for _, v := range l.anyValues(w) {
		if l.guess[v] { // it may be meant for something else, and be a password
			if strings.Contains(v, " ") {
				continue
			}
			if strings.Contains(v, ":") && !reAddress.MatchString(v) {
				v = unknownArg
			}
		}
		out = appendUnique(out, strings.Trim(v, `"'`)) // ${X:-"origin"}
	}
	if len(out) == 0 {
		return []string{unknownArg}
	}
	return out
}

func (l *gitLine) anyValues(w shell.Word) (out []string) {
	if w.Text == "" && len(w.May) > 0 { // one of an array
		for _, a := range w.May {
			l.guess[a] = true
		}
		return slices.Clone(w.May)
	}
	if out = []string{w.Text}; len(w.Values) > 0 && !w.More {
		out = slices.Clone(w.Values)
	}
	src := strings.Trim(w.Src, `"`)
	if !strings.Contains(src, "$") || strings.HasPrefix(w.Src, "'") {
		if !strings.Contains(w.Text, "$") {
			return out
		}
		src = w.Text // a word that was put together
	}
	texts := l.fill(src)
	if len(texts) == 1 && texts[0] == src {
		if reCutsVar.MatchString(src) && !strings.Contains(w.Text, "$") {
			out = append(out, src) // the text is the value before it is cut
		}
		return out // nothing is known about it
	}
	if len(w.Values) == 0 && strings.Contains(w.Text, "$") {
		out = nil // the values say more
	}
	for _, t := range texts {
		out = appendUnique(out, t)
	}
	return out
}

// sets notes the variables that a command gives a value.
func (l *gitLine) sets(c *shell.Command) {
	k := l.gitLook
	note := func(name, v string) {
		for _, v := range l.arguments(v) { // $1 is another one elsewhere
			if len(v) > maxFillText || len(k.set[name]) >= maxFills {
				v = "$" + name // not followed any further
			}
			if len(k.set) < maxFillVars || k.set[name] != nil {
				k.set[name] = appendUnique(k.set[name], v)
			}
		}
	}
	switch c.Name() {
	case ":": // : "${x:=y}"
		for _, w := range c.Args[1:] {
			if m := reSetsUnset.FindStringSubmatch(w.Src); m != nil {
				note(m[1], strings.Trim(m[2], `"'`))
			}
		}
	case "mapfile", "readarray":
		n := "MAPFILE"
		if w := c.Args[len(c.Args)-1].Text; reVarOnly.MatchString(w) {
			n = w
		}
		note(n, "$"+n)
	case "getopts":
		note("OPTARG", `"$@"`)
		from, _ := l.src.argsAt(l.here, 0)
		for _, r := range from.runs {
			for _, a := range r.args {
				if len(a) > 2 && a[0] == '-' && a[1] != '-' {
					l.guess[a[2:]] = true
					note("OPTARG", a[2:])
				}
			}
		}
	case "printf":
		if len(c.Args) > 1 {
			if n, ok := strings.CutPrefix(c.Args[1].Text, "-v"); ok && reVarOnly.MatchString(n) {
				note(n, "$"+n)
			}
		}
	}
	for _, a := range c.Assign {
		n, v, _ := strings.Cut(a, "=")
		if len(k.set[n]) == 0 && len(k.heads) == 0 && reThisBranch.MatchString(strings.Trim(v, `"`)) {
			k.saved[n] = l.at(c.Folder)
		} else {
			delete(k.saved, n)
		}
		note(strings.TrimSuffix(n, "+"), v)
	}
	for i, w := range c.Args {
		m := reSetsVar.FindStringSubmatch(w.Text)
		if m == nil {
			if i > 0 && c.Name() == "read" && reVarOnly.MatchString(w.Text) || i == 2 && c.Args[1].Text == "-v" && c.Name() == "printf" {
				note(w.Text, "$"+w.Text)
			}
			if i > 2 && c.Args[0].Text == "for" {
				if m := reWholeList.FindStringSubmatch(w.Src); m != nil { // "${a[@]}"
					lists, all := l.src.lists(m[1])
					for _, ws := range lists {
						for _, w := range ws {
							note(c.Args[1].Text, w.Text)
						}
					}
					if len(lists) > 0 && all {
						continue
					}
				}
				if m := reSomeList.FindStringSubmatch(w.Src); m != nil && !reArgument.MatchString(m[1]) {
					note(c.Args[1].Text, "${"+m[1]+"[@]}") // not all of it is known
					continue
				}
				note(c.Args[1].Text, w.Text)
			}
			continue
		}
		if i > 0 && !slices.Contains([]string{"export", "local", "declare", "typeset", "readonly"}, c.Name()) {
			return
		}
		note(m[1], m[2])
	}
}

// The usual ways in which a script finds its own folder, from the inside out.
var (
	reTopFolder = regexp.MustCompile(`\$\(\s*git\s+(?:-C\s+([^\s"$()]+)\s+rev-parse\s+--show-toplevel|rev-parse\s+--show-(?:toplevel|cdup))\s*(?:2>\s*/dev/null\s*)?(?:\|\|\s*(?:pwd|echo\s+"?\."?|exit(?:\s+\d+)?)\s*)?\)`)
	reScript    = regexp.MustCompile(`\$\{?(?:0|BASH_SOURCE(?:\[0\])?|BASH_SOURCE:-\$0|BASH_SOURCE\[0\]:-\$0)\}|\$(?:0|BASH_SOURCE)\b`)
	reScriptDir = regexp.MustCompile(`\$\{(?:0|BASH_SOURCE(?:\[0\])?)%/\*\}`)
	reRealPath  = regexp.MustCompile(`\$\(\s*(?:readlink\s+-[a-z]+|realpath)\s+(?:--\s+)?([^\s$()` + "`" + `;&|]+)\s*\)`)
	reDirName   = regexp.MustCompile(`\$\(\s*dirname\s+(?:--\s+)?([^\s$()` + "`" + `;&|]+)\s*\)`)
	reCdPwd     = regexp.MustCompile(`\$\(\s*(?:CDPATH=\s+)?cd\s+(?:-P\s+)?(?:--\s+)?([^\s$()` + "`" + `;&|>]+)\s*(?:&?>\s*/dev/null\s*(?:2>\s*&1\s*)?)?(?:&&|;)\s*pwd(?:\s+-P)?\s*\)`)
	reWorkDir   = regexp.MustCompile(`\$\(\s*pwd(?:\s+-P)?\s*\)|\$\{PWD\}|\$PWD\b`)
	reMakefile  = regexp.MustCompile(`(?i)(?:^|/)(?:gnu)?makefile[^/]*$|\.mk$`)
	reMakeDir   = regexp.MustCompile(`\$[({](?:CURDIR|shell pwd)[)}]`)
	reHomeDir   = regexp.MustCompile(`^(?:\$\{HOME\}|\$HOME\b)`)
)

// plainFolder works out these forms. script is the file that the text is in.
func plainFolder(d, script string) string {
	if !strings.Contains(d, "$") {
		return d
	}
	if reMakefile.MatchString(script) {
		d = reMakeDir.ReplaceAllLiteralString(d, ".")
	}
	d = strings.ReplaceAll(d, `"`, "")
	if script != "" && !strings.ContainsAny(script, " \t$()&;|") {
		d = reScriptDir.ReplaceAllLiteralString(d, path.Dir(script))
		d = reScript.ReplaceAllLiteralString(d, script)
	}
	d = reTopFolder.ReplaceAllStringFunc(d, func(s string) string { return cmp.Or(reTopFolder.FindStringSubmatch(s)[1], ".") })
	d = reWorkDir.ReplaceAllLiteralString(d, ".")
	d = reHomeDir.ReplaceAllLiteralString(d, "~")
	for range 6 {
		was := d
		d = reRealPath.ReplaceAllString(d, "$1")
		d = reDirName.ReplaceAllStringFunc(d, func(s string) string { return path.Dir(reDirName.FindStringSubmatch(s)[1]) })
		d = reCdPwd.ReplaceAllString(d, "$1")
		if d == was {
			break
		}
	}
	return d
}
