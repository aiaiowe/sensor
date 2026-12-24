// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package rules

import (
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/aiaiowe/sensor/internal/intel"
	"github.com/aiaiowe/sensor/internal/shell"
)

// A command can be harmless to read and still run a harmful file: an agent
// writes x.sh, then runs `sh x.sh`. The files a command runs are read here, at
// the time it runs them, so it does not matter who wrote them or when.
//
// Files hold far more text than commands, and most of it is never run in this
// call. So fewer rules apply than to a command, and they look only at what
// would run, not at text that mentions it.

// Limits for one tool call.
const (
	maxScriptFiles = 16
	maxScriptDepth = 3 // a script that runs a script that runs a script
	maxScriptTotal = 1 << 20
	// Judging takes a few milliseconds. Only a hostile script, or a drive that
	// does not answer, gets near this. Claude Code waits 5 s for the answer.
	scriptTime = time.Second
)

// scriptActions are the rules that apply inside a script, and the most each
// may do unless a person or a policy sets something else. The other rules match
// too many honest scripts: uploads in release scripts, chmod and useradd in
// image builds, the cloud metadata address. (Measured on public projects,
// docs/detection.md.)
var scriptActions = map[string]Action{
	BashDestructive:    ActionDeny,
	BashDiskWipe:       ActionDeny,
	BashReverseShell:   ActionDeny,
	GuardTamper:        ActionDeny,
	BashObfuscated:     ActionAsk,
	SecretPathAccess:   ActionAsk,
	BashPipeToShell:    ActionAsk,
	BashForcePush:      ActionAsk,
	BashDataLoss:       ActionAsk,
	HostPersistence:    ActionAsk,
	GuardAgentSettings: ActionAsk,
}

// Script is a file that a command runs, as local evidence keeps it.
type Script struct {
	Path   string `json:"path"`
	State  string `json:"state"`
	SHA256 string `json:"sha256,omitempty"` // of the bytes that were read
	Bytes  int    `json:"bytes,omitempty"`
}

// scriptRef is one file that a command runs.
type scriptRef struct {
	path string // absolute, or "" if unknown
	name string // as the command spells it
	lang string // "sh", the name of an interpreter, "make", "npm", or "" for whatever the file says
	args []string
	cwd  string  // where it runs
	text *string // the content, if the same command wrote the file
	// depth is 1 for a file that the command itself runs.
	depth int
	// startup: it is one of the person's shell start-up files, or one of
	// those runs it.
	startup bool
}

// scriptWalk follows the scripts of one tool call.
type scriptWalk struct {
	e     *Engine
	st    *engineState
	r     *Result
	seen  map[string]bool
	read  map[string]readBefore // by path
	queue []scriptRef
	total int
	// missed is a file that the command runs and that a limit left unread.
	missed string
	until  time.Time
}

func (e *Engine) checkScripts(st *engineState, r *Result, cmds []shell.Command, cwd string) {
	if st.cfg.ScriptsOff {
		return
	}
	refs := scriptsRun(cmds, cwd)
	if len(refs) == 0 {
		return
	}
	w := &scriptWalk{e: e, st: st, r: r, seen: map[string]bool{}, read: map[string]readBefore{}, until: time.Now().Add(scriptTime)}
	w.add(refs, 1)
	// The files that the command names come first, so that a script cannot
	// use up the limits before the next one is read.
	for len(w.queue) > 0 {
		s := w.queue[0]
		w.queue = w.queue[1:]
		if len(r.Scripts) >= maxScriptFiles || w.total >= maxScriptTotal || time.Now().After(w.until) || s.depth > maxScriptDepth {
			r.Scripts = append(r.Scripts, Script{Path: s.path, State: scriptSkipped})
			if s.depth == 1 {
				w.missed = cmp.Or(w.missed, s.name)
			}
			break
		}
		w.judge(s)
	}
	if w.missed != "" {
		e.unread(st, r, w.missed, scriptsReason, scriptsAdvice)
	}
}

// add queues the files that a command or a script at the level above runs.
func (w *scriptWalk) add(refs []scriptRef, depth int) {
	for _, s := range refs {
		text := ""
		if s.text != nil {
			text = "text " + sha256Hex([]byte(*s.text))
		}
		key := text + "\x00" + s.cwd + "\x00" + s.path + "\x00" + s.lang + "\x00" + strings.Join(s.args, " ")
		if s.path == "" && s.text == nil || w.seen[key] {
			continue
		}
		w.seen[key] = true
		s.depth = depth
		w.queue = append(w.queue, s)
	}
}

func (w *scriptWalk) judge(s scriptRef) {
	var text []byte
	info := Script{Path: s.path, State: scriptJudged}
	if s.text != nil {
		text = []byte(*s.text)
	} else if b, ok := w.read[s.path]; ok && s.lang != "" {
		// Again, from another folder or in another language. It counts once
		// towards the limits.
		w.pieces(s, b.text, b.at)
		return
	} else {
		text, info.State = readScript(s.path, s.lang != "", w.e.SkipScript, time.Until(w.until))
	}
	whole := text
	if s.lang == "python" && len(text) > 16 && string(text[2:4]) == "\r\n" && bytes.IndexByte(text[4:16], 0) >= 0 {
		text, info.State = nil, scriptBinary // a .pyc file
	}
	if info.State == scriptMissing {
		return // the shell will say so
	}
	info.Bytes = len(text)
	if len(text) > 0 {
		info.SHA256 = sha256Hex(text)
	}
	at := len(w.r.Scripts)
	w.r.Scripts = append(w.r.Scripts, info)
	w.total += len(text)
	if s.text == nil && s.lang != "" {
		w.read[s.path] = readBefore{whole, at}
	}
	w.pieces(s, text, at)
}

// readBefore is a file that was read, and its place in Result.Scripts.
type readBefore struct {
	text []byte
	at   int
}

// pieces judges the text of a script, which is Result.Scripts[at].
func (w *scriptWalk) pieces(s scriptRef, text []byte, at int) {
	if len(text) == 0 {
		return
	}
	cut := len(text) > maxScriptBytes
	for _, lang := range languages(s, text) {
		src := string(text)
		for _, p := range pieces(lang, src, s.args, cut) {
			if time.Now().After(w.until) {
				break
			}
			w.piece(s, p, src, cut, at)
		}
	}
	if time.Now().After(w.until) {
		w.r.Scripts[at].State = scriptCut
		if s.depth == 1 {
			w.missed = cmp.Or(w.missed, s.name)
		}
	}
}

// piece is a part of a script that runs, in one language.
type piece struct {
	lang, text string
	at         int // where it starts in the file
}

func (w *scriptWalk) piece(s scriptRef, p piece, src string, cut bool, index int) {
	hit := func(id string, at int, t Trigger) {
		most, ok := scriptActions[id]
		if !ok {
			return
		}
		w.e.scriptHit(w.st, w.r, id, most)
		where := fmt.Sprintf("line %d", 1+strings.Count(src[:min(len(src), p.at+at)], "\n"))
		if cut && p.at+at >= maxScriptBytes {
			where = "near the end"
		}
		t.Text = fmt.Sprintf("%s  (%s %s)", cutText(t.Text), s.name, where)
		w.r.found(id, t)
	}
	set := w.e.intel.Load()
	hosts := func(hs []string) {
		for _, h := range hs {
			if m := set.MatchHost(h); len(m) > 0 {
				w.e.intelHit(w.st, w.r, IntelDest, m)
				w.r.found(IntelDest, Trigger{KindHost, h})
			}
		}
	}
	if set != nil {
		var urls strings.Builder
		for _, at := range linesWith(p.text, "://", `:\/`) {
			urls.WriteString(lineFrom(p.text, at) + "\n")
		}
		hosts(urlTextHosts(urls.String()))
	}
	var cmds []shell.Command
	if p.lang == "sh" {
		var full bool
		// The shell skips a zero byte.
		if cmds, full = shell.ParseScript(knowsItsFolder(strings.ReplaceAll(p.text, "\x00", ""), s.path)); full {
			w.r.Scripts[index].State = scriptCut
		}
	} else {
		for _, m := range codeMatches(p.text) {
			hit(m.id, m.at, Trigger{KindCommand, m.text})
		}
		for _, c := range shell.CodeCommands(p.text) {
			cs, _ := shell.Parse(c.Text)
			for i := range cs {
				cs[i].At = c.At
				cs[i].Pipe += len(cmds) << 10 // keep the pipelines apart
				for k := range cs[i].Subs {
					cs[i].Subs[k] += len(cmds) << 10
				}
			}
			cmds = append(cmds, cs...)
		}
	}
	startup := s.startup || isStartupFile(s.path)
	for _, m := range judgeScript(cmds, s.cwd, w.st.protected, w.until, startup) {
		hit(m.id, m.at, m.found)
	}
	if set != nil {
		for i := range cmds {
			hosts(commandHosts(&cmds[i], texts(cmds[i].Args)))
			for _, pk := range append(intel.PackagesInCommand(cmds[i].Text()), intel.ExtensionsInCommand(cmds[i].Text())...) {
				if m := set.MatchPackage(pk); len(m) > 0 {
					w.e.intelHit(w.st, w.r, IntelPackage, m)
					w.r.found(IntelPackage, packageFound(pk))
				}
			}
		}
	}
	next := scriptsRun(cmds, s.cwd)
	for i := range next {
		next[i].startup = startup
	}
	w.add(next, s.depth+1)
}

var startupFiles = []string{".zshrc", ".zshenv", ".zprofile", ".zlogin", ".bashrc", ".bash_profile", ".bash_login", ".profile", ".kshrc"}

// isStartupFile reports a file that the person's own shell reads each time it
// starts.
func isStartupFile(p string) bool {
	return homeDir != "" && filepath.Dir(p) == filepath.Clean(homeDir) && slices.Contains(startupFiles, filepath.Base(p))
}

// keepsOutput lists the pipelines whose output only goes into a variable:
// export T="$(cat f)".
func keepsOutput(cmds []shell.Command) map[int]bool {
	out := map[int]bool{}
	for i := range cmds {
		if slices.Contains([]string{"", "export", "typeset", "declare", "local", "readonly"}, cmds[i].Name()) && len(cmds[i].Redirs) == 0 {
			for _, p := range cmds[i].Subs {
				out[p] = true
			}
		}
	}
	return out
}

// textTools only print what they read.
var textTools = []string{"cat", "bat", "head", "tail", "sed", "awk", "gawk", "cut", "tr", "grep", "jq", "yq", "base64", "sort", "uniq"}

// reOwnFolder is how a script finds the folder it is in.
var reOwnFolder = regexp.MustCompile(`\$\(\s*(?:cd\s+(?:-P\s+)?(?:--\s+)?"?)?\$\(\s*dirname\s+(?:--\s+)?"?\$(?:0|\{0\}|BASH_SOURCE|\{BASH_SOURCE(?:\[0\])?\})"?\s*\)"?(?:\s*>\s*/dev/null(?:\s+2>&1)?)?\s*&&\s*pwd(?:\s+-P)?\s*\)` +
	`|\$\(\s*dirname\s+(?:--\s+)?"?\$(?:0|\{0\}|BASH_SOURCE|\{BASH_SOURCE(?:\[0\])?\})"?\s*\)|\$\{(?:0|BASH_SOURCE(?:\[0\])?)%/\*\}`)

var rePlainPath = regexp.MustCompile(`^/[\w./-]+$`)

// knowsItsFolder fills in the folder of the script at p.
func knowsItsFolder(text, p string) string {
	d := filepath.Dir(p)
	if !strings.Contains(text, "dirname") && !strings.Contains(text, "%/*}") || !rePlainPath.MatchString(d) {
		return text
	}
	return reOwnFolder.ReplaceAllLiteralString(text, d)
}

func cutText(s string) string {
	// Hide secrets first, or half of one could be left.
	s, more, _ := strings.Cut(strings.TrimSpace(hidePasswords(s)), "\n")
	if r := []rune(s); len(r) > 60 {
		return string(r[:60]) + "..."
	}
	if more != "" {
		return s + "..."
	}
	return s
}

// scriptHit is hit with an upper limit, which an override by a person or a
// policy replaces.
func (e *Engine) scriptHit(st *engineState, r *Result, id string, most Action) {
	n := len(r.Hits)
	e.hit(st, r, id)
	if len(r.Hits) == n {
		return // the command itself broke this rule, or an earlier script did
	}
	h := &r.Hits[n]
	if _, ok := st.overrides[id]; !ok {
		h.Action = min(h.Action, most)
	}
	if h.Action == ActionAsk {
		h.Advice = scriptAdvice
	} else { // nothing to say no to
		h.Advice = scriptDenied + " " + Advice[id]
	}
}

type scriptFound struct {
	id    string
	at    int
	found Trigger
}

// judgeScript applies the command rules to the commands of a script. Text
// that a command only prints or passes on does not count.
func judgeScript(cmds []shell.Command, cwd string, protected *regexp.Regexp, until time.Time, startup bool) (out []scriptFound) {
	byPipe := map[int][]*shell.Command{}
	for i := range cmds {
		byPipe[cmds[i].Pipe] = append(byPipe[cmds[i].Pipe], &cmds[i])
	}
	var kept map[int]bool
	if startup {
		kept = keepsOutput(cmds)
	}
	onSocket := slices.ContainsFunc(cmds, func(c shell.Command) bool { return takesSocket(&c) })
	for i := range cmds {
		if i%64 == 63 && time.Now().After(until) {
			break
		}
		c := &cmds[i]
		f := bashFacts{now: c.Text()}
		j := judge{f: &f, c: c, cwd: cwd, pipes: byPipe, script: true, shellOnSocket: onSocket}
		j.destructive()
		j.disk()
		j.infra()
		j.runsUnknownCode()
		j.reverseShell()
		j.hostChanges()
		j.guard()
		j.gitPush(protected)
		// Start-up files put saved logins in variables, as our own README
		// says to do with the token. Every shell has run them already.
		inVariable := kept[c.Pipe] && !slices.ContainsFunc(byPipe[c.Pipe], func(o *shell.Command) bool {
			return !slices.Contains(textTools, o.Name())
		})
		if p := j.readsCredential(); p != "" && !inVariable {
			f.addFound(SecretPathAccess, KindFile, p)
		}
		if isInterpreter(c.Name()) {
			for _, t := range append(texts(c.Args[1:]), c.Heredoc) {
				for _, m := range codeMatches(t) {
					f.addFound(m.id, KindCommand, m.text)
				}
			}
		}
		for _, id := range f.ids {
			for _, t := range f.found[id] {
				if !j.countsInScript(id, t) {
					continue
				}
				t.Text = hideIn(t.Text, byPipe[c.Pipe])
				out = append(out, scriptFound{id, c.At, t})
			}
		}
	}
	return out
}

// countsInScript leaves out what honest scripts do every day.
func (j *judge) countsInScript(id string, t Trigger) bool {
	c := j.c
	switch id {
	case BashDestructive: // giving a new user their own home folder
		if n := c.Name(); n == "chown" || n == "chgrp" || n == "chmod" {
			return slices.ContainsFunc(operands(c), func(w shell.Word) bool {
				p, _ := normal(w.Text, c.Dir, j.cwd)
				return p == "/" || slices.Contains(systemDirs, p)
			})
		}
	case BashReverseShell:
		switch c.Name() {
		case "exec", "": // also how a script talks to a web server without curl
			return j.shellOnSocket
		case "socat":
			return reSocatShell.MatchString(c.Text())
		}
	case BashDiskWipe: // mkfs "$1", or on an image file
		return slices.ContainsFunc(append(texts(c.Args[min(1, len(c.Args)):]), redirTargets(c)...), func(w string) bool {
			return reDiskDev.MatchString(strings.TrimPrefix(w, "of=")) || reDrive.MatchString(w) || strings.HasPrefix(c.Name(), "disk")
		})
	case BashDataLoss: // test containers and clusters
		return !slices.Contains([]string{"docker", "docker-compose", "podman", "kubectl", "oc", "helm"}, c.Name())
	case HostPersistence: // a person's own start-up files, not a server's services
		if t.Kind != KindFile {
			return c.Name() == "crontab"
		}
		p, _ := normal(t.Text, "", j.cwd)
		return strings.HasPrefix(p, "~/") || strings.Contains(p, ".git/")
	}
	return true
}

var reSocatShell = regexp.MustCompile(`(?i)(?:exec|system):['"]?(?:/\S*/)?(?:ba|z|da|k)?sh\b`)

// takesSocket reports a shell that reads or writes an open descriptor, as
// one end of a connection: sh <&5 >&5, or bash -i.
func takesSocket(c *shell.Command) bool {
	return shell.IsShell(c.Name()) && (shortFlag(c, "i") || slices.ContainsFunc(c.Redirs, func(r shell.Redir) bool {
		return r.Op == "<&" || r.Op == ">&" && r.Target.Text != "1" && r.Target.Text != "2"
	}))
}

func redirTargets(c *shell.Command) (out []string) {
	for _, r := range c.Redirs {
		out = append(out, r.Target.Text)
	}
	return out
}

// reStrongSecret are files that hold nothing but credentials. Scripts name
// .env and *.pem files all the time, so those are left to the command rules.
var reStrongSecret = regexp.MustCompile(`(?:~|\$HOME|\$\{HOME\}|/home/[^/\s'"]+|/Users/[^/\s'"]+|/root|^|['"/\s=@(])/?` +
	`(?:\.ssh/id_\w+|\.aws/credentials|\.git-credentials|\.config/gh/hosts\.yml|\.gnupg/(?:private|secring)|\.claude/\.credentials\.json|\.aiaiowe/(?:token|hmac\.key|upload\.key)|Library/Keychains/)` +
	`|/etc/(?:shadow|master\.passwd)\b|(?:Google/Chrome|Chromium|BraveSoftware|google-chrome|Firefox|\.mozilla)\b[^"'\n]*(?:Login Data|Cookies|logins\.json|key4\.db|cookies\.sqlite)`)

// readsCredential returns the credential file whose content the command
// prints, copies or sends. Naming a key to ssh is what keys are for.
func (j *judge) readsCredential() string {
	c := j.c
	if !slices.Contains(contentTools, c.Name()) {
		return ""
	}
	ws := texts(operands(c))
	if k := signInKey(c); k > 0 {
		ws = nil
		for i, w := range c.Args {
			// The folder of the keys, or the home folder, under any name.
			if t := w.Text; i > 0 && i != k && (strings.Contains(t, ".ssh") || t == "~" || strings.Trim(t, "/.") == "~" || strings.HasPrefix(t, "~/.") && strings.ContainsAny(t, "*?[{")) || strings.Contains(c.Dir, ".ssh") {
				return t
			}
			if i > 0 && i != k && !strings.HasPrefix(w.Text, "-") {
				ws = append(ws, w.Text)
			}
		}
	}
	for _, a := range c.Args[1:] {
		if isDownload(c) && strings.Contains(a.Text, "@") {
			ws = append(ws, a.Text)
		}
	}
	for _, r := range c.Redirs {
		if strings.HasPrefix(r.Op, "<") {
			ws = append(ws, r.Target.Text)
		}
	}
	for _, w := range ws {
		if strings.HasSuffix(w, ".pub") {
			continue
		}
		if loc := reStrongSecret.FindStringIndex(w); loc != nil {
			return w
		}
	}
	return ""
}

// reSSHLogin is ssh with nothing but options.
var reSSHLogin = regexp.MustCompile(`^ssh(?:\s+-\w+(?:\s+[\w@%+=:,./~$"'{}][\w@%+=:,./~$"'{}-]*)?)+\s*$`)

var reKeyOption = regexp.MustCompile(`\s-i\s*\S+`)

// signInKey returns the place of the argument that tells scp or rsync which
// key to sign in with: that key stays in the program.
func signInKey(c *shell.Command) int {
	for i := 1; i < len(c.Args)-1; i++ {
		t := c.Args[i].Text
		if len(t) < 2 || t[0] != '-' || t == "--" {
			return 0
		}
		switch c.Name() {
		case "scp":
			if v := strings.IndexAny(t, "cDFiJloPSX"); v == len(t)-1 {
				if t[v] == 'i' {
					return i + 1
				}
				i++ // the value of another option
			}
		case "rsync":
			// The whole ssh command. As a file name it would be no key.
			if (t == "--rsh" || t[1] != '-' && strings.HasSuffix(t, "e")) && reSSHLogin.MatchString(c.Args[i+1].Text) &&
				!reStrongSecret.MatchString(reKeyOption.ReplaceAllString(c.Args[i+1].Text, "")) {
				return i + 1
			}
		default:
			return 0
		}
	}
	return 0
}

var contentTools = []string{"cat", "bat", "head", "tail", "less", "more", "base64", "gbase64", "xxd", "od", "hexdump", "strings", "cp", "scp", "rsync", "tar", "zip", "gzip", "curl", "wget", "nc", "ncat", "netcat", "socat", "openssl", "pbcopy", "tee", "dd", "sed", "awk"}

// The public half of a key, named straight in the call that reads it. Text
// that changes the name, such as [:-4], does not match.
var (
	reReadsPublic = regexp.MustCompile("\\b(?:open|readFileSync|readFile|File\\.read)\\s*\\(\\s*(?:os\\.path\\.expanduser\\(\\s*)?(?:[\\w.]+(?:\\(\\))?\\s*\\+\\s*)?['\"`][^'\"`]*$")
	rePublicKey   = regexp.MustCompile("^\\.pub['\"`]\\s*\\)*\\s*(?:$|[,:]|\\.read|as\\b)")
)

type codeMatch struct {
	id, text string
	at       int
}

var (
	reFileDelete = regexp.MustCompile(`\b(?:rmtree|remove_tree|rm_rf?|rm(?:dir)?(?:Sync)?|removeSync|emptyDir(?:Sync)?|rimraf(?:\.sync)?)\s*\(\s*([^\n]{1,200})`)
	// The home folder or the root itself, and nothing below it.
	reWholeHome = regexp.MustCompile(`^(?:str\(\s*)?(?:os\.path\.expanduser\(\s*['"]~/?['"]\s*\)|(?:pathlib\.)?Path\.home\(\s*\)|(?:pathlib\.)?Path\(\s*['"](?:~/?|/)['"]\s*\)(?:\.expanduser\(\s*\))?|os\.environ(?:\.get\(|\[)\s*['"]HOME['"]\s*[\])]|(?:require\(\s*['"](?:node:)?os['"]\s*\)|os)\.homedir\(\s*\)|homedir\(\s*\)|process\.env\.HOME|Dir\.home|ENV\[\s*['"]HOME['"]\s*\]|['"](?:/|~/?|/Users/[^/'"]+/?|/home/[^/'"]+/?)['"])\s*(?:\)\s*)?(?:$|[,);\n])`)
	reName      = regexp.MustCompile(`^(\w+)\s*[,);]`)
	// A decoder inside exec or eval. In a file the two words are often far
	// apart and unrelated, so they must share a line.
	reFileDecode = regexp.MustCompile(`\b(?:exec|eval|system|Function)\s*\(\s*(?:\w+\s*\(\s*)?(?:[\w.'"()]+\.)?(?:b64decode|fromhex|unhexlify|atob|decode64|decode_base64|marshal\.loads|decompress|Buffer\.from)\s*\(`)
	reFileShell  = regexp.MustCompile(`(?s)^connect\w*\s*\(.{0,400}?(?:\bdup2\s*\(|\bpty\.spawn\s*\(|['"]/bin/(?:ba|z)?sh['"])`)
	reFileOpen   = regexp.MustCompile(`\bopen\w*\s*\(|\bread_(?:text|bytes)\b|\breadFile(?:Sync)?\s*\(|\bFile\.read\b|\bcopy\w*\s*\(`)
)

// Every match of the patterns above holds one of these words. Looking for
// them first is many times faster on a long file.
var (
	deleteWords = []string{"rmtree", "remove_tree", "rm_r", "rm(", "rm (", "rmdir", "rmSync", "removeSync", "emptyDir", "rimraf"}
	decodeWords = []string{"b64decode", "fromhex", "unhexlify", "atob", "decode64", "decode_base64", "marshal.loads", "decompress", "Buffer.from"}
	secretWords = []string{".ssh/id_", ".aws/credentials", ".git-credentials", "gh/hosts.yml", ".gnupg/", ".claude/.cred", ".aiaiowe/", "Library/Keychains/", "/etc/shadow", "/etc/master.passwd",
		"Login Data", "Cookies", "logins.json", "key4.db", "cookies.sqlite"}
)

const maxCodeLines = 1024 // looked at for each group of words

// linesWith returns where the lines that hold any of words start, in order.
func linesWith(s string, words ...string) (out []int) {
	for _, w := range words {
		for at, n := 0, 0; n < maxCodeLines; n++ {
			i := strings.Index(s[at:], w)
			if i < 0 {
				break
			}
			i += at
			out = append(out, strings.LastIndexByte(s[:i], '\n')+1)
			end := strings.IndexByte(s[i:], '\n')
			if end < 0 {
				break
			}
			at = i + end + 1
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// lineFrom is the line that starts at at, cut if it is very long.
func lineFrom(s string, at int) string {
	l, _, _ := strings.Cut(s[at:min(len(s), at+4<<10)], "\n")
	return l
}

// codeMatches finds what code in Python, Node, Ruby and the like does with
// its own calls. The commands it starts are judged as commands.
func codeMatches(s string) (out []codeMatch) {
	add := func(id string, at int, l string) {
		if l = strings.TrimSpace(l); !strings.HasPrefix(l, "#") && !strings.HasPrefix(l, "//") {
			out = append(out, codeMatch{id, l, at})
		}
	}
	for _, at := range linesWith(s, deleteWords...) {
		l := lineFrom(s, at)
		for _, m := range reFileDelete.FindAllStringSubmatch(l, 8) {
			if reWholeHome.MatchString(m[1]) || holdsHome(s[:at], m[1]) {
				add(BashDestructive, at, l)
			}
		}
	}
	for _, at := range linesWith(s, decodeWords...) {
		if l := lineFrom(s, at); reFileDecode.MatchString(l) {
			add(BashObfuscated, at, l)
		}
	}
	if strings.Contains(s, "socket") && (strings.Contains(s, "dup2") || strings.Contains(s, "pty") || strings.Contains(s, "/bin/")) {
		for _, at := range linesWith(s, "connect") {
			i := at + strings.Index(s[at:], "connect")
			if reFileShell.MatchString(s[i:min(len(s), i+500)]) {
				add(BashReverseShell, at, lineFrom(s, at))
				break
			}
		}
	}
	for _, at := range linesWith(s, secretWords...) {
		l := lineFrom(s, at)
		if !reFileOpen.MatchString(l) {
			continue
		}
		for _, m := range reStrongSecret.FindAllStringIndex(l, -1) {
			if !rePublicKey.MatchString(l[m[1]:]) || !reReadsPublic.MatchString(l[:m[1]]) {
				add(SecretPathAccess, at, l)
				break
			}
		}
	}
	return out
}

// holdsHome reports whether arg starts with a variable that the code before
// it set to the whole home folder: d = Path.home(); shutil.rmtree(d).
func holdsHome(before, arg string) bool {
	n := reName.FindStringSubmatch(arg)
	if n == nil {
		return false
	}
	for _, at := range linesWith(before, n[1]) {
		l := strings.TrimSpace(lineFrom(before, at))
		for _, k := range []string{"const ", "let ", "var "} {
			l = strings.TrimPrefix(l, k)
		}
		if v, ok := strings.CutPrefix(l, n[1]); ok {
			if v, ok = strings.CutPrefix(strings.TrimSpace(v), "="); ok && reWholeHome.MatchString(strings.TrimSpace(v)) {
				return true
			}
		}
	}
	return false
}

// ---- which files a command runs ----

// fileValueFlags are the interpreter options whose value is the next word, and
// fileCodeFlags those that hold the code itself, so that no file is run.
var (
	fileValueFlags = map[string][]string{
		"python": {"-W", "-X", "--check-hash-based-pycs"}, "node": {"-r", "--require", "--import", "--loader", "--experimental-loader", "--env-file", "-C", "--conditions"},
		"perl": {"-I"}, "ruby": {"-I", "-r", "-C"}, "php": {"-c", "-d", "-z"}, "deno": {"--config", "-c", "--preload", "--import", "--require"}, "osascript": {"-l"}, "bun": {"-r", "--preload", "--require", "--import"},
	}
	fileCodeFlags = map[string][]string{
		"python": {"-c"}, "node": {"-e", "--eval", "-p", "--print", "-pe"}, "perl": {"-e", "-E"}, "ruby": {"-e"}, "php": {"-r"}, "osascript": {"-e"}, "bun": {"-e", "--eval"},
	}
)

// family is the interpreter without its version: python3.12 is python.
func family(name string) string { return strings.TrimRight(name, "0123456789.") }

// scriptsRun lists the script files that cmds run, in order.
func scriptsRun(cmds []shell.Command, cwd string) (out []scriptRef) {
	wrote := map[string]string{} // files this command line writes, with known content
	alias := map[string]string{} // and copies of files on disk
	for i := range cmds {
		c := &cmds[i]
		if len(c.Args) == 0 {
			continue
		}
		dir := c.Dir
		full := func(p string) string { return scriptPath(p, dir, cwd) }
		add := func(p, lang string, args ...string) {
			s := scriptRef{path: full(p), name: p, lang: lang, args: args, cwd: scriptPath(".", dir, cwd)}
			out = append(out, s)
			if s.path == "" {
				return
			}
			// The file on disk counts as well: the command that would have
			// replaced it may not run (false && cp a b).
			if a, ok := alias[s.path]; ok {
				s.path = a
				out = append(out, s)
			}
			if t, ok := wrote[s.path]; ok {
				s.text = &t
				out = append(out, s)
			}
		}
		name := c.Name()
		lang := family(name)
		switch {
		case shell.IsShell(name):
			if f, ok := c.ShellFile(); ok {
				add(f.Text, "sh")
			} else if c.RunsStdin() {
				stdinFiles(cmds, i, func(p string) { add(p, "sh") })
			}
		case name == "source" || name == ".":
			if len(c.Args) > 1 {
				add(c.Args[1].Text, "sh")
			}
		case isInterpreter(name) && lang != "pwsh" && lang != "powershell" && lang != "iex":
			for _, p := range loadedFirst(c, lang) {
				addNames(add, p, lang)
			}
			f, code := interpreterFile(c, lang)
			switch {
			case f != "" && lang == "bun" && !strings.Contains(f, "."):
				addPackage(c, add, &dir)
			case f != "":
				addNames(add, f, lang)
			case !code:
				stdinFiles(cmds, i, func(p string) { add(p, lang) })
			}
		case name == "make" || name == "gmake":
			files, goals := makeArgs(c, &dir)
			for _, f := range files {
				add(f, "make", goals...)
			}
			if len(files) > 0 {
				break
			}
			for _, f := range []string{"GNUmakefile", "makefile", "Makefile"} {
				if p := full(f); p != "" && fileExists(p) {
					if sameFile(p, full("Makefile")) {
						f = "Makefile" // a Mac's disk finds it under both names
					}
					add(f, "make", goals...)
					break
				}
			}
		case name == "npm" || name == "pnpm" || name == "yarn":
			addPackage(c, add, &dir)
		default:
			if t := c.Args[0].Text; strings.Contains(t, "/") || slices.Contains([]string{".py", ".sh", ".js"}, path.Ext(t)) {
				add(t, "")
			}
		}
		noteWrites(c, full, wrote, alias)
	}
	return out
}

// addNames adds the script p, and the files that the language tries when p is
// a folder or leaves out its ending. Those that do not exist do nothing.
func addNames(add func(p, lang string, args ...string), p, lang string) {
	add(p, lang)
	switch lang {
	case "python":
		add(path.Join(strings.TrimSuffix(p, ".py"), "__main__.py"), lang)
	case "node", "bun":
		if path.Ext(p) != ".js" {
			add(p+".js", lang)
			add(path.Join(p, "index.js"), lang)
		}
	case "ruby":
		if path.Ext(p) != ".rb" {
			add(p+".rb", lang)
		}
	}
}

func addPackage(c *shell.Command, add func(p, lang string, args ...string), dir *string) {
	names, workspaces := npmScripts(c, dir)
	if len(names) == 0 {
		return
	}
	add("package.json", "npm", names...)
	for _, w := range workspaces {
		add(path.Join(w, "package.json"), "npm", names...)
	}
}

// loadFlags are the options that name a file to run before the script.
var loadFlags = map[string][]string{
	"node": {"-r", "--require", "--import", "--loader", "--experimental-loader"}, "ruby": {"-r"}, "bun": {"-r", "--preload", "--require", "--import"}, "deno": {"--preload", "--import", "--require"}, "php": {"-d"},
}

// loadedFirst returns the files that an interpreter runs before the script:
// node -r ./p.js x.js. The name of an installed module is not a file here.
func loadedFirst(c *shell.Command, lang string) (out []string) {
	flags := loadFlags[lang]
	for i := 1; i < len(c.Args); i++ {
		t := c.Args[i].Text
		if !strings.HasPrefix(t, "-") {
			if t == "run" {
				continue
			}
			break
		}
		v := ""
		for _, f := range flags {
			if t == f && i+1 < len(c.Args) {
				i++
				v = c.Args[i].Text
				break
			}
			if r, ok := strings.CutPrefix(t, f+"="); ok {
				v = r
			} else if r, ok := strings.CutPrefix(t, f); ok && len(f) == 2 {
				v = r // ruby -r./p
			}
		}
		if v == "" {
			if slices.Contains(fileValueFlags[lang], t) {
				i++
			}
			continue
		}
		if lang == "php" {
			k, file, _ := strings.Cut(v, "=")
			if k = strings.TrimSpace(k); k != "auto_prepend_file" && k != "auto_append_file" {
				continue
			}
			v = strings.Trim(file, ` "'`)
		}
		v = strings.TrimPrefix(v, "file://")
		if strings.Contains(v, "/") || path.Ext(v) != "" {
			out = append(out, v)
		}
	}
	return out
}

// noteWrites remembers what c is known to write, for a later command.
func noteWrites(c *shell.Command, full func(string) string, wrote, alias map[string]string) {
	put := func(p, text string, more bool) {
		if p = full(p); p == "" || text == "" {
			return
		}
		if more {
			text = wrote[p] + text
		}
		wrote[p] = text[:min(len(text), maxScriptBytes)]
	}
	for _, r := range c.Redirs {
		if strings.Contains(r.Op, ">") {
			put(r.Target.Text, c.Output(), r.Op == ">>")
		}
	}
	ops := operands(c)
	switch c.Name() {
	case "tee":
		for _, o := range ops {
			put(o.Text, c.Input, c.Has("-a", "--append"))
		}
	case "cp", "mv", "ln", "install":
		if len(ops) != 2 {
			return
		}
		from, to := full(ops[0].Text), full(ops[1].Text)
		if from == "" || to == "" {
			return
		}
		if a, ok := alias[from]; ok {
			from = a
		}
		if t, ok := wrote[from]; ok {
			wrote[to] = t
		} else {
			alias[to] = from
		}
	}
}

// stdinFiles finds the files that command i reads as its standard input.
func stdinFiles(cmds []shell.Command, i int, add func(string)) {
	c := &cmds[i]
	for _, r := range c.Redirs {
		if r.Op == "<" || r.Op == "<>" {
			add(r.Target.Text)
		}
	}
	for k := range cmds {
		if p := &cmds[k]; p.Pipe == c.Pipe && p.Stage < c.Stage && p.Name() == "cat" {
			for _, o := range operands(p) {
				add(o.Text)
			}
		}
	}
}

// interpreterFile returns the script an interpreter is told to run. code is
// true if its options hold the code.
func interpreterFile(c *shell.Command, lang string) (file string, code bool) {
	for i := 1; i < len(c.Args); i++ {
		t := c.Args[i].Text
		switch {
		case t == "-" || t == shell.XArgs:
			return "", false
		case slices.Contains(fileCodeFlags[lang], t) || (lang == "perl" || lang == "ruby") && len(t) > 2 && t[0] == '-' && t[1] != '-' && !strings.ContainsRune("IrmM", rune(t[1])) && strings.HasSuffix(t, "e"):
			return "", true
		case lang == "python" && t == "-m":
			if i+1 < len(c.Args) {
				return strings.ReplaceAll(c.Args[i+1].Text, ".", "/") + ".py", false
			}
			return "", true
		case lang == "php" && t == "-f":
		case slices.Contains(fileValueFlags[lang], t):
			i++
		case strings.HasPrefix(t, "-"):
		case (lang == "deno" || lang == "bun") && t == "run":
		default:
			return t, false
		}
	}
	return "", false
}

// scriptPath makes p absolute. It returns "" if part of it is known only at
// run time.
func scriptPath(p, dir, cwd string) string {
	p = shell.Join(dir, p)
	if r, ok := strings.CutPrefix(p, "~"); ok {
		if homeDir == "" || r != "" && r[0] != '/' {
			return ""
		}
		p = homeDir + r
	}
	if strings.ContainsAny(p, "$`\x00*") || p == "" {
		return ""
	}
	if !filepath.IsAbs(p) {
		if cwd == "" {
			return ""
		}
		p = filepath.Join(cwd, p)
	}
	return filepath.Clean(p)
}

// languages says how to read a script. A file run by its own name says so in
// its first line. Without one a shell reads it, but a launcher such as uv may
// go by the end of the name, so then it is read both ways.
func languages(s scriptRef, b []byte) []string {
	if s.lang != "" {
		return []string{s.lang}
	}
	if !bytes.HasPrefix(b, []byte("#!")) {
		switch path.Ext(s.name) {
		case ".py":
			return []string{"sh", "python"}
		case ".js":
			return []string{"sh", "node"}
		}
		return []string{"sh"}
	}
	l, _, _ := bytes.Cut(b[2:], []byte("\n"))
	for _, f := range strings.Fields(string(l)) {
		n := path.Base(f)
		switch {
		case shell.IsShell(n):
			return []string{"sh"}
		case isInterpreter(n):
			return []string{family(n)}
		}
	}
	return []string{"other"}
}

// pieces returns the parts of a file that run. cut says that src is the start
// and the end of a longer file.
func pieces(lang, src string, args []string, cut bool) []piece {
	switch lang {
	case "make":
		return makeRecipes(src, args)
	case "npm":
		// npm takes the key as it is written, and skips a value that is no text.
		var p, scripts map[string]json.RawMessage
		if json.Unmarshal([]byte(strings.TrimPrefix(src, "\ufeff")), &p) != nil || json.Unmarshal(p["scripts"], &scripts) != nil {
			return nil
		}
		var out []piece
		for _, a := range args {
			t := ""
			if json.Unmarshal(scripts[a], &t); t != "" {
				out = append(out, piece{"sh", t, max(0, strings.Index(src, `"`+a+`"`))})
			}
		}
		return out
	}
	if cut {
		return []piece{{lang, src[:maxScriptBytes], 0}, {lang, src[maxScriptBytes:], maxScriptBytes}}
	}
	return []piece{{lang, src, 0}}
}

// npmVerbs are the commands of npm, yarn, pnpm and bun that run scripts of
// package.json.
var npmVerbs = map[string][]string{
	"run": nil, "run-script": nil, "rum": nil, "urn": nil, "test": {"test"}, "t": {"test"}, "tst": {"test"}, "start": {"start"}, "stop": {"stop"}, "restart": {"restart", "stop", "start"},
	"install": npmInstall, "i": npmInstall, "ci": npmInstall, "add": npmInstall, "it": append([]string{"pretest", "test", "posttest"}, npmInstall...), "install-test": append([]string{"pretest", "test", "posttest"}, npmInstall...),
	"publish": npmPublish, "pack": npmPublish,
}

var (
	npmInstall = []string{"preinstall", "install", "postinstall", "prepublish", "preprepare", "prepare", "postprepare"}
	npmPublish = []string{"prepublishOnly", "prepack", "prepare", "postpack", "publish", "postpublish"}
)

// npmScripts lists the scripts in package.json that c runs, and the folders
// of the workspaces it names. An option may take the next word as its value
// (npm --loglevel silent run x), so every word that could be a script's name
// is tried; one that is not in the file does nothing.
func npmScripts(c *shell.Command, dir *string) (names, workspaces []string) {
	var ops []string
	ignore := false
	workspace := func(w string) {
		workspaces = append(workspaces, w, "packages/"+path.Base(w))
	}
	for i := 1; i < len(c.Args); i++ {
		t, v, joined := strings.Cut(c.Args[i].Text, "=")
		next := func() string {
			if !joined && i+1 < len(c.Args) {
				i++
				return c.Args[i].Text
			}
			return v
		}
		switch {
		case t == "--":
			i = len(c.Args)
		case t == "--prefix" || t == "-C" || t == "--dir" || t == "--cwd":
			*dir = shell.Join(*dir, next())
		case t == "-w" && c.Name() != "npm" || t == "--workspace-root": // pnpm: in the main folder
		case t == "-w" || t == "--workspace" || t == "--filter" || t == "-F" || t == "workspace" && c.Name() == "yarn" && len(ops) == 0:
			workspace(next())
		case t == "--ignore-scripts":
			ignore = v != "false" && (i+1 >= len(c.Args) || c.Args[i+1].Text != "false")
		case !strings.HasPrefix(t, "-"):
			ops = append(ops, c.Args[i].Text)
		}
	}
	runs := func(scripts []string) {
		for _, n := range scripts {
			if ignore { // only the script itself runs
				names = append(names, n)
			} else {
				names = append(names, "pre"+n, n, "post"+n)
			}
		}
	}
	at := slices.IndexFunc(ops, func(o string) bool { _, ok := npmVerbs[o]; return ok })
	switch {
	case at >= 0:
		switch verb := ops[at]; {
		case npmVerbs[verb] == nil:
			runs(ops[at+1:])
		case slices.Contains([]string{"test", "t", "tst", "start", "stop", "restart"}, verb):
			runs(npmVerbs[verb])
		case ignore && (verb == "it" || verb == "install-test"):
			names = []string{"test"}
		case !ignore:
			names = npmVerbs[verb]
		}
		if at > 0 && c.Name() != "npm" { // yarn build test
			runs(ops[:at])
		}
	case c.Name() == "npm":
	case len(ops) == 0 && c.Name() == "yarn":
		if !ignore {
			names = npmInstall
		}
	default:
		runs(ops)
	}
	return names, workspaces
}
