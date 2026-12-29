// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package rules

import (
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/aiaiowe/sensor/internal/hook"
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
	maxNamedFiles  = 128 // of those that the command itself names, as in for f in *.sh
	maxScriptDepth = 3   // a script that runs a script that runs a script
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
	BashLiveChange:     ActionAsk,
	EgressGitOwner:     ActionAsk,
	BashCommandOrigin:  ActionAsk,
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
	cut     bool   // there are more files than are followed
	changed bool   // a tool such as sed changes the text before it runs
	path    string // absolute, or "" if unknown
	name    string // as the command spells it
	lang    string // "sh", the name of an interpreter, "make", "npm", or "" for whatever the file says
	args    []string
	given   []string // the words behind its name, for the check of git pushes
	sure    bool     // it gets no others
	inline  bool     // it stands in for the text after -c or -e
	cwd     string   // where it runs
	text    *string  // the content, if the same command wrote the file
	// depth is 1 for a file that the command itself runs.
	depth int
	// startup: it is one of the person's shell start-up files, or one of
	// those runs it.
	startup bool
	// moved is what the command line and the scripts above can change about
	// where a command in it goes.
	moved func() move
	// sourcedBy is the command line that reads it with source, and sourced
	// are the paths of all files that it reads so. Empty if one is not known.
	sourcedBy string
	// by is the command that runs it, by its place in the line.
	by      int
	sourced []string
}

// scriptWalk follows the scripts of one tool call.
type scriptWalk struct {
	e     *Engine
	st    *engineState
	r     *Result
	env   hook.Env
	seen  map[string]bool
	read  map[string]readBefore // by path
	queue []scriptRef
	total int
	// missed is a file that the command runs and that a limit left unread.
	missed string
	// unread is a file that the command runs and that holds shell text which
	// could not be read, or more commands than are read.
	unread string
	until  time.Time
	// given is how the command line runs the file at a path. For display.
	given func(path string) func() []scriptRun
	// live are the files that hold a live change.
	live map[string]bool
	// git finds where pushes go, once the scripts are read.
	git *gitLook
}

func (e *Engine) checkScripts(st *engineState, env hook.Env, r *Result, cmds []shell.Command, cwd, line string, look *gitLook) {
	if st.cfg.ScriptsOff {
		return
	}
	until := time.Now().Add(scriptTime)
	w := &scriptWalk{e: e, st: st, r: r, env: env, seen: map[string]bool{}, read: map[string]readBefore{}, until: until, live: map[string]bool{}, git: look}
	w.inline(cmds, "")
	refs := scriptsRun(cmds, cwd, until)
	moved := sync.OnceValue(func() move { return movesTarget(cmds, line) })
	for i := range refs {
		refs[i].moved = moved
	}
	// Worked out only if a live change is found, so that it takes no time from
	// reading the scripts.
	exported := sync.OnceValue(func() map[string]string { return exportsOf(cmds, line) })
	w.given = func(path string) func() []scriptRun {
		return sync.OnceValue(func() []scriptRun {
			var of []scriptRef
			for _, s := range refs {
				if s.path == path && !s.cut && !s.inline {
					of = append(of, s)
				}
			}
			return runsOf(cmds, of, line, exported)
		})
	}
	// Other scripts run in a shell of their own and cannot call its functions.
	var sourced []string
	for i := range cmds {
		if n := cmds[i].Name(); (n == "source" || n == ".") && len(cmds[i].Args) > 1 {
			sourced = append(sourced, cmds[i].Args[1].Text)
		}
	}
	var paths []string
	for _, n := range sourced {
		k := slices.IndexFunc(refs, func(f scriptRef) bool { return f.name == n && f.path != "" && f.text == nil })
		if k < 0 {
			paths = nil
			break
		}
		paths = append(paths, refs[k].path)
	}
	for i := range refs {
		if slices.Contains(paths, refs[i].path) && slices.Contains(sourced, refs[i].name) {
			refs[i].sourcedBy, refs[i].sourced = line, paths
		}
	}
	w.add(refs, 1)
	// The files that the command names come first, so that a script cannot
	// use up the limits before the next one is read.
	named := 0 // files read that the command itself names
	for len(w.queue) > 0 {
		s := w.queue[0]
		w.queue = w.queue[1:]
		if s.depth == 1 {
			named = len(r.Scripts)
		}
		inner := len(r.Scripts) - named
		deep := s.depth > maxScriptDepth
		if named >= maxNamedFiles || inner >= maxScriptFiles || w.total >= maxScriptTotal || time.Now().After(w.until) || deep {
			r.Scripts = append(r.Scripts, Script{Path: s.path, State: scriptSkipped})
			// Many files that the command names could use up the limits before
			// those that they run.
			if s.depth == 1 || named > maxScriptFiles && !deep {
				w.missed = cmp.Or(w.missed, s.name)
			}
			break
		}
		w.judge(s)
	}
	w.nameScripts(cmds, refs)
	w.git.runLater()
	if w.missed != "" {
		e.unread(st, r, w.missed, scriptsReason, scriptsAdvice)
	} else if w.unread != "" {
		e.unread(st, r, w.unread, partReason, partAdvice)
	}
}

// add queues the files that a command or a script at the level above runs.
func (w *scriptWalk) add(refs []scriptRef, depth int) {
	for i := 0; i < len(refs); i++ {
		s := refs[i]
		if s.cut {
			if depth == 1 {
				w.missed = cmp.Or(w.missed, s.name)
			}
			continue
		}
		// In a script, a pattern in the place of a command is nearly always
		// something else, such as a label of a case.
		if s.text == nil && strings.ContainsAny(s.path, "*?[") && (depth == 1 || s.lang != "") {
			files, more := globFiles(s.path, w.e.SkipScript, time.Until(w.until))
			if more && depth == 1 {
				w.missed = cmp.Or(w.missed, s.name)
			}
			for _, p := range files {
				g := s
				g.path, g.name = p, path.Join(path.Dir(s.name), path.Base(p))
				refs = append(refs, g)
			}
		}
		text := ""
		if s.text != nil {
			text = "text " + sha256Hex([]byte(*s.text))
		}
		key := text + "\x00" + s.cwd + "\x00" + s.path + "\x00" + s.lang + "\x00" + strings.Join(s.args, "\x01") + fmt.Sprint(s.changed, s.inline, s.given, s.sure)
		if w.e.Targets != nil && !w.e.Targets.Empty() && s.moved != nil {
			key += fmt.Sprint(s.moved()) // a trusted target counts from one place only
		}
		if (s.path == "" || strings.Contains(s.path, "*")) && s.text == nil || w.seen[key] {
			continue
		}
		w.seen[key] = true
		s.depth = depth
		w.queue = append(w.queue, s)
	}
}

func (w *scriptWalk) judge(s scriptRef) {
	var text []byte
	var part linePart
	info := Script{Path: s.path, State: scriptJudged}
	if s.text != nil {
		text = []byte(*s.text)
	} else if b, ok := w.read[s.path]; ok && s.lang != "" {
		// Again, from another folder or in another language. It counts once
		// towards the limits.
		w.pieces(s, b.text, b.part, b.at)
		return
	} else {
		text, part, info.State = readScript(s.path, s.lang != "", w.e.SkipScript, time.Until(w.until))
	}
	whole := text
	if s.lang == "python" && len(text) > 16 && string(text[2:4]) == "\r\n" && bytes.IndexByte(text[4:16], 0) >= 0 {
		text, part, info.State = nil, linePart{}, scriptBinary // a .pyc file
	}
	if info.State == scriptMissing {
		return // the shell will say so
	}
	info.Bytes = len(text) + len(part.rest)
	if part.whole != nil {
		info.Bytes, info.SHA256 = len(part.whole), sha256Hex(part.whole)
	} else if len(text) > 0 {
		info.SHA256 = sha256Hex([]byte(withPart(string(text), string(part.rest))))
	}
	at := len(w.r.Scripts)
	w.r.Scripts = append(w.r.Scripts, info)
	w.total += len(text)
	if s.text == nil && s.lang != "" {
		w.read[s.path] = readBefore{whole, part, at}
	}
	w.pieces(s, text, part, at)
}

// readBefore is a file that was read, and its place in Result.Scripts.
type readBefore struct {
	text []byte
	part linePart
	at   int
}

// pieces judges the text of a script, which is Result.Scripts[at]. part is as
// in readParts.
func (w *scriptWalk) pieces(s scriptRef, text []byte, part linePart, at int) {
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
		if lang != "sh" && lang != "make" && lang != "npm" && !time.Now().After(w.until) {
			w.packed(s, lang, src, part, at)
		} else if part.whole != nil {
			w.missed = cmp.Or(w.missed, s.name) // a slow source map
		}
	}
	if time.Now().After(w.until) {
		w.r.Scripts[at].State = scriptCut
		if s.depth == 1 {
			w.missed = cmp.Or(w.missed, s.name)
		}
	}
}

// packed asks about code that is mostly encoded text and runs what it makes of
// it, unless an earlier rule has named this file for that already. It also
// judges the sources in a source map, which the code could read and run.
func (w *scriptWalk) packed(s scriptRef, lang, src string, part linePart, index int) {
	if part.whole != nil {
		src = string(part.whole)
	} else {
		src = withPart(src, string(part.rest))
	}
	long := len(src) > maxScriptBytes
	if isJavaScript(lang) {
		var sources string
		if src, sources = takeMaps(src); sources != "" {
			in := s
			in.name, in.depth = s.name+", source map", s.depth+1
			sources, _ = startAndEnd(sources)
			for _, p := range pieces(lang, sources, nil, len(sources) > maxScriptBytes) {
				if time.Now().After(w.until) {
					w.missed = cmp.Or(w.missed, s.name)
					return
				}
				w.piece(in, p, sources, len(sources) > maxScriptBytes, index)
			}
		}
	}
	var gap int
	src, gap = startAndEnd(src)
	named := func(t Trigger) bool { return strings.Contains(t.Text, "  ("+s.name+" ") }
	if slices.ContainsFunc(w.r.Hits, func(h Hit) bool { return h.RuleID == BashObfuscated && slices.ContainsFunc(h.Found, named) }) {
		return
	}
	p, ok := packed(lang, src)
	reason := packedReason
	if !ok {
		if p.word, p.at, ok = scrambled(lang, src); !ok {
			return
		}
		reason = scrambledReason
	}
	line := func(at int) string {
		if at < maxScriptBytes || gap == 0 && (!long || part.whole != nil) {
			return fmt.Sprintf("line %d", 1+strings.Count(src[:at], "\n"))
		}
		return "near the end"
	}
	n := len(w.r.Hits)
	w.e.scriptHit(w.st, w.r, BashObfuscated, scriptActions[BashObfuscated])
	if len(w.r.Hits) > n {
		w.r.Hits[n].Reason = reason
	}
	if reason == scrambledReason {
		w.r.found(BashObfuscated, Trigger{KindCommand, fmt.Sprintf("scrambled code: %s  (%s %s)", p.word, s.name, line(p.at))})
		return
	}
	// Not the line: what comes before the match may be a password, which would
	// not be recognised without its start.
	what := "encoded text or a list"
	if strings.Contains(src[max(0, p.from-128):min(len(src), p.from+128)], mapMark) {
		what = "a source map that does not look like one"
	}
	w.r.found(BashObfuscated, Trigger{KindCommand, fmt.Sprintf("%s, with %d KB of %s from %s  (%s %s)", p.word, max(1, p.size>>10), what, line(p.from), s.name, line(p.at))})
}

// inline looks for packed code that a command holds itself: node -e '...', a
// here-document, or echo '...' | node. in is the script that the command is in.
func (w *scriptWalk) inline(cmds []shell.Command, in string) {
	n := 0
	for i := range cmds {
		code, lang := inlineCode(&cmds[i])
		if code == "" && i > 0 { // node <(echo '...')
			if c := launched(&cmds[i]); isInterpreter(c.Name()) && slices.ContainsFunc(c.Args, func(a shell.Word) bool { return strings.HasPrefix(a.Text, "/dev/fd/") }) {
				k := i - 1
				if k > 0 && cmds[k].Again { // the same command, read another way
					k--
				}
				code, lang = cmds[k].Text()+"\n"+cmds[k].Heredoc, family(c.Name())
			}
		}
		if len(code) < minScrambled {
			continue
		}
		if time.Now().After(w.until) {
			w.missed = cmp.Or(w.missed, cmp.Or(in, cmds[i].Name()))
			return
		}
		s := scriptRef{name: "inline code", lang: lang, depth: maxScriptDepth}
		if n++; n > 1 {
			s.name += fmt.Sprintf(" no. %d", n)
		}
		if in != "" {
			s.name = in + ", " + s.name
		}
		w.packed(s, lang, code, linePart{}, -1)
	}
}

// inlineCode is the code that c gives to an interpreter without a file.
func inlineCode(c *shell.Command) (code, lang string) {
	c = launched(c)
	if len(c.Args) == 0 || !isInterpreter(c.Name()) {
		return "", ""
	}
	switch lang = family(c.Name()); lang {
	case "pwsh", "powershell", "iex", "invoke-expression":
		return "", ""
	}
	file, args := interpreterFile(c, lang)
	for i, a := range c.Args[1:] {
		// --eval=..., -c with the code right behind it, deno eval.
		if len(a.Text) >= minPacked && (a.Text[0] == '-' || i > 0 && lang == "deno" && file == "eval") {
			return a.Text, lang
		}
	}
	switch {
	case file == "/dev/stdin" || file == "/dev/fd/0" || file == "/proc/self/fd/0":
	case file != "":
		return "", ""
	case args:
		var b strings.Builder
		at := 1
		for ; at < len(c.Args) && !isCodeFlag(lang, c.Args[at].Text); at++ {
		}
		for _, a := range c.Args[min(at+1, len(c.Args)):] {
			b.WriteString(a.Text + "\n")
		}
		return b.String(), lang
	}
	return cmp.Or(c.Input, c.Heredoc), lang
}

// launched is the interpreter that npx and the like start: npx -y tsx a.ts.
func launched(c *shell.Command) *shell.Command {
	if d := launches(c); d != nil && isInterpreter(d.Args[0].Text) {
		return d
	}
	return c
}

// launches is the program from a package that npx and the like start, or nil.
func launches(c *shell.Command) *shell.Command {
	i := 1
	switch c.Name() {
	case "npx", "bunx", "pnpx":
	case "npm", "pnpm", "yarn", "bun":
		if len(c.Args) < 3 {
			return nil
		}
		switch c.Args[1].Text {
		case "exec", "x", "dlx":
			i = 2
		default:
			if c.Name() != "yarn" {
				return nil
			}
		}
	default:
		return nil
	}
	for ; i < len(c.Args); i++ {
		t := c.Args[i].Text
		if t == "-p" || t == "--package" {
			i++
			continue
		}
		if strings.HasPrefix(t, "-") {
			continue
		}
		d := *c
		d.Args = slices.Clone(c.Args[i:])
		d.Args[0].Text, _, _ = strings.Cut(t, "@") // npx tsx@4 a.ts
		if t == "@ngrok/ngrok" || strings.HasPrefix(t, "@ngrok/ngrok@") {
			d.Args[0].Text = "ngrok"
		}
		return &d
	}
	return nil
}

// overCut reports that the line around at runs over the place where the middle
// of a long text was left out.
func overCut(s string, at int) bool {
	at = min(at, len(s))
	start := strings.LastIndexByte(s[:at], '\n') + 1
	end := strings.IndexByte(s[at:], '\n')
	if end < 0 {
		end = len(s) - at
	}
	return start <= maxScriptBytes && at+end >= maxScriptBytes
}

// startAndEnd leaves out the middle of a long text, as for a long file. gap is
// how much that is.
func startAndEnd(s string) (string, int) {
	if n := len(s) - maxScriptBytes - maxScriptTail; n > 0 {
		return s[:maxScriptBytes] + s[len(s)-maxScriptTail:], n
	}
	return s, 0
}

func isJavaScript(lang string) bool {
	switch lang {
	case "python", "ruby", "php", "perl", "other", "osascript", "sh", "make", "npm":
		return false
	}
	return true
}

const scrambledReason = "A tool has scrambled this script so that nobody can read what it does. Some makers protect paid software that way, and malware hides that way."

const packedReason = "Most of this script is encoded text or a long list, and it can run what it makes of that, so reading it may not show what it does."

// withPart puts the rest of a line, as in linePart, back in its place.
func withPart(text, part string) string {
	if part == "" {
		return text
	}
	return text[:maxScriptBytes] + part + text[maxScriptBytes:]
}

// piece is a part of a script that runs, in one language.
type piece struct {
	lang, text string
	at         int // where it starts in the file
}

// idle finds the functions of a file that the command line reads with source,
// and that neither it nor the other files that it reads so call.
func (w *scriptWalk) idle(s scriptRef, t shellText) [][2]int {
	line, ok := readShell(s.sourcedBy)
	all := []shellText{t, line}
	for _, p := range s.sourced {
		if p == s.path {
			continue
		}
		b, _, state := readScript(p, true, w.e.SkipScript, time.Until(w.until))
		if state != scriptJudged || len(b) > maxScriptBytes || len(all) > maxNamedFiles {
			return nil
		}
		o, whole := readShell(string(b))
		ok = ok && whole
		all = append(all, o)
	}
	if !ok || !t.whole() {
		return nil
	}
	for k, o := range all {
		if k != 1 && slices.ContainsFunc(scriptsRun(o.Commands, s.cwd, w.until), func(f scriptRef) bool {
			_, err := os.Stat(f.path) // another file could call its functions
			return f.path != "" && err == nil
		}) {
			return nil
		}
	}
	return onlyDefined(all)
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
		// The line where the middle was left out may hold half a password,
		// which nobody would recognise.
		if cut && overCut(src, p.at+at) {
			t.Text = "a long line that is not shown"
		}
		t.Text = fmt.Sprintf("%s  (%s %s)", cutText(t.Text), s.name, where)
		w.r.found(id, t)
	}
	// partly notes that not all of the file was judged, and asks about it if
	// the command itself runs that file. near is the line where it stopped.
	partly := func(ask bool, near string) {
		if cut {
			near = ""
		}
		if index < 0 {
			return // code in the command itself
		}
		w.r.Scripts[index].State = scriptCut
		if ask && s.depth == 1 && w.unread == "" {
			if w.unread = s.name; near != "" {
				w.unread += ", stopped at: " + cutText(near)
			}
		}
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
	var whole shellText
	if p.lang == "sh" {
		// The shell skips a zero byte.
		whole = shellText{text: knowsItsFolder(strings.ReplaceAll(p.text, "\x00", ""), s.path)}
		whole.ScriptText = shell.ParseScript(whole.text)
		t := whole.ScriptText
		cmds = t.Commands
		if near := expandBraces(cmds); near != "" {
			partly(true, near)
		}
		// The first part of a long file may end inside a command, and the
		// last part start in one.
		broken := t.Unread != "" && (!cut || p.at == 0 && t.At < len(p.text)-longCommand)
		// Parts of a makefile that make itself fills in often do not read
		// as shell, and neither does a list that awk turns into commands.
		if t.Full || t.Unread != "" || t.Partly {
			partly(t.Full || broken && s.lang != "make" && !s.changed, t.Unread)
		}
	} else {
		for _, m := range codeMatches(p.text, placeOf(family(p.lang), s.inline, sensorFolder(s.cwd, ""), s.args)) {
			hit(m.id, m.at, Trigger{KindCommand, m.text})
		}
		for _, m := range flowMatches(family(p.lang), p.text, s.cwd) {
			hit(m.id, m.at, m.found)
		}
		calls, full := shell.CodeCommands(p.text)
		words := slices.Concat(deleteWords, decodeWords, secretWords)
		if opensShell(p.text) {
			words = append(words, "connect")
		}
		if full || slices.ContainsFunc(words, func(x string) bool { return strings.Count(p.text, x) > maxCodeLines }) {
			partly(true, "")
		}
		for _, c := range calls {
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
	moved := sync.OnceValue(func() move {
		m := movesTarget(cmds, p.text)
		if s.moved != nil {
			m = max(m, s.moved())
		}
		return m
	})
	var lives []liveCommand
	if !startup { // a function there is only defined, and people have many: k() { kubectl apply ...; }
		lives = w.e.liveCommands(w.st, cmds, moved, s.moved, w.env, true)
	}
	if len(s.sourced) > 0 && len(lives) > 0 && !cut {
		idle := w.idle(s, whole)
		lives = slices.DeleteFunc(lives, func(l liveCommand) bool {
			return slices.ContainsFunc(idle, func(b [2]int) bool { return b[0] <= l.c.At && l.c.At < b[1] })
		})
	}
	var fill func(string, int) string
	if len(lives) > 0 && s.depth == 1 && s.text == nil && p.lang == "sh" && !cut && p.at == 0 {
		fill = filler(w.given(s.path), cmds, p.text, whole.Funcs)
	}
	if len(lives) > 0 && s.path != "" {
		w.live[s.path] = true
	}
	for _, l := range lives {
		if fill != nil {
			at := l.c.At
			l.fill = func(v string) string { return fill(v, at) }
		}
		hit(BashLiveChange, l.c.At, Trigger{KindCommand, hideIn(l.c.Text(), []*shell.Command{l.c})})
		w.r.found(BashLiveChange, Trigger{KindTarget, l.c.Name() + ": " + targetOf(l, w.env, moved())})
		w.r.Steps = limitSteps(append(w.r.Steps, inScript(s.name, explainOne(l.c), l.fill)...))
	}
	if !startup {
		w.e.checkOrigin(w.st, w.r, cmds, s.cwd, func(c *shell.Command, t Trigger) {
			hit(BashCommandOrigin, c.At, t)
			w.r.Steps = limitSteps(append(w.r.Steps, inScript(s.name, explainOne(c), nil)...))
		})
		text, file := p.text, gitFile{path: s.path, args: s.given, known: s.sure}
		if p.lang == "sh" {
			text, file.shape = whole.text, &whole.ScriptText
		}
		w.git.later = append(w.git.later, func() {
			w.e.checkOwners(w.st, w.r, w.git.places(cmds, s.cwd, text, file), func(o gitPlace) {
				c := &cmds[o.at]
				hit(EgressGitOwner, c.At, Trigger{KindOwner, o.text()})
				w.r.Steps = limitSteps(append(w.r.Steps, inScript(s.name, explainOne(c), nil)...))
			})
		})
	}
	for _, m := range w.e.startsLater(w.st, cmds, s.cwd, w.until) {
		n := len(w.r.Hits)
		if hit(m.id, m.at, m.found); m.start && len(w.r.Hits) > n {
			w.r.Hits[n].Reason = startReason
		}
	}
	if set != nil {
		w.e.checkSystem(w.st, w.r, set, systemPackages(cmds, intel.Host, false))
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
	w.inline(cmds, s.name)
	next := scriptsRun(cmds, s.cwd, w.until)
	for i := range next {
		next[i].startup, next[i].moved = startup, moved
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

// passTools print what they read, or some of it.
var passTools = append([]string{"tac", "nl", "egrep", "fgrep", "gsed", "ghead", "gtail", "envsubst", "tee", "dd"}, textTools...)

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
	s, more, _ := strings.Cut(strings.TrimSpace(HidePasswords(s)), "\n")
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
	start bool // a file that starts something when a project is opened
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
		j.codeOpens()
		j.hostChanges()
		j.guard()
		j.gitPush(protected)
		// Start-up files put saved logins in variables, as our own README
		// says to do with the token. Every shell has run them already.
		inVariable := kept[c.Pipe] && !slices.ContainsFunc(byPipe[c.Pipe], func(o *shell.Command) bool {
			return !slices.Contains(textTools, o.Name())
		})
		if p := cmp.Or(j.readsCredential(), j.opensStore()); p != "" && !inVariable {
			f.addFound(SecretPathAccess, KindFile, p)
		}
		j.startsLaterToo()
		if isInterpreter(c.Name()) {
			for _, t := range append(texts(c.Args[1:]), c.Heredoc) {
				for _, m := range codeMatches(t, codePlace{inside: j.inOwnFolder()}) {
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
				out = append(out, scriptFound{id: id, at: c.At, found: t})
			}
		}
	}
	for _, t := range takesKeyFolders(cmds, cwd, until) {
		out = append(out, scriptFound{id: SecretPathAccess, at: cmds[t.at].At, found: Trigger{KindFile, t.folder}})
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
			return j.isDisk(strings.TrimPrefix(w, "of=")) || j.makesOn(w) && (c.Name() == "mke2fs" || c.Name() == "mkswap") || reDrive.MatchString(w) || strings.HasPrefix(c.Name(), "disk")
		})
	case BashDataLoss: // test containers and clusters
		return !slices.Contains([]string{"docker", "docker-compose", "podman", "kubectl", "oc", "helm"}, c.Name())
	case HostPersistence: // a person's own start-up files, not a server's services
		if t.Kind != KindFile && t.Kind != KindRemoved {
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

// opensShell reports code that may tie a shell to a connection.
func opensShell(s string) bool {
	return strings.Contains(s, "socket") && (strings.Contains(s, "dup2") || strings.Contains(s, "pty") || strings.Contains(s, "/bin/"))
}

// longCommand is more than a here-document or a string in a script takes.
const longCommand = 32 << 10

const maxCodeLines = 1024 // looked at for each group of words

// linesWith returns where the lines that hold any of words start, in order. In
// a very long line it is a place a little before the word.
func linesWith(s string, words ...string) (out []int) {
	for _, w := range words {
		for at, n := 0, 0; n < maxCodeLines; {
			i := strings.Index(s[at:], w)
			if i < 0 {
				break
			}
			i += at
			back := max(0, i-maxLine/2)
			start := back + strings.LastIndexByte(s[back:i], '\n') + 1
			if start == back && back > 0 {
				start = i - maxLine/8
			}
			if start == 0 || s[start-1] == '\n' {
				n++ // the parts of a long line are few and don't count
			}
			out = append(out, start)
			// The next line, or the next part of this one.
			rest := min(len(s), max(i+len(w), start+maxLine/2))
			if end := strings.IndexByte(s[i:rest], '\n'); end >= 0 {
				rest = i + end + 1
			}
			at = rest
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

const maxLine = 4 << 10

// lineFrom is the line that starts at at, cut if it is very long.
func lineFrom(s string, at int) string {
	l, _, _ := strings.Cut(s[at:min(len(s), at+maxLine)], "\n")
	return l
}

// codeMatches finds what code in Python, Node, Ruby and the like does with
// its own calls. The commands it starts are judged as commands. place is where
// it runs and what it is given.
func codeMatches(s string, place codePlace) (out []codeMatch) {
	add := func(id string, at int, l string) {
		if l = strings.TrimSpace(l); !strings.HasPrefix(l, "#") && !strings.HasPrefix(l, "//") {
			out = append(out, codeMatch{id, l, at})
		}
	}
	looked := map[string]int{}
	for _, at := range linesWith(s, deleteWords...) {
		l := lineFrom(s, at)
		for _, m := range reFileDelete.FindAllStringSubmatch(l, 8) {
			if reWholeHome.MatchString(m[1]) || holdsHome(s[:at], m[1], looked) {
				add(BashDestructive, at, l)
			}
		}
	}
	for _, at := range linesWith(s, decodeWords...) {
		if l := lineFrom(s, at); reFileDecode.MatchString(l) {
			add(BashObfuscated, at, l)
		}
	}
	if writesOwnFiles(s, place) {
		// The line that names the folder, but not a remark about it.
		n := len(out)
		for _, at := range linesWith(s, ".aiaiowe") {
			if add(GuardTamper, at, lineFrom(s, at)); len(out) > n {
				break
			}
		}
		if len(out) == n {
			out = append(out, codeMatch{GuardTamper, "a write to ~/.aiaiowe, whose path is not in the script", max(0, strings.Index(s, "argv"))})
		}
	}
	if joinsShell(s) {
		at := max(strings.Index(s, "TCPSocket"), strings.Index(s, "stdin"), strings.Index(s, "stdio"))
		add(BashReverseShell, at, lineFrom(s, at))
	} else if opensShell(s) {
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

// flowMatches finds what needs a value to be followed through the code of a
// script file: a command that arrives over a connection, a credential file or
// a start-up file whose name is in a variable.
func flowMatches(lang, s, cwd string) (out []scriptFound) {
	if at, ok := remoteShell(lang, s); ok {
		out = append(out, scriptFound{id: BashReverseShell, at: at, found: Trigger{KindCommand, callName(s, at)}})
	}
	if lang == "osascript" {
		if loc := reLogItem.FindStringIndex(s); loc != nil {
			out = append(out, scriptFound{id: HostPersistence, at: loc[0], found: Trigger{KindCommand, strings.TrimSpace(s[loc[0]:loc[1]])}})
		}
		return out
	}
	for _, f := range codeFiles(lang, s, "", cwd) {
		if onlyIfLost(f.id) || reDNSFile.MatchString(strings.ToLower(f.path)) { // asked about in the command itself, not in scripts
			continue
		}
		kind := KindFile
		if f.id == HostPersistence {
			// As for a shell script: a person's own files, not a server's.
			if p, _ := normal(f.path, "", cwd); strings.HasPrefix(p, "/") && !strings.Contains(p, ".git/") {
				continue
			}
			if f.removed {
				kind = KindRemoved
			}
		}
		out = append(out, scriptFound{id: f.id, at: f.at, found: Trigger{kind, f.path}})
	}
	return out
}

// callName is the call that starts at at, without what stands in its
// brackets: that may hold a password, which the agent has not seen yet.
func callName(s string, at int) string {
	n, _, _ := strings.Cut(strings.TrimSpace(lineFrom(s, at)), "(")
	if n = strings.TrimSpace(n); len(n) > 40 || strings.ContainsAny(n, " '\"`") {
		n = reFirstWord.FindString(n)
	}
	return n + "(...)"
}

var reFirstWord = regexp.MustCompile(`^[\w.$]{0,40}`)

// holdsHome reports whether arg starts with a variable that the code before
// it set to the whole home folder: d = Path.home(); shutil.rmtree(d). looked
// says up to where each name was looked for before.
func holdsHome(before, arg string, looked map[string]int) bool {
	n := reName.FindStringSubmatch(arg)
	if n == nil {
		return false
	}
	for from := looked[n[1]]; from < len(before); {
		i := strings.Index(before[from:], n[1])
		if i < 0 {
			break
		}
		i += from
		from = i + len(n[1])
		back := max(0, i-maxLine/2)
		at := back + strings.LastIndexAny(before[back:i], "\n;") + 1
		l, _, _ := strings.Cut(strings.TrimSpace(lineFrom(before, at)), ";")
		for _, k := range []string{"const ", "let ", "var "} {
			l = strings.TrimPrefix(l, k)
		}
		if v, ok := strings.CutPrefix(l, n[1]); ok {
			if v, ok = strings.CutPrefix(strings.TrimSpace(v), "="); ok && reWholeHome.MatchString(strings.TrimSpace(v)) {
				looked[n[1]] = i // the next one finds it at once
				return true
			}
		}
	}
	looked[n[1]] = len(before)
	return false
}

// ---- which files a command runs ----

// fileValueFlags are the interpreter options whose value is the next word, and
// fileCodeFlags those that hold the code itself, so that no file is run.
var (
	fileValueFlags = map[string][]string{
		"python": {"-W", "-X", "--check-hash-based-pycs"}, "node": {"-r", "--require", "--import", "--loader", "--experimental-loader", "--env-file", "-C", "--conditions", "--title", "--project", "-P", "--tsconfig", "--compiler-options", "-O"},
		"perl": {"-I"}, "ruby": {"-I", "-r", "-C"}, "php": {"-c", "-d", "-z"}, "deno": {"--config", "-c", "--preload", "--import", "--require"}, "osascript": {"-l"}, "bun": {"-r", "--preload", "--require", "--import"},
	}
	fileCodeFlags = map[string][]string{
		"python": {"-c"}, "node": {"-e", "--eval", "-p", "--print", "-pe"}, "perl": {"-e", "-E"}, "ruby": {"-e"}, "php": {"-r"}, "osascript": {"-e"}, "bun": {"-e", "--eval"},
	}
)

// family is the interpreter without its version: python3.12 is python.
func family(name string) string {
	switch n := strings.TrimRight(name, "0123456789."); n {
	case "nodejs", "tsx", "ts-node":
		return "node"
	case "pypy":
		return "python"
	default:
		return n
	}
}

// maxCompared bounds the work on patterns that name files of the same command.
const maxCompared = 1 << 18

// scriptsRun lists the script files that cmds run, in order.
func scriptsRun(cmds []shell.Command, cwd string, until time.Time) (out []scriptRef) {
	wrote := map[string]string{}   // files this command line writes, with known content
	alias := map[string][]source{} // and copies of files on disk
	copied := map[source]bool{}    // those already in out
	compared := 0                  // names compared with a pattern
	for i := range cmds {
		c := &cmds[i]
		if i%16 == 15 && time.Now().After(until) {
			return append(out, scriptRef{name: c.Name(), cut: true})
		}
		if len(c.Args) == 0 {
			continue
		}
		dir := c.Dir
		full := func(p string) string { return scriptPath(p, dir, cwd) }
		asCode := false // the text of the file follows -c or -e
		add := func(p, lang string, args ...string) {
			s := scriptRef{path: full(p), name: p, lang: lang, args: args, inline: asCode, cwd: scriptPath(".", dir, cwd), by: i}
			if at := slices.IndexFunc(c.Args, func(w shell.Word) bool { return w.Text == p }); at >= 0 {
				s.given = texts(c.Args[at+1:])
				s.sure = at < 3 && !slices.Contains([]string{"xargs", "parallel", "find"}, c.Name())
			}
			out = append(out, s)
			if s.path == "" {
				return
			}
			// The file on disk counts as well: the command that would have
			// replaced it may not run (false && cp a b).
			at := s.path
			from := alias[at]
			// A copy of the folder that it is in: cp -r a b; sh b/x.sh.
			for d := path.Dir(at); len(alias) > 0 && len(d) > 1; d = path.Dir(d) {
				for _, a := range alias[d] {
					from = append(from[:len(from):len(from)], source{a.path + at[len(d):], a.changed})
				}
			}
			if strings.ContainsAny(at, "*?[") {
				// Files that are not there yet: cp x.sh n.sh; sh n*.sh.
				if compared += len(alias) + len(wrote); compared > maxCompared {
					out = append(out, scriptRef{name: p, cut: true})
					return
				}
				pattern := goPattern(at)
				for _, n := range slices.Sorted(maps.Keys(alias)) {
					if ok, _ := path.Match(pattern, n); ok {
						from = append(from[:len(from):len(from)], alias[n]...)
					}
				}
				for _, n := range slices.Sorted(maps.Keys(wrote)) {
					if ok, _ := path.Match(pattern, n); ok {
						t, s := wrote[n], s
						s.text = &t
						out = append(out, s)
					}
				}
			}
			if len(alias[at]) >= maxNamedFiles {
				out = append(out, scriptRef{name: p, cut: true})
			}
			for _, a := range from {
				key := source{a.path + "\x00" + lang + "\x00" + s.cwd + "\x00" + strings.Join(args, "\x01") + fmt.Sprint(asCode), a.changed}
				if copied[key] {
					continue
				}
				copied[key] = true
				s.path, s.changed = a.path, a.changed
				out = append(out, s)
				// A link shows what is written later: ln -s a b; echo x > a.
				if t, ok := wrote[a.path]; ok && a.path != at {
					s.text = &t
					out = append(out, s)
					s.text = nil
				}
			}
			s.path, s.changed = at, false
			if t, ok := wrote[at]; ok {
				s.text = &t
				out = append(out, s)
			}
		}
		read := func(from []source, lang string, args ...string) {
			for _, f := range from {
				n := len(out)
				add(f.path, lang, args...)
				for k := n; k < len(out); k++ {
					out[k].changed = out[k].changed || f.changed
				}
			}
		}
		// within adds the files whose text code holds: "import os; $(cat x.py)".
		within := func(code, lang string, inline bool, args ...string) {
			ts, more := shell.Substitutions(code)
			asCode = inline
			for _, t := range ts {
				read(printed(t), lang, args...)
			}
			asCode = false
			if more {
				out = append(out, scriptRef{name: cutText(code), cut: true})
			}
		}
		// word adds the file that a word names, in each of its forms.
		word := func(w shell.Word, lang string, args ...string) {
			switch {
			case w.From != "":
				read(printed(w.From), lang, args...)
			case stdinNames[w.Text]:
				read(passes(cmds, i), lang, args...)
			case len(w.Values) > 0:
				for _, v := range w.Values {
					add(v, lang, args...)
				}
				if w.More {
					out = append(out, scriptRef{name: w.Text, cut: true})
				}
			default:
				add(w.Text, lang)
			}
		}
		// The text of eval, sh -c and $(...) is read as a script of its own,
		// where the output of a command stands as the first word.
		if t := c.Args[0].Text; strings.HasPrefix(t, "$(") && strings.HasSuffix(t, ")") {
			read(printed(t[2:len(t)-1]), "sh")
			continue
		}
		c = launched(c)
		name := c.Name()
		lang := family(name)
		switch {
		case shell.IsShell(name):
			if f, ok := c.ShellFile(); ok {
				word(f, "sh")
			} else if c.RunsStdin() {
				read(passes(cmds, i), "sh")
			}
		case name == "source" || name == ".":
			if n := 1; len(c.Args) > n {
				if c.Args[n].Text == "--" && len(c.Args) > n+1 {
					n++
				}
				word(c.Args[n], "sh")
			}
		case isInterpreter(name) && lang != "pwsh" && lang != "powershell" && lang != "iex":
			for _, p := range loadedFirst(c, lang) {
				addNames(add, p, lang)
			}
			f, code := interpreterFile(c, lang)
			switch {
			case lang == "node" && len(c.Args) > 2 && c.Args[1].Text == "--run":
				add("package.json", "npm", c.Args[2].Text)
			case f != "" && lang == "bun" && !strings.Contains(f, "."):
				addPackage(c, add, &dir)
			case f != "":
				if i := slices.IndexFunc(c.Args, func(w shell.Word) bool { return w.Text == f }); i > 0 && (c.Args[i].From != "" || len(c.Args[i].Values) > 0 || stdinNames[f]) {
					word(c.Args[i], lang, ownArgs(c.Args[i+1:])...)
				} else if after := ownArgs(c.Args[max(i, 0)+1:]); i > 0 && after != nil {
					addNames(func(p, lang string, _ ...string) { add(p, lang, after...) }, f, lang)
				} else {
					addNames(add, f, lang)
				}
			case code:
				var after []string
				if at := inlinePlace(c, false).args; slices.ContainsFunc(at, namesOwnFolder) {
					after = at
				}
				for _, a := range c.Args[1:] {
					within(a.Text, lang, true, after...)
				}
			default:
				var after []string
				if i := slices.IndexFunc(c.Args, func(w shell.Word) bool { return w.Text == "-" }); i > 0 {
					after = ownArgs(c.Args[i+1:])
				}
				read(passes(cmds, i), lang, after...)
				within(c.Heredoc, lang, false, after...)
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
			if v := c.Args[0].Values; len(v) > 0 {
				word(c.Args[0], "")
			} else if t := c.Args[0].Text; strings.Contains(t, "/") || slices.Contains([]string{".py", ".sh", ".js"}, path.Ext(t)) {
				add(t, "", ownArgs(c.Args[1:])...)
			}
		}
		noteWrites(cmds, i, full, wrote, alias)
	}
	return out
}

// ownArgs are the arguments of a script if one is a path in the sensor's
// folder: what the script does with it depends on its place. Otherwise nil.
func ownArgs(ws []shell.Word) []string {
	out := argTexts(ws)
	if !slices.ContainsFunc(out, namesOwnFolder) {
		return nil
	}
	return out
}

// argTexts are the texts of words. For a variable with several values, it is
// one in the sensor's folder, if there is one.
func argTexts(ws []shell.Word) []string {
	out := texts(ws)
	for i, w := range ws {
		if n := slices.IndexFunc(w.Values, namesOwnFolder); n >= 0 {
			out[i] = w.Values[n]
		}
	}
	return out
}

func namesOwnFolder(t string) bool {
	return strings.Contains(t, ".aiaiowe") && reSensorFolder.MatchString(t)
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
			if t == "run" || i > 1 && isCodeFlag(lang, c.Args[i-1].Text) {
				continue // node -e 1 -r ./p.js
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
func noteWrites(cmds []shell.Command, i int, full func(string) string, wrote map[string]string, alias map[string][]source) {
	c := &cmds[i]
	own := map[string]bool{} // files that c writes known text to
	// copies notes that to gets the content of the files from.
	copies := func(to string, from ...source) {
		if to = full(to); to == "" {
			return
		}
		for _, f := range from {
			if f.path = full(f.path); f.path == "" || f.path == to {
				continue
			}
			if t, ok := wrote[f.path]; ok {
				if own[to] { // next to what c itself writes there
					t = wrote[to] + "\n" + t
				}
				wrote[to] = t[:min(len(t), maxScriptBytes)]
			}
			old := alias[f.path]
			for _, a := range append(old[:len(old):len(old)], f) {
				a.changed = a.changed || f.changed
				if len(alias[to]) < maxNamedFiles && !slices.Contains(alias[to], a) {
					alias[to] = append(alias[to], a)
				}
			}
		}
	}
	put := func(p, text string, more bool) {
		if p = full(p); p == "" || text == "" {
			return
		}
		if more {
			text = wrote[p] + text
		}
		wrote[p] = text[:min(len(text), maxScriptBytes)]
		own[p] = true
	}
	for _, r := range c.Redirs {
		if strings.Contains(r.Op, ">") {
			put(r.Target.Text, c.Output(), r.Op == ">>")
			if r.Op != "<>" && slices.Contains(passTools, c.Name()) {
				copies(r.Target.Text, passes(cmds, i)...)
			}
		}
	}
	ops := operands(c)
	switch c.Name() {
	case "tee":
		for _, o := range ops {
			put(o.Text, c.Input, c.Has("-a", "--append"))
			copies(o.Text, passes(cmds, i)...)
		}
	case "dd":
		var from, to string
		for _, o := range ops {
			from, to = cmp.Or(from, cutPrefix(o.Text, "if=")), cmp.Or(to, cutPrefix(o.Text, "of="))
		}
		if copies(to, source{path: from}); from == "" {
			copies(to, passes(cmds, i)...)
		}
	case "cp", "mv", "ln", "install", "rsync":
		ops, into, folder := copyWords(c)
		if into != "" && !folder && len(ops) == 1 {
			for _, v := range append(ops[0].Values, ops[0].Text) {
				copies(into, source{path: v})
			}
		}
		if into != "" { // it may be a folder
			for _, o := range ops {
				for _, v := range append(o.Values, o.Text) {
					if strings.ContainsAny(path.Base(v), "*?[") {
						copies(into, source{path: path.Dir(v)})
					} else {
						copies(path.Join(into, path.Base(v)), source{path: v})
					}
				}
			}
		}
	}
}

// copyWords splits the words of cp, mv, ln, install and rsync into the files
// that they read and where those go. folder says that dst has to be a folder,
// because it is named first: cp -t dst a b.
func copyWords(c *shell.Command) (from []shell.Word, dst string, folder bool) {
	d := *c
	d.Args = nil
	for k := 0; k < len(c.Args); k++ {
		t := c.Args[k].Text
		if t == "--" { // only names from here
			d.Args = append(d.Args, c.Args[k:]...)
			break
		}
		if k > 0 && c.Name() != "rsync" && c.Name() != "scp" && len(t) > 1 && t[0] == '-' {
			if strings.HasPrefix(t, "--t") { // --target-directory, which may be cut short
				_, v, ok := strings.Cut(t, "=")
				if !ok && k+1 < len(c.Args) {
					k++
					v = c.Args[k].Text
				}
				dst, folder = v, true
				continue
			}
			if i := strings.IndexByte(t, 't'); i > 0 && t[1] != '-' && !strings.ContainsAny(t[1:i], "SmogZ") { // -rt dst, -tdst
				if dst, folder = t[i+1:], true; dst == "" && k+1 < len(c.Args) {
					k++
					dst = c.Args[k].Text
				}
				continue
			}
			if c.Name() == "install" && slices.Contains([]string{"-m", "-o", "-g", "--mode", "--owner", "--group"}, t) {
				k++ // without the values of options
				continue
			}
		}
		d.Args = append(d.Args, c.Args[k])
	}
	from = operands(&d)
	if !folder && len(from) > 1 {
		last := len(from) - 1
		from, dst = from[:last], from[last].Text
	}
	return from, dst, folder
}

func cutPrefix(s, prefix string) string {
	if v, ok := strings.CutPrefix(s, prefix); ok {
		return v
	}
	return ""
}

// stdinNames are the names of a command's own input.
var stdinNames = map[string]bool{"/dev/stdin": true, "/dev/fd/0": true, "/proc/self/fd/0": true}

// source is a file whose text a command passes on.
type source struct {
	path    string
	changed bool // by a tool such as sed
}

// sameTools print just what they read.
var sameTools = []string{"cat", "bat", "head", "tail", "tee", "dd"}

// changeTools may print something else than what they read.
var changeTools = []string{"sed", "gsed", "awk", "gawk", "cut", "tr", "grep", "egrep", "fgrep", "jq", "yq", "base64", "sort", "uniq", "tac", "nl", "envsubst"}

// printed lists the files that the shell text src prints, whole or in part:
// cat x.sh, or < x.sh.
func printed(src string) (out []source) {
	cmds, _ := shell.Parse(src)
	for i := range cmds {
		last := !slices.ContainsFunc(cmds, func(o shell.Command) bool { return o.Pipe == cmds[i].Pipe && o.Stage > cmds[i].Stage })
		if !last || cmds[i].Depth > 0 || slices.ContainsFunc(cmds[i].Redirs, func(r shell.Redir) bool {
			return strings.Contains(r.Op, ">") && r.Op != "<>" && r.Target.Text != "/dev/null" && r.Target.Text != "1"
		}) {
			continue
		}
		if n := cmds[i].Name(); n == "" || slices.Contains(passTools, n) {
			for _, p := range passes(cmds, i) {
				p.path = shell.Join(cmds[i].Dir, p.path)
				out = append(out, p)
			}
		}
	}
	return out
}

// passes lists the files whose text command i reads and may pass on: those it
// names, and those that the text tools before it in the pipeline name.
func passes(cmds []shell.Command, i int) (out []source) {
	c := &cmds[i]
	out = namesOf(c)
	// What stands between may change the text: cat x.sh | pv | sh.
	between, group := -1, false // the last stage that may
	if slices.Contains(changeTools, c.Name()) {
		between = c.Stage
	}
	// A group is in the pipeline with all it holds, (cat x.sh; echo) | sh, and
	// its own commands may start others, whose numbers are higher.
	for k := i - 1; k >= 0 && c.Stage > 0 && cmds[k].Pipe >= c.Pipe; k-- {
		p := &cmds[k]
		if p.Pipe > c.Pipe { // the group's later commands print into it too
			if p.Depth == c.Depth && slices.Contains(passTools, p.Name()) && !slices.ContainsFunc(p.Redirs, func(r shell.Redir) bool { return strings.Contains(r.Op, ">") && r.Op != "<>" }) {
				out = append(out, namesOf(p)...)
			}
			continue
		}
		if len(p.Args) == 0 && p.Stage < c.Stage {
			group = true // its end; the stages in it count from its own
		}
		if p.Stage >= c.Stage && !group {
			continue
		}
		if slices.Contains(passTools, p.Name()) {
			for _, f := range namesOf(p) {
				f.changed = f.changed || p.Stage < between
				out = append(out, f)
			}
		}
		if !slices.Contains(sameTools, p.Name()) {
			between = max(between, p.Stage)
		}
	}
	return out
}

// namesOf lists the files that c itself reads.
func namesOf(c *shell.Command) (out []source) {
	for _, r := range c.Redirs {
		if r.Op != "<" && r.Op != "<>" {
			continue
		}
		if r.Target.From != "" {
			out = append(out, printed(r.Target.From)...)
		} else {
			for _, v := range append(r.Target.Values, r.Target.Text) {
				out = append(out, source{path: v})
			}
		}
	}
	if slices.Contains(passTools, c.Name()) && c.Name() != "tee" {
		for _, o := range operands(c) {
			for _, v := range append(o.Values, o.Text) {
				if c.Name() == "dd" {
					v = cutPrefix(v, "if=")
				}
				out = append(out, source{path: v})
			}
		}
	}
	if slices.Contains(changeTools, c.Name()) {
		for k := range out {
			out[k].changed = true
		}
	}
	return out
}

// interpreterFile returns the script an interpreter is told to run. code is
// true if its options hold the code.
func interpreterFile(c *shell.Command, lang string) (file string, code bool) {
	for i := 1; i < len(c.Args); i++ {
		t := c.Args[i].Text
		switch {
		case t == "-" || t == shell.XArgs:
			return "", false
		case isCodeFlag(lang, t):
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
		case c.Name() == "tsx" && t == "watch":
		default:
			return t, false
		}
	}
	return "", false
}

// isCodeFlag reports an option whose value is the code to run.
func isCodeFlag(lang, t string) bool {
	return slices.Contains(fileCodeFlags[lang], t) || (lang == "perl" || lang == "ruby") && len(t) > 2 && t[0] == '-' && t[1] != '-' && !strings.ContainsRune("IrmM", rune(t[1])) && strings.HasSuffix(t, "e")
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
	if strings.ContainsAny(p, "$`\x00") || p == "" {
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
