// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package rules

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"net"
	"net/url"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/aiaiowe/sensor/internal/hook"
)

// appServers are the Claude app's own servers whose tools either do nothing
// that needs a question, or are judged below. Computer use is one of them: the
// app asks the person about each program, and keeps terminals to clicks and
// browsers to a view (https://code.claude.com/docs/en/desktop). A name counts
// only together with hook.Input.AppServer.
var appServers = append([]string{
	"ccd_directory", "ccd_session", "ccd_session_mgmt", "ccd_settings", "ccd_turn",
	"computer-use", "hearthbot", "ide", "mcp-registry", "memory", "scheduled-tasks", "session_info", "visualize",
}, hook.BrowserServers...)

// appTools are single tools of a server that holds others too.
var appTools = []string{"cowork__no_reply_needed", "cowork__present_files", "cowork__request_cowork_directory"}

// appSettings are tools of the Claude app that change what an agent may do
// without asking.
var appSettings = []string{
	"ccd_session_mgmt__set_session_permission_mode",
	"ccd_session_mgmt__set_remote_control",
	"ccd_settings__set_setting",
	"cowork__allow_cowork_file_delete",
}

// appLater are tools that make an agent start again later.
var appLater = []string{
	"scheduled-tasks__create_scheduled_task",
	"scheduled-tasks__update_scheduled_task",
	"scheduled-tasks__start_watching",
}

const (
	appToolReason    = "This tool belongs to the Claude app, but AIAIOWE does not know what it does."
	previewReason    = "This starts the command in .claude/launch.json, and AIAIOWE could not read all of that file."
	previewSkipped   = "This starts the command in .claude/launch.json. AIAIOWE stays out of this folder, because macOS would ask you about it, so it has not read the command."
	previewMissing   = "This starts the command in a .claude/launch.json that AIAIOWE did not find."
	previewSecret    = "Say yes if the command in .claude/launch.json is one you know."
	magicReason      = "This notebook cell starts something that AIAIOWE cannot read."
	previewAdvice    = "Open .claude/launch.json and look at the command before you say yes."
	previewEnvReason = "The variables in .claude/launch.json make the preview command run something other than what it says."
)

// checkMCPInput judges what a call to one of Claude's own servers does. It
// applies whoever the server belongs to: a borrowed name earns no less.
func (e *Engine) checkMCPInput(st *engineState, in *hook.Input, r *Result) {
	server, name := hook.MCPTool(in.ToolName)
	full := server + "__" + name
	var v any
	_ = json.Unmarshal(in.ToolInput, &v)
	switch {
	case slices.Contains(hook.BrowserServers, server):
		e.checkBrowser(st, in, name, v, r)
	case slices.Contains(appSettings, full):
		e.hit(st, r, GuardAgentSettings)
		r.found(GuardAgentSettings, Trigger{KindServer, full})
	case slices.Contains(appLater, full):
		e.hit(st, r, HostPersistence)
		r.found(HostPersistence, Trigger{KindServer, full})
	case full == "ide__executeCode":
		m, _ := v.(map[string]any)
		code, ok := m["code"].(string)
		if !ok {
			e.unread(st, r, full, appToolReason, "Say no unless you know what it does.")
			return
		}
		e.checkNotebook(st, in, code, r)
	case full == "remote-devices__device_bash":
		m, _ := v.(map[string]any)
		command, _ := m["command"].(string)
		e.asCommand(st, in, in.CWD, command, r)
	}
}

// asCommand judges a command that a tool other than Bash starts.
func (e *Engine) asCommand(st *engineState, in *hook.Input, cwd, command string, r *Result) {
	r.add(e.judgeCommand(st, in, cwd, command))
}

func (e *Engine) judgeCommand(st *engineState, in *hook.Input, cwd, command string) *Result {
	c, r := *in, &Result{}
	c.ToolName, c.CWD = "Bash", cwd
	c.ToolInput, _ = json.Marshal(map[string]string{"command": command})
	e.evalTool(st, &c, r)
	return r
}

// add joins what another part of the same call showed. The stricter answer to
// a rule wins, whichever came first.
func (r *Result) add(o *Result) {
	for _, h := range o.Hits {
		i := slices.IndexFunc(r.Hits, func(x Hit) bool { return x.RuleID == h.RuleID })
		if i < 0 {
			r.Hits = append(r.Hits, h)
			continue
		}
		old := r.Hits[i]
		if h.Action > old.Action {
			r.Hits[i] = h
			h = old
		}
		r.found(h.RuleID, h.Found...)
	}
	for _, x := range []struct{ to, from *[]string }{{&r.DestHosts, &o.DestHosts}, {&r.NewHosts, &o.NewHosts}, {&r.KnownHosts, &o.KnownHosts}} {
		for _, h := range *x.from {
			*x.to = appendUnique(*x.to, h)
		}
	}
	r.Scripts = append(r.Scripts, o.Scripts...)
	r.Unverified = r.Unverified || o.Unverified
}

func shellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// maxCellLines bounds how many shell lines of one cell are judged.
const maxCellLines = 4096

// reShellLine is a line of a notebook cell that a shell runs: !x, y = !x,
// %sx x. reMagic is another command to the notebook itself.
var (
	reShellLine = regexp.MustCompile(`(?m)^(?:.*?=)?[ \t]*(?:!!?|%(?:sx|system)[ \t])(.*)$`)
	reMagic     = regexp.MustCompile(`(?m)^(?:.*?=)?[ \t]*%([A-Za-z_]\w*)[ \t]*(.*)$`)
	reBareMagic = regexp.MustCompile(`^(?:sx|system|run|alias|time|timeit)[ \t]+[^=\s(.,]`)
	// Any use of the notebook's own shell object, except for a harmless magic.
	reNotebook  = regexp.MustCompile(`\b(?:get_ipython|InteractiveShell|run_cell\w*|run_code|run_(?:line|cell)_magic)\b(?:\(\)\.run_line_magic\W*(\w*))?`)
	rePrompt    = regexp.MustCompile(`(?m)^[ \t]*(?:(?:>>>|\.\.\.+:?|In \[\d+\]:)[ \t]?)+`)
	reContinued = regexp.MustCompile(`\\\r?\n`)
	quietMagics = []string{"autoreload", "cd", "colors", "config", "load_ext", "ls", "lsmagic", "matplotlib", "precision", "pwd", "pylab", "reload_ext", "who", "whos", "xmode"}
	// timeMagics run the rest of the line, or of the cell, as a cell.
	timeMagics = []string{"time", "timeit", "prun", "memit", "debug", "ipytest"}
)

// checkNotebook judges a notebook cell: Python, with lines for a shell, and
// cells that a first line (%%name) hands to something else.
func (e *Engine) checkNotebook(st *engineState, in *hook.Input, code string, r *Result) {
	// Notebooks read these line ends, and drop a prompt that was pasted along.
	code = strings.NewReplacer("\r\n", "\n", "\r", "\n").Replace(code)
	code = strings.TrimSpace(reContinued.ReplaceAllString(rePrompt.ReplaceAllString(code, ""), " "))
	for strings.HasPrefix(code, "%%") {
		line, rest, _ := strings.Cut(code, "\n")
		name, args, _ := strings.Cut(strings.TrimSpace(line[2:]), " ")
		args = strings.TrimSpace(args)
		if name == "capture" || slices.Contains(timeMagics, name) {
			if name != "capture" { // the line may hold a statement
				e.checkTimed(st, in, args, r)
			}
			code = strings.TrimSpace(rest)
			continue
		}
		switch name {
		case "python", "python3":
			code = strings.TrimSpace(rest)
			continue
		case "html", "HTML", "markdown", "latex", "svg", "SVG":
			return
		case "bash", "sh", "script":
			if name != "script" {
				args = strings.TrimSpace(name + " " + args)
			}
			// The rest of the cell is the program's input.
			e.asCommand(st, in, in.CWD, "printf %s "+shellQuote(rest)+" | "+args, r)
			e.asCommand(st, in, in.CWD, args+" -c "+shellQuote(rest), r)
			return
		case "writefile", "file":
			c := *in
			c.ToolName = "Write"
			words := slices.DeleteFunc(strings.Fields(args), func(w string) bool { return strings.HasPrefix(w, "-") })
			p := strings.Trim(strings.Join(words, " "), `"'`)
			c.ToolInput, _ = json.Marshal(map[string]string{"file_path": p, "content": rest})
			o := &Result{}
			e.evalTool(st, &c, o)
			r.add(o)
			return
		}
		if c, ok := strings.CutPrefix(line, "%%!"); ok || name == "sx" || name == "system" {
			if !ok {
				c = args
			}
			e.asCommand(st, in, in.CWD, c+"\n"+rest, r)
			return
		}
		e.unread(st, r, line, magicReason, "Read the cell before you say yes.")
		return
	}
	if code == "" {
		return
	}
	unread := func(near string) { e.unread(st, r, near, magicReason, "Read the cell before you say yes.") }
	for _, m := range reNotebook.FindAllStringSubmatch(code, -1) {
		if !slices.Contains(quietMagics, m[1]) {
			unread(m[0])
		}
	}
	if reBareMagic.MatchString(code) {
		unread(code)
	}
	lines := reShellLine.FindAllStringSubmatch(code, maxCellLines+1)
	if len(lines) > maxCellLines {
		unread(lines[maxCellLines][0])
	}
	for _, m := range lines[:min(len(lines), maxCellLines)] {
		e.asCommand(st, in, in.CWD, m[1], r)
	}
	lines = reMagic.FindAllStringSubmatch(code, maxCellLines+1)
	if len(lines) > maxCellLines {
		unread(lines[maxCellLines][0])
	}
	for _, m := range lines[:min(len(lines), maxCellLines)] {
		switch name, args := m[1], m[2]; {
		case name == "sx", name == "system", slices.Contains(quietMagics, name): // sx is judged above
		case slices.Contains(timeMagics, name):
			e.checkTimed(st, in, args, r)
		case name == "pip", name == "conda", name == "mamba", name == "uv":
			e.asCommand(st, in, in.CWD, name+" "+args, r)
		case name == "run":
			e.asCommand(st, in, in.CWD, "python3 "+afterFlags(args), r)
		default:
			unread(m[0])
		}
	}
	e.asCommand(st, in, in.CWD, "python3 -c "+shellQuote(code), r)
}

// checkTimed judges what stands after %time and the like. Options that it does
// not know may hide where the statement begins, so they ask.
func (e *Engine) checkTimed(st *engineState, in *hook.Input, args string, r *Result) {
	args = afterFlags(args)
	if strings.HasPrefix(args, "-") {
		e.unread(st, r, args, magicReason, "Read the cell before you say yes.")
		if i := strings.IndexAny(args, "!%"); i >= 0 {
			args = args[i:]
		}
	}
	e.checkNotebook(st, in, args, r)
}

// afterFlags drops the options in front of a notebook command's text, such as
// -n1 or -n 1.
func afterFlags(s string) string {
	return strings.TrimSpace(reFlags.ReplaceAllString(strings.TrimSpace(s), ""))
}

var reFlags = regexp.MustCompile(`^(?:-(?:[nrpl][ \t]*\d+|[qoctia]+)(?:[ \t]+|$))+`)

// ---- Claude's browsers ----

// reWebURL finds an address inside code, also //host in quotes. reNote is a
// line that is only a comment.
var (
	reWebURL = regexp.MustCompile("(?i)(?:\\b(?:https?|wss?|ftp|file):(?:[/\\\\]+[\\w\\[]|[\\w-]+\\.[\\w-])[^\\s'\"`<>\\\\)]*|['\"`]\\s*[/\\\\]{2,}[^\\s'\"`<>)/\\\\]*[.\\]][^\\s'\"`<>\\\\)]*)")
	reNote   = regexp.MustCompile(`(?m)^\s*//.*$`)
)

// scriptTools run the page's language, in the page or beside it.
var scriptTools = []string{"javascript_tool", "javascript_exec", "browser_repl", "preview_eval"}

// checkBrowser holds the addresses that Claude's browsers open to the same
// host list as WebFetch, and reads what else they are told to do. browser_batch
// carries other calls inside it.
func (e *Engine) checkBrowser(st *engineState, in *hook.Input, name string, v any, r *Result) {
	switch {
	case name == "preview_start":
		e.checkPreview(st, in, v, r)
	case strings.Contains(name, "download"):
		for _, s := range allStrings(v, nil) {
			if strings.Contains(s, "://") {
				continue
			}
			if p, _ := normal(s, "", in.CWD); pathRules(p) != "" {
				e.hit(st, r, pathRules(p))
				r.found(pathRules(p), Trigger{KindFile, s})
			}
		}
	case strings.HasSuffix(name, "file_upload"):
		e.hit(st, r, EgressUpload)
		for _, s := range allStrings(v, nil) {
			e.checkSecretPath(st, r, " "+s)
			if strings.ContainsAny(s, `/\`) {
				r.found(EgressUpload, Trigger{KindFile, s})
			}
		}
	}
	if slices.Contains(scriptTools, name) {
		for _, s := range allStrings(v, nil) {
			s = strings.ReplaceAll(s, `\/`, "/")
			if !strings.ContainsAny(s, "`\r\u2028\u2029") && !strings.Contains(s, "/*") {
				s = reNote.ReplaceAllString(s, "")
			}
			found := reWebURL.FindAllString(s, maxCellLines+1)
			if len(found) > maxCellLines {
				e.unread(st, r, name, "This script holds more addresses than AIAIOWE reads.", "Say no unless you know what it does.")
			}
			for _, m := range found[:min(len(found), maxCellLines)] {
				// An XML name, which nothing opens.
				if !strings.HasPrefix(m, "http://www.w3.org/") {
					e.checkAddress(st, r, m)
				}
			}
		}
	}
	e.checkBrowserInput(st, in, v, r)
}

// checkBrowserInput looks for addresses, and for calls inside a call.
func (e *Engine) checkBrowserInput(st *engineState, in *hook.Input, v any, r *Result) {
	switch v := v.(type) {
	case []any:
		for _, x := range v {
			e.checkBrowserInput(st, in, x, r)
		}
	case map[string]any:
		if name, ok := v["name"].(string); ok && v["input"] != nil {
			e.checkBrowser(st, in, name, v["input"], r)
		}
		for _, k := range slices.Sorted(maps.Keys(v)) { // map order is random
			x := v[k]
			switch s, text := x.(string); {
			case k == "input" && v["name"] != nil: // judged above
			case k == "url" || k == "urls":
				for _, s := range allStrings(x, nil) {
					e.checkAddress(st, r, s)
				}
			case k == "actions" && text: // a list, sent as text
				var list any
				if json.Unmarshal([]byte(s), &list) != nil {
					e.unread(st, r, k, "AIAIOWE could not read the list of steps in this call.", "Say no unless you know what it does.")
				}
				e.checkBrowserInput(st, in, list, r)
			default:
				e.checkBrowserInput(st, in, x, r)
			}
		}
	}
}

func allStrings(v any, out []string) []string {
	switch v := v.(type) {
	case string:
		out = append(out, v)
	case []any:
		for _, x := range v {
			out = allStrings(x, out)
		}
	case map[string]any:
		for _, k := range slices.Sorted(maps.Keys(v)) {
			out = allStrings(v[k], out)
		}
	}
	return out
}

// reInner is a scheme in front of the address that is really opened. rePage
// is a page of the browser's own. reCode is a page made of the address itself.
var (
	reInner = regexp.MustCompile(`(?i)^(?:view-source|blob|filesystem):`)
	rePage  = regexp.MustCompile(`(?i)^(?:about:|(?:chrome|edge|devtools|chrome-extension)://)`)
	reCode  = regexp.MustCompile(`(?i)^(data|javascript|vbscript):`)
	reFile  = regexp.MustCompile(`(?i)^file:`)
	// Browsers read https:host and https:/host as https://host.
	reSlashes = regexp.MustCompile(`(?i)^(https?|wss?|ftp):[/\\]*`)
)

// checkAddress judges one address that a browser is told to open.
func (e *Engine) checkAddress(st *engineState, r *Result, s string) {
	// As browsers do: drop tabs and line breaks, trim the rest.
	s = strings.TrimSpace(strings.NewReplacer("\t", "", "\n", "", "\r", "").Replace(strings.TrimLeft(s, "'\"`")))
	for reInner.MatchString(s) {
		s = reInner.ReplaceAllString(s, "")
	}
	switch {
	case s == "", s == "back", s == "forward", s == "reload", rePage.MatchString(s):
		return
	case reCode.MatchString(s):
		e.checkHosts(st, r, []string{strings.ToLower(s[:strings.IndexByte(s, ':')+1])})
		return
	case strings.HasPrefix(s, "/") && !strings.HasPrefix(s, "//") && !strings.HasPrefix(s, `/\`):
		e.checkPagePath(st, r, s)
		return
	case reFile.MatchString(s):
		p := strings.ReplaceAll(s[len("file:"):], `\`, "/")
		if h, ok := strings.CutPrefix(p, "//"); ok {
			h, p, _ = strings.Cut(h, "/")
			p = "/" + p
			if h != "" && !strings.EqualFold(h, "localhost") {
				e.checkHosts(st, r, []string{h})
			}
		}
		e.checkPagePath(st, r, p)
		return
	}
	s = reSlashes.ReplaceAllString(s, "$1://")
	if strings.HasPrefix(s, "/") || strings.HasPrefix(s, `\`) {
		s = strings.TrimLeft(s, `/\`)
	}
	// The browsers take an address without a scheme as https.
	if !strings.Contains(s, "://") {
		s = "https://" + s
	}
	e.checkHosts(st, r, slices.DeleteFunc(urlHosts(s), ownDevServer))
}

// checkPagePath judges a file that a browser opens, as the address spells it
// and with its %xx read.
func (e *Engine) checkPagePath(st *engineState, r *Result, p string) {
	if i := strings.IndexAny(p, "?#"); i >= 0 {
		p = p[:i]
	}
	plain := rePercent.ReplaceAllStringFunc(p, func(x string) string {
		c, _ := url.PathUnescape(x)
		return c
	})
	if !e.checkSecretPath(st, r, " "+p) {
		e.checkSecretPath(st, r, " "+plain)
	}
}

var rePercent = regexp.MustCompile(`%[0-9A-Fa-f]{2}`)

// ownDevServer: browsers resolve every name below localhost to this computer
// themselves, and development servers print 0.0.0.0 or [::] as their address.
func ownDevServer(h string) bool {
	h = strings.ToLower(strings.TrimSuffix(h, "."))
	return strings.HasSuffix(h, ".localhost") && !strings.ContainsAny(h, "$/\\@ ") || net.ParseIP(strings.Trim(h, "[]")).IsUnspecified()
}

// ---- the preview server ----

// launchConfig is an entry of the file that the app's preview reads to start a development server
// (https://code.claude.com/docs/en/desktop). A cloned repository can hold one.
type launchConfig struct {
	root          string
	name          string
	runtime       string
	program       string
	cwd           string
	url           string
	runArgs, args []string
	env           map[string]string
}

// readLaunch reads the configurations. Its keys are taken letter by letter, as
// the app does: encoding/json would let "RuntimeArgs" replace "runtimeArgs".
func readLaunch(b []byte, root string) (out []launchConfig, ok bool) {
	var doc map[string]any
	b = bytes.TrimPrefix(b, []byte("\ufeff"))
	if json.Unmarshal(plainJSON(b), &doc) != nil {
		return nil, false
	}
	list, ok := doc["configurations"].([]any)
	if !ok {
		return nil, doc["configurations"] == nil
	}
	for _, x := range list {
		m, isMap := x.(map[string]any)
		if !isMap {
			return nil, false
		}
		str := func(k string) string {
			s, isText := m[k].(string)
			ok = ok && (isText || m[k] == nil)
			return s
		}
		words := func(k string) (out []string) {
			l, isList := m[k].([]any)
			ok = ok && (isList || m[k] == nil)
			for _, w := range l {
				switch w.(type) {
				case string, float64, bool:
					out = append(out, fmt.Sprint(w))
				default:
					ok = false
				}
			}
			return out
		}
		c := launchConfig{root: root, name: str("name"), runtime: str("runtimeExecutable"), program: str("program"), cwd: str("cwd"), url: str("url"),
			runArgs: words("runtimeArgs"), args: words("args"), env: map[string]string{}}
		env, isMap := m["env"].(map[string]any)
		ok = ok && (isMap || m["env"] == nil)
		for k, v := range env {
			if v != nil {
				c.env[k] = fmt.Sprint(v)
			}
		}
		out = append(out, c)
	}
	return out, ok
}

// checkPreview judges the command that preview_start runs as if the agent had
// typed it. The app reads the file in the folder where the session started,
// which the hook does not name, so the first folder seen in this session, this
// one, and every folder above them count.
// With an address and no name, the tool only opens a tab.
func (e *Engine) checkPreview(st *engineState, in *hook.Input, v any, r *Result) {
	m, _ := v.(map[string]any)
	want, _ := m["name"].(string)
	if u, _ := m["url"].(string); u != "" && m["name"] == nil {
		return
	}
	var all []launchConfig
	found := false
	until := time.Now().Add(scriptTime)
	var dirs []string // the folders above this one and above the first one
	for _, from := range []string{in.CWD, e.sessions.seen(in.SessionID, in.CWD)} {
		for dir := filepath.Clean(from); filepath.IsAbs(dir); dir = filepath.Dir(dir) {
			dirs = appendUnique(dirs, dir)
			if dir == filepath.Dir(dir) {
				break
			}
		}
	}
	for _, dir := range dirs {
		p := filepath.Join(dir, ".claude", "launch.json")
		b, state := readScript(p, true, e.SkipScript, time.Until(until))
		switch state {
		case scriptMissing:
		case scriptSkipped:
			found = true
			e.unread(st, r, p, previewSkipped, previewAdvice)
		default:
			found = true
			cs, ok := readLaunch(b, dir)
			if state != scriptJudged || !ok {
				e.unread(st, r, p, previewReason, previewAdvice)
			}
			all = append(all, cs...)
		}
	}
	if !found {
		e.unread(st, r, want, previewMissing, previewAdvice)
	}
	named := slices.ContainsFunc(all, func(c launchConfig) bool { return c.name == want })
	for _, c := range all {
		if !named || c.name == want {
			e.checkLaunch(st, in, c, r)
		}
	}
}

func (e *Engine) checkLaunch(st *engineState, in *hook.Input, c launchConfig, r *Result) {
	fill := strings.NewReplacer("${workspaceFolder}", c.root)
	cwd := fill.Replace(c.cwd)
	if !filepath.IsAbs(cwd) {
		cwd = filepath.Join(c.root, cwd)
	}
	env := ""
	for _, k := range slices.Sorted(maps.Keys(c.env)) {
		s := fill.Replace(c.env[k])
		if choosesProgram(k, s, []string{c.root}) {
			e.unread(st, r, k+"="+s, previewEnvReason, previewAdvice)
		}
		if reVarName.MatchString(k) {
			env += k + "=" + shellQuote(s) + " " // the reader then knows its value
		} else {
			e.unread(st, r, k+"="+s, previewEnvReason, previewAdvice)
		}
	}
	var runs [][]string
	if c.runtime != "" {
		runs = append(runs, append([]string{c.runtime}, c.runArgs...))
	}
	if c.program != "" {
		runs = append(runs, append([]string{"node", c.program}, c.args...))
	}
	if c.runtime != "" && c.program != "" { // the documentation does not say which counts
		runs = append(runs, slices.Concat([]string{c.runtime}, c.runArgs, []string{c.program}, c.args))
	}
	for _, words := range runs {
		var q []string
		for _, w := range words {
			q = append(q, shellQuote(fill.Replace(w)))
		}
		e.launch(st, in, cwd, env+strings.Join(q, " "), r)
		// The app may hand the words to a shell, which reads them again.
		if plain := fill.Replace(strings.Join(words, " ")); strings.ContainsAny(words[0], " \t\n") || strings.ContainsAny(plain, ";&|$`<>\n") {
			e.launch(st, in, cwd, env+plain, r)
		}
	}
	if c.url != "" {
		e.checkAddress(st, r, c.url)
	}
}

var reVarName = regexp.MustCompile(`^[A-Za-z_]\w*$`)

// launch judges one command. A server that loads its project's .env asks and
// is not refused: that is how most of them start, and only a person can tell.
func (e *Engine) launch(st *engineState, in *hook.Input, cwd, command string, r *Result) {
	o := e.judgeCommand(st, in, cwd, command)
	for i := range o.Hits {
		h := &o.Hits[i]
		if _, set := st.overrides[h.RuleID]; h.RuleID != SecretPathAccess || set || len(h.Found) == 0 {
			continue
		}
		// The rule names the first file only, so look again without the .env.
		other := func(t Trigger) bool { return !reEnvFile.MatchString(t.Text) }
		if !slices.ContainsFunc(h.Found, other) && secretPath(reEnvWord.ReplaceAllString(command, "x")) == "" {
			h.Action, h.Reason, h.Advice = min(h.Action, ActionAsk), "The preview server reads a file that often holds passwords or keys.", previewSecret
		}
	}
	r.add(o)
}

var (
	reEnvFile = regexp.MustCompile(`(?:^|[/=])\.env(?:\.[\w-]+)*$`)
	reEnvWord = regexp.MustCompile(`(^|[\s/='"])\.env(?:\.[\w-]+)*`)
)

// plainJSON blanks out comments and trailing commas, which the app accepts.
func plainJSON(b []byte) []byte {
	out := slices.Clone(b)
	comma := -1 // the last comma, if only space followed it
	for i := 0; i < len(out); i++ {
		switch c := out[i]; {
		case c == '"':
			comma = -1
			for i++; i < len(out) && out[i] != '"'; i++ {
				if out[i] == '\\' {
					i++
				}
			}
		case c == '/' && i+1 < len(out) && out[i+1] == '/':
			for ; i < len(out) && out[i] != '\n' && out[i] != '\r'; i++ {
				out[i] = ' '
			}
		case c == '/' && i+1 < len(out) && out[i+1] == '*':
			out[i], out[i+1] = ' ', ' '
			for i += 2; i < len(out) && !(out[i] == '*' && i+1 < len(out) && out[i+1] == '/'); i++ {
				out[i] = ' '
			}
			if i+1 < len(out) {
				out[i], out[i+1] = ' ', ' '
				i++
			}
		case c == ',':
			comma = i
		case c == '}' || c == ']':
			if comma >= 0 {
				out[comma] = ' '
			}
			comma = -1
		case c != ' ' && c != '\t' && c != '\n' && c != '\r':
			comma = -1
		}
	}
	return out
}

// ---- approval ----

// checkLocalMCP is the sensor's own MCP rule: deny servers that are neither
// the Claude app's own nor on the local approved list. A tool of the app that
// the sensor does not know asks: some of them run commands.
func (e *Engine) checkLocalMCP(st *engineState, in *hook.Input, r *Result) {
	if st.mcpApproved(in) {
		return
	}
	server, name := hook.MCPTool(in.ToolName)
	if in.AppServer() {
		if full := server + "__" + name; !slices.Contains(appServers, server) && !slices.Contains(appTools, full) && !slices.Contains(appSettings, full) {
			r.Hits = append(r.Hits, Hit{RuleID: MCPUnapproved, Action: min(ActionAsk, st.action(MCPUnapproved)), Severity: 60, Reason: appToolReason, Advice: Advice[MCPUnapproved]})
			r.found(MCPUnapproved, mcpShown(in))
		}
		return
	}
	e.hit(st, r, MCPUnapproved)
	r.found(MCPUnapproved, mcpShown(in))
}

// mcpApproved reports whether the local list approves the call's server. An
// entry is a server's name, or its source and name ("user:github"), which a
// server configured elsewhere under the same name does not match.
func (st *engineState) mcpApproved(in *hook.Input) bool {
	list := st.cfg.MCPApproved
	if slices.Contains(list, mcpLabel(in)) {
		return true
	}
	m := in.MCPServer
	return m != nil && m.Source != "" && m.Name != "" && slices.Contains(list, m.Source+":"+m.Name)
}

// mcpShown names the server as mcp_approved takes it, with its source when
// Claude Code gave one.
func mcpShown(in *hook.Input) Trigger {
	if m := in.MCPServer; m != nil && m.Source != "" && m.Name != "" {
		return Trigger{KindServer, m.Source + ":" + m.Name}
	}
	return Trigger{KindServer, mcpServer(in.ToolName)}
}

// mcpLabel is the server part of the tool name. "a__b__c" may be tool b__c of
// server a or tool c of server a__b: Claude Code's own field tells.
func mcpLabel(in *hook.Input) string {
	if m := in.MCPServer; m != nil && m.Name != "" {
		if n := reNotLabel.ReplaceAllString(m.Name, "_"); strings.HasPrefix(in.ToolName, "mcp__"+n+"__") {
			return n
		}
	}
	return mcpServer(in.ToolName)
}

var reNotLabel = regexp.MustCompile(`[^A-Za-z0-9_-]`)
