// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package rules

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/url"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/aiaiowe/sensor/internal/hook"
	"github.com/aiaiowe/sensor/internal/shell"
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

// appTools are single tools of a server that holds others too. The ccd ones
// read, or change what the app shows. A tool that is not in any list here
// asks, so one that a later version of the app adds does too.
var appTools = []string{
	"cowork__no_reply_needed", "cowork__present_files", "cowork__request_cowork_directory",
	"ccd_connectors__session_connectors_status",
	"ccd_host__get_storage_usage", "ccd_host__request_keep_awake", // as caffeinate does
	"ccd_pr__get_status", "ccd_pr__unbind_pr",
	"ccd_sidebar__create_group", "ccd_sidebar__create_section", "ccd_sidebar__delete_group", "ccd_sidebar__delete_section",
	"ccd_sidebar__list_groups", "ccd_sidebar__list_sections", "ccd_sidebar__mark_completed", "ccd_sidebar__move_sessions",
	"ccd_sidebar__rename_group", "ccd_sidebar__rename_section", "ccd_sidebar__set_unread", "ccd_sidebar__set_view",
	"ccd_view__close_pane", "ccd_view__get_layout", "ccd_view__set_transcript_view", "ccd_view__show_pane",
	"ccd_window__close_split", "ccd_window__get_window_layout", "ccd_window__set_sidebar_collapsed",
}

// appAsks are tools of the app that delete work or change what the agent can
// do, with the rule that asks and what the person should know.
var appAsks = map[string]struct{ rule, reason string }{
	"ccd_connectors__reconnect_session_connector":   {GuardAgentSettings, "This gives the agent the tools of a connector or plugin server again."},
	"ccd_connectors__set_session_connector_enabled": {GuardAgentSettings, "This turns a connector on or off, for your whole account."},
	"ccd_host__clean_up_worktrees":                  {BashDataLoss, "This deletes working copies of your projects for good. It can include sessions and work that is not committed."},
	"ccd_host__discard_kept_worktree":               {BashDataLoss, "This deletes work that is not committed, for good."},
	"ccd_pr__bind_pr":                               {GuardAgentSettings, "This links a pull request to the session. What others write there may then reach the agent."},
	"ccd_pr__set_auto_merge":                        {GuardAgentSettings, "This decides whether GitHub merges a pull request by itself."},
	"ccd_pr__set_monitor":                           {GuardAgentSettings, "This lets events on a pull request start the agent again, or archive the session by itself."},
}

// appReasons are tools of the app that reach further than its window. They ask
// like a tool that the sensor does not know, but say what they do.
var appReasons = map[string]string{
	"ccd_host__open_in_editor":    "This opens a file or folder in another program, which may run what a project has set up for it.",
	"ccd_host__reveal_path":       "This hands a file or folder to the Finder or file manager.",
	"ccd_sidebar__set_pinned":     "This unpins a session. The app may then archive it by itself.",
	"ccd_window__open_session_in": "This opens another session and may start its agent again.",
}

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
	appAdvice        = "Say yes only if you want this now."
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
	case appAsks[full].rule != "":
		id := appAsks[full].rule
		r.Hits = append(r.Hits, Hit{RuleID: id, Action: st.action(id), Severity: Registry[id].Severity, Reason: appAsks[full].reason, Advice: appAdvice})
		r.found(id, Trigger{KindServer, full})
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
		e.checkNotebook(st, in, code, nil, false, r)
	case full == "remote-devices__device_bash":
		m, _ := v.(map[string]any)
		command, _ := m["command"].(string)
		e.asCommand(st, in, in.CWD, command, r)
	}
	if in.AppServer() || full == "remote-devices__device_bash" {
		return
	}
	m, _ := v.(map[string]any)
	var raw map[string]json.RawMessage // keeps the order inside an object
	_ = json.Unmarshal(in.ToolInput, &raw)
	until := time.Now().Add(scriptTime)
	for _, k := range commandFields {
		if _, ok := m[k]; !ok {
			continue
		}
		all, whole := commandIn(raw[k], raw["args"], k == "script")
		for i, c := range all {
			if i > 0 && time.Now().After(until.Add(scriptTime/4)) {
				whole = false
				break
			}
			e.checkServerCommand(st, in, c.text, c.from, until, r)
		}
		if !whole {
			o := &Result{}
			e.unread(st, o, k, serverParts, serverPartsAdvice)
			r.add(o)
			r.once = true
		}
	}
}

// commandFields are the fields in which MCP servers take a command to run.
var commandFields = []string{"command", "cmd", "script"}

// maxReadings is how many readings of a field are judged.
const maxReadings = 64

// way says how a reading comes out of a call.
type way int

const (
	wayAsIs   way = iota
	wayJoined     // the parts, joined in a way that the server may not use
	wayInside     // a text in an object, which may be no command at all
)

type reading struct {
	text string
	from way
}

// parts are the texts, numbers and yes or no in a JSON value, in order.
type parts struct {
	all   []string   // without the names of an object's fields
	named []string   // with them
	flat  []string   // those outside of objects
	lists [][]string // those of each list inside the value
	in    []string   // the texts in objects
	// deep: it holds an object, or a list in a list.
	deep, list bool
	// over: there are more lists, or texts in objects, than are judged.
	over bool
}

func partsOf(raw json.RawMessage) (p parts) {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	seen := map[string]bool{}
	var value func(depth int, object bool)
	value = func(depth int, object bool) {
		t, err := d.Token()
		if err != nil {
			return
		}
		var text string
		switch t := t.(type) {
		case json.Delim:
			if t == '[' {
				p.list = p.list || depth == 0
				from := len(p.all)
				for d.More() {
					value(depth+1, object)
				}
				if depth > 0 {
					p.deep = true
					if len(p.lists) == maxReadings {
						p.over = true
					} else {
						p.lists = append(p.lists, slices.Clone(p.all[from:]))
					}
				}
			} else {
				for d.More() {
					p.deep = true
					if k, err := d.Token(); err == nil {
						p.named = append(p.named, fmt.Sprint(k))
					}
					value(depth+1, true)
				}
			}
			_, _ = d.Token()
			return
		case string:
			text = t
			if object && strings.TrimSpace(t) != "" && !seen[t] {
				if len(p.in) == maxReadings {
					p.over = true
				} else {
					seen[t] = true
					p.in = append(p.in, t)
				}
			}
		case json.Number:
			text = t.String()
		case bool:
			text = strconv.FormatBool(t)
		default:
			return
		}
		p.all, p.named = append(p.all, text), append(p.named, text)
		if !object {
			p.flat = append(p.flat, text)
		}
	}
	value(0, false)
	return p
}

// commandIn is the command in a field, each way that a server may run it. In
// parts, ["cat", "x"], it can start them as they are, or join them into one
// line for a shell. A list can also hold whole lines, or commands that are
// lists themselves. Nothing says how a server uses an object, so the texts in it
// are judged one by one and joined, in the order of the call. whole is false if
// there are more readings than are judged.
func commandIn(field, args json.RawMessage, lines bool) (out []reading, whole bool) {
	f, a := partsOf(field), partsOf(args)
	whole = !f.over && !a.over
	add := func(c string, from way) {
		if c = strings.TrimSpace(c); c == "" || slices.ContainsFunc(out, func(r reading) bool { return r.text == c }) {
			return
		}
		if len(out) == maxReadings {
			whole = false
			return
		}
		out = append(out, reading{c, from})
	}
	join := func(l []string) string { return strings.Join(l, " ") }
	quoted := func(l []string) string {
		q := slices.Clone(l)
		for i := range q {
			q[i] = shellQuote(q[i])
		}
		return join(q)
	}
	own, more, isList := f.flat, a.flat, f.list
	if strings.TrimSpace(join(own)) == "" {
		own, more, isList = more, nil, true // the command may be all in args
	}
	switch {
	case len(own) == 0:
	case len(own) == 1 && len(more) == 0:
		add(own[0], wayAsIs) // also a list of one: no other way to read it
	default:
		first := own[0]
		if isList {
			first = quoted(own)
		}
		add(first+" "+quoted(more), wayAsIs)
		add(join(slices.Concat(own, more)), wayJoined)
		if isList && (lines || areLines(own)) {
			add(strings.Join(own, "\n"), wayJoined)
		}
	}
	if !f.deep && !a.deep {
		return out, whole
	}
	add(quoted(slices.Concat(f.all, a.all)), wayJoined)
	add(join(slices.Concat(f.all, a.all)), wayJoined)
	add(join(slices.Concat(f.named, a.named)), wayJoined)
	for _, l := range slices.Concat(f.lists, a.lists) {
		add(quoted(l), wayJoined)
		add(join(l), wayJoined)
	}
	for _, t := range slices.Concat(f.in, a.in) {
		add(t, wayInside)
	}
	return out, whole
}

// takesText are programs that get a message or a search text as one part.
var takesText = strings.Fields("git gh glab hg grep egrep fgrep rg ag ack")

// areLines: the parts of a list can be whole lines. A program from takesText and
// an option in front of the text are one command line, as in
// ["git", "commit", "-m", "two words"].
func areLines(parts []string) bool {
	// A shell makes several words of {a,b} and of ${IFS} too.
	spaced := func(p string) bool { return strings.ContainsAny(p, " \t\n") || reSplitWord.MatchString(p) }
	i := slices.IndexFunc(parts, spaced)
	if i <= 0 {
		return i == 0
	}
	return !slices.Contains(takesText, parts[0]) || !strings.HasPrefix(parts[i-1], "-")
}

// checkServerCommand judges a command that an MCP server is asked to run. It
// may run on another computer, or be no shell command at all, so what would be
// refused in Bash is a question here, unless the threat feed names it or the
// person or the organisation chose to refuse. Text that does not read like
// shell, from its first command on, is taken for another language, such as
// SQL. Text over a limit is not: something can hide behind it. Where from is not
// wayAsIs, an incomplete reading is likely a wrong one, unless it holds the $(
// that a shell would run.
// Long text is read as far as a command line in Bash if the call has had its
// time, and a check that ran out of time may have left something out.
func (e *Engine) checkServerCommand(st *engineState, in *hook.Input, command string, from way, until time.Time, r *Result) {
	o := e.judgeCommand(st, in, in.CWD, command, time.Now().Before(until))
	slow := o.long && time.Now().After(until)
	cmds, err := o.parse(command)
	var unread *shell.UnreadError
	shellish := (from == wayAsIs || strings.Contains(command, "$(") || strings.Contains(command, "<(")) && startsLikeShell(command, cmds)
	odd := errors.As(err, &unread) && !unread.Limit && !shellish && !slow
	if slow {
		e.unread(st, o, command, unreadReason, unreadAdvice)
	}
	// The hosts that a program is told about, and those that other text names.
	var reached, named []string
	if odd {
		named = textHosts(command)
	}
	defined := definedNames(command)
	values := reShellValue.MatchString(command)
	pure := !values && !slices.ContainsFunc(cmds, func(c shell.Command) bool { return shellWork(&c) })
	other := false // the text began with a word of another language
	for i := range cmds {
		c := &cmds[i]
		var words []string
		for _, a := range c.Args {
			words = append(words, a.Text)
		}
		own := len(words) > 0 && (slices.Contains(defined, words[0]) || values && words[0] == "set") // set hands its words to $1
		if own || looksLikeProgram(c) && !(pure && other && goesOn(c)) {
			reached = append(reached, commandHosts(c, words)...)
			continue
		}
		other = other || slices.Contains(otherLanguage, strings.ToLower(words[0]))
		named = append(named, commandHosts(c, words)...)
		// What the shell itself opens, whatever the first word is.
		bare := *c
		bare.Args = []shell.Word{{Text: "cat"}}
		reached = append(reached, commandHosts(&bare, []string{"cat"})...)
	}
	onlyNamed := func(h string) bool { return slices.Contains(named, h) && !slices.Contains(reached, h) }
	o.NewHosts = slices.DeleteFunc(o.NewHosts, onlyNamed)
	o.Hits = slices.DeleteFunc(o.Hits, func(h Hit) bool {
		return odd && h.RuleID == BashObfuscated && h.Reason == unreadReason ||
			h.RuleID == EgressUnknownHost && len(o.NewHosts) == 0 ||
			h.RuleID == SecretInToolInput // evalTool looks at the whole call, and refuses
	})
	for i := range o.Hits {
		h := &o.Hits[i]
		if h.RuleID == EgressUnknownHost {
			h.Found = slices.DeleteFunc(h.Found, func(t Trigger) bool { return t.Kind == KindHost && onlyNamed(t.Text) })
		}
		_, chosen := st.overrides[h.RuleID]
		refused := h.Action == ActionDeny && !chosen && !strings.HasPrefix(h.RuleID, "aiw.intel.") && !strings.HasPrefix(h.RuleID, "aiw.policy.")
		if refused {
			h.Action = ActionAsk
		}
		switch {
		case h.Action != ActionAsk:
		case h.RuleID == SecretPathAccess:
			h.Shown, h.Advice = serverSecret, serverSecretAdvice
			if from == wayJoined {
				h.Aside = serverJoined
			}
		case h.RuleID == BashObfuscated && h.Reason == unreadReason:
			h.Shown, h.Advice = serverLong, serverLongAdvice
			if unread != nil && !unread.Limit && !slow {
				h.Shown = serverFault
			}
			if from == wayJoined {
				h.Aside = serverJoined
			}
		case refused && from == wayJoined:
			h.Shown, h.Aside = serverJoined, serverText
		case refused:
			h.Shown, h.Aside = serverRefused, serverText
		case from == wayJoined:
			h.Aside = strings.TrimSpace(h.Aside + " " + serverJoined + " " + serverText)
		default:
			h.Aside = strings.TrimSpace(h.Aside + " " + serverText)
		}
		if len(o.Scripts) > 0 {
			h.Aside = strings.TrimSpace(h.Aside + " " + serverFiles)
		}
	}
	// The server makes the connection, perhaps from another computer. The
	// kernel layer would look these names up and take them for the agent's.
	o.DestHosts = nil
	r.about(o, command)
	r.add(o)
	r.once = true
}

const (
	serverSecret       = "This text for an MCP server names a credential file."
	serverSecretAdvice = "If the server only gets a text about that file, say yes. If it would read the file, say no, look the setting up yourself and pass on that value, not the secret."
	serverLong         = "This text for an MCP server is too long or too nested for AIAIOWE to read to its end."
	serverLongAdvice   = "If it is SQL, code or prose that the server only stores or shows, say yes. If it is a command, look at its end first."
	serverFault        = "In this text for an MCP server a quote or a bracket stays open, or something else is no complete shell, so AIAIOWE could not read all of it."
	serverParts        = "This call to an MCP server holds more texts than AIAIOWE reads as commands."
	serverPartsAdvice  = "Look at the whole call. If it holds no command, say yes."
	serverJoined       = "AIAIOWE found this only when it joined the parts of the command into one text. It counts if the server does that too. If the server keeps them apart, say yes."
	serverRefused      = "In your own shell, AIAIOWE would refuse this. An MCP server may run it on another computer, or not at all, so you decide."
	serverText         = "AIAIOWE read this text for an MCP server as a command. If it is only text, say yes."
	serverFiles        = "AIAIOWE read the script on this computer. The server may run another one."
)

// otherLanguage are words that start a line of SQL, JavaScript, Python or
// AppleScript, and are no programs.
var otherLanguage = strings.Fields("select insert update delete create alter drop with merge values const let var return function async await import from def class print tell new throw try explain grant revoke begin commit truncate call copy say hello welcome puts assert")

// clauseWords start a later line of such a text. They are no programs that
// reach a host.
var clauseWords = strings.Fields("where and or on set into values using having union order group limit returning replace when then else end")

// networkTools reach a host, however they are written.
var networkTools = strings.Fields("curlie xhs httpie mosh sshfs nc ncat netcat telnet socat ftp lftp openssl docker podman kubectl helm sudo env xargs timeout nohup sh bash zsh dash invoke-webrequest invoke-restmethod start-bitstransfer")

var (
	reMember      = regexp.MustCompile(`^[A-Za-z_$][\w$]*\.[A-Za-z_]`) // document.body
	scriptEndings = []string{".sh", ".bash", ".zsh", ".py", ".js", ".ts", ".rb", ".pl", ".php", ".ps1", ".exe", ".bat", ".cmd"}
)

var (
	reLabel       = regexp.MustCompile(`^[\w$-]+:$`) // url: '...'
	reDefinesName = regexp.MustCompile(`(?m)([^\s;&|(){}'"]+)[ \t]*\([ \t]*\)\s*[{(]|\bfunction[ \t]+([^\s;&|(){}]+)|\balias[ \t]+(?:-\S+[ \t]+)*['"]?([^\s=;&|'"]+)=`)
	// reCompound is shell that starts with a word which other languages have
	// too. A shell then needs one of the words in reCompoundHas.
	reCompound = regexp.MustCompile(`^(?:\s|#[^\n]*(?:\n|$)|[({!;])*(?:if|for|while|until|case|select)(?:[\s(;]|$)`)
	// A for loop can have { } in place of do and done.
	reCompoundHas = regexp.MustCompile(`(?:^|[\s;)&|])(?:then|do|esac)\b|\bfor\s*\(\(|\bfor\s+\w+(?:\s+in\b(?:[^:]|:\S)*)?\s*[;\n]\s*\{`)
	reSplitWord   = regexp.MustCompile(`\$\{?\w|\{[^}]*,`)
	// reShellValue is a value that a shell puts in, or a command that it runs.
	reShellValue = regexp.MustCompile("\\$[\\w@*#{(]|`")
	// reSetsFirst is a text that starts with X=1 or >file, as a shell writes them.
	reSetsFirst = regexp.MustCompile(`^(?:\s|#[^\n]*(?:\n|$)|[({!;])*(?:[A-Za-z_]\w*(?:\[[^\]\n]*\])?\+?=(?:[^=>\s]|$)|[A-Za-z_]\w*=[ \t]+[A-Za-z_]\w*=\S|\d*&?>+(?:\S|\s*/)|<<<|<\s*/dev/)`)
)

// goesOn: the command is a further line of a text in another language.
func goesOn(c *shell.Command) bool {
	if len(c.Args) == 0 {
		return false
	}
	w := c.Args[0].Text
	if strings.EqualFold(w, "set") && len(c.Args) > 1 && strings.IndexAny(c.Args[1].Text, "-+") == 0 {
		return false // the shell's own set
	}
	return slices.Contains(clauseWords, strings.ToLower(w)) || reLabel.MatchString(w)
}

// shellWork: a text with such a command, or with a value such as $1, is no pure
// text in another language, so each of its lines counts. The command starts a
// program or sets a variable. Without this, a line that is let through could hand its
// address to the next one.
func shellWork(c *shell.Command) bool {
	return len(c.Args) == 0 || looksLikeProgram(c) && !goesOn(c)
}

// definedNames are the functions and aliases that a text makes. A name such as
// where or Foo is then no word of another language.
func definedNames(text string) (out []string) {
	for _, m := range reDefinesName.FindAllStringSubmatch(text, -1) {
		out = append(out, m[1]+m[2]+m[3])
	}
	return out
}

// startsLikeShell reports whether the first command in a text can be one for a
// shell. What stands in front of it, such as X=1, a comment or a bracket, says
// nothing.
func startsLikeShell(text string, cmds []shell.Command) bool {
	if reSetsFirst.MatchString(text) {
		return true
	}
	i := slices.IndexFunc(cmds, func(c shell.Command) bool { return len(c.Args) > 0 })
	if i < 0 || !looksLikeProgram(&cmds[i]) || strings.ContainsAny(cmds[i].Args[0].Text, " \n") {
		return false
	}
	return !reCompound.MatchString(text) || reCompoundHas.MatchString(text)
}

// looksLikeProgram: the first word can be the name of a program, and not of
// something in another language, as in: window.location.href = '...'.
func looksLikeProgram(c *shell.Command) bool {
	if len(c.Args) == 0 {
		return true
	}
	full := c.Args[0].Text
	first, _ := utf8.DecodeRuneInString(full)
	n := strings.ToLower(c.Name())
	switch {
	case strings.Contains(full, "://"), strings.Trim(full, "/*") == "", full == "/*!":
		return false // f('...') reads as a program f and one named like the text
	case strings.Contains(full, "/"), urlTools[n], slices.Contains(networkTools, n), isInterpreter(n):
		return true
	case n == "set" && len(c.Args) > 1:
		return strings.HasPrefix(c.Args[1].Text, "-") || strings.HasPrefix(c.Args[1].Text, "+")
	case strings.HasPrefix(full, "--"), unicode.IsUpper(first),
		len(c.Args) > 1 && strings.HasPrefix(c.Args[1].Text, "="),
		slices.Contains(otherLanguage, n),
		reMember.MatchString(n) && !slices.Contains(scriptEndings, filepath.Ext(n)):
		return false
	}
	return true
}

// asCommand judges a command that a tool other than Bash starts.
func (e *Engine) asCommand(st *engineState, in *hook.Input, cwd, command string, r *Result) {
	r.add(e.judgeCommand(st, in, cwd, command, false))
}

func (e *Engine) judgeCommand(st *engineState, in *hook.Input, cwd, command string, long bool) *Result {
	c, r := *in, &Result{long: long}
	c.ToolName, c.CWD, c.Env = "Bash", cwd, hook.Env{}
	c.ToolInput, _ = json.Marshal(map[string]string{"command": command})
	e.evalTool(st, &c, r)
	return r
}

// parse reads the command that r is about.
func (r *Result) parse(command string) ([]shell.Command, error) {
	if r.long {
		return shell.ParseLong(command)
	}
	return shell.Parse(command)
}

// about notes which text for an MCP server led to the answer.
func (r *Result) about(o *Result, command string) {
	for _, h := range o.Hits {
		if h.Action > r.serverAction {
			r.serverAction, r.ServerCommand = h.Action, command
		}
	}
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
	for _, x := range []struct{ to, from *[]string }{{&r.DestHosts, &o.DestHosts}, {&r.NewHosts, &o.NewHosts}, {&r.KnownHosts, &o.KnownHosts}, {&r.NewOwners, &o.NewOwners}} {
		for _, h := range *x.from {
			*x.to = appendUnique(*x.to, h)
		}
	}
	r.Scripts = append(r.Scripts, o.Scripts...)
	r.Steps = limitSteps(append(r.Steps, o.Steps...))
	r.Outside = append(r.Outside, o.Outside...)
	r.Waited += o.Waited
	r.Unverified = r.Unverified || o.Unverified
	r.unnamedOwner = r.unnamedOwner || o.unnamedOwner
}

func shellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// maxCellLines bounds how many shell lines of one cell are judged.
const maxCellLines = 4096

// reShellLine is a line of a notebook cell that a shell runs: !x, y = !x,
// %sx x. reMagic is another command to the notebook itself.
var (
	reMagic = regexp.MustCompile(`^([A-Za-z_]\w*)[ \t]*(.*)$`)
	// A cell of one line needs no % in front of a command: "rm -rf x" runs.
	reBareShell = regexp.MustCompile(`^(sx|system|` + shellAliases + `)\b[ \t]*([^\s=,.\[].*)$`)
	reBareMagic = regexp.MustCompile(`^(` + loudMagics + `|` + shellAliases + `)[ \t]+([^\s=,].*)$`)
	// ;f a b calls f("a b"), and ,f a b calls f("a", "b").
	reQuoted = regexp.MustCompile(`(?m)^[ \t]*([;,/])([^\s;,/]\S*)[ \t]+(.+)$`)
	// Any use of the notebook's own shell object, except for a harmless magic.
	reNotebook  = regexp.MustCompile(`\b(?:get_ipython|InteractiveShell|run_cell\w*|run_code|run_(?:line|cell)_magic)\b(?:\(\)\.run_line_magic\W*(\w*))?`)
	rePrompt    = regexp.MustCompile(`(?m)^[ \t]*(?:(?:>>>|\.\.\.+:?|In \[\d+\]:)[ \t]?)+`)
	reContinued = regexp.MustCompile(`\\\r?\n`)
	quietMagics = []string{"autoreload", "cd", "colors", "config", "load_ext", "lsmagic", "matplotlib", "precision", "pwd", "pylab", "reload_ext", "who", "whos", "xmode"}
	// timeMagics run the rest of the line, or of the cell, as a cell.
	timeMagics = []string{"time", "timeit", "prun", "memit", "debug", "ipytest"}
)

const (
	// shellAliases are commands of the notebook that a shell runs.
	shellAliases = "cat|cp|ldir|lf|lk|ll|ls|lx|man|mkdir|mv|rm|rmdir"
	// loudMagics run or write something.
	loudMagics = "alias|alias_magic|autocall|conda|debug|ed|edit|env|hist|history|load|loadpy|logstart|macro|mamba|memit|micromamba|notebook|page|pastebin|pip|popd|prun|pushd|pycat|recall|rehashx|rep|rerun|run|save|sc|set_env|time|timeit|uv"
)

var (
	// notebookLines are the line ends that a notebook knows.
	notebookLines = strings.NewReplacer("\v", "\n", "\f", "\n", "\x1c", "\n", "\x1d", "\n", "\x1e", "\n", "\u0085", "\n", "\u2028", "\n", "\u2029", "\n")
	oddSpaces     = func(r rune) rune {
		if unicode.IsSpace(r) && r != '\n' {
			return ' '
		}
		return r
	}
	reFarMove = regexp.MustCompile(`^["']?[~/]|\.\.|[${]`)
	reMoves   = regexp.MustCompile(`(?m)(?:^|[\s=])%(?:cd|pushd)\b[ \t]*(?:-q\b[ \t]*)?(.*)$`)
	// reRunFile is the only form of %run whose file is read.
	reRunFile = regexp.MustCompile(`^(?:-[nietpdG]+[ \t]+)*(?:"[^"{}$]+\.py"|'[^'{}$]+\.py'|[\w~./][^\s"'{}$;]*\.py)(?:[ \t;]|$)`)
	// A variable of the same name as a command, in a sum or a comparison.
	reComputes = regexp.MustCompile(`^(?:[-+*/%<>&|@]|[=!<>]=|\*\*|//|is|in|and|or|not|if)(?:[ \t]|$)`)
	reRuns     = regexp.MustCompile(`^(?:run|alias|alias_magic|sc|ed|edit|pip|conda|mamba|micromamba|uv)$`)
)

// maxMoves bounds how many %cd lines of one cell are followed.
const maxMoves = 16

// maxCallBytes bounds the text of all calls in one cell.
const maxCallBytes = 256 << 10

// maxMovedLines bounds how many lines are judged in a second folder too.
const maxMovedLines = 64

// notebookCall is a place in a cell where a command to a shell (!x) or to the
// notebook (%x) may start.
type notebookCall struct {
	at     int // where its line starts
	shell  bool
	quoted bool // a quote is open before it, so it looks like text
	text   string
}

// notebookCalls lists every such place: at the start of a line, and after each
// = in it. Which of them the notebook takes depends on the Python around them,
// so all count. The second result is false when the cell holds too many.
func notebookCalls(code string) (out []notebookCall, all bool) {
	at := 0
	for line := range strings.SplitSeq(code, "\n") {
		for i := 0; i <= len(line); {
			rest := strings.TrimLeft(line[i:], " \t")
			if rest != "" && (rest[0] == '!' || rest[0] == '%') {
				if len(out) == maxCellLines {
					return out, false
				}
				before := line[:len(line)-len(rest)]
				out = append(out, notebookCall{at, rest[0] == '!', strings.Count(before, "'")%2+strings.Count(before, `"`)%2 > 0, strings.TrimPrefix(rest[1:], "!")})
			}
			next := strings.IndexByte(line[i:], '=')
			if next < 0 {
				break
			}
			i += next + 1
		}
		at += len(line) + 1
	}
	return out, true
}

var reLoudMagic = regexp.MustCompile(`^(?:` + loudMagics + `)$`)

var reShellAlias = regexp.MustCompile(`^(?:` + shellAliases + `)$`)

// checkNotebook judges a notebook cell: Python, with lines for a shell, and
// cells that a first line (%%name) hands to something else. inner says that code
// is the end of a line whose every call the caller goes through itself: doing
// that again at each level would double the work with every %time in the line.
func (e *Engine) checkNotebook(st *engineState, in *hook.Input, code string, dirs []string, inner bool, r *Result) {
	// Notebooks read these line ends, and drop a prompt that was pasted along.
	code = strings.NewReplacer("\r\n", "\n", "\r", "\n").Replace(code)
	if split := notebookLines.Replace(code); split != code && !inner {
		// Rare characters that end a line for the notebook, not for a shell.
		e.unread(st, r, "", magicReason, "Read the cell before you say yes.")
		e.checkNotebook(st, in, split, dirs, false, r)
	}
	code = strings.TrimSpace(reContinued.ReplaceAllString(rePrompt.ReplaceAllString(code, ""), " "))
	for strings.HasPrefix(code, "%%") {
		line, rest, _ := strings.Cut(code, "\n")
		name, args, _ := strings.Cut(strings.TrimSpace(line[2:]), " ")
		args = strings.TrimSpace(args)
		if name == "capture" || slices.Contains(timeMagics, name) {
			if name != "capture" { // the line may hold a statement
				e.checkTimed(st, in, args, dirs, false, r)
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
	if m := reBareShell.FindStringSubmatch(strings.Map(oddSpaces, code)); m != nil {
		code = "%" + m[1] + " " + m[2]
	} else if code == "rehashx" { // makes every program a command of the notebook
		code = "%rehashx"
	} else if m := reBareMagic.FindStringSubmatch(code); m != nil && (reRuns.MatchString(m[1]) || !reComputes.MatchString(m[2])) {
		code = "%" + m[1] + " " + m[2]
	}
	python := code
	if quoted := reQuoted.FindAllStringSubmatch(code, maxCellLines+1); len(quoted) > maxCellLines {
		unread(quoted[maxCellLines][0])
	} else {
		for _, m := range quoted {
			args := strconv.Quote(m[3])
			switch m[1] {
			case ",":
				args = strings.Join(quoteAll(strings.Fields(m[3])), ", ")
			case "/":
				args = m[3]
			}
			python += "\n" + m[2] + "(" + args + ")"
		}
	}
	// %cd also moves the lines below it, unless it fails or is only text. So
	// each line is judged in both places.
	moves := reMoves.FindAllStringSubmatchIndex(code, maxMoves+1)
	if len(moves) > maxMoves {
		unread(code[moves[maxMoves][0]:moves[maxMoves][1]])
	}
	moved := func(at int) []string {
		to := slices.Clone(dirs)
		for _, m := range moves {
			if m[0] < at {
				to = append(to, strings.TrimSpace(code[m[2]:m[3]]))
			}
		}
		return to
	}
	twice := 0
	run := func(at int, command string) {
		e.asCommand(st, in, in.CWD, command, r)
		if len(dirs) == 0 && (len(moves) == 0 || at <= moves[0][0]) {
			return
		}
		if twice++; twice > maxMovedLines {
			if twice == maxMovedLines+1 {
				unread(command)
			}
			return
		}
		cd := ""
		for _, d := range moved(at) {
			cd += "cd " + folderWord(d) + " && "
		}
		e.asCommand(st, in, in.CWD, cd+command, r)
	}
	calls, all := notebookCalls(code)
	if inner { // only a call at the start is new
		calls, all = calls[:min(len(calls), 1)], true
		if !strings.HasPrefix(code, "%") && !strings.HasPrefix(code, "!") {
			calls = nil
		}
	}
	if !all {
		unread("")
	}
	size := 0
	for _, c := range calls {
		// Each call runs to the end of its line, so a line with many of them is
		// read many times over.
		if size += len(c.text); size > maxCallBytes {
			unread("")
			break
		}
		if c.shell {
			run(c.at, c.text)
			continue
		}
		m := reMagic.FindStringSubmatch(c.text)
		if m == nil {
			continue
		}
		whole := "%" + c.text
		switch name, args := m[1], m[2]; {
		case name == "sx", name == "system":
			run(c.at, args)
		case slices.Contains(quietMagics, name):
		case slices.Contains(timeMagics, name):
			e.checkTimed(st, in, args, moved(c.at), true, r)
		case name == "pip", name == "conda", name == "mamba", name == "micromamba", name == "uv":
			run(c.at, name+" "+args)
		case reShellAlias.MatchString(name):
			if strings.HasPrefix(name, "l") {
				name = "ls"
			}
			run(c.at, name+" "+args)
			// The notebook fills in $name and {name} from Python, and a bare
			// file name says little in a folder outside the project.
			if strings.ContainsAny(args, "${") || slices.ContainsFunc(moved(c.at), func(d string) bool { return d == "" || reFarMove.MatchString(d) }) {
				if name != "ls" && name != "mkdir" || strings.ContainsAny(args, ";&|<>`(") {
					unread(whole)
				}
			}
		case name == "run":
			if !reRunFile.MatchString(args) {
				unread(whole)
			}
			run(c.at, "python3 "+afterFlags(args))
		case c.quoted && !reLoudMagic.MatchString(name): // "n=%d" % n
		default:
			unread(whole)
		}
	}
	e.asCommand(st, in, in.CWD, "python3 -c "+shellQuote(python), r)
}

// folderWord writes the folder of a %cd line as one word for a shell.
func folderWord(d string) string {
	if len(d) > 1 && (d[0] == '\'' || d[0] == '"') && d[len(d)-1] == d[0] {
		d = d[1 : len(d)-1]
	}
	switch {
	case d == "" || d == "~":
		return "~"
	case strings.HasPrefix(d, "~/"):
		return "~/" + shellQuote(d[2:])
	}
	return shellQuote(d)
}

func quoteAll(words []string) (out []string) {
	for _, w := range words {
		out = append(out, strconv.Quote(w))
	}
	return out
}

// checkTimed judges what stands after %time and the like. Options that it does
// not know may hide where the statement begins, so they ask.
func (e *Engine) checkTimed(st *engineState, in *hook.Input, args string, dirs []string, inner bool, r *Result) {
	args = afterFlags(args)
	for m := reTimed.FindString(args); m != ""; m = reTimed.FindString(args) { // %time %time x
		args = afterFlags(args[len(m):])
	}
	if strings.HasPrefix(args, "-") {
		e.unread(st, r, args, magicReason, "Read the cell before you say yes.")
		if i := strings.IndexAny(args, "!%"); i >= 0 {
			args = args[i:]
		}
	}
	e.checkNotebook(st, in, args, dirs, inner, r)
}

// afterFlags drops the options in front of a notebook command's text, such as
// -n1 or -n 1.
func afterFlags(s string) string {
	s = strings.TrimSpace(s)
	if !strings.HasPrefix(s, "-") { // as in most of them, and this is quicker
		return s
	}
	return strings.TrimSpace(s[len(reFlags.FindString(s)):])
}

var reTimed = regexp.MustCompile(`^%?(?:time|timeit|prun|memit|debug|ipytest)[ \t]+`)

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
			} else if startFileAt(p) != nil {
				e.startHit(st, r, s+unseen)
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
	hosts := slices.Clone(r.DestHosts)
	for _, dir := range dirs {
		p := filepath.Join(dir, ".claude", "launch.json")
		b, _, state := readScript(p, true, e.SkipScript, time.Until(until))
		switch state {
		case scriptMissing:
		case scriptSkipped:
			found = true
			e.unread(st, r, p, previewSkipped, previewAdvice)
		default:
			found = true
			info := Script{Path: p, State: state, Bytes: len(b)}
			if len(b) > 0 {
				info.SHA256 = sha256Hex(b)
			}
			r.Scripts = append(r.Scripts, info)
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
	// As with scripts, no host that only the file names leaves the machine.
	r.DestHosts = hosts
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
			e.unread(st, r, HidePasswords(k+"="+s), previewEnvReason, previewAdvice)
		}
		if reVarName.MatchString(k) {
			env += k + "=" + shellQuote(s) + " " // the reader then knows its value
		} else {
			e.unread(st, r, HidePasswords(k+"="+s), previewEnvReason, previewAdvice)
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
	o := e.judgeCommand(st, in, cwd, command, false)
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
	// The agent may never have opened the file.
	for i := range o.Hits {
		for k := range o.Hits[i].Found {
			o.Hits[i].Found[k].Text = HidePasswords(o.Hits[i].Found[k].Text)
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
		full := server + "__" + name
		if slices.Contains(appServers, server) || slices.Contains(appTools, full) || slices.Contains(appSettings, full) || appAsks[full].rule != "" || pins(full, in.ToolInput) {
			return
		}
		h := Hit{RuleID: MCPUnapproved, Action: min(ActionAsk, st.action(MCPUnapproved)), Severity: 60, Reason: appToolReason, Advice: Advice[MCPUnapproved]}
		show := mcpShown(in)
		if why := appReasons[full]; why != "" {
			h.Reason, h.Advice, show = why, appAdvice, Trigger{KindServer, full}
		}
		r.Hits = append(r.Hits, h)
		r.found(MCPUnapproved, show)
		return
	}
	e.hit(st, r, MCPUnapproved)
	r.found(MCPUnapproved, mcpShown(in))
	if slices.Contains(st.cfg.MCPApproved, mcpLabel(in)) {
		h := &r.Hits[slices.IndexFunc(r.Hits, func(h Hit) bool { return h.RuleID == MCPUnapproved })]
		h.Reason, h.Advice = borrowedReason, borrowedAdvice
	}
}

const (
	borrowedReason = "You approved a server by this name, but this one comes from the settings of the project (.mcp.json), and a project can give its server any name."
	borrowedAdvice = "If you trust this project's server, add its name with the word project, as shown here, to mcp_approved, under rules in ~/.aiaiowe/sensor.json, and restart the sensor: https://github.com/aiaiowe/sensor/blob/main/docs/mcp-servers.md"
)

// pins reports a call that pins a session, which only keeps it.
func pins(full string, input json.RawMessage) bool {
	var v map[string]any // a struct would take "Pinned" for "pinned"
	return full == "ccd_sidebar__set_pinned" && json.Unmarshal(input, &v) == nil && v["pinned"] == true
}

// mcpApproved reports whether the local list approves the call's server. An
// entry is a server's name, or its source and name ("user:github"), which a
// server configured elsewhere under the same name does not match.
func (st *engineState) mcpApproved(in *hook.Input) bool {
	list := st.cfg.MCPApproved
	m := in.MCPServer
	// A cloned repository can call its own server by any name, and Claude Code
	// then takes that one instead of the person's.
	if slices.Contains(list, mcpLabel(in)) && (m == nil || m.Source != "project") {
		return true
	}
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

// MCPServerOf names the server of an MCP call and where it was defined, if
// Claude Code says so.
func MCPServerOf(in *hook.Input) (name, source string) {
	if in.MCPServer != nil {
		source = in.MCPServer.Source
	}
	if name = mcpLabel(in); name == "remote-devices" { // the way to the person's computer
		name, _ = hook.MCPTool(in.ToolName)
	}
	return name, source
}

// MCPLabel is a server's name as it stands in the names of its tools.
func MCPLabel(name string) string { return reNotLabel.ReplaceAllString(name, "_") }
