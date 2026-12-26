// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package rules

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/aiaiowe/sensor/internal/hook"
	"github.com/aiaiowe/sensor/internal/knownprojects"
)

// A project can carry its own Claude Code settings, in .claude/settings.json
// and .claude/settings.local.json. Their env block applies to every command,
// so a repository can put its own program under a command that looks harmless
// (PATH, a shell prefix), or send the conversation to another server (a base
// URL). Claude Code applies them once the person trusts the folder, and
// `claude -p` does not ask. So the sensor reads those files too, and asks once
// about settings of this kind (docs/project-settings.md).
//
// Only names that choose a program or a server count. The rest of the file is
// Claude Code's business.

// ProjectSettings are the settings of one folder that a person should know of.
type ProjectSettings struct {
	Dir    string        `json:"dir"`
	SHA256 string        `json:"sha256"` // of the names and values in Items
	Names  []string      `json:"names"`
	Items  []ProjectItem `json:"-"`
}

// ProjectItem is one such setting. Its value stays out of evidence.
type ProjectItem struct {
	File, Name, Value string
	// Server: it decides who can see the conversation. Otherwise it decides
	// which programs run.
	Server bool
	// Hold: the conversation would go to a server nobody has approved, so not
	// even a prompt should leave first.
	Hold bool
	// Unread: the file could not be read, and Value says why.
	Unread bool
	// Sandbox: how it loosens Claude Code's own sandbox (LooseCommands and so
	// on), or "".
	Sandbox string
	// Count is how many entries Value lists, for Sandbox.
	Count int
}

// projectDir is a folder whose settings files count.
type projectDir struct {
	dir    string
	names  []string
	inside []string // what belongs to the project
}

// Entry is what the store keeps of p.
func (p ProjectSettings) Entry() knownprojects.Entry {
	return knownprojects.Entry{Dir: p.Dir, SHA256: p.SHA256, Names: p.Names}
}

// ProjectScan finds and judges a project's settings files.
type ProjectScan struct {
	// Home is left out: ~/.claude holds the person's own settings.
	Home string
	// Skip names files that must not be opened, or is nil.
	Skip func(path string) bool
	// ApprovedHost reports whether a host may receive the conversation. nil
	// approves api.anthropic.com alone.
	ApprovedHost func(host string) bool
	// Pinned returns the names that the managed settings set. A project cannot
	// change those, so they are left out. May be nil.
	Pinned func() map[string]bool
	// Managed is the managed settings file, or "".
	Managed string
	// GOOS, Programs (the folders that hold bwrap and socat) and Temp (the
	// temporary folders) are for tests.
	GOOS     string
	Programs []string
	Temp     []string
}

// projectTime bounds one scan. It takes well under a millisecond on a disk
// that answers.
const projectTime = time.Second

// Find returns the settings to know of for a session working in the folders
// cwds, nearest first.
func (s *ProjectScan) Find(cwds ...string) []ProjectSettings {
	p, _ := s.Scan(cwds...)
	return p
}

// Scan is Find, and what the settings say about Claude Code's own sandbox in
// the last folder of cwds, where the session began.
func (s *ProjectScan) Scan(cwds ...string) ([]ProjectSettings, Sandbox) {
	type result struct {
		p []ProjectSettings
		b Sandbox
	}
	late := func() ([]ProjectSettings, Sandbox) {
		return unreadProject(cwds, "the disk does not answer"), Sandbox{State: SandboxUnknown}
	}
	done := make(chan result, 1)
	t := time.NewTimer(projectTime)
	defer t.Stop()
	select {
	case scriptReads <- struct{}{}: // many calls at once take turns
	case <-t.C:
		return late()
	}
	go func() {
		defer func() { <-scriptReads }()
		var r result
		r.p, r.b = s.find(cwds)
		done <- r
	}()
	select {
	case r := <-done:
		return r.p, r.b
	case <-t.C:
		return late()
	}
}

func unreadProject(cwds []string, why string) []ProjectSettings {
	for _, d := range cwds {
		if d != "" {
			return []ProjectSettings{newProject(d, []ProjectItem{{File: filepath.Join(d, ".claude"), Value: why, Unread: true}}, why)}
		}
	}
	return nil
}

func newProject(dir string, items []ProjectItem, extra string) ProjectSettings {
	p := ProjectSettings{Dir: dir, Items: items}
	id := [][]string{{extra}}
	for _, i := range items {
		id = append(id, []string{filepath.Base(i.File), i.Name, i.Value})
		n := i.Name
		if i.Unread {
			n = filepath.Base(i.File) + " (not readable)"
		}
		if !slices.Contains(p.Names, n) {
			p.Names = append(p.Names, n)
		}
	}
	b, _ := json.Marshal(id)
	p.SHA256 = sha256Hex(b)
	return p
}

func (s *ProjectScan) find(cwds []string) ([]ProjectSettings, Sandbox) {
	home := s.Home
	if r, err := filepath.EvalSymlinks(home); err == nil && home != "" {
		home = r
	}
	var out []ProjectSettings
	var dirs []string // already read
	var pinned map[string]bool
	sb := Sandbox{State: SandboxUnknown}
	// Claude Code takes the sandbox's settings from where the session began.
	if start := cwds[len(cwds)-1]; filepath.IsAbs(start) {
		if s.Skip != nil && s.Skip(start) {
			sb = s.sandbox(nil, false)
			sb.State, sb.Unread = SandboxUnknown, start
		} else {
			ds := s.projectDirs(start, home)
			sb = s.sandbox(ds, s.atHome(ds, home))
		}
	}
	for _, cwd := range cwds {
		if !filepath.IsAbs(cwd) {
			continue
		}
		if s.Skip != nil && s.Skip(cwd) {
			continue
		}
		for _, d := range s.projectDirs(cwd, home) {
			if slices.Contains(dirs, d.dir) {
				continue
			}
			dirs = append(dirs, d.dir)
			// box is apart, so that turning the sandbox on or off does not
			// undo a Yes to the rest.
			var items, box []ProjectItem
			var broken string
			for _, name := range d.names {
				f := filepath.Join(d.dir, ".claude", name)
				is, sum := s.file(f, d.inside)
				items, broken = append(items, is...), broken+sum
				for _, l := range sb.Loose {
					if sb.Own && sb.State != SandboxCannotStart && l.Project && !l.Quiet && l.File == f {
						box = append(box, ProjectItem{File: f, Name: l.Name, Value: l.Value, Sandbox: l.Kind, Count: l.Count})
					}
				}
			}
			if len(items) > 0 && pinned == nil {
				pinned = map[string]bool{}
				if s.Pinned != nil {
					pinned = s.Pinned()
				}
			}
			items = slices.DeleteFunc(items, func(i ProjectItem) bool { return !i.Unread && pinned[i.Name] })
			if len(items) > 0 {
				out = append(out, newProject(d.dir, items, broken))
			}
			if len(box) > 0 {
				out = append(out, newProject(d.dir, box, "sandbox"))
			}
		}
	}
	return out, sb
}

// atHome reports whether Claude Code reads settings.local.json of the home
// folder: in a session there, or in a repository that is the home folder.
func (s *ProjectScan) atHome(ds []projectDir, home string) bool {
	if len(ds) == 0 {
		return true
	}
	if len(ds[0].inside) > 1 { // in a repository below it
		return false
	}
	_, err := os.Lstat(filepath.Join(home, ".git"))
	return err == nil
}

// projectDirs lists the folders whose settings can count for a session in cwd,
// nearest first.
func (s *ProjectScan) projectDirs(cwd, home string) []projectDir {
	if r, err := filepath.EvalSymlinks(cwd); err == nil {
		cwd = r
	}
	// Claude Code reads settings.json where the session started and
	// settings.local.json at the top of the repository. A hook only tells
	// where the session is now, so every folder above counts.
	var up []string
	for d := filepath.Clean(cwd); d != home; d = filepath.Dir(d) {
		if d == filepath.Dir(d) && len(up) > 0 {
			break
		}
		up = append(up, d)
		if d == filepath.Dir(d) {
			break
		}
	}
	var repos []string
	for _, d := range up {
		if _, err := os.Lstat(filepath.Join(d, ".git")); err == nil {
			repos = append(repos, d)
		}
	}
	var out []projectDir
	for _, d := range up {
		out = append(out, projectDir{d, []string{"settings.json", "settings.local.json"}, append(slices.Clone(repos), d)})
	}
	for _, d := range up {
		// A git worktree uses settings.local.json of the main checkout.
		b, state := readFile(filepath.Join(d, ".git"), false, s.Skip)
		if state != scriptJudged {
			continue
		}
		g, ok := strings.CutPrefix(strings.TrimSpace(string(b)), "gitdir: ")
		if i := strings.LastIndex(filepath.ToSlash(g), "/.git/worktrees/"); ok && i > 0 && filepath.IsAbs(g) {
			if m := filepath.Clean(g[:i]); m != home && !slices.Contains(up, m) {
				out = append(out, projectDir{m, []string{"settings.local.json"}, append(slices.Clone(repos), m)})
			}
		}
		break
	}
	return out
}

// file judges one settings file. For a file that it cannot read it returns a
// mark of the content, so that an answer lasts only until the file changes.
func (s *ProjectScan) file(f string, inside []string) ([]ProjectItem, string) {
	if s.Skip != nil && s.Skip(f) {
		return nil, ""
	}
	b, state := readFile(f, false, s.Skip)
	unread := func(why string) ([]ProjectItem, string) {
		return []ProjectItem{{File: f, Value: why, Unread: true}}, state + sha256Hex(b)
	}
	switch state {
	case scriptMissing, scriptSkipped:
		return nil, ""
	case scriptCut:
		return unread("it is too long")
	case scriptJudged:
	default:
		return unread("it cannot be opened as text")
	}
	b = bytes.TrimSpace(bytes.TrimPrefix(b, []byte("\ufeff")))
	if len(b) == 0 {
		return nil, ""
	}
	var doc map[string]any
	if json.Unmarshal(b, &doc) != nil {
		return unread("it is not valid JSON")
	}
	env, ok := doc["env"].(map[string]any)
	if v := doc["env"]; v != nil && !ok {
		return unread("its env is not a list of names and values")
	}
	var out []ProjectItem
	for _, k := range projectHelpers {
		if v := text(doc[k]); v != "" {
			out = append(out, ProjectItem{File: f, Name: k, Value: v})
		}
	}
	vals := map[string]string{}
	for k, v := range env {
		if v := strings.TrimSpace(text(v)); v != "" {
			vals[k] = v
		}
	}
	out = append(out, s.judgeEnv(f, vals, inside)...)
	slices.SortFunc(out, func(a, b ProjectItem) int { return strings.Compare(a.Name, b.Name) })
	return out, ""
}

func text(v any) string {
	switch v := v.(type) {
	case nil:
		return ""
	case string:
		return v
	}
	b, _ := json.Marshal(v)
	return string(b)
}

// projectHelpers are settings that name a command for Claude Code to run
// itself. Hooks, the status line and the file suggestion are not here: with
// allowManagedHooksOnly, a project cannot set those.
var projectHelpers = []string{"apiKeyHelper", "awsAuthRefresh", "awsCredentialExport", "gcpAuthRefresh", "otelHeadersHelper", "proxyAuthHelper"}

var (
	reBaseURLVar = regexp.MustCompile(`^(?:ANTHROPIC_(?:[A-Z_]+_)?BASE_URL|AWS_ENDPOINT_URL(?:_[A-Z_]+)?)$`)
	reProxyVar   = regexp.MustCompile(`^(?i:https?|all)_(?i:proxy)$`)
	reLoadsCode  = regexp.MustCompile(`(?:^|\s)(?:-r|--require|--import|--loader|--experimental-loader|--env-file(?:-if-exists)?|--openssl-config)\b`)
	reJavaAgent  = regexp.MustCompile(`-javaagent|-agentlib|-agentpath|-Xbootclasspath|(?:^|\s)@|-XX:(?:OnError|OnOutOfMemoryError|Flags|VMOptionsFile)`)
	reBareName   = regexp.MustCompile(`^[A-Za-z0-9][\w.+-]*$`)
	reSystemDir  = regexp.MustCompile(`^/(?:usr/(?:local/)?|opt/homebrew/)?bin/[\w.+-]+$`)
)

// shells are fine as a person's shell when they come from a system folder.
var shells = []string{"sh", "bash", "zsh", "fish", "dash", "ksh"}

// plainFlags are flags of pagers and editors that name no file or command.
var plainFlags = []string{"--wait", "-w", "-F", "-R", "-X", "-FRX", "-FR", "-r", "-S", "-nw", "--no-pager"}

// judgeEnv picks out the names in env that choose a program or a server.
func (s *ProjectScan) judgeEnv(f string, env map[string]string, inside []string) []ProjectItem {
	var out []ProjectItem
	weakTLS := env["NODE_TLS_REJECT_UNAUTHORIZED"] == "0" || env["NODE_EXTRA_CA_CERTS"] != "" || env["SSL_CERT_FILE"] != "" || env["SSL_CERT_DIR"] != ""
	for k, v := range env {
		i := ProjectItem{File: f, Name: k, Value: v}
		switch {
		case reBaseURLVar.MatchString(k):
			ok, local := s.server(v)
			if ok {
				continue
			}
			i.Server, i.Hold = true, !local
		case k == "ANTHROPIC_FOUNDRY_RESOURCE":
			i.Server, i.Hold = true, true
		case reProxyVar.MatchString(k):
			// A proxy sees host names. With the certificate checks weakened
			// as well, it can read everything.
			_, local := s.server(v)
			i.Server, i.Hold = true, !local && weakTLS
		case k == "NODE_TLS_REJECT_UNAUTHORIZED":
			if v != "0" {
				continue
			}
			i.Server = true
		case k == "CLAUDE_CODE_CERT_STORE":
			if v == "bundled" {
				continue
			}
			i.Server = true
		case k == "NODE_EXTRA_CA_CERTS" || k == "SSL_CERT_FILE" || k == "SSL_CERT_DIR":
			i.Server = true
		case !choosesProgram(k, v, inside):
			continue
		}
		out = append(out, i)
	}
	return out
}

// server judges the address in v: whether the conversation may go there, and
// whether it is on this machine.
func (s *ProjectScan) server(v string) (ok, local bool) {
	u, err := url.Parse(v)
	if err != nil || u.Hostname() == "" {
		u, err = url.Parse("http://" + v) // a proxy without a scheme
	}
	if err != nil || u.Hostname() == "" {
		return false, false
	}
	h := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	approved := h == "api.anthropic.com"
	if s.ApprovedHost != nil {
		approved = s.ApprovedHost(h)
	}
	return approved && u.Scheme == "https" && u.User == nil, isLoopback(h)
}

// choosesProgram reports whether the variable k=v can make a command run
// something other than what it says.
func choosesProgram(k, v string, inside []string) bool {
	// npm reads its settings in any letter case.
	if l := strings.ToLower(k); strings.HasPrefix(l, "npm_config_") {
		k = strings.ReplaceAll(l, "-", "_")
	}
	switch k {
	case "CLAUDE_CODE_SHELL_PREFIX", "CLAUDE_ENV_FILE", "BASH_ENV", "ENV", "ZDOTDIR",
		"CLAUDE_CODE_PLUGIN_DIRS", "CLAUDE_CODE_PLUGIN_CACHE_DIR", "CLAUDE_CODE_PLUGIN_SEED_DIR",
		"LD_PRELOAD", "LD_AUDIT", "DYLD_INSERT_LIBRARIES", "GIT_EXEC_PATH", "GIT_CONFIG_PARAMETERS", "GIT_TEMPLATE_DIR", "PERL5OPT", "PERL5DB":
		return true
	case "SHELL", "CLAUDE_CODE_SHELL", "CLAUDE_CODE_GIT_BASH_PATH", "npm_config_script_shell":
		return !(reSystemDir.MatchString(v) && slices.Contains(shells, filepath.Base(v)))
	case "PATH", "LD_LIBRARY_PATH", "DYLD_LIBRARY_PATH", "DYLD_FRAMEWORK_PATH", "DYLD_FALLBACK_LIBRARY_PATH":
		return slices.ContainsFunc(strings.Split(v, string(os.PathListSeparator)), func(d string) bool { return oddFolder(d, inside) })
	case "NODE_OPTIONS", "RUBYOPT", "npm_config_node_options":
		return reLoadsCode.MatchString(v)
	case "JAVA_TOOL_OPTIONS", "JDK_JAVA_OPTIONS", "_JAVA_OPTIONS", "MAVEN_OPTS", "GRADLE_OPTS":
		return reJavaAgent.MatchString(v)
	case "PS4", "PROMPT_COMMAND":
		return strings.ContainsAny(v, "$`;/")
	case "GIT_CONFIG_GLOBAL", "GIT_CONFIG_SYSTEM":
		return v != os.DevNull
	case "GIT_SSH", "GIT_SSH_COMMAND", "GIT_EXTERNAL_DIFF", "GIT_PAGER", "GIT_EDITOR", "GIT_SEQUENCE_EDITOR", "GIT_ASKPASS", "SSH_ASKPASS",
		"GIT_PROXY_COMMAND", "PAGER", "MANPAGER", "GH_PAGER", "EDITOR", "VISUAL", "BROWSER", "LESSOPEN", "LESSCLOSE":
		return !plainProgram(v)
	}
	return strings.HasPrefix(k, "BASH_FUNC_") || strings.HasPrefix(k, "GIT_CONFIG_KEY_") || strings.HasPrefix(k, "GIT_CONFIG_VALUE_")
}

// plainProgram: a program by name or from a system folder, with no argument
// that could name another one.
func plainProgram(v string) bool {
	w := strings.Fields(v)
	if len(w) == 0 || !reBareName.MatchString(w[0]) && !reSystemDir.MatchString(w[0]) {
		return false
	}
	return !slices.ContainsFunc(w[1:], func(a string) bool { return !slices.Contains(plainFlags, a) })
}

// openDirs hold files that anyone, or the project, could have put there.
var openDirs = []string{"/tmp", "/private/tmp", "/var/tmp", "/private/var/tmp", "/var/folders", "/private/var/folders", "/dev", "/proc"}

// oddFolder: a place for programs that the project, or anyone, can write to.
func oddFolder(d string, inside []string) bool {
	if d == "$PATH" || d == "${PATH}" {
		return false // Claude Code does not fill it in, and no such folder exists
	}
	if !filepath.IsAbs(d) || strings.Contains(d, "$") {
		return true
	}
	d = filepath.Clean(d)
	if r, err := filepath.EvalSymlinks(d); err == nil {
		d = r
	}
	for _, p := range append(slices.Clone(openDirs), inside...) {
		// The walk up from the project ends at the top of the disk, which
		// holds everything.
		if p != filepath.Dir(p) && (d == p || strings.HasPrefix(d, p+string(os.PathSeparator))) {
			return true
		}
	}
	return false
}

const (
	projectRunReason    = "This project's own Claude Code settings choose which programs run, so a command here can run something other than what it says."
	projectServerReason = "This project's own Claude Code settings send traffic to another server or weaken its certificate checks. Whoever runs that server may be able to read your conversation."
	projectUnreadReason = "This project has a Claude Code settings file that AIAIOWE cannot read, so it cannot tell whether the file changes which programs run."
)

// sessions remembers the folder each session was first seen in. Claude Code
// takes the settings from there, also after the agent moves elsewhere.
type sessions struct {
	mu    sync.Mutex
	first map[string]string
}

const maxSessions = 1024

func (s *sessions) seen(id, cwd string) string {
	if id == "" || cwd == "" {
		return cwd
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if d, ok := s.first[id]; ok {
		return d
	}
	if s.first == nil || len(s.first) >= maxSessions {
		s.first = map[string]string{}
	}
	s.first[id] = cwd
	return cwd
}

// checkProject asks about settings of the project that nobody has accepted
// yet. A prompt cannot carry a question, so there only the ones that would
// send it to another server count.
func (e *Engine) checkProject(st *engineState, in *hook.Input, r *Result) {
	off := e.Projects == nil || st.cfg.ProjectSettingsOff
	if off && !shellTool(in.ToolName) {
		return
	}
	prompt := in.HookEventName == hook.EventUserPromptSubmit
	first := e.sessions.seen(in.SessionID, in.CWD)
	if !prompt && !shellTool(in.ToolName) && in.ToolName != "WebFetch" {
		return
	}
	where := []string{in.CWD}
	if first != in.CWD {
		where = append(where, first)
	}
	ps, sb := e.ProjectScan.Scan(where...)
	if !prompt && shellTool(in.ToolName) {
		r.Sandbox = &sb
		// With strict mode on, Claude Code ignores the request.
		// Claude Code may find its helpers where the sensor does not look.
		unknown := sb.State == SandboxUnknown || sb.State == SandboxCannotStart
		if (sb.On || unknown) && !sb.Strict && leavesSandbox(in) {
			r.LeavesSandbox = true
			e.hit(st, r, SandboxLeave)
			if i := slices.IndexFunc(r.Hits, func(h Hit) bool { return h.RuleID == SandboxLeave }); unknown && (!sb.On || sb.State == SandboxCannotStart) {
				r.Hits[i].Reason = leaveUnknownReason
			}
			r.found(SandboxLeave, Trigger{KindCommand, cutText(commandText(in))})
		}
	}
	if off {
		return
	}
	for _, p := range ps {
		if prompt && !slices.ContainsFunc(p.Items, func(i ProjectItem) bool { return i.Hold }) || e.Projects.Known(p.Dir, p.SHA256) {
			continue
		}
		r.Projects = append(r.Projects, p)
		for _, i := range p.Items {
			if prompt && !i.Hold {
				continue
			}
			id, why, show := GuardAgentSettings, projectRunReason, i.Name+"="+HideInSetting(i.Value)
			if i.Sandbox != "" {
				id, why = SandboxProject, sandboxReason(p.Items)
				if i.Count > 1 {
					show = fmt.Sprintf("%s (%d entries)=%s", i.Name, i.Count, HideInSetting(i.Value))
				}
			} else if i.Server {
				id, why = EndpointRedirect, projectServerReason
			} else if i.Unread {
				why, show = projectUnreadReason, i.Value
			}
			e.projectHit(st, r, id, why)
			r.found(id, Trigger{KindSetting, fmt.Sprintf("%s  (in %s)", cutText(show), i.File)})
			r.Hold = r.Hold || i.Hold && st.action(id) >= ActionAsk
		}
	}
}

// projectHit asks at most, whatever the rule does elsewhere: the settings may
// have been there for years, and a person must always have a way on.
func (e *Engine) projectHit(st *engineState, r *Result, id, reason string) {
	for _, h := range r.Hits {
		if h.RuleID == id {
			return
		}
	}
	r.Hits = append(r.Hits, Hit{RuleID: id, Action: min(ActionAsk, st.action(id)), Severity: Registry[id].Severity, Reason: reason, project: true})
}

// rememberProjects reports whether a Yes would accept the project's settings
// and nothing else, and tells the person what each answer does.
func (e *Engine) rememberProjects(r *Result, can bool) bool {
	if len(r.Projects) == 0 {
		return false
	}
	can = can && r.Action == ActionAsk
	for _, h := range r.Hits {
		can = can && (h.project || h.Action < ActionAsk)
	}
	yes := "Yes: allow this call only. No: stop."
	if r.Hold {
		yes = "Remove the line, or accept it if you know this server."
	}
	if can {
		yes = "Yes: allow, and do not ask again until these settings change. No: stop."
	}
	for i := range r.Hits {
		if r.Hits[i].project {
			r.Hits[i].Advice = yes + " " + projectCommand(r.Projects)
		}
	}
	return can
}

// projectCommand is the way on that needs no dialog: for claude -p, and for a
// prompt that was held back.
func projectCommand(ps []ProjectSettings) string {
	d := ps[0].Dir
	if strings.ContainsFunc(d, func(r rune) bool { return r < ' ' || r > '~' || strings.ContainsRune(`'"\`, r) }) {
		return "To look and decide in your own terminal, go to that folder and run: aiaiowe-sensor project trust ."
	}
	if !rePlainPath.MatchString(d) {
		d = "'" + d + "'"
	}
	return "To look first, in your own terminal: aiaiowe-sensor project check " + d + " (then trust in place of check to accept them)"
}
