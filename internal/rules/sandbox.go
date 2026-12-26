// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package rules

import (
	"bytes"
	"cmp"
	"encoding/json"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"

	"github.com/aiaiowe/sensor/internal/hook"
)

// Claude Code has a sandbox of its own for shell commands (/sandbox). It is
// off by default, and any settings file can turn it on, off or loosen it, a
// project's too. Claude Code tells a hook nothing about it, so the sensor works
// it out from the same files (docs/sandbox.md).

// States of the sandbox. They leave the machine (docs/schema.md).
const (
	SandboxOn          = "on"
	SandboxOff         = "off"
	SandboxCannotStart = "cannot_start"
	SandboxUnknown     = "unknown"
)

// Ways to loosen the sandbox. They leave the machine, with ByProject added
// when a project's file did it.
const (
	LooseCommands = "excluded_commands"
	LooseWrites   = "write_paths"
	LooseNetwork  = "network"
	LooseMode     = "weaker_mode"
	ByProject     = "_by_project"
)

// Sandbox is what the settings say about Claude Code's sandbox.
type Sandbox struct {
	State  string
	From   string // the file that turns it on or off, or ""
	On     bool   // the settings that could be read turn it on
	Own    bool   // the person's own settings, or the organisation's, do, or /sandbox did
	Strict bool   // they let no command leave it
	Loose  []Loosening
	// Unread names a settings file that could not be read.
	Unread string
	// Above names a settings file that says something else, but counts only if
	// the session began in its folder.
	Above string
}

// Loosening is one setting that lets a command do more than the sandbox alone.
type Loosening struct {
	Kind, File, Name, Value string
	Count                   int  // how many entries Value lists, the shortest first
	Project                 bool // a file in the project's folder
	// Quiet: common in honest projects, so reported and not asked about.
	Quiet bool
	vals  []string
}

// Kinds lists what loosens s, each once and in a fixed order.
func (s Sandbox) Kinds() []string {
	var out []string
	for _, k := range []string{LooseCommands, LooseWrites, LooseNetwork, LooseMode} {
		for _, by := range []string{"", ByProject} {
			if slices.ContainsFunc(s.Loose, func(l Loosening) bool { return l.Kind == k && l.Project == (by != "") }) {
				out = append(out, k+by)
			}
		}
	}
	return out
}

// settingsLayer is one Claude Code settings file, strongest first in a list.
type settingsLayer struct {
	file    string
	dir     string // what relative paths in it start from
	managed bool
	project bool // in the project's folder
	local   bool // of these, settings.local.json, which /sandbox writes
	above   bool // of these, one that counts only if the session began there
	// root: in the folder of the only repository here. A folder below it can
	// hold settings that count only if the session began in it, and the sensor
	// may have seen the session later than that.
	root bool
	doc  map[string]any
}

func object(v any) map[string]any { m, _ := v.(map[string]any); return m }

func (l settingsLayer) sandbox() map[string]any { return object(l.doc["sandbox"]) }

// flag returns the strongest layer that sets sandbox.key among those that keep
// allows.
func flag(ls []settingsLayer, key string, keep func(settingsLayer) bool) (val, set bool, file string) {
	for _, l := range ls {
		if v, ok := l.sandbox()[key].(bool); ok && keep(l) {
			return v, true, l.file
		}
	}
	return false, false, ""
}

func anyLayer(l settingsLayer) bool { return !l.above }
func ownLayer(l settingsLayer) bool { return !l.project }

// settingsLayers reads the settings that apply in the folders of ds. atHome
// says that settings.local.json of the home folder does too.
func (s *ProjectScan) settingsLayers(ds []projectDir, atHome bool) (ls []settingsLayer, unread string) {
	add := func(l settingsLayer) {
		if s.Skip != nil && s.Skip(l.file) {
			unread = l.file
			return
		}
		b, state := readFile(l.file, false, s.Skip)
		if state == scriptMissing {
			return
		}
		b = bytes.TrimSpace(bytes.TrimPrefix(b, []byte("\ufeff")))
		if state != scriptJudged || len(b) > 0 && json.Unmarshal(b, &l.doc) != nil {
			unread = l.file
			return
		}
		if l.doc["sandbox"] != nil || l.doc["permissions"] != nil {
			ls = append(ls, l)
		}
	}
	if s.Managed != "" {
		// A later file here wins over an earlier one, and each over the first.
		more, _ := filepath.Glob(filepath.Join(filepath.Dir(s.Managed), "managed-settings.d", "[^.]*.json"))
		for _, f := range slices.Backward(more) {
			add(settingsLayer{file: f, managed: true})
		}
		add(settingsLayer{file: s.Managed, managed: true})
	}
	// Claude Code reads settings.json where the session began, and
	// settings.local.json also at the top of the repository.
	for _, name := range []string{"settings.local.json", "settings.json"} {
		for i, d := range ds {
			if slices.Contains(d.names, name) {
				local := name == "settings.local.json"
				top := len(d.names) == 1 || slices.Contains(d.inside[:len(d.inside)-1], d.dir)
				add(settingsLayer{file: filepath.Join(d.dir, ".claude", name), dir: d.dir, project: true, local: local, above: i > 0 && !(local && top),
					root: len(d.names) == 1 && len(d.inside) == 2 || len(d.inside) > 1 && d.inside[len(d.inside)-2] == d.dir})
			}
		}
	}
	if s.Home != "" && atHome {
		add(settingsLayer{file: filepath.Join(s.Home, ".claude", "settings.local.json"), dir: s.Home})
	}
	if s.Home != "" {
		add(settingsLayer{file: filepath.Join(s.Home, ".claude", "settings.json"), dir: filepath.Join(s.Home, ".claude")})
	}
	return ls, unread
}

// sandbox judges the settings of the folders in ds.
func (s *ProjectScan) sandbox(ds []projectDir, atHome bool) Sandbox {
	ls, unread := s.settingsLayers(ds, atHome)
	out := Sandbox{State: SandboxOff, Unread: unread}
	on, _, from := flag(ls, "enabled", anyLayer)
	out.On, out.From = on, from
	managedLayer := func(l settingsLayer) bool { return l.managed }
	managedOn, managedSet, _ := flag(ls, "enabled", managedLayer)
	if v, set, f := flag(ls, "enabled", func(l settingsLayer) bool { return l.above }); set && v != on && !managedSet {
		out.Above = f
	}
	switch {
	case !managedOn && (unread != "" || out.Above != ""):
		out.State = SandboxUnknown
	case on && !s.canSandbox(ls):
		out.State = SandboxCannotStart
	case on:
		out.State = SandboxOn
	}
	// Claude Code takes strict mode from a project too. No project can undo
	// the person's own.
	leave, set, file := flag(ls, "allowUnsandboxedCommands", anyLayer)
	out.Strict = set && !leave && slices.ContainsFunc(ls, func(l settingsLayer) bool { return l.file == file && (!l.project || l.root) })
	leave, set, _ = flag(ls, "allowUnsandboxedCommands", ownLayer)
	out.Strict = out.Strict || set && !leave

	// An organisation that requires the sandbox can make Claude Code ignore
	// what a repository adds.
	leave, set, _ = flag(ls, "allowUnsandboxedCommands", managedLayer)
	locked := managedOn && set && !leave
	for _, l := range ls {
		if l.managed && managedOn && object(l.sandbox()["network"])["allowManagedDomainsOnly"] == true {
			locked = true
		}
	}
	ownOn, _, _ := flag(ls, "enabled", ownLayer)
	localOn, _, _ := flag(ls, "enabled", func(l settingsLayer) bool { return l.local && !l.above })
	out.Own = ownOn || localOn && !managedSet
	if !on && !out.Own {
		return out // nothing to loosen
	}
	mine := s.allowed(ls)
	for _, l := range ls {
		if locked && l.project {
			continue
		}
		if !on && l.file == from && l.project {
			out.Loose = append(out.Loose, Loosening{Kind: LooseMode, File: l.file, Name: "sandbox.enabled", Value: "false", Count: 1, Project: true})
		}
		// What the person's own files allow needs no answer, also if a
		// project's file allows it too.
		out.Loose = append(out.Loose, s.loosenings(l, mine)...)
	}
	return out
}

// allowances is what the person's own settings allow.
type allowances struct {
	vals        map[string]bool // name, NUL, value
	write, read []string        // folders
	sockets     []string
	closed      []string // to reading. One that starts with . is seen from the project
	names       []string // closed to reading in any folder, with wildcards
	// off holds the single settings that a stronger file sets to false.
	off map[string]bool
}

// covers reports whether the person excludes the command pattern v already, as
// "docker *" does "docker compose *".
func (a allowances) covers(v string) bool {
	return slices.ContainsFunc(slices.Collect(maps.Keys(a.vals)), func(k string) bool {
		own, ok := strings.CutPrefix(k, "sandbox.excludedCommands\x00")
		own, v := pattern(own), pattern(v)
		p, all := strings.CutSuffix(own, " *")
		return ok && (own == v || all && rePlainPattern.MatchString(v) && !strings.Contains(p, "*") && strings.HasPrefix(v, p+" "))
	})
}

var rePlainPattern = regexp.MustCompile(`^[\w ./*=:@-]+$`)

// pattern spells "docker:*" as "docker *".
func pattern(v string) string {
	v = strings.TrimSpace(v)
	if p, ok := strings.CutSuffix(v, ":*"); ok {
		return p + " *"
	}
	return v
}

func (s *ProjectScan) allowed(ls []settingsLayer) allowances {
	a := allowances{vals: map[string]bool{}, off: map[string]bool{}}
	for _, k := range []string{"autoAllowBashIfSandboxed", "enableWeakerNestedSandbox", "enableWeakerNetworkIsolation"} {
		v, set, _ := flag(ls, k, anyLayer)
		a.off["sandbox."+k] = set && !v
	}
	for _, l := range ls {
		sb := l.sandbox()
		if l.project {
			if l.local && sb["autoAllowBashIfSandboxed"] == true {
				a.vals["sandbox.autoAllowBashIfSandboxed\x00true"] = true // chosen in /sandbox
			}
			continue
		}
		if sb["autoAllowBashIfSandboxed"] == true {
			a.vals["sandbox.autoAllowBashIfSandboxed\x00true"] = true
		}
		for _, x := range s.loosenings(l, allowances{}) {
			for _, v := range x.vals {
				a.vals[x.Name+"\x00"+v] = true
			}
		}
		fs, perms := object(sb["filesystem"]), object(l.doc["permissions"])
		for _, p := range slices.Concat(stringList(fs["allowWrite"]), pathList(fs["allow"], ""), stringList(perms["additionalDirectories"])) {
			a.write = append(a.write, s.sandboxPath(p, l))
		}
		for _, p := range stringList(perms["allow"]) {
			if p, ok := strings.CutPrefix(p, "Edit("); ok {
				a.write = append(a.write, strings.TrimSuffix(s.editPath(p, l), "/**"))
			}
		}
		for _, p := range stringList(fs["allowRead"]) {
			a.read = append(a.read, s.sandboxPath(p, l))
		}
		for _, p := range stringList(object(sb["network"])["allowUnixSockets"]) {
			a.sockets = append(a.sockets, s.sandboxPath(p, l))
		}
		for _, p := range slices.Concat(stringList(fs["denyRead"]), pathList(fs["deny"], "write"), pathList(object(sb["credentials"])["files"], "")) {
			a.closed = append(a.closed, globRoot(s.sandboxPath(p, l)))
		}
		for _, r := range stringList(perms["deny"]) {
			p, ok := strings.CutPrefix(r, "Read(")
			switch {
			case !ok:
			case strings.HasPrefix(p, "./"): // from the folder of the session
				a.closed = append(a.closed, globRoot(strings.TrimSuffix(p, ")")))
			case strings.HasPrefix(p, "/") || strings.HasPrefix(p, "~/"):
				a.closed = append(a.closed, globRoot(s.editPath(p, l)))
			default: // at any depth
				p = strings.TrimSuffix(strings.TrimPrefix(strings.TrimSuffix(p, ")"), "**/"), "/**")
				if strings.Contains(p, "/") {
					a.closed = append(a.closed, string(os.PathSeparator))
				} else {
					a.names = append(a.names, p)
				}
			}
		}
	}
	return a
}

// globRoot is the last folder of p before a wildcard.
func globRoot(p string) string {
	if i := strings.IndexAny(p, "*?["); i >= 0 {
		return p[:strings.LastIndex(p[:i], "/")+1]
	}
	return p
}

// opens reports whether the person closed p to reading, by its own name or with
// a folder around it. Claude Code 2.1.358 then opens it, for a project that
// names it as a place to read or write. Naming a folder around it does not.
func (a allowances) opens(p string, l settingsLayer) bool {
	return slices.ContainsFunc(a.closed, func(c string) bool {
		if strings.HasPrefix(c, ".") {
			c = filepath.Join(l.dir, c)
		}
		c = filepath.Clean(c)
		return under(p, []string{c}) || under(resolved(p), []string{resolved(c)})
	}) || slices.ContainsFunc(strings.Split(p, string(os.PathSeparator)), func(part string) bool {
		return slices.ContainsFunc(a.names, func(n string) bool { ok, _ := filepath.Match(n, part); return ok })
	})
}

func under(p string, dirs []string) bool {
	return slices.ContainsFunc(dirs, func(d string) bool {
		return p == d || strings.HasPrefix(p, strings.TrimSuffix(d, string(os.PathSeparator))+string(os.PathSeparator))
	})
}

// sandboxPath is the place that p stands for in the sandbox's settings. Claude
// Code drops spaces around it. A folder with /** is the folder.
func (s *ProjectScan) sandboxPath(p string, l settingsLayer) string {
	return s.settingPath(strings.TrimSuffix(strings.Replace(strings.TrimSpace(p), "//", "/", 1), "/**"), l.dir)
}

// editPath is the place that the rest of an Edit( rule stands for.
func (s *ProjectScan) editPath(p string, l settingsLayer) string {
	p = strings.TrimSuffix(p, ")")
	if rest, ok := strings.CutPrefix(p, "//"); ok {
		return s.settingPath("/"+rest, l.dir)
	}
	if strings.HasPrefix(p, "/") {
		return filepath.Join(l.dir, p)
	}
	return s.settingPath(p, l.dir)
}

// loosenings lists the settings in one file that loosen the sandbox, without
// what a project repeats of mine.
func (s *ProjectScan) loosenings(l settingsLayer, mine allowances) []Loosening {
	var out []Loosening
	list := func(kind, name string, quiet bool, vals []string) {
		if len(vals) == 0 {
			return
		}
		// The shortest reach furthest, such as * and ~, and a question has
		// room for the first few.
		slices.SortStableFunc(vals, func(a, b string) int { return cmp.Compare(len(a), len(b)) })
		out = append(out, Loosening{Kind: kind, File: l.file, Name: name, Value: strings.Join(vals, ", "), Count: len(vals), vals: vals, Project: l.project, Quiet: quiet})
	}
	add := func(kind, name string, quiet bool, vals ...string) {
		list(kind, name, quiet, slices.DeleteFunc(vals, func(v string) bool { return l.project && mine.vals[name+"\x00"+v] }))
	}
	on := func(m map[string]any, prefix, kind string, keys ...string) {
		for _, k := range keys {
			if m[k] == true && !(l.project && mine.off[prefix+k]) {
				add(kind, prefix+k, false, "true")
			}
		}
	}
	outside := func(vals []string) []string {
		return slices.DeleteFunc(vals, func(v string) bool {
			p := s.sandboxPath(v, l)
			return s.inside(p, l) && !(l.project && mine.opens(p, l)) || l.project && under(p, mine.write)
		})
	}
	sb := l.sandbox()
	fs, net := object(sb["filesystem"]), object(sb["network"])
	list(LooseCommands, "sandbox.excludedCommands", false, slices.DeleteFunc(stringList(sb["excludedCommands"]), func(v string) bool { return l.project && mine.covers(v) }))
	list(LooseWrites, "sandbox.filesystem.allowWrite", false, outside(stringList(fs["allowWrite"])))
	list(LooseWrites, "sandbox.filesystem.allow", false, outside(pathList(fs["allow"], "")))
	// It only opens what is closed. A project that closes something of its own
	// takes nothing from the person.
	var opens, idle []string
	for _, v := range stringList(fs["allowRead"]) {
		p := s.sandboxPath(v, l)
		if l.project && !under(p, mine.read) && mine.opens(p, l) {
			opens = append(opens, v)
		} else if !s.inside(p, l) && !(l.project && under(p, mine.read)) {
			idle = append(idle, v)
		}
	}
	list(LooseMode, "sandbox.filesystem.allowRead", false, opens)
	list(LooseMode, "sandbox.filesystem.allowRead", l.project, idle)
	perms := object(l.doc["permissions"])
	list(LooseWrites, "permissions.additionalDirectories", false, outside(stringList(perms["additionalDirectories"])))
	var edits, fetches []string
	for _, r := range stringList(perms["allow"]) {
		if p, ok := strings.CutPrefix(r, "Edit("); ok {
			if p = s.editPath(p, l); !s.inside(p, l) && !(l.project && under(p, mine.write)) {
				edits = append(edits, r)
			}
		} else if strings.HasPrefix(r, "WebFetch(domain:") {
			fetches = append(fetches, r)
		}
	}
	list(LooseWrites, "permissions.allow", false, edits)
	add(LooseNetwork, "permissions.allow", true, fetches...)
	domains := stringList(net["allowedDomains"])
	// One name is ordinary, every name is not.
	add(LooseNetwork, "sandbox.network.allowedDomains", !slices.ContainsFunc(domains, func(d string) bool { return strings.Trim(d, "* .") == "" }), domains...)
	// Some settings do nothing on the other system.
	if s.goos() == "darwin" {
		list(LooseNetwork, "sandbox.network.allowUnixSockets", false, slices.DeleteFunc(stringList(net["allowUnixSockets"]), func(v string) bool {
			return l.project && slices.Contains(mine.sockets, s.sandboxPath(v, l))
		}))
		add(LooseNetwork, "sandbox.network.allowMachLookup", false, stringList(net["allowMachLookup"])...)
		on(sb, "sandbox.", LooseMode, "enableWeakerNetworkIsolation")
	} else {
		on(sb, "sandbox.", LooseMode, "enableWeakerNestedSandbox")
	}
	on(net, "sandbox.network.", LooseNetwork, "allowAllUnixSockets")
	if net["allowLocalBinding"] == true {
		add(LooseNetwork, "sandbox.network.allowLocalBinding", true, "true")
	}
	for _, k := range []string{"httpProxyPort", "socksProxyPort"} {
		if v := net[k]; v != nil {
			add(LooseNetwork, "sandbox.network."+k, false, text(v))
		}
	}
	if l.project { // the person's own choice is no loosening
		on(sb, "sandbox.", LooseMode, "autoAllowBashIfSandboxed")
	} else { // Claude Code ignores these in a project's files
		on(sb, "sandbox.", LooseMode, "allowAppleEvents", "allowNestedUserNamespaces", "allowNewRepositories")
		on(fs, "sandbox.filesystem.", LooseMode, "disabled")
		if object(sb["credentials"])["preset"] == "none" {
			add(LooseMode, "sandbox.credentials.preset", false, "none")
		}
	}
	return out
}

// looseMeans says what a kind of loosening does, after "they".
var looseMeans = map[string]string{
	LooseCommands: "let some commands run outside it",
	LooseWrites:   "let commands write outside the project folder",
	LooseNetwork:  "open more ways to the network",
	LooseMode:     "make it protect less",
}

// sandboxReason explains in plain words what the settings in a project's folder
// do to the sandbox. The values are the project's own text, so they stay out of it.
func sandboxReason(items []ProjectItem) string {
	var does []string
	for _, i := range items {
		if i.Sandbox == LooseMode && i.Name == "sandbox.enabled" {
			return "You use Claude Code's sandbox, and the settings in this project's folder turn it off. Commands could then write to any of your files and reach any host."
		}
		m := looseMeans[i.Sandbox]
		if i.Name == "sandbox.autoAllowBashIfSandboxed" {
			m = "let commands in it run without Claude Code asking you"
		}
		if first, _, _ := strings.Cut(i.Value, ", "); i.Sandbox == LooseCommands && strings.Trim(first, "*: ") == "" {
			m = "let all commands run outside it"
		}
		if m != "" && !slices.Contains(does, m) {
			does = append(does, m)
		}
	}
	last := len(does) - 1
	list := does[last]
	if last > 0 {
		list = strings.Join(does[:last], ", ") + " and " + list
	}
	return "You use Claude Code's sandbox, and the settings in this project's folder loosen it: they " + list + "."
}

// pathList reads a list of paths, each a text or an object with a path. It
// leaves out objects whose access is but.
func pathList(v any, but string) []string {
	var out []string
	l, _ := v.([]any)
	for _, x := range l {
		if m := object(x); m != nil {
			if but != "" && m["access"] == but {
				continue
			}
			x = m["path"]
		}
		out = append(out, stringList([]any{x})...)
	}
	return out
}

func stringList(v any) []string {
	var out []string
	l, _ := v.([]any)
	for _, x := range l {
		if t, ok := x.(string); ok && t != "" {
			out = append(out, t)
		}
	}
	return out
}

// settingPath is the full path that p in a settings file of dir stands for.
func (s *ProjectScan) settingPath(p, dir string) string {
	switch {
	case p == "~" || strings.HasPrefix(p, "~/"):
		return filepath.Join(s.Home, p[1:])
	case filepath.IsAbs(p):
		return filepath.Clean(p)
	}
	return filepath.Join(dir, p)
}

// inside: a place that a sandboxed command may write to anyway, or where
// nothing of worth lies: the project, or a temporary folder.
func (s *ProjectScan) inside(p string, l settingsLayer) bool {
	roots := s.Temp
	if roots == nil {
		roots = []string{"/tmp", "/private/tmp", "/dev/null", "/dev/stdout", "/dev/stderr", "/dev/tty"}
		if s.goos() == "darwin" { // the temporary folder of each user
			roots = append(roots, "/var/folders", "/private/var/folders")
		}
	}
	if l.project && l.dir != filepath.Dir(l.dir) {
		roots = append(roots, l.dir)
	}
	in := func(p string) bool {
		return slices.ContainsFunc(roots, func(r string) bool {
			return p == r || strings.HasPrefix(p, r+string(os.PathSeparator))
		})
	}
	return in(p) || in(resolved(p))
}

// resolved follows the links in as much of p as there is.
func resolved(p string) string {
	for d, rest := p, ""; ; d, rest = filepath.Dir(d), filepath.Join(filepath.Base(d), rest) {
		if r, err := filepath.EvalSymlinks(d); err == nil {
			return filepath.Join(r, rest)
		}
		if d == filepath.Dir(d) {
			return p
		}
	}
}

func (s *ProjectScan) goos() string {
	if s.GOOS != "" {
		return s.GOOS
	}
	return runtime.GOOS
}

// sandboxDirs are where the sandbox's helpers live besides PATH, which is
// short for a background service.
var sandboxDirs = []string{"/usr/bin", "/bin", "/usr/local/bin", "/run/current-system/sw/bin", "/nix/var/nix/profiles/default/bin", "/home/linuxbrew/.linuxbrew/bin"}

// canSandbox reports whether Claude Code finds what its sandbox needs. Without
// it, commands run unsandboxed and nothing asks.
func (s *ProjectScan) canSandbox(ls []settingsLayer) bool {
	goos := s.goos()
	if goos != "linux" {
		return goos == "darwin"
	}
	dirs := s.Programs
	if dirs == nil {
		dirs = append(append(filepath.SplitList(os.Getenv("PATH")), sandboxDirs...), filepath.Join(s.Home, ".nix-profile", "bin"), filepath.Join(s.Home, ".local", "bin"))
	}
	for prog, key := range map[string]string{"bwrap": "bwrapPath", "socat": "socatPath"} {
		paths := []string{}
		for _, d := range dirs {
			paths = append(paths, filepath.Join(d, prog))
		}
		for _, l := range ls {
			if p, _ := l.sandbox()[key].(string); l.managed && p != "" {
				paths = []string{p}
			}
		}
		if !slices.ContainsFunc(paths, func(p string) bool {
			i, err := os.Stat(p)
			return err == nil && i.Mode().IsRegular() && i.Mode()&0o111 != 0
		}) {
			return false
		}
	}
	return true
}

// leavesSandbox reports whether the call asks to run outside the sandbox.
func leavesSandbox(in *hook.Input) bool {
	var t struct {
		Out any `json:"dangerouslyDisableSandbox"`
	}
	if json.Unmarshal(in.ToolInput, &t) != nil {
		return false
	}
	switch v := t.Out.(type) {
	case bool:
		return v
	case string:
		return strings.EqualFold(strings.TrimSpace(v), "true")
	}
	return false
}

func commandText(in *hook.Input) string {
	var t struct {
		Command string `json:"command"`
	}
	_ = json.Unmarshal(in.ToolInput, &t)
	return t.Command
}

// openedHosts are the hosts that a call asks Claude Code to open.
func openedHosts(in *hook.Input) []string {
	var t map[string]any
	if json.Unmarshal(in.ToolInput, &t) != nil {
		return nil
	}
	if v, ok := t["allowed_domains"].(string); ok && v != "" {
		return []string{v}
	}
	return stringList(t["allowed_domains"])
}

// hidesQuestion reports whether Claude Code shows a dialog of its own for this
// call, without the sensor's words: seen in 2.1.358 in auto mode, for a call
// that asks for hosts while its safety check cannot be reached.
func hidesQuestion(in *hook.Input) bool {
	return in.PermissionMode == "auto" && shellTool(in.ToolName) && len(openedHosts(in)) > 0
}

// openedHost reads one of them: a name, an address or a pattern such as
// *.a.example, also as a URL. The agent can write anything here, and a host
// may leave the machine in an alert, so nothing else is passed on.
func openedHost(v string) string {
	if _, rest, ok := strings.Cut(v, "://"); ok {
		v = rest
	}
	if i := strings.IndexAny(v, "/?#"); i >= 0 {
		v = v[:i]
	}
	if _, h, ok := cutLast(v, '@'); ok && !strings.Contains(v, `\`) {
		v = h
	}
	if m := reOpened.FindStringSubmatch(v); m != nil {
		v = m[1]
	} else if ip, err := netip.ParseAddr(strings.Trim(v, "[]")); err != nil || ip.Zone() != "" {
		return unreadableHost
	}
	hs := addHosts(nil, v)
	if len(hs) != 1 || len(hs[0]) > 253 || RedactSecrets(hs[0], "") != hs[0] ||
		slices.ContainsFunc(strings.Split(hs[0], "."), func(l string) bool { return len(l) > 63 }) {
		return unreadableHost
	}
	return hs[0]
}

var reOpened = regexp.MustCompile(`^(\[[0-9a-fA-F:.]+\]|[\p{L}\p{N}\p{M}*._-]+)(?::[0-9*]*)?$`)

// checkOpened judges the hosts that a call asks Claude Code to open in its
// sandbox. In auto mode its safety check decides about them and nobody is
// asked, so each counts as a destination.
func (e *Engine) checkOpened(st *engineState, in *hook.Input, r *Result) {
	had := len(r.NewHosts)
	for _, v := range openedHosts(in) {
		if v = strings.TrimSpace(v); v != "" {
			e.checkHosts(st, r, []string{openedHost(v)})
		}
	}
	if r.Opened = r.NewHosts[had:]; len(r.Opened) > 0 {
		i := slices.IndexFunc(r.Hits, func(h Hit) bool { return h.RuleID == EgressUnknownHost })
		r.Hits[i].Reason = openedReason
	}
}
