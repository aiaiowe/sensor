// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package rules

import (
	"cmp"
	"maps"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/aiaiowe/sensor/internal/shell"
)

// Some project files make a command start by itself when the project is
// opened. A worm of 2026 planted .vscode/tasks.json next to
// .claude/settings.json for that. The settings of coding agents are judged by
// their path (reAgentPath). The files here hold ordinary settings most of the
// time, so what is written into them decides.

// startFile is a kind of file that can start a command by itself.
type startFile struct {
	path *regexp.Regexp
	// sign is what such a file holds when it does, nil if it always does.
	sign *regexp.Regexp
	// word finds the same in a command that changes the file, such as sed.
	word *regexp.Regexp
	// pick hands over what starts something in the contents, read as JSON.
	pick func(v any, add func(any))
	toml bool
}

var startFiles = []startFile{
	{ // VS Code and the editors made from it
		path: regexp.MustCompile(`(?:^|/)\.vscode/(?:tasks|settings)\.json$|\.code-workspace$|/user/(?:profiles/[^/]+/)?(?:tasks|settings)\.json$`),
		sign: regexp.MustCompile(`"folderOpen"|"task\.allowAutomaticTasks"`),
		word: regexp.MustCompile(`folderOpen|allowAutomaticTasks`),
		pick: codeStarts,
	},
	{ // JetBrains: the list of configurations that start with the project
		path: regexp.MustCompile(`(?:^|/)\.idea/startup\.xml$`),
	},
	{ // and the same list for tasks that are not shared
		path: regexp.MustCompile(`(?:^|/)\.idea/workspace\.xml$`),
		sign: regexp.MustCompile(`ProjectStartupLocalConfiguration`),
		word: regexp.MustCompile(`ProjectStartupLocalConfiguration`),
	},
	{
		path: regexp.MustCompile(`(?:^|/)\.zed/(?:tasks|settings)\.json$|^~/\.config/zed/(?:tasks|settings)\.json$`),
		sign: regexp.MustCompile(`"(?:create_worktree|context_servers|binary)"`),
		word: regexp.MustCompile(`create_worktree|context_servers|\bbinary\b`),
		pick: zedStarts,
	},
	{ // The other commands of a dev container run inside the container.
		path: regexp.MustCompile(`(?:^|/)\.devcontainer/(?:[^/]+/)?devcontainer\.json$|(?:^|/)\.devcontainer\.json$`),
		sign: regexp.MustCompile(`"initializeCommand"`),
		word: regexp.MustCompile(`initializeCommand`),
		pick: containerStarts,
	},
	{ // mise runs these when a shell enters the folder.
		path: regexp.MustCompile(`(?:^|/)(?:\.?mise(?:\.[\w-]+)*\.toml|\.?mise/(?:config(?:\.[\w-]+)*|conf\.d/[^/]+)\.toml)$`),
		sign: reRawStart,
		word: regexp.MustCompile(`\bhooks\b|watch_files|_\.source\b|\bexec\s*\(`),
		toml: true,
	},
}

const (
	startReason = "This file can make a command start by itself when the project or its folder is opened."
	startAdvice = "Read the command that it starts. Say no if you did not ask for this."
	// unseenAdvice is for a file whose text is not in the call.
	unseenAdvice = "This call does not show what will be in the file. Ask the agent to show the text first, or say no."
)

// startFileAt finds the kind of the file p, a path as normal returns it.
func startFileAt(p string) *startFile {
	for i := range startFiles {
		if startFiles[i].path.MatchString(p) {
			return &startFiles[i]
		}
	}
	return nil
}

// checkStartFile judges what an edit tool writes into the file at name. What
// the file holds after it counts, so that a new command for a task that starts
// by itself asks, and so do two edits that each hold half. What the file
// started before does not ask again. shown is the name in the question.
func (e *Engine) checkStartFile(st *engineState, r *Result, ti map[string]any, name, shown, cwd string) {
	p, _ := normal(name, "", cwd)
	s := startFileAt(p)
	if s == nil {
		return
	}
	before, state := e.startText(st, scriptPath(name, "", cwd), time.Now().Add(scriptTime))
	after, whole := ti["content"].(string)
	cut := false
	switch {
	case whole:
	case state == scriptJudged || state == scriptMissing:
		after, cut = edited(ti, before)
	case state == scriptCut:
		cut = true
	default:
		// Out of sight, so the texts that are replaced stand for the file.
		olds, news := replaced(ti)
		before, after = strings.Join(olds, "\n"), strings.Join(news, "\n")
	}
	if cut {
		e.startHit(st, r, shown+tooLong)
	} else if s.sign == nil || addsStart(s.parts(before), s.parts(after)) {
		e.startHit(st, r, shown)
	}
}

const (
	tooLong = "  (too long to read all of it)"
	unseen  = "  (what goes into it was not read)"
	isLink  = "  (a link: what it points to can change later)"
	noPath  = "  (it comes from a path that is only known when the command runs)"
	madeBy  = "  (changed on the way by " // sed)
)

// edited is text after the changes of an Edit or MultiEdit call.
// cut: a replacement everywhere made it too long, and was done only in part.
func edited(ti map[string]any, text string) (out string, cut bool) {
	edits, _ := ti["edits"].([]any)
	for _, x := range append([]any{ti}, edits...) {
		m, _ := x.(map[string]any)
		from, _ := m["old_string"].(string)
		to, _ := m["new_string"].(string)
		all, _ := m["replace_all"].(bool)
		if strings.Contains(text, "\r\n") && !strings.Contains(text, from) { // the agent sees no \r
			text, from = strings.ReplaceAll(text, "\r\n", "\n"), strings.ReplaceAll(from, "\r\n", "\n")
		}
		switch {
		case from == "" || !strings.Contains(text, from): // a new file, or one that was not read
			text += "\n" + to
		case all:
			n := maxEdited/(len(to)+1) + 1
			cut = cut || strings.Count(text, from) > n
			text = strings.Replace(text, from, to, n)
		default:
			text = strings.Replace(text, from, to, 1)
		}
	}
	return text, cut
}

// maxEdited bounds what "replace all" can blow a text up to.
const maxEdited = 4 << 20

// replaced are the old and the new texts of an Edit or MultiEdit call.
func replaced(ti map[string]any) (olds, news []string) {
	edits, _ := ti["edits"].([]any)
	for _, x := range append([]any{ti}, edits...) {
		m, _ := x.(map[string]any)
		from, _ := m["old_string"].(string)
		to, _ := m["new_string"].(string)
		olds, news = append(olds, from), append(news, to)
	}
	return olds, news
}

func (e *Engine) startHit(st *engineState, r *Result, name string) {
	n := len(r.Hits)
	if e.hit(st, r, HostPersistence); len(r.Hits) > n {
		r.Hits[n].Reason, r.Hits[n].Advice = startReason, startAdvice
		if slices.ContainsFunc([]string{tooLong, unseen, isLink, noPath, madeBy}, func(s string) bool { return strings.Contains(name, s) }) {
			r.Hits[n].Advice = unseenAdvice
		}
	}
	r.found(HostPersistence, Trigger{KindFile, name})
}

// startText reads a file on disk, and says how that went.
func (e *Engine) startText(st *engineState, p string, until time.Time) (text, state string) {
	if st.cfg.ScriptsOff || !filepath.IsAbs(p) {
		return "", scriptSkipped
	}
	b, _, state := readScript(p, true, e.SkipScript, time.Until(until))
	return string(b), state
}

// startNames are the files that start something or set what an agent may do,
// by where they stand in a project or in the home folder. A command that
// copies a whole folder may bring them.
var startNames = []string{
	".claude/settings.json", ".claude/settings.local.json", ".mcp.json",
	".vscode/tasks.json", ".vscode/settings.json", ".vscode/mcp.json", ".zed/tasks.json", ".zed/settings.json",
	".idea/startup.xml", ".idea/workspace.xml", ".devcontainer.json", ".devcontainer/devcontainer.json", ".devcontainer/*/devcontainer.json",
	"mise.toml", ".mise.toml", ".mise/config.toml", ".config/mise.toml", ".config/mise/config.toml", ".config/mise/conf.d/*.toml",
	".cursor/hooks.json", ".cursor/mcp.json", ".codex/hooks.json", ".codex/config.toml", ".gemini/settings.json",
	".gemini/config/hooks.json", ".gemini/config/mcp_config.json", ".agents/hooks.json", ".agents/mcp_config.json",
	".github/mcp.json", ".github/hooks/*.json", ".github/copilot/settings.json", ".github/copilot/settings.local.json",
	".copilot/settings.json", ".copilot/mcp-config.json", ".copilot/hooks/*.json", ".kiro/settings/mcp.json", ".kiro/hooks/*",
	".windsurf/hooks.json", ".grok/hooks/*.json", ".devin/hooks.v1.json", "opencode.json", "opencode.jsonc",
	".opencode/opencode.json", ".opencode/opencode.jsonc", ".opencode/plugin/*", ".opencode/plugins/*",
	".config/opencode/opencode.json", ".config/opencode/plugin/*", ".config/opencode/plugins/*",
}

// startsBelow lists which of startNames a copy of a folder to p can bring, by
// their place below it. root says that p is the project itself.
func startsBelow(p string, root bool) (out []string) {
	for _, n := range startNames {
		if root {
			out = append(out, n)
		}
		for i := range n {
			if n[i] == '/' && (p == n[:i] || strings.HasSuffix(p, "/"+n[:i])) {
				out = append(out, n[i+1:])
			}
		}
	}
	return out
}

// startTarget is a file or folder that a command writes.
type startTarget struct {
	name  string     // as the command spells it, from its first folder
	at    string     // the same in full, with links followed
	kind  *startFile // nil for a folder
	below []string   // for a folder: what to look for in its source
	from  string     // what is copied there, "" if it is no copy
	link  bool
	rule  string // the rule for a path that only shows behind a link
}

// startLine is what the commands before this one did to files.
type startLine struct {
	made  map[string]bool   // folders that a command made
	gone  map[string]bool   // names that may be there or not
	links map[string]string // new links, and where they lead
	wrote bool              // a command before this one may have added a file

	home string // the folder that the line starts in, as normal returns it
	// A long script names the same few paths many times.
	kinds map[string]*startFile
	reals map[string]string // paths, and where links on disk lead them
}

func (l *startLine) kind(p string) *startFile {
	k, ok := l.kinds[p]
	if !ok {
		k = startFileAt(p)
		l.kinds[p] = k
	}
	return k
}

// startTargets lists what c writes that matters here.
func (e *Engine) startTargets(st *engineState, c *shell.Command, cwd string, l *startLine, until time.Time) (out []startTarget) {
	shown := ""
	add := func(w, from string, link bool) {
		t := startTarget{name: shell.Join(c.Dir, w), from: from, link: link}
		t.at = cmp.Or(scriptPath(t.name, "", cwd), "?"+t.name)
		p, _ := normal(w, c.Dir, cwd)
		judge := func(p string) bool {
			if t.kind = l.kind(p); t.kind == nil && from != "" {
				t.below = startsBelow(p, !link && p == l.home)
			}
			return t.kind != nil || len(t.below) > 0
		}
		if !judge(p) {
			real := e.realPath(st, t.at, l, until)
			if real == "" {
				return
			}
			p, _ = normal(real, "", cwd)
			if t.rule = pathRules(p); t.rule == "" && !judge(p) {
				return
			}
			t.at = real
			if t.name += leadsTo(real); shown != "" {
				t.name = "  (through a link)"
			}
		}
		if shown != "" {
			t.name = shell.Join(c.Dir, shown) + strings.TrimPrefix(t.name, shell.Join(c.Dir, w))
		}
		if !slices.ContainsFunc(out, func(o startTarget) bool { return o.name == t.name && o.from == t.from }) {
			out = append(out, t)
		}
	}
	switch c.Name() {
	case "rm", "unlink", "shred", "chmod", "chown", "chflags", "chattr", "touch", "truncate":
		return nil // these start nothing
	case "cp", "mv", "install", "ln", "rsync", "scp":
	default:
		j := judge{c: c, cwd: cwd}
		for _, w := range j.written() {
			shown = w.Shown
			add(w.Text, "", false)
		}
		return out
	}
	ops, dst, into := copyWords(c)
	if dst == "" {
		return nil
	}
	ln := c.Name() == "ln"
	link := ln || c.Name() == "cp" && (shortFlag(c, "sl") || hasPrefix(c, "--sy", "--l"))
	// A copy goes into dst if that is a folder, and becomes dst if not.
	inside, itself := into || len(ops) > 1, !into && len(ops) == 1
	key := shell.Join(c.Dir, path.Clean(dst))
	slash := strings.HasSuffix(dst, "/")
	switch b := path.Base(dst); {
	case inside:
	case b == "." || b == ".." || ln && slash:
		inside, itself = true, false
	case l.made[key]: // or not, as after false && mkdir
		inside = true
	default:
		p := scriptPath(dst, c.Dir, cwd)
		is, known := e.isFolder(st, p, until)
		unsure := l.gone[key] || p == "" || ln && (shortFlag(c, "n") || hasPrefix(c, "--no-d"))
		n, _ := normal(dst, c.Dir, cwd)
		inside = is || slash || unsure || !known && len(startsBelow(n, false)) > 0
		itself = !is || unsure
	}
	// -T, or a T that belongs to another option: cp -bST a b.
	if !into && len(ops) == 1 && c.Name() != "rsync" && (shortFlag(c, "T") || hasPrefix(c, "--no-t")) {
		itself = true
	}
	parents := c.Name() == "cp" && hasPrefix(c, "--parents")
	for _, o := range ops {
		for _, v := range append(o.Values[:len(o.Values):len(o.Values)], o.Text) {
			b := path.Base(v)
			if parents {
				add(path.Join(dst, v), v, link)
			}
			switch {
			case strings.ContainsAny(b, "*?["): // what is in the folder
				p, some := scriptPath(v, c.Dir, cwd), false
				if p != "" && !st.cfg.ScriptsOff {
					files, more := globFiles(p, e.SkipScript, time.Until(until))
					for _, f := range files {
						add(path.Join(dst, path.Base(f)), f, link)
					}
					some = !more && !l.wrote && (e.SkipScript == nil || !e.SkipScript(p))
				}
				if !link || !some {
					add(dst, path.Dir(v), link)
				}
				continue
			case b == "." || c.Name() == "rsync" && strings.HasSuffix(v, "/"):
				add(dst, v, link)
				continue
			}
			if itself {
				add(dst, v, link)
			}
			if inside {
				add(path.Join(dst, b), v, link)
			}
		}
	}
	return out
}

// note remembers what c does to folders and links, for the commands after it.
func (l *startLine) note(c *shell.Command, cwd string) {
	j := judge{c: c, cwd: cwd}
	l.wrote = l.wrote || len(j.written()) > 0 || !slices.Contains([]string{"", "cd", "pwd", "ls", "echo", "test", "[", "mkdir", "rm", "rmdir", "true", ":", "set"}, c.Name())
	switch c.Name() {
	case "mkdir", "rm", "rmdir", "mv":
		for _, o := range operands(c) {
			k := shell.Join(c.Dir, path.Clean(o.Text))
			l.made[k], l.gone[k] = c.Name() == "mkdir", c.Name() != "mkdir"
		}
	case "ln":
		ops, dst, _ := copyWords(c)
		if dst == "" && len(ops) == 1 {
			dst = "."
		}
		for _, o := range ops {
			for _, to := range []string{dst, path.Join(dst, path.Base(o.Text))} {
				to = scriptPath(to, c.Dir, cwd)
				src := o.Text
				if !path.IsAbs(src) && !strings.HasPrefix(src, "~") {
					src = path.Join(path.Dir(to), src)
				}
				if src = scriptPath(src, "", cwd); to != "" && src != "" && src != to {
					l.links[to] = src
				}
			}
		}
	}
}

// realPath is the file that a write to p changes, or "" if no link leads to
// another one. l may be nil.
func (e *Engine) realPath(st *engineState, p string, l *startLine, until time.Time) string {
	if !filepath.IsAbs(p) {
		return ""
	}
	q := p
	for range maxLinks {
		was := q
		for d := q; l != nil && len(l.links) > 0 && len(d) > 1; d = path.Dir(d) {
			if to, ok := l.links[d]; ok {
				q = to + q[len(d):]
				break
			}
		}
		if q == was {
			break
		}
	}
	real, ok := "", false
	if l != nil {
		real, ok = l.reals[q]
	}
	if !ok {
		if real, ok = onDisk(e, st, q, until, func() string { return behindLinks(q) }); ok && l != nil {
			l.reals[q] = real
		}
	}
	if ok {
		q = real
	}
	if q == p || q == "/private"+p {
		return ""
	}
	return q
}

const maxLinks = 40

// behindLinks follows every link in p, from the left. What does not exist yet
// stays as it is.
func behindLinks(p string) string {
	links := 0
	for i := 1; i <= len(p); i++ {
		if i < len(p) && !os.IsPathSeparator(p[i]) {
			continue
		}
		to, err := os.Readlink(p[:i])
		if err != nil {
			continue
		}
		if links++; links > maxLinks {
			break
		}
		if !filepath.IsAbs(to) {
			to = filepath.Join(filepath.Dir(p[:i]), to)
		}
		p, i = filepath.Clean(to+p[i:]), 0
	}
	return p
}

// leadsTo says in a question where a link leads, without the name of the user.
func leadsTo(p string) string {
	if len(p) > len(macData) && strings.EqualFold(p[:len(macData)], macData) && p[len(macData)] == '/' {
		p = p[len(macData):]
	}
	if m := reHomePath.FindString(strings.ToLower(strings.ReplaceAll(p, `\`, "/"))); m != "" && len(m) <= len(p) {
		p = "~/" + p[len(m):]
	}
	return "  (a link leads to " + p + ")"
}

// onDisk runs a quick look at the disk near p, unless that is not allowed. It
// does not wait for a file system that hangs.
func onDisk[T any](e *Engine, st *engineState, p string, until time.Time, look func() T) (v T, ok bool) {
	if st.cfg.ScriptsOff || p == "" || e.SkipScript != nil && e.SkipScript(p) {
		return v, false
	}
	select {
	case scriptReads <- struct{}{}:
	default:
		return v, false
	}
	done := make(chan T, 1)
	go func() {
		defer func() { <-scriptReads }()
		done <- look()
	}()
	t := time.NewTimer(time.Until(until))
	defer t.Stop()
	select {
	case v = <-done:
		return v, true
	case <-t.C:
		return v, false
	}
}

// isFolder looks at p on disk. known is false if that was not possible.
func (e *Engine) isFolder(st *engineState, p string, until time.Time) (is, known bool) {
	if p == "" {
		return false, false
	}
	return onDisk(e, st, filepath.Join(p, "x"), until, func() bool {
		i, err := os.Stat(p)
		return err == nil && i.IsDir()
	})
}

// linksThere reports a link at p that leads to the same place already.
func (e *Engine) linksThere(st *engineState, p, to string, until time.Time) bool {
	is, _ := onDisk(e, st, p, until, func() bool {
		old, err := os.Readlink(p)
		return err == nil && (old == to || old == scriptPath(strings.Replace(to, "$HOME/", "~/", 1), "", ""))
	})
	return is
}

// startsLater finds the commands that write files which start something by
// themselves, as far as the command line and the files that it copies show.
// If it cannot read what goes into such a file, or not all of it, it says so.
func (e *Engine) startsLater(st *engineState, cmds []shell.Command, cwd string, until time.Time) (out []scriptFound) {
	targets, found := map[int][]startTarget{}, false
	line := &startLine{made: map[string]bool{}, gone: map[string]bool{}, links: map[string]string{}, kinds: map[string]*startFile{}, reals: map[string]string{}}
	line.home, _ = normal(".", "", cwd)
	for i := range cmds {
		if m := gitMove(&cmds[i]); m != nil {
			if !found {
				cmds, found = slices.Clone(cmds), true
			}
			cmds[i] = *m
		}
	}
	found = false
	before := false
	for i := range cmds {
		wrote := line.wrote
		if i > 0 && cmds[i-1].Again { // the same command, read another way
			line.wrote = before
		}
		before = wrote
		if targets[i] = e.startTargets(st, &cmds[i], cwd, line, until); len(targets[i]) > 0 {
			found = true
		}
		line.wrote = wrote
		line.note(&cmds[i], cwd)
	}
	if !found {
		return nil
	}
	hit := func(i int, id, name string) {
		out = append(out, scriptFound{id: id, at: cmds[i].At, found: Trigger{KindFile, name}, start: id == HostPersistence})
	}
	wrote, alias := map[string]string{}, map[string][]source{}
	for i := range cmds {
		c := &cmds[i]
		// A name that is not known in full still tells two files apart.
		full := func(p string) string {
			return cmp.Or(scriptPath(p, c.Dir, cwd), "?"+shell.Join(c.Dir, p))
		}
		noteWrites(cmds, i, full, wrote, alias)
		for _, t := range targets[i] {
			if time.Now().After(until) {
				hit(i, HostPersistence, t.name+unseen)
				return out
			}
			at := t.at
			from := alias[at]
			if t.from != "" && !slices.ContainsFunc(from, func(a source) bool { return a.path == full(t.from) }) {
				from = append(from[:len(from):len(from)], source{path: full(t.from)})
			}
			switch {
			case t.rule != "":
				out = append(out, scriptFound{id: t.rule, at: c.At, found: Trigger{KindFile, t.name}})
			case t.link && e.linksThere(st, at, t.from, until):
			case t.link:
				hit(i, HostPersistence, t.name+isLink)
			case t.kind == nil:
				for _, a := range from {
					// Files that this line has put into the folder before.
					for _, k := range slices.Sorted(maps.Keys(wrote)) {
						below, ok := strings.CutPrefix(k, a.path+"/")
						if !ok || !slices.ContainsFunc(t.below, func(n string) bool { ok, _ := path.Match(n, below); return ok }) {
							continue
						}
						to := path.Join(t.name, below)
						p, _ := normal(to, "", cwd)
						if id := pathRules(p); id != "" {
							hit(i, id, to)
						} else if s := startFileAt(p); s != nil && addsStart(nil, s.parts(wrote[k])) {
							hit(i, HostPersistence, to)
						}
					}
					e.startsInFolder(st, a.path, t, cwd, until, func(id, name string) { hit(i, id, name) })
				}
			default:
				if note, ok := e.writesStart(st, t.kind, cmds, i, at, wrote, from, cwd, until); ok {
					hit(i, HostPersistence, t.name+note)
				}
			}
		}
	}
	return out
}

// writesStart judges what command i of cmds writes into the file at, which is
// of kind s. from are the files whose text goes into it.
func (e *Engine) writesStart(st *engineState, s *startFile, cmds []shell.Command, i int, at string, wrote map[string]string, from []source, cwd string, until time.Time) (note string, ok bool) {
	if s.sign == nil {
		return "", true
	}
	if i > 0 && cmds[i-1].Again { // the same command, read another way
		cmds, i = slices.Delete(slices.Clone(cmds), i-1, i), i-1
	}
	c := &cmds[i]
	now, state := e.startText(st, at, until)
	before := s.parts(now)
	var texts []string
	known, changed, self := false, false, false
	if t, ok := wrote[at]; ok {
		if len(t) >= maxScriptBytes {
			return tooLong, true
		}
		texts, known = append(texts, t), true
	}
	if len(from) >= maxNamedFiles {
		return unseen, true
	}
	for _, a := range from {
		changed = changed || a.changed
		if a.path == at {
			self = true
			continue
		}
		t, state := e.startText(st, a.path, until)
		switch state {
		case scriptJudged:
			texts, known = append(texts, t), true
		case scriptCut:
			return tooLong, true
		case scriptUnreadable:
			return unseen, true
		case scriptSkipped:
			if !filepath.IsAbs(a.path) {
				return noPath, true
			}
			if !st.cfg.ScriptsOff {
				return unseen, true
			}
		}
	}
	added := slices.ContainsFunc(c.Redirs, func(r shell.Redir) bool { return r.Op == ">>" }) || c.Name() == "tee" && c.Has("-a", "--append")
	inPlace := slices.Contains([]string{"sed", "gsed", "perl", "yq", "vim", "vi", "nano"}, c.Name()) && !slices.ContainsFunc(c.Redirs, func(r shell.Redir) bool {
		return strings.Contains(r.Op, ">") && cmp.Or(scriptPath(r.Target.Text, c.Dir, cwd), "?") == at
	})
	if added || self || inPlace {
		if state == scriptCut {
			return tooLong, true
		}
		if !inPlace && !changed {
			texts = append([]string{now}, texts...)
		}
	}
	// Each by itself, because a later one may replace the first, and all
	// together, because they may be one after the other.
	for _, t := range append(texts, strings.Join(texts, "\n")) {
		if addsStart(before, s.parts(t)) {
			return "", true
		}
	}
	if known && !changed && !inPlace {
		return "", false
	}
	// From here the text comes out of a program.
	mentions := slices.ContainsFunc(cmds, func(o shell.Command) bool {
		return s.word.MatchString(o.Text() + "\n" + o.Input + "\n" + o.Heredoc)
	})
	if slices.ContainsFunc(cmds, func(o shell.Command) bool { return o.Pipe == c.Pipe && isOpaque(&o) }) {
		return unseen, true
	}
	if self || inPlace { // a change of the file as it is
		if !mentions && len(before) == 0 {
			return "", false
		}
		if onlyRemoves(cmds) && (len(before) > 0 || !s.sign.MatchString(now)) {
			return "", false
		}
		return "", true
	}
	if changed { // out of another file, with changes that we cannot follow
		for _, o := range cmds {
			if slices.Contains(changeTools, o.Name()) {
				return madeBy + o.Name() + ")", true
			}
		}
		return unseen, true
	}
	// A program that prints more than its own words, here or into the file that
	// c copies.
	pipes := []int{c.Pipe}
	for _, o := range cmds {
		if slices.ContainsFunc(o.Redirs, func(r shell.Redir) bool {
			to := scriptPath(r.Target.Text, o.Dir, cwd)
			return strings.Contains(r.Op, ">") && to != "" && slices.ContainsFunc(from, func(a source) bool { return a.path == to })
		}) {
			pipes = append(pipes, o.Pipe)
		}
	}
	if slices.ContainsFunc(cmds, func(o shell.Command) bool {
		return slices.Contains(pipes, o.Pipe) && !slices.Contains(passTools, o.Name()) && !slices.Contains(plainTools, o.Name())
	}) {
		return unseen, true
	}
	return "", mentions
}

// plainTools print nothing, or only what the command line shows.
var plainTools = []string{"", "echo", "printf", "true", ":", "cat", "sleep", "cd", "set", "export", "cp", "mv", "install", "ln", "rsync", "scp"}

// isOpaque reports a command whose output nobody can tell from its words.
func isOpaque(c *shell.Command) bool {
	switch c.Name() {
	case "gunzip", "zcat", "gzcat", "bzcat", "bunzip2", "xzcat", "unxz", "zstdcat", "unzstd", "unzip", "tar", "bsdtar", "uudecode", "openssl", "xxd", "gzip", "bzip2", "xz", "zstd", "7z", "patch", "ed":
		return true
	case "git":
		return c.Has("show", "cat-file")
	}
	return isDownload(c) || isDecoder(c)
}

var (
	reSedRemoves = regexp.MustCompile(`^(?:(?:\d+|\$|/(?:[^/\\]|\\.)*/)(?:,(?:\d+|\$|/(?:[^/\\]|\\.)*/))?d;?\s*)+$`)
	reJqRemoves  = regexp.MustCompile(`^\s*del\([^()|]*\)(?:\s*\|\s*del\([^()|]*\))*\s*$`)
)

// onlyRemoves reports that sed and jq take something out and add nothing.
func onlyRemoves(cmds []shell.Command) bool {
	some := false
	for i := range cmds {
		c := &cmds[i]
		re := reJqRemoves
		switch c.Name() {
		case "sed", "gsed":
			re = reSedRemoves
		case "jq":
		case "awk", "gawk", "perl", "yq", "tr", "envsubst":
			return false
		default:
			continue
		}
		some = true
		script := false
		for _, a := range c.Args[1:] {
			switch t := a.Text; {
			case t == "" || t[0] == '-': // -i, or -i '' on a Mac
				if t != "" && !slices.Contains([]string{"-i", "-e", "-E", "-r", "-M", "-S", "-i.bak", "--in-place"}, t) {
					return false
				}
			case re.MatchString(t):
				script = true
			case !script:
				return false
			}
		}
		if !script {
			return false
		}
	}
	return some
}

// startsInFolder looks into a folder that a command copies to t.
func (e *Engine) startsInFolder(st *engineState, from string, t startTarget, cwd string, until time.Time, hit func(id, name string)) {
	if st.cfg.ScriptsOff || !filepath.IsAbs(from) {
		return
	}
	if e.SkipScript != nil && e.SkipScript(filepath.Join(from, "x")) {
		hit(HostPersistence, t.name+unseen)
		return
	}
	for _, n := range t.below {
		files, more := globFiles(from+"/"+n, e.SkipScript, time.Until(until))
		if more {
			hit(HostPersistence, t.name+"/"+n+unseen)
			return
		}
		for _, file := range files {
			to := path.Join(t.name, strings.TrimPrefix(file, path.Clean(from)))
			p, _ := normal(to, "", cwd)
			if id := pathRules(p); id != "" {
				hit(id, to)
				continue
			}
			s := startFileAt(p)
			if s == nil {
				continue
			}
			text, state := e.startText(st, file, until)
			now, _ := e.startText(st, scriptPath(to, "", cwd), until)
			switch {
			case state == scriptCut:
				hit(HostPersistence, to+tooLong)
			case state != scriptJudged:
				hit(HostPersistence, to+unseen)
			case s.sign == nil || addsStart(s.parts(now), s.parts(text)):
				hit(HostPersistence, to)
			}
		}
	}
}
