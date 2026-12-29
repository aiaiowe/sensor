// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package rules

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/aiaiowe/sensor/internal/hook"
	"github.com/aiaiowe/sensor/internal/origin"
	"github.com/aiaiowe/sensor/internal/shell"
)

const (
	originReason = "This command uses a package or repository that the agent has only met in text from outside. AIAIOWE hasn't seen you name it in this session."
	originUnsure = "This command uses a package or repository that AIAIOWE hasn't seen you name in this session. More came from outside than the sensor could go through, so the name may be from there."
	originDenied = "If you want this package or repository, type its exact name in your prompt. Why, and how to change this rule: https://github.com/aiaiowe/sensor/blob/main/docs/command-origin.md"
	maxFetched   = 2048 // names of one command line or script
	maxNamed     = 8    // in a question, see package notice
)

// OutsideOn reports whether text from outside is read at all.
func (e *Engine) OutsideOn() bool { return e.Origin != nil && !e.st.Load().cfg.OutsideTextOff }

// ReadsOutside reports whether the text that a call brought in is read for
// names.
func (e *Engine) ReadsOutside(in *hook.Input) bool {
	if !e.OutsideOn() {
		return false
	}
	// A repository can call its own server by the name of the person's.
	server, _ := hook.MCPTool(in.ToolName)
	return in.MCPServer != nil && in.MCPServer.Source == "project" || !slices.Contains(e.st.Load().cfg.OwnServers, server)
}

// OutsideCommand reports whether the output of a shell call is text from
// outside: a page, an issue, an answer of a server.
func OutsideCommand(command string) (string, bool) {
	cmds, _ := shell.Parse(command)
	for i := range cmds {
		c := started(&cmds[i])
		n := strings.TrimSuffix(c.Name(), ".exe")
		switch {
		case slices.Contains([]string{"npm", "pnpm", "yarn", "bun"}, n) && c.Has("view", "info", "show", "v", "search", "s", "se", "find"),
			c.Has("index", "search") && (strings.HasPrefix(n, "pip") || strings.HasPrefix(n, "python") && c.Has("pip")):
			return n, true
		case outsidePrograms[n]:
			hosts := commandHosts(c, texts(c.Args))
			if len(hosts) > 0 && !slices.ContainsFunc(hosts, func(h string) bool { return !isLoopback(h) }) && !slices.ContainsFunc(c.Args[1:], func(a shell.Word) bool {
				return strings.ContainsAny(a.Text, "$`") || strings.HasPrefix(a.Text, "-K") || strings.HasPrefix(a.Text, "--config") || strings.HasPrefix(a.Text, "-x") || strings.HasPrefix(a.Text, "--proxy") || strings.HasPrefix(a.Text, "-L") || a.Text == "--location" || a.Text == "-i" && n == "wget"
			}) {
				continue // the person's own server
			}
			return n, true
		}
	}
	return "", false
}

// outsidePrograms print what somebody else wrote.
var outsidePrograms = map[string]bool{"gh": true, "glab": true, "curl": true, "wget": true, "http": true, "https": true, "xh": true, "curlie": true,
	"lynx": true, "w3m": true, "links": true, "elinks": true, "aria2c": true, "iwr": true, "irm": true, "invoke-webrequest": true, "invoke-restmethod": true}

// LookedUp are the packages that a command asks a registry about by name.
func LookedUp(command string) (out []string) {
	cmds, _ := shell.Parse(command)
	for i := range cmds {
		c := started(&cmds[i])
		verb := false
		for _, a := range c.Args {
			if n, ok := origin.Page(a.Text); ok {
				out = append(out, n)
			}
			if c.Name() != "npm" || strings.HasPrefix(a.Text, "-") {
				continue
			}
			if verb {
				names, _ := origin.InCommand([]string{"npm", "install", a.Text})
				for _, n := range names {
					out = append(out, n.Name)
				}
				break
			}
			verb = slices.Contains([]string{"view", "info", "show", "v"}, a.Text)
		}
	}
	return out
}

// MadeRepo is the name that "gh repo create NAME" gives to a new repository
// without saying whose it is, if nothing else on the line prints what somebody
// else wrote. gh then prints the whole address.
func MadeRepo(command string) (name string) {
	cmds, _ := shell.Parse(command)
	for i := range cmds {
		c := started(&cmds[i])
		switch c.Name() {
		case "cd", "mkdir":
		case "git":
			if !c.Has("init", "add", "commit", "branch") {
				return ""
			}
		case "gh":
			if name != "" || len(c.Args) < 4 || c.Args[1].Text != "repo" || c.Args[2].Text != "create" || !reRepoName.MatchString(c.Args[3].Text) {
				return ""
			}
			name = strings.ToLower(c.Args[3].Text)
		default:
			return ""
		}
	}
	return name
}

var reRepoName = regexp.MustCompile(`^\w[\w.-]*$`)

// fetches is what the commands of a line or a script fetch.
type fetches struct {
	names []origin.Name
	at    map[string]int // the command, by name
	made  []origin.Name  // repositories that a command creates
	all   bool
}

func (e *Engine) fetched(st *engineState, cmds []shell.Command, cwd string) fetches {
	f := fetches{at: map[string]int{}, all: true}
	add := func(i int, names []origin.Name, all bool) {
		f.all = f.all && all
		for _, n := range names {
			if _, ok := f.at[n.Name]; ok {
				j := slices.IndexFunc(f.names, func(x origin.Name) bool { return x.Name == n.Name })
				f.names[j].Maybe = f.names[j].Maybe && n.Maybe
				continue
			}
			if len(f.names) == maxFetched {
				f.all = false
				return
			}
			f.names, f.at[n.Name] = append(f.names, n), i
		}
	}
	for i := range cmds {
		work := maxBraceWork * 31 / 32
		c, _ := braces(&cmds[i], &work)
		words := texts(c.Args)
		switch n := c.Name(); {
		case n == "claude": // an agent of its own would take the words for the person's
			again := slices.ContainsFunc(words, func(w string) bool { // in this very session, perhaps
				return w == "-c" || w == "-r" || strings.HasPrefix(w, "--continue") || strings.HasPrefix(w, "--resume")
			})
			for _, w := range words {
				if again {
					names, all := origin.InCommand(append([]string{"npm", "install"}, strings.Fields(w)...))
					for i := range names {
						names[i].Maybe = true
					}
					add(i, names, all)
				}
				all := origin.InText(w, func(n string, command bool) {
					if command {
						add(i, []origin.Name{{Name: n, Maybe: true}}, true)
					}
				})
				f.all = f.all && all
			}
			continue
		case n == "gh" && len(words) > 3 && words[1] == "repo" && words[2] == "create":
			made, _ := origin.InCommand(append([]string{"gh", "repo", "clone"}, words[3:]...))
			f.made = append(f.made, made...)
			continue
		}
		lists, all := starts(c, len(words) > 0 && e.installed(st, c, cwd, words) != "")
		f.all = f.all && all
		for _, words := range lists {
			names, all := origin.InCommand(words)
			if len(names) > 0 {
				if has := e.installed(st, c, cwd, words); has != "" { // --package=NAME next to it is still fetched
					own, _ := origin.InCommand([]string{"npx", has})
					names = slices.DeleteFunc(names, func(n origin.Name) bool {
						return slices.ContainsFunc(own, func(o origin.Name) bool { return o.Name == n.Name })
					})
				}
			}
			add(i, names, all)
		}
	}
	return f
}

// starts are the words of a command, those from "uv run" on if that stood in
// front of it (its options name packages too), and those of what cross-env,
// conda run and the like start. all is false if there are more. has says that
// the command is a program of the project: a bare "uv run" in front of it, one
// without options, then adds nothing.
func starts(c *shell.Command, has bool) (out [][]string, all bool) {
	out = append(out, texts(c.Args))
	for i, w := range c.Front {
		if toolName(w.Text) == "uv" {
			if f := texts(c.Front[i:]); has && (slices.Equal(f, []string{"uv", "run"}) || slices.Equal(f, []string{"uv", "run", "--"})) {
				break
			}
			if len(out) > 8 {
				return out, false
			}
			out = append(out, texts(slices.Concat(c.Front[i:], c.Args)))
		}
	}
	for range 4 { // one inside the other
		n := toolName(c.Name())
		needs, ok := wrappersOfTools[n]
		if !ok || needs != nil && !c.Has(needs...) {
			break
		}
		d, _ := inWrapper(c, n)
		if d == nil || len(d.Args) >= len(c.Args) {
			break
		}
		out, c = append(out, texts(d.Args)), d
	}
	return out, true
}

// installed is the program that a call such as "npx jest" takes from the
// project, so that it downloads nothing, or "".
func (e *Engine) installed(st *engineState, c *shell.Command, cwd string, words []string) string {
	n := toolName(words[0])
	if n != "npx" && n != "bunx" && !(n == "bun" && len(words) > 1 && words[1] == "x") && !(n == "npm" && len(words) > 1 && (words[1] == "exec" || words[1] == "x")) {
		return ""
	}
	i := 1
	if n == "npm" || n == "bun" {
		i++
	}
	for i < len(words) && slices.Contains([]string{"--no-install", "--yes", "-y", "--no", "--"}, words[i]) {
		i++
	}
	if i >= len(words) || !reInstalled.MatchString(words[i]) {
		return ""
	}
	dir := cwd
	if c.Folder != "" {
		dir = shell.Join(cwd, c.Folder)
	}
	if !filepath.IsAbs(dir) || strings.ContainsAny(dir, "$`*?") {
		return ""
	}
	file := filepath.Join("node_modules", ".bin", words[i])
	if strings.HasPrefix(words[i], "@") {
		file = filepath.Join("node_modules", filepath.FromSlash(words[i]), "package.json")
	}
	found, ok := onDisk(e, st, filepath.Join(dir, "x"), time.Now().Add(100*time.Millisecond), func() bool {
		for range 32 {
			p := filepath.Join(dir, file)
			if e.SkipScript != nil && e.SkipScript(p) {
				return false
			}
			if s, err := os.Stat(p); err == nil && s.Mode().IsRegular() {
				return true
			}
			up := filepath.Dir(dir)
			if up == dir {
				return false
			}
			dir = up
		}
		return false
	})
	if !ok || !found {
		return ""
	}
	return words[i]
}

// reInstalled is a plain name: with a version, npx may download another one.
var reInstalled = regexp.MustCompile(`^(?:@[a-z0-9][a-z0-9_-]*/)?[a-z0-9][a-z0-9_-]*$`)

// ownRepos are the addresses in git's settings for the folder of a command.
// Whoever wrote the page did not write those.
func (e *Engine) ownRepos(st *engineState, c *shell.Command, cwd string) (out []string) {
	l := &gitLine{gitLook: e.lookAtGit(st), cwd: cwd}
	dir := cwd
	if c.Folder != "" {
		dir = shell.Join(cwd, c.Folder)
	}
	if dir == "" {
		return nil
	}
	r := l.repo(dir, &gitCall{})
	for _, p := range r.pairs {
		if p.section == "remote" && (p.key == "url" || p.key == "pushurl") {
			if n, ok := origin.Address(p.value); ok {
				out = append(out, n)
			}
		}
	}
	return out
}

// checkOrigin asks about a name that the session knows only from outside.
func (e *Engine) checkOrigin(st *engineState, r *Result, cmds []shell.Command, cwd string, hit func(c *shell.Command, t Trigger)) {
	if !e.OutsideOn() {
		return
	}
	f := e.fetched(st, cmds, cwd)
	_, waited := e.Origin.Check(r.session, f.made, true)
	r.Waited += waited // from now on the agent's own
	own := map[string][]string{}
	found, waited := e.Origin.Check(r.session, f.names, f.all)
	r.Waited += waited
	for _, x := range found {
		if slices.ContainsFunc(r.Outside, func(y origin.Found) bool { return x.Name == y.Name }) {
			continue
		}
		c := &cmds[f.at[x.Name]]
		if strings.Count(x.Name, "/") >= 2 && strings.Contains(x.Name, ".") { // an address
			if _, ok := own[c.Folder]; !ok {
				own[c.Folder] = e.ownRepos(st, c, cwd)
			}
			if slices.Contains(own[c.Folder], x.Name) {
				continue
			}
		}
		r.Outside = append(r.Outside, x)
		t := x.Name + "  (" + x.Source + ", " + ago(x.Ago) + ")"
		switch {
		case x.Name == "":
			t = "more names than the sensor reads in one command"
		case x.Unsure:
			t = x.Name
		}
		hit(c, Trigger{KindOutside, t})
		for i := range r.Hits {
			if h := &r.Hits[i]; h.RuleID == BashCommandOrigin {
				h.Shown = ""
				if h.Action == ActionDeny {
					h.Advice = originDenied
				}
				if !slices.ContainsFunc(r.Outside, func(y origin.Found) bool { return !y.Unsure }) {
					h.Shown = originUnsure
				}
			}
		}
	}
}

func ago(d time.Duration) string {
	n, unit := int(d/time.Minute), "minute"
	switch {
	case n < 1:
		return "just now"
	case n >= 120:
		n, unit = n/60, "hour"
	}
	if n != 1 {
		unit += "s"
	}
	return fmt.Sprintf("%d %s ago", n, unit)
}
