// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package rules

import (
	"cmp"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/aiaiowe/sensor/internal/dockerfile"
	"github.com/aiaiowe/sensor/internal/intel"
	"github.com/aiaiowe/sensor/internal/shell"
)

// Kinds of Challenge.
const (
	ChallengeOldImage  = "old_image"
	ChallengeStaleList = "stale_package_list"
)

// Challenge is something the agent has to explain or put right. The first
// time, the call goes back to it.
type Challenge struct {
	Kind string `json:"kind"`
	What string `json:"what"` // the image or the package
	// Release is the listed release that an image is, however it is written.
	Release string `json:"release,omitempty"`
	Use     string `json:"use,omitempty"` // what to use instead, if the feed says
	// Reason is the agent's own, from a comment in the file.
	Reason string `json:"agent_reason,omitempty"`
}

func (r *Result) challenge(c Challenge) {
	if !slices.ContainsFunc(r.Challenges, func(o Challenge) bool {
		return o.Kind == c.Kind && cmp.Or(o.Release, o.What) == cmp.Or(c.Release, c.What)
	}) {
		r.Challenges = append(r.Challenges, c)
	}
}

const (
	dockerfileReason = "This Dockerfile could not be read to its end, so part of it was not compared with the list of known-bad packages."
	systemReason     = "Somebody hid a backdoor in this version of a Linux package."
	systemAdvice     = "Yes: install it anyway. No: stop, and ask Claude for a repaired version or none."
	dockerfileAdvice = "Yes: write it. No: stop, and ask Claude to make the file shorter."
)

// checkDockerfile judges what an edit tool adds to a Dockerfile: packages and
// servers on the threat feed, and base images that get no more fixes. What the
// file held before does not count.
func (e *Engine) checkDockerfile(st *engineState, r *Result, ti map[string]any, name, cwd string) {
	set := e.intel.Load()
	if set == nil || !dockerfile.Named(name) {
		return
	}
	var before, after, wrote string
	text, state := "", scriptUnreadable
	if p := scriptPath(name, "", cwd); !st.cfg.ScriptsOff && p != "" {
		b, _, s := readScript(p, true, e.SkipScript, scriptTime)
		text, state = string(b), s
	}
	if content, ok := ti["content"].(string); ok {
		before, after, wrote = text, content, content
	} else {
		olds, news := replaced(ti)
		wrote = strings.Join(news, "\n")
		switch state {
		default:
			before = text
			var cut bool
			if after, cut = edited(ti, text); cut {
				e.unread(st, r, name, dockerfileReason, dockerfileAdvice)
			}
		case scriptUnreadable, scriptSkipped, scriptCut:
			// The file is out of sight, so the parts that are replaced
			// stand for it. docs/dockerfiles.md says so.
			for i, o := range olds { // but not what an earlier part of this call wrote
				if o != "" && !strings.Contains(strings.Join(news[:i], "\n"), o) {
					before += o + "\n"
				}
			}
			after = wrote
		}
		if state == scriptCut {
			e.unread(st, r, name, dockerfileReason, dockerfileAdvice)
		}
	}
	was, now := e.readDockerfile(before), e.readDockerfile(after)
	for t := range now.cut {
		if !was.cut[t] {
			e.unread(st, r, name, dockerfileReason, dockerfileAdvice)
			break
		}
	}
	for _, h := range now.hosts {
		if m := set.MatchHost(h); len(m) > 0 && !slices.Contains(was.hosts, h) {
			e.intelHit(st, r, IntelDest, m)
			r.found(IntelDest, Trigger{KindHost, h})
		}
	}
	for _, p := range now.packages {
		if m := set.MatchPackage(p); len(m) > 0 && !slices.Contains(was.packages, p) {
			e.intelHit(st, r, IntelPackage, m)
			r.found(IntelPackage, packageFound(p))
		}
	}
	e.checkSystem(st, r, set, slices.DeleteFunc(now.system, func(p intel.SystemPackage) bool {
		return !set.HasSystem(p.Name) || slices.ContainsFunc(was.system, func(o intel.SystemPackage) bool { return sameSystem(o, p) })
	}))
	if st.cfg.OldImagesOff && st.pol == nil {
		return
	}
	had := map[string]bool{}
	for _, i := range was.images {
		release, _ := set.OldImage(i.Ref)
		had[release] = true
	}
	for _, i := range now.images {
		if release, use := set.OldImage(i.Ref); release != "" && !had[release] {
			r.challenge(Challenge{ChallengeOldImage, i.Ref, release, use, reasonFor(i, wrote)})
		}
	}
}

// reasonFor is the agent's reason for an image: from a comment that names it,
// and only the lines that the agent wrote in this call.
func reasonFor(i dockerfile.Image, wrote string) string {
	named, _ := intel.SplitImage(i.KeepFor)
	if name, _ := intel.SplitImage(i.Ref); named != name {
		return ""
	}
	return strings.Join(slices.DeleteFunc(slices.Clone(i.Keep), func(l string) bool { return !strings.Contains(wrote, l) }), " ")
}

func sameSystem(a, b intel.SystemPackage) bool {
	return a.Name == b.Name && a.Version == b.Version && a.Distro.ID == b.Distro.ID && slices.Equal(a.Distro.Names, b.Distro.Names)
}

type dockerContents struct {
	hosts    []string
	packages []intel.Package
	system   []intel.SystemPackage
	images   []dockerfile.Image
	cut      map[string]bool // the texts that were not read to their end
}

func (e *Engine) readDockerfile(text string) (out dockerContents) {
	until := time.Now().Add(scriptTime)
	f := dockerfile.Parse(text)
	out.cut = map[string]bool{}
	if f.Cut {
		out.cut[text] = true
	}
	for _, u := range f.URLs {
		if _, h, ok := strings.Cut(u, "@"); ok && !strings.Contains(u, "://") { // git@host:path
			h, _, _ = strings.Cut(h, ":")
			out.hosts = append(out.hosts, strings.ToLower(h))
		} else {
			out.hosts = append(out.hosts, urlHosts(u)...)
		}
	}
	for _, i := range f.Images {
		if h, _, ok := strings.Cut(i.Ref, "/"); ok && strings.Contains(h, ".") {
			h, _, _ = strings.Cut(h, ":")
			out.hosts = append(out.hosts, strings.ToLower(h))
		}
		if !i.Copied {
			out.images = append(out.images, i)
		}
	}
	for _, run := range f.Runs {
		if time.Now().After(until) { // Claude Code waits only a few seconds
			out.cut[text] = true
			break
		}
		cmds, cut, clear := runCommands(run.Text)
		if cut || run.Left != "" {
			out.cut[run.Text+run.Left] = true
		}
		if !clear { // the text itself is the best there is
			out.packages = append(out.packages, intel.PackagesInCommand(run.Text)...)
		}
		for i := range cmds {
			t := cmds[i].Text()
			out.hosts = append(out.hosts, commandHosts(&cmds[i], texts(cmds[i].Args))...)
			out.packages = append(out.packages, intel.PackagesInCommand(t)...)
			out.packages = append(out.packages, intel.ExtensionsInCommand(t)...)
		}
		// A build starts without a package list, so an install that works
		// has fetched one.
		out.system = append(out.system, systemPackages(cmds, intel.ImageDistro(run.Image), true)...)
	}
	return out
}

// maxRunText is how much of a RUN shell.ParseScript reads.
const maxRunText = 256 << 10

// runCommands reads the text of a RUN: shell, or a script that names another
// language in its first line. clear: all of it was plain shell.
func runCommands(text string) (cmds []shell.Command, cut, clear bool) {
	if first, _, _ := strings.Cut(text, "\n"); strings.HasPrefix(first, "#!") && !strings.Contains(first, "sh") {
		calls, full := shell.CodeCommands(text)
		for _, c := range calls {
			cs, _ := shell.Parse(c.Text)
			cmds = append(cmds, cs...)
		}
		return cmds, full, false
	}
	t := shell.ParseScript(text)
	// Text that is no shell, as in a template or for Windows, is ordinary.
	return t.Commands, t.Full || len(text) > maxRunText, t.Unread == "" && !t.Partly
}

// elsewhere are the programs that run a command on another system.
var elsewhere = map[string]bool{"docker": true, "docker-compose": true, "podman": true, "nerdctl": true, "kubectl": true, "ssh": true,
	"lxc": true, "multipass": true, "vagrant": true, "wsl": true, "distrobox": true, "toolbox": true}

// systemPackages finds the system packages that commands install, and on
// which distribution.
func systemPackages(cmds []shell.Command, on intel.Distro, fresh bool) (out []intel.SystemPackage) {
	here := &intel.SystemScan{Distro: on, Refreshed: fresh}
	inner := map[int]*intel.SystemScan{} // by where the outer command starts
	for i := range cmds {
		c, scan := &cmds[i], here
		if s := inner[c.At]; s != nil && c.Depth > 0 {
			scan = s
		}
		args := texts(c.Args)
		if elsewhere[c.Name()] {
			scan = &intel.SystemScan{Distro: intel.RunDistro(args)}
			inner[c.At] = scan
			for k := range args { // the first can be the name of a container
				if intel.Manages(args[k]) {
					out = append(out, scan.Command(args[k:])...)
				}
			}
			continue
		}
		out = append(out, scan.Command(args)...)
	}
	return out
}

// osRelease is a variable for tests.
var osRelease = func() intel.Distro {
	b, _ := os.ReadFile("/etc/os-release")
	return intel.OSRelease(string(b))
}

// checkSystem judges Linux system packages by the versions on the feed. Which
// release this machine runs is looked up only for a package that is listed.
func (e *Engine) checkSystem(st *engineState, r *Result, set *intel.Set, ps []intel.SystemPackage) {
	for _, p := range ps {
		if !set.HasSystem(p.Name) {
			continue
		}
		if p.Distro.ID == intel.Host.ID {
			p.Distro = osRelease()
		}
		m := set.MatchSystem(p)
		if len(m.Hits) > 0 {
			n := len(r.Hits)
			if e.intelHit(st, r, IntelPackage, m.Hits); len(r.Hits) > n { // no other listed package beside it
				r.Hits[n].Reason, r.Hits[n].Advice = systemReason, systemAdvice
			}
			t := p.Name
			if p.Version != "" {
				t += " " + p.Version
			}
			if m.Fixed != "" {
				t += " (repaired in " + m.Fixed + ")"
			} else {
				t += " (no repaired version yet)"
			}
			r.found(IntelPackage, Trigger{KindPackage, t})
		}
		// Who only wants a record of listed packages wants no interruption.
		if o, ok := st.overrides[IntelPackage]; m.Stale && (!ok || o >= ActionAsk) {
			r.challenge(Challenge{Kind: ChallengeStaleList, What: p.Name, Use: m.Fixed})
		}
	}
}
