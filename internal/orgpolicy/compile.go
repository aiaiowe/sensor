// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package orgpolicy

import (
	"strings"
	"time"

	"github.com/aiaiowe/sensor/internal/intel"
)

// Compiled is a verified policy indexed for the hook path.
type Compiled struct {
	Serial  uint64
	Policy  *Policy
	pkgMode string
	pkgDef  string
	byName  map[string][]compiledRule // "eco:normalised name"
	byScope map[string][]compiledRule // "@scope"
	intelEx map[string]string         // indicator ID -> action
	mcp     *MCP
}

type compiledRule struct {
	r   PackageRule
	rng *Range
}

// Compile indexes p. Intel exceptions that have expired at now are left out.
func Compile(p *Policy, now time.Time) *Compiled {
	c := &Compiled{Serial: p.Serial, Policy: p, pkgMode: p.Packages.Mode, pkgDef: p.Packages.Default,
		byName: map[string][]compiledRule{}, byScope: map[string][]compiledRule{}, intelEx: map[string]string{}, mcp: &p.MCP}
	for _, r := range p.Packages.Rules {
		cr := compiledRule{r: r}
		if r.Versions != "" {
			rng, err := ParseRange(r.Versions)
			if err != nil {
				continue // Validate refused it already
			}
			cr.rng = &rng
		}
		if r.Scope != "" {
			c.byScope[r.Scope] = append(c.byScope[r.Scope], cr)
		} else {
			k := r.Eco + ":" + intel.NormalizePackage(r.Eco, r.Name)
			c.byName[k] = append(c.byName[k], cr)
		}
	}
	for _, x := range p.Packages.IntelExceptions {
		if now.Before(x.Expires) {
			c.intelEx[x.Indicator] = x.Action
		}
	}
	return c
}

// Decision is the policy's verdict on one package or server. Explicit is
// true when a listed entry decided it, false when the default did.
type Decision struct {
	Action   string
	Explicit bool
}

// Package decides an install of pkg (as parsed from a command).
//
// Every matching entry counts and the strictest wins. A versioned entry
// whose range cannot be checked (no exact version in the command) counts
// at most as ask, and a versioned none entry then does not match. The
// default applies only when no entry matches. In monitor mode deny and ask
// become record.
func (c *Compiled) Package(pkg intel.Package) Decision { return c.PackageIn(pkg, nil) }

// PackageIn is Package for a file that allows a range of versions, or nil for
// any. An entry whose versions are all outside it does not match.
func (c *Compiled) PackageIn(pkg intel.Package, allowed *Range) Decision {
	var cands []compiledRule
	cands = append(cands, c.byName[pkg.Ecosystem+":"+pkg.Name]...)
	if pkg.Ecosystem == "npm" && strings.HasPrefix(pkg.Name, "@") {
		scope, _, _ := strings.Cut(pkg.Name, "/")
		cands = append(cands, c.byScope[scope]...)
	}
	d := Decision{Action: ActNone}
	matched := false
	for _, cr := range cands {
		a := cr.r.Action
		if cr.rng != nil {
			in, ok := cr.rng.Contains(pkg.Version)
			switch {
			case ok && !in, !ok && allowed != nil && !allowed.Overlaps(*cr.rng):
				continue
			case !ok:
				if a == ActNone {
					continue // cannot prove the version is the exempt one
				}
				if Rank(a) > Rank(ActAsk) {
					a = ActAsk
				}
			}
		}
		matched = true
		if Rank(a) > Rank(d.Action) {
			d = Decision{Action: a, Explicit: true}
		}
	}
	if !matched && c.pkgDef != "" {
		d = Decision{Action: c.pkgDef}
	}
	return monitor(c.pkgMode, d)
}

// IntelException returns the action an exception sets for an indicator.
func (c *Compiled) IntelException(id string) (string, bool) {
	a, ok := c.intelEx[id]
	return a, ok
}

// Server is an MCP server as Claude Code would start or reach it.
type Server struct {
	URL     string
	Command []string // command then arguments
}

// MCPActive reports whether the policy says anything about MCP servers.
func (c *Compiled) MCPActive() bool {
	return c.mcp.Default != "" || len(c.mcp.Servers) > 0
}

// MCPDefaultSet reports whether the policy decides servers it does not
// list. When it does not, those servers stay with the sensor's own rule
// (deny unless on the local approved list), so a server list alone can
// only add decisions and never switches that rule off.
func (c *Compiled) MCPDefaultSet() bool { return c.mcp.Default != "" }

// MCPServer decides a call to a server: the strictest matching entry, or
// the default when none matches. Explicit is set when an entry matched,
// whatever its action. A nil server (its label could not be resolved to
// a URL or command) gets the default.
func (c *Compiled) MCPServer(s *Server) Decision {
	d := Decision{Action: ActNone}
	matched := false
	if s != nil {
		for _, e := range c.mcp.Servers {
			if !serverMatches(e, s) {
				continue
			}
			matched = true
			if Rank(e.Action) > Rank(d.Action) {
				d = Decision{Action: e.Action, Explicit: true}
			}
		}
	}
	if matched {
		d.Explicit = true
	} else if c.mcp.Default != "" {
		d = Decision{Action: c.mcp.Default}
	}
	return monitor(c.mcp.Mode, d)
}

func monitor(mode string, d Decision) Decision {
	if mode == "monitor" && Rank(d.Action) > Rank(ActRecord) {
		d.Action = ActRecord
	}
	return d
}

func serverMatches(e MCPServer, s *Server) bool {
	if e.URL != "" {
		return s.URL != "" && URLMatch(e.URL, s.URL)
	}
	if len(e.Command) != len(s.Command) {
		return false
	}
	for i := range e.Command {
		if e.Command[i] != s.Command[i] {
			return false
		}
	}
	return true
}

// URLMatch matches a URL against a pattern with * wildcards. Scheme and
// host compare case-insensitively; the path is case-sensitive. A pattern
// with no path matches any path, as in Claude Code's serverUrl entries.
func URLMatch(pattern, u string) bool {
	ps, pr := splitURL(pattern)
	us, ur := splitURL(u)
	if !glob(strings.ToLower(ps), strings.ToLower(us)) {
		return false
	}
	if pr == "" {
		return true
	}
	return glob(pr, ur)
}

// splitURL returns "scheme://authority" and the rest (path, query).
func splitURL(s string) (string, string) {
	i := strings.Index(s, "://")
	if i < 0 {
		return s, ""
	}
	j := strings.IndexAny(s[i+3:], "/?#")
	if j < 0 {
		return s, ""
	}
	return s[:i+3+j], s[i+3+j:]
}

// glob matches s against p where * matches any run of characters.
func glob(p, s string) bool {
	for {
		star := strings.IndexByte(p, '*')
		if star < 0 {
			return p == s
		}
		if !strings.HasPrefix(s, p[:star]) {
			return false
		}
		s = s[star:]
		p = p[star+1:]
		if p == "" {
			return true
		}
		for i := 0; i <= len(s); i++ {
			if glob(p, s[i:]) {
				return true
			}
		}
		return false
	}
}
