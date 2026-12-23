// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package rules

import (
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/aiaiowe/sensor/internal/orgpolicy"
)

// PolicyChange is one difference between the policy in force and a new
// one, as the person at this machine should read it.
type PolicyChange struct {
	Weaker bool   `json:"weaker,omitempty"` // the new policy lets through something the old one stopped
	Text   string `json:"text"`
}

// PolicyChanges lists what a new policy changes compared with the one in
// force (nil: no policy, which behaves like an empty policy). It is
// worked out here, on the endpoint, from the signed document itself, so
// a policy service that showed its admins something else cannot hide
// what actually arrived.
func PolicyChanges(prev, next *orgpolicy.Policy) []PolicyChange {
	if prev == nil {
		prev = &orgpolicy.Policy{}
	}
	var out []PolicyChange
	add := func(weaker bool, format string, a ...any) {
		out = append(out, PolicyChange{Weaker: weaker, Text: fmt.Sprintf(format, a...)})
	}

	// Admins. A lower threshold, an added key or a new site for the
	// passkeys widens who can approve the next policy.
	if prev.Admins.Fingerprint() != next.Admins.Fingerprint() && len(prev.Admins.Keys) > 0 {
		pa, na := prev.Admins, next.Admins
		weaker := na.Threshold < pa.Threshold || na.RPID != pa.RPID || na.Origin != pa.Origin
		var added int
		for _, k := range na.Keys {
			if !slices.ContainsFunc(pa.Keys, func(o orgpolicy.AdminKey) bool { return o.Alg == k.Alg && o.SPKI == k.SPKI }) {
				added++
			}
		}
		if added > 0 {
			weaker = true
		}
		add(weaker, "admins: %d of %d passkeys, was %d of %d (%d added)", na.Threshold, len(na.Keys), pa.Threshold, len(pa.Keys), added)
		if na.RPID != pa.RPID || na.Origin != pa.Origin {
			add(true, "admins: passkeys are now for %s at %s, were for %s at %s", q(na.RPID), q(na.Origin), q(pa.RPID), q(pa.Origin))
		}
	} else if len(prev.Admins.Keys) == 0 && len(next.Admins.Keys) > 0 {
		add(false, "admins: %d of %d passkeys at %s", next.Admins.Threshold, len(next.Admins.Keys), q(next.Admins.Origin))
	}

	// Rule overrides: compare each rule's effective action.
	ids := map[string]bool{}
	for id := range prev.Rules.Overrides {
		ids[id] = true
	}
	for id := range next.Rules.Overrides {
		ids[id] = true
	}
	for _, id := range sortedKeys(ids) {
		was, now := overrideAction(id, prev), overrideAction(id, next)
		if was != now {
			add(orgpolicy.Rank(now) < orgpolicy.Rank(was), "rule %s: %s, was %s", q(id), now, was)
		}
	}
	for _, h := range minus(next.Rules.EgressAllow, prev.Rules.EgressAllow) {
		add(true, "egress: %s is now allowed without asking", q(h))
	}
	for _, h := range minus(prev.Rules.EgressAllow, next.Rules.EgressAllow) {
		add(false, "egress: %s is no longer pre-approved", q(h))
	}
	for _, b := range minus(prev.Rules.ProtectedBranches, next.Rules.ProtectedBranches) {
		add(true, "branches: %s is no longer protected", q(b))
	}
	for _, b := range minus(next.Rules.ProtectedBranches, prev.Rules.ProtectedBranches) {
		add(false, "branches: %s is now protected", q(b))
	}

	// Packages.
	pw, pn := packageUnlisted(prev.Packages), packageUnlisted(next.Packages)
	if pw != pn {
		add(orgpolicy.Rank(pn) < orgpolicy.Rank(pw), "packages: unlisted installs are now %s, were %s", pn, pw)
	}
	modeChange(add, "packages", prev.Packages.Mode, next.Packages.Mode, packagesBite(prev.Packages))
	rulesChanged(&out, "package", packageRules(prev.Packages), packageRules(next.Packages), pn)
	// Intel exceptions lower an indicator: a new one, a lower action or a
	// later expiry is weaker.
	for _, e := range next.Packages.IntelExceptions {
		i := slices.IndexFunc(prev.Packages.IntelExceptions, func(o orgpolicy.IntelException) bool { return o.Indicator == e.Indicator })
		switch {
		case i < 0:
			add(true, "intel: indicator %s lowered to %s until %s", q(e.Indicator), e.Action, e.Expires.UTC().Format("2006-01-02"))
		default:
			o := prev.Packages.IntelExceptions[i]
			if o.Action != e.Action || !o.Expires.Equal(e.Expires) {
				add(orgpolicy.Rank(e.Action) < orgpolicy.Rank(o.Action) || e.Expires.After(o.Expires),
					"intel: indicator %s lowered to %s until %s, was %s until %s", q(e.Indicator), e.Action, e.Expires.UTC().Format("2006-01-02"), o.Action, o.Expires.UTC().Format("2006-01-02"))
			}
		}
	}
	for _, o := range prev.Packages.IntelExceptions {
		if !slices.ContainsFunc(next.Packages.IntelExceptions, func(e orgpolicy.IntelException) bool { return o.Indicator == e.Indicator }) {
			add(false, "intel: indicator %s is no longer lowered", q(o.Indicator))
		}
	}

	// MCP.
	mw, mn := mcpUnlisted(prev.MCP), mcpUnlisted(next.MCP)
	if mw != mn {
		add(mcpRank(mn) < mcpRank(mw), "MCP: unlisted servers are now %s, were %s", mcpWords(mn), mcpWords(mw))
	}
	modeChange(add, "MCP", prev.MCP.Mode, next.MCP.Mode, mcpBites(prev.MCP))
	mu := mn
	if mu == mcpLocal {
		mu = orgpolicy.ActDeny
	}
	rulesChanged(&out, "MCP server", mcpRules(prev.MCP), mcpRules(next.MCP), mu)

	// Claude Code settings: show what changed, do not judge removals of
	// deny lists as anything but weaker.
	for _, d := range minus(prev.ClaudeCode.PermissionsDeny, next.ClaudeCode.PermissionsDeny) {
		add(true, "Claude Code: no longer denies %s", q(d))
	}
	for _, d := range minus(next.ClaudeCode.PermissionsDeny, prev.ClaudeCode.PermissionsDeny) {
		add(false, "Claude Code: now denies %s", q(d))
	}
	if prev.ClaudeCode.DisableBypassPermissions && !next.ClaudeCode.DisableBypassPermissions {
		add(true, "Claude Code: bypass-permissions mode is allowed again")
	} else if !prev.ClaudeCode.DisableBypassPermissions && next.ClaudeCode.DisableBypassPermissions {
		add(false, "Claude Code: bypass-permissions mode is now disabled")
	}
	// strict_known_marketplaces is an allow list: empty means any.
	mp := func(ms []orgpolicy.Marketplace) []string {
		var s []string
		for _, m := range ms {
			b, _ := json.Marshal(m)
			s = append(s, string(b))
		}
		return s
	}
	was, now := mp(prev.ClaudeCode.StrictKnownMarketplaces), mp(next.ClaudeCode.StrictKnownMarketplaces)
	switch {
	case len(was) > 0 && len(now) == 0:
		add(true, "Claude Code: plugin marketplaces are no longer restricted")
	case len(was) == 0 && len(now) > 0:
		add(false, "Claude Code: plugin marketplaces are now restricted to %d", len(now))
	default:
		for _, m := range minus(now, was) {
			add(true, "Claude Code: plugin marketplace %s allowed", q(m))
		}
		for _, m := range minus(was, now) {
			add(false, "Claude Code: plugin marketplace %s no longer allowed", q(m))
		}
	}

	// Safeguard: anything this function does not know how to describe.
	if len(out) == 0 && !sameRules(prev, next) {
		add(true, "the policy changed in a way this sensor cannot describe; read it in full")
	}
	return out
}

// Weaker reports whether any change is weaker.
func Weaker(cs []PolicyChange) bool {
	return slices.ContainsFunc(cs, func(c PolicyChange) bool { return c.Weaker })
}

func overrideAction(id string, p *orgpolicy.Policy) string {
	if a, ok := p.Rules.Overrides[id]; ok {
		return a
	}
	if d, ok := Registry[id]; ok {
		return d.Default.String()
	}
	return orgpolicy.ActNone
}

func monitored(mode, a string) string {
	if mode == "monitor" && orgpolicy.Rank(a) > orgpolicy.Rank(orgpolicy.ActRecord) {
		return orgpolicy.ActRecord
	}
	return a
}

func packageUnlisted(p orgpolicy.Packages) string {
	d := p.Default
	if d == "" {
		d = orgpolicy.ActNone
	}
	return monitored(p.Mode, d)
}

// mcpLocal stands for "the sensor's own rule": deny unless locally approved.
const mcpLocal = "local"

func mcpUnlisted(m orgpolicy.MCP) string {
	if m.Default == "" {
		return mcpLocal
	}
	return monitored(m.Mode, m.Default)
}

func mcpRank(a string) int {
	if a == mcpLocal {
		return orgpolicy.Rank(orgpolicy.ActDeny)
	}
	return orgpolicy.Rank(a)
}

func mcpWords(a string) string {
	switch a {
	case mcpLocal:
		return "denied unless approved on this machine"
	case orgpolicy.ActNone:
		return "allowed with no record"
	case orgpolicy.ActRecord:
		return "allowed and recorded"
	case orgpolicy.ActAsk:
		return "asked about"
	case orgpolicy.ActDeny:
		return "denied"
	}
	return a
}

func packageRules(p orgpolicy.Packages) map[string]string {
	m := map[string]string{}
	for _, r := range p.Rules {
		k := q(r.Eco + ":" + r.Name + r.Scope)
		if r.Versions != "" {
			k += " versions " + q(r.Versions)
		}
		a := monitored(p.Mode, r.Action)
		if o, ok := m[k]; !ok || orgpolicy.Rank(a) > orgpolicy.Rank(o) {
			m[k] = a
		}
	}
	return m
}

func mcpRules(p orgpolicy.MCP) map[string]string {
	m := map[string]string{}
	for _, s := range p.Servers {
		k := q(s.URL)
		if s.URL == "" {
			var words []string
			for _, w := range s.Command {
				words = append(words, q(w))
			}
			k = "command [" + strings.Join(words, " ") + "]"
		}
		a := monitored(p.Mode, s.Action)
		if o, ok := m[k]; !ok || orgpolicy.Rank(a) > orgpolicy.Rank(o) {
			m[k] = a
		}
	}
	return m
}

// rulesChanged lists added, removed and changed list entries, judging
// an added or removed entry against the new policy's unlisted action.
func rulesChanged(out *[]PolicyChange, what string, prev, next map[string]string, unlisted string) {
	keys := map[string]bool{}
	for k := range prev {
		keys[k] = true
	}
	for k := range next {
		keys[k] = true
	}
	for _, k := range sortedKeys(keys) {
		was, okw := prev[k]
		now, okn := next[k]
		switch {
		case okw && okn && was != now:
			*out = append(*out, PolicyChange{Weaker: orgpolicy.Rank(now) < orgpolicy.Rank(was), Text: fmt.Sprintf("%s %s: %s, was %s", what, k, now, was)})
		case okn && !okw:
			weaker := orgpolicy.Rank(now) < orgpolicy.Rank(unlisted)
			*out = append(*out, PolicyChange{Weaker: weaker, Text: fmt.Sprintf("%s %s added: %s", what, k, now)})
		case okw && !okn:
			weaker := orgpolicy.Rank(unlisted) < orgpolicy.Rank(was)
			*out = append(*out, PolicyChange{Weaker: weaker, Text: fmt.Sprintf("%s %s removed (was %s)", what, k, was)})
		}
	}
}

func minus(a, b []string) []string {
	var out []string
	for _, x := range a {
		if !slices.Contains(b, x) {
			out = append(out, x)
		}
	}
	return out
}

func sortedKeys(m map[string]bool) []string {
	var k []string
	for x := range m {
		k = append(k, x)
	}
	sort.Strings(k)
	return k
}

// q quotes a string from the policy for display: escapes newlines,
// terminal control sequences and other unprintable runes, and caps its
// length, so a policy cannot forge or hide lines in the notice.
func q(s string) string {
	const max = 120
	if utf8.RuneCountInString(s) > max {
		s = string([]rune(s)[:max]) + "..."
	}
	return strconv.Quote(s)
}

// sameRules reports whether two policies say the same thing, ignoring
// the fields every new policy changes.
func sameRules(a, b *orgpolicy.Policy) bool {
	strip := func(p *orgpolicy.Policy) []byte {
		c := *p
		c.Serial, c.Issued, c.Expires = 0, time.Time{}, time.Time{}
		c.Type, c.Tenant = "", ""
		j, _ := json.Marshal(c)
		return j
	}
	return string(strip(a)) == string(strip(b))
}

// modeChange reports a switch between enforce and monitor. Going to
// monitor is weaker when the section had anything that asked or denied.
func modeChange(add func(bool, string, ...any), what, was, now string, bit bool) {
	if was == "" {
		was = "enforce"
	}
	if now == "" {
		now = "enforce"
	}
	if was != now {
		add(now == "monitor" && was != "monitor" && bit, "%s: %s mode, was %s", what, now, was)
	}
}

func packagesBite(p orgpolicy.Packages) bool {
	if orgpolicy.Rank(p.Default) > orgpolicy.Rank(orgpolicy.ActRecord) {
		return true
	}
	return slices.ContainsFunc(p.Rules, func(r orgpolicy.PackageRule) bool {
		return orgpolicy.Rank(r.Action) > orgpolicy.Rank(orgpolicy.ActRecord)
	})
}

func mcpBites(m orgpolicy.MCP) bool {
	if orgpolicy.Rank(m.Default) > orgpolicy.Rank(orgpolicy.ActRecord) {
		return true
	}
	return slices.ContainsFunc(m.Servers, func(s orgpolicy.MCPServer) bool {
		return orgpolicy.Rank(s.Action) > orgpolicy.Rank(orgpolicy.ActRecord)
	})
}
