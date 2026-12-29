// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package rules

import (
	"fmt"
	"slices"
	"strings"

	"github.com/aiaiowe/sensor/internal/hook"
	"github.com/aiaiowe/sensor/internal/intel"
	"github.com/aiaiowe/sensor/internal/orgpolicy"
)

// floor lists rules a policy override may not set below their default:
// the built-in safety rules. A policy can raise them, never lower them.
var floor = map[string]bool{
	BashDestructive: true, BashDiskWipe: true, BashPipeToShell: true,
	BashReverseShell: true, BashObfuscated: true, GuardTamper: true,
	SecretPathAccess: true, SecretInToolInput: true,
	EndpointRedirect: true, EndpointSpoofActive: true,
}

// policyOwned rules take their action from the policy entry or default,
// and intel rules from the indicator, so overrides of them are refused.
// Intel denies are lowered only per indicator, through intel_exceptions.
var policyOwned = map[string]bool{
	PolicyPackage: true, PolicyPackageUnlisted: true, PolicyMCP: true, PolicyMCPUnlisted: true,
	IntelDest: true, IntelPackage: true,
}

// CheckPolicy reports whether a policy is acceptable to this engine: its
// override IDs exist and respect the floor.
func CheckPolicy(p *orgpolicy.Policy) error {
	for id, a := range p.Rules.Overrides {
		d, ok := Registry[id]
		if !ok {
			return fmt.Errorf("policy: unknown rule id in overrides: %s", id)
		}
		if policyOwned[id] {
			return fmt.Errorf("policy: %s cannot be overridden", id)
		}
		act, ok := ParseAction(a)
		if !ok {
			return fmt.Errorf("policy: override %s=%s: use record, ask or deny", id, a)
		}
		if floor[id] && act < d.Default {
			return fmt.Errorf("policy: %s is a built-in safety rule and cannot be lowered below %s", id, d.Default)
		}
	}
	return nil
}

// SetPolicy applies a verified, compiled policy, or nil to return to the
// local configuration alone. Once a policy is in force the local
// sensor.json may only tighten it:
//   - egress_allow comes from the policy alone (a local entry would widen it);
//   - protected branches are the union of both;
//   - a local override applies only if it is stricter than the policy's;
//   - scripts_off, app_links_off and old_images_off are ignored, and so are
//     outside_text_off and own_mcp_servers;
//   - when the policy speaks about MCP, local mcp_approved names are ignored.
func (e *Engine) SetPolicy(c *orgpolicy.Compiled) error {
	if c == nil {
		st, err := buildState(e.local, nil)
		if err != nil {
			return err
		}
		e.st.Store(st)
		return nil
	}
	p := c.Policy
	if err := CheckPolicy(p); err != nil {
		return err
	}
	cfg := Config{
		EgressAllow:     slices.Clone(p.Rules.EgressAllow),
		MCPApproved:     slices.Clone(e.local.MCPApproved),
		ProtectedBranch: unionStrings(e.local.ProtectedBranch, p.Rules.ProtectedBranches),
		Overrides:       map[string]string{},
	}
	if len(e.local.ProtectedBranch) == 0 && len(p.Rules.ProtectedBranches) > 0 {
		cfg.ProtectedBranch = unionStrings([]string{"main", "master"}, p.Rules.ProtectedBranches)
	}
	// A policy that decides unlisted MCP servers replaces the local
	// approved list; one that only lists servers keeps it for the rest.
	if c.MCPDefaultSet() {
		cfg.MCPApproved = nil
	}
	for id, a := range p.Rules.Overrides {
		cfg.Overrides[id] = a
	}
	for id, a := range e.local.Overrides {
		la, ok := ParseAction(a)
		if !ok || policyOwned[id] {
			continue
		}
		cur := Registry[id].Default
		if pa, ok := cfg.Overrides[id]; ok {
			cur, _ = ParseAction(pa)
		}
		if la > cur {
			cfg.Overrides[id] = a
		}
	}
	st, err := buildState(cfg, c)
	if err != nil {
		return err
	}
	e.st.Store(st)
	return nil
}

// Policy returns the policy in force, or nil.
func (e *Engine) Policy() *orgpolicy.Compiled { return e.st.Load().pol }

func (e *Engine) checkPolicyMCP(st *engineState, in *hook.Input, r *Result) {
	var srv *orgpolicy.Server
	if s, ok := e.MCP.Resolve(mcpLabel(in), in.CWD); ok {
		srv = &orgpolicy.Server{URL: s.URL, Command: s.Command}
	}
	d := st.pol.MCPServer(srv)
	if !d.Explicit && !st.pol.MCPDefaultSet() {
		// Not on the policy's list and no policy default: the sensor's
		// own rule decides, as with no policy.
		e.checkLocalMCP(st, in, r)
		return
	}
	id := PolicyMCPUnlisted
	if d.Explicit {
		id = PolicyMCP
	}
	e.hitAction(r, id, d.Action)
	r.found(id, Trigger{KindServer, mcpLabel(in)})
}

func (e *Engine) checkPolicyPackages(st *engineState, in *hook.Input, r *Result, str func(string) string) {
	if st.pol == nil || !shellTool(in.ToolName) {
		return
	}
	for _, p := range intel.PackagesInCommand(str("command")) {
		d := st.pol.Package(p)
		id := PolicyPackageUnlisted
		if d.Explicit {
			id = PolicyPackage
		}
		if e.hitAction(r, id, d.Action) {
			r.found(id, packageFound(p))
		}
	}
}

// hitAction records a hit whose action comes from the policy; "none" is
// no hit. Repeated hits on one rule keep the strictest action.
func (e *Engine) hitAction(r *Result, id, action string) bool {
	a, ok := ParseAction(action)
	if !ok {
		return false // none
	}
	d := Registry[id]
	for i := range r.Hits {
		if r.Hits[i].RuleID == id {
			r.Hits[i].Action = max(r.Hits[i].Action, a)
			return true
		}
	}
	r.Hits = append(r.Hits, Hit{RuleID: id, Action: a, Severity: d.Severity, Reason: d.Reason})
	return true
}

func unionStrings(a, b []string) []string {
	out := slices.Clone(a)
	for _, s := range b {
		if !slices.Contains(out, s) {
			out = append(out, strings.TrimSpace(s))
		}
	}
	return out
}
