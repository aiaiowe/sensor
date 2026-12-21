// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package policy

import (
	"github.com/aiaiowe/sensor/internal/orgpolicy"
)

// OrgSettings compiles the Claude Code part of an organisation policy into
// managed-settings keys (docs/policy.md). It emits restrictions only: no
// permissions.allow, no additionalDirectories, no managedMcpServers, so a
// policy can never widen what Claude Code may do.
//
// MCP servers are named by serverUrl or serverCommand, never serverName:
// Claude Code's documentation says a name entry is not a security control.
// With default deny, servers the policy marks none, record or ask are
// allow-listed (the sensor then records or asks per call) and
// allowManagedMcpServersOnly stops users widening the list. In monitor
// mode nothing about MCP is passed to Claude Code.
func OrgSettings(p *orgpolicy.Policy) map[string]any {
	out := map[string]any{}
	if p == nil {
		return out
	}
	if p.MCP.Mode != "monitor" {
		var allowed, denied []map[string]any
		for _, s := range p.MCP.Servers {
			e := map[string]any{}
			if s.URL != "" {
				e["serverUrl"] = s.URL
			} else {
				e["serverCommand"] = s.Command
			}
			if s.Action == orgpolicy.ActDeny {
				denied = append(denied, e)
			} else {
				allowed = append(allowed, e)
			}
		}
		if p.MCP.Default == orgpolicy.ActDeny {
			if allowed == nil {
				allowed = []map[string]any{} // empty list: no servers
			}
			out["allowedMcpServers"] = allowed
			out["allowManagedMcpServersOnly"] = true
		}
		if len(denied) > 0 {
			out["deniedMcpServers"] = denied
		}
	}
	perms := map[string]any{}
	if len(p.ClaudeCode.PermissionsDeny) > 0 {
		perms["deny"] = p.ClaudeCode.PermissionsDeny
	}
	if p.ClaudeCode.DisableBypassPermissions {
		perms["disableBypassPermissionsMode"] = "disable"
	}
	if len(perms) > 0 {
		out["permissions"] = perms
	}
	if len(p.ClaudeCode.StrictKnownMarketplaces) > 0 {
		out["strictKnownMarketplaces"] = p.ClaudeCode.StrictKnownMarketplaces
	}
	return out
}
