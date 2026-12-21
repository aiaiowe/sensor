// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package policy

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/aiaiowe/sensor/internal/orgpolicy"
)

func TestOrgSettings(t *testing.T) {
	p := &orgpolicy.Policy{
		MCP: orgpolicy.MCP{Default: "deny", Servers: []orgpolicy.MCPServer{
			{URL: "https://api.githubcopilot.com/*", Action: "none"},
			{Command: []string{"npx", "-y", "fs"}, Action: "ask"},
			{URL: "https://evil.example/*", Action: "deny"},
		}},
		ClaudeCode: orgpolicy.ClaudeCode{PermissionsDeny: []string{"Read(./.env)"}, DisableBypassPermissions: true,
			StrictKnownMarketplaces: []orgpolicy.Marketplace{{Source: "github", Repo: "acme/plugins"}}},
	}
	doc, err := ManagedSettingsDoc(Options{Listen: "127.0.0.1:47811", TokenEnv: "AIAIOWE_SENSOR_TOKEN", Org: OrgSettings(p),
		Helper: "/usr/local/bin/aiaiowe-policy-helper", HelperRefresh: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(doc)
	s := string(b)
	for _, want := range []string{
		`"allowedMcpServers":[{"serverUrl":"https://api.githubcopilot.com/*"},{"serverCommand":["npx","-y","fs"]}]`,
		`"deniedMcpServers":[{"serverUrl":"https://evil.example/*"}]`,
		`"allowManagedMcpServersOnly":true`,
		`"permissions":{"deny":["Read(./.env)"],"disableBypassPermissionsMode":"disable"}`,
		`"strictKnownMarketplaces":[{"source":"github","repo":"acme/plugins"}]`,
		`"policyHelper":{"path":"/usr/local/bin/aiaiowe-policy-helper","refreshIntervalMs":60000,"timeoutMs":5000}`,
	} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %s in\n%s", want, s)
		}
	}
	for _, never := range []string{`"allow"`, `serverName`, `additionalDirectories`, `managedMcpServers`} {
		if strings.Contains(s, never) {
			t.Errorf("widening key %s emitted", never)
		}
	}
	// Default deny with nothing listed: an empty allow-list, so no servers.
	b, _ = json.Marshal(OrgSettings(&orgpolicy.Policy{MCP: orgpolicy.MCP{Default: "deny"}}))
	if !strings.Contains(string(b), `"allowedMcpServers":[]`) {
		t.Errorf("empty allow-list: %s", b)
	}
	// Monitor mode tells Claude Code nothing about MCP.
	p.MCP.Mode = "monitor"
	if o := OrgSettings(p); o["allowedMcpServers"] != nil || o["deniedMcpServers"] != nil {
		t.Errorf("monitor mode restricted MCP: %v", o)
	}
	// An organisation key may not replace one of the sensor's own.
	if _, err := ManagedSettingsDoc(Options{Listen: "127.0.0.1:1", TokenEnv: "T", Org: map[string]any{"hooks": 1}}); err == nil {
		t.Error("org setting replaced hooks")
	}
}
