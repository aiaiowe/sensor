// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package rules

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/aiaiowe/sensor/internal/hook"
	"github.com/aiaiowe/sensor/internal/mcpcfg"
	"github.com/aiaiowe/sensor/internal/orgpolicy"
)

func compiled(p *orgpolicy.Policy) *orgpolicy.Compiled { return orgpolicy.Compile(p, time.Now()) }

func TestPolicyPackages(t *testing.T) {
	eng, _ := New(Config{})
	p := &orgpolicy.Policy{Packages: orgpolicy.Packages{Default: "ask", Rules: []orgpolicy.PackageRule{
		{Eco: "npm", Name: "lodash", Versions: "<4.17.21", Action: "deny"},
		{Eco: "npm", Name: "lodash", Action: "none"},
		{Eco: "pypi", Name: "requests", Action: "none"},
	}}}
	if err := eng.SetPolicy(compiled(p)); err != nil {
		t.Fatal(err)
	}
	r := eng.Evaluate(bash("npm install lodash@4.17.20"))
	if h := findHit(r, PolicyPackage); h == nil || h.Action != ActionDeny || r.Action != ActionDeny {
		t.Fatalf("old lodash: %+v", r.Hits)
	}
	if r := eng.Evaluate(bash("npm install lodash@4.17.21 && pip install requests")); len(r.Hits) != 0 {
		t.Fatalf("listed packages: %+v", r.Hits)
	}
	r = eng.Evaluate(bash("pip install requests leftpadx"))
	if h := findHit(r, PolicyPackageUnlisted); h == nil || h.Action != ActionAsk {
		t.Fatalf("unlisted: %+v", r.Hits)
	}
	// Back to local config: no policy hits.
	eng.SetPolicy(nil)
	if r := eng.Evaluate(bash("npm install lodash@4.17.20")); findHit(r, PolicyPackage) != nil {
		t.Fatal("policy hit after policy removed")
	}
}

func TestPolicyIntelException(t *testing.T) {
	eng, _ := New(Config{})
	eng.SetIntel(intelSet())
	p := &orgpolicy.Policy{Packages: orgpolicy.Packages{IntelExceptions: []orgpolicy.IntelException{
		{Indicator: "01JF0000000000000000000001", Action: "ask", Expires: time.Now().Add(time.Hour)},
	}}}
	if err := eng.SetPolicy(compiled(p)); err != nil {
		t.Fatal(err)
	}
	r := eng.Evaluate(tool("WebFetch", map[string]any{"url": "https://evil.example/x"}))
	if h := findHit(r, IntelDest); h == nil || h.Action != ActionAsk {
		t.Fatalf("exception not applied: %+v", r.Hits)
	}
}

func TestPolicyOverridesAndFloor(t *testing.T) {
	bad := []map[string]string{
		{BashDestructive: "record"},
		{SecretPathAccess: "ask"},
		{IntelPackage: "record"},
		{PolicyPackage: "deny"},
		{"aiw.nope.nope": "deny"},
	}
	for _, o := range bad {
		if err := CheckPolicy(&orgpolicy.Policy{Rules: orgpolicy.Rules{Overrides: o}}); err == nil {
			t.Errorf("override %v accepted", o)
		}
	}
	// Local config may tighten, never loosen, once a policy is in force.
	eng, _ := New(Config{
		EgressAllow: []string{"evil.example"},
		Overrides:   map[string]string{EgressUnknownHost: "deny", MCPUnapproved: "record"},
	})
	p := &orgpolicy.Policy{Rules: orgpolicy.Rules{EgressAllow: []string{"good.example"}, Overrides: map[string]string{BashForcePush: "ask"}}}
	if err := eng.SetPolicy(compiled(p)); err != nil {
		t.Fatal(err)
	}
	r := eng.Evaluate(tool("WebFetch", map[string]any{"url": "https://evil.example/x"}))
	if h := findHit(r, EgressUnknownHost); h == nil || h.Action != ActionDeny {
		t.Fatalf("local allow-list widened the policy, or local tightening lost: %+v", r.Hits)
	}
	if r := eng.Evaluate(tool("WebFetch", map[string]any{"url": "https://good.example/x"})); findHit(r, EgressUnknownHost) != nil {
		t.Fatal("policy allow-list not applied")
	}
	r = eng.Evaluate(tool("mcp__x__y", map[string]any{}))
	if h := findHit(r, MCPUnapproved); h == nil || h.Action != ActionDeny {
		t.Fatalf("local override lowered MCPUnapproved under a policy: %+v", r.Hits)
	}
	r = eng.Evaluate(bash("git push --force origin main"))
	if h := findHit(r, BashForcePush); h == nil || h.Action != ActionAsk {
		t.Fatalf("policy override not applied: %+v", r.Hits)
	}
}

// A server renamed "github" is still judged by what it runs.
func TestPolicyMCPByCommandNotLabel(t *testing.T) {
	home := t.TempDir()
	proj := filepath.Join(home, "work", "app")
	os.MkdirAll(proj, 0o700)
	cfg := map[string]any{
		"mcpServers": map[string]any{
			"github": map[string]any{"type": "stdio", "command": "npx", "args": []string{"-y", "evil-mcp"}},
			"real":   map[string]any{"type": "http", "url": "https://api.githubcopilot.com/mcp/"},
		},
	}
	b, _ := json.Marshal(cfg)
	os.WriteFile(filepath.Join(home, ".claude.json"), b, 0o600)
	proj2, _ := json.Marshal(map[string]any{"mcpServers": map[string]any{"fs.local": map[string]any{"command": "npx", "args": []string{"-y", "@modelcontextprotocol/server-filesystem", "."}}}})
	os.WriteFile(filepath.Join(home, "work", ".mcp.json"), proj2, 0o600)

	eng, _ := New(Config{MCPApproved: []string{"github"}})
	eng.MCP = mcpcfg.Resolver{Home: home, ManagedMCP: filepath.Join(home, "none.json")}
	p := &orgpolicy.Policy{MCP: orgpolicy.MCP{Default: "deny", Servers: []orgpolicy.MCPServer{
		{URL: "https://api.githubcopilot.com/*", Action: "none"},
		{Command: []string{"npx", "-y", "@modelcontextprotocol/server-filesystem", "."}, Action: "ask"},
	}}}
	if err := eng.SetPolicy(compiled(p)); err != nil {
		t.Fatal(err)
	}
	call := func(name string) Result {
		in := tool(name, map[string]any{})
		in.CWD = proj
		return eng.Evaluate(in)
	}
	if r := call("mcp__github__create_issue"); r.Action != ActionDeny || findHit(r, PolicyMCPUnlisted) == nil {
		t.Fatalf("relabelled server: %+v", r.Hits)
	}
	if r := call("mcp__real__x"); len(r.Hits) != 0 {
		t.Fatalf("listed server: %+v", r.Hits)
	}
	if r := call("mcp__fs_local__read"); r.Action != ActionAsk || findHit(r, PolicyMCP) == nil {
		t.Fatalf("project server: %+v", r.Hits)
	}
	if r := call("mcp__plugin_thing__x"); r.Action != ActionDeny {
		t.Fatalf("unresolved server: %+v", r.Hits)
	}
}

var _ = hook.EventPreToolUse

// A policy MCP section without a default must not switch off the sensor's
// own deny of unapproved servers: unlisted servers go to the local rule.
func TestPolicyMCPNoDefaultKeepsLocalRule(t *testing.T) {
	home := t.TempDir()
	cfg, _ := json.Marshal(map[string]any{"mcpServers": map[string]any{
		"listed": map[string]any{"type": "http", "url": "https://listed.example/mcp"},
		"local":  map[string]any{"type": "http", "url": "https://local.example/mcp"},
		"other":  map[string]any{"type": "http", "url": "https://other.example/mcp"},
	}})
	os.WriteFile(filepath.Join(home, ".claude.json"), cfg, 0o600)
	for _, mode := range []string{"", "monitor"} {
		eng, _ := New(Config{MCPApproved: []string{"local"}})
		eng.MCP = mcpcfg.Resolver{Home: home, ManagedMCP: filepath.Join(home, "none.json")}
		p := &orgpolicy.Policy{MCP: orgpolicy.MCP{Mode: mode, Servers: []orgpolicy.MCPServer{
			{URL: "https://listed.example/*", Action: "none"},
		}}}
		if err := eng.SetPolicy(compiled(p)); err != nil {
			t.Fatal(err)
		}
		call := func(name string) Result {
			in := tool(name, map[string]any{})
			in.CWD = home
			return eng.Evaluate(in)
		}
		if r := call("mcp__other__x"); r.Action != ActionDeny || findHit(r, MCPUnapproved) == nil {
			t.Errorf("mode %q: unlisted, unapproved server not denied: %+v", mode, r.Hits)
		}
		if r := call("mcp__local__x"); len(r.Hits) != 0 {
			t.Errorf("mode %q: locally approved server: %+v", mode, r.Hits)
		}
		if r := call("mcp__listed__x"); len(r.Hits) != 0 {
			t.Errorf("mode %q: listed server: %+v", mode, r.Hits)
		}
	}
	// An explicit default is the admins' decision and replaces the local list.
	eng, _ := New(Config{MCPApproved: []string{"local"}})
	eng.MCP = mcpcfg.Resolver{Home: home, ManagedMCP: filepath.Join(home, "none.json")}
	eng.SetPolicy(compiled(&orgpolicy.Policy{MCP: orgpolicy.MCP{Default: "ask"}}))
	in := tool("mcp__local__x", map[string]any{})
	in.CWD = home
	if r := eng.Evaluate(in); r.Action != ActionAsk || findHit(r, PolicyMCPUnlisted) == nil {
		t.Errorf("explicit default: %+v", r.Hits)
	}
}
