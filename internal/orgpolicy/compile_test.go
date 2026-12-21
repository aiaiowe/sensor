// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package orgpolicy

import (
	"testing"
	"time"

	"github.com/aiaiowe/sensor/internal/intel"
)

func TestRanges(t *testing.T) {
	cases := []struct {
		rng, v string
		in, ok bool
	}{
		{"<4.17.21", "4.17.20", true, true},
		{"<4.17.21", "4.17.21", false, true},
		{"<4.17.21", "4.17.21-beta.1", true, true},
		{">=1.0, <2", "1.9.9", true, true},
		{">=1.0, <2", "2.0.0", false, true},
		{">= 1.0 < 2", "1.5", true, true},
		{"<1.2 || >=3.0.0-rc.1", "3.0.0-rc.2", true, true},
		{"<1.2 || >=3.0.0-rc.1", "2.0", false, true},
		{"!=2.0.1", "2.0.1", false, true},
		{"2.0.1", "2.0.1", true, true},
		{"==2.0.1", "v2.0.1", true, true},
		{"*", "0.0.1", true, true},
		{">1.0", "1.0.post1", true, true},
		{"<1.0", "1.0rc1", true, true},
		{"<1.0rc1", "1.0b2", true, true},
		{"<1.0b1", "1.0a9", true, true},
		{"<1.0a1", "1.0.dev0", true, true},
		{"<2", "", false, false},
		{"<2", "^1.0.0", false, false},
		{"<2", "latest", false, false},
	}
	for _, c := range cases {
		r, err := ParseRange(c.rng)
		if err != nil {
			t.Fatalf("%q: %v", c.rng, err)
		}
		in, ok := r.Contains(c.v)
		if in != c.in || ok != c.ok {
			t.Errorf("%q contains %q = %v,%v want %v,%v", c.rng, c.v, in, ok, c.in, c.ok)
		}
	}
	for _, bad := range []string{"", "^1.2", "~1.2", "1.x", "1.2.*", ">=", "||"} {
		if _, err := ParseRange(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func pkg(eco, name, ver string) intel.Package {
	return intel.Package{Ecosystem: eco, Name: intel.NormalizePackage(eco, name), Version: ver}
}

func TestPackageDecisions(t *testing.T) {
	p := &Policy{Packages: Packages{Default: ActAsk, Rules: []PackageRule{
		{Eco: "npm", Name: "lodash", Versions: "<4.17.21", Action: ActDeny},
		{Eco: "npm", Name: "lodash", Action: ActNone},
		{Eco: "npm", Scope: "@acme", Action: ActNone},
		{Eco: "pypi", Name: "Requests", Action: ActNone},
		{Eco: "pypi", Name: "evil", Action: ActDeny},
		{Eco: "npm", Name: "left-pad", Versions: "1.3.0", Action: ActNone},
	}}}
	c := Compile(p, time.Now())
	cases := []struct {
		p    intel.Package
		want Decision
	}{
		{pkg("npm", "lodash", "4.17.20"), Decision{ActDeny, true}},
		{pkg("npm", "lodash", "4.17.21"), Decision{ActNone, false}},
		{pkg("npm", "lodash", ""), Decision{ActAsk, true}}, // range unknown: at most ask
		{pkg("npm", "@acme/ui", "1.0.0"), Decision{ActNone, false}},
		{pkg("pypi", "requests", ""), Decision{ActNone, false}}, // PEP 503 normalised
		{pkg("pypi", "evil", "1"), Decision{ActDeny, true}},
		{pkg("npm", "unknown-thing", "1.0.0"), Decision{ActAsk, false}},
		{pkg("npm", "left-pad", "1.3.0"), Decision{ActNone, false}},
		{pkg("npm", "left-pad", ""), Decision{ActAsk, false}}, // cannot prove the exempt version
	}
	for _, cs := range cases {
		if got := c.Package(cs.p); got != cs.want {
			t.Errorf("%v: got %+v want %+v", cs.p, got, cs.want)
		}
	}
	p.Packages.Mode = "monitor"
	if got := Compile(p, time.Now()).Package(pkg("pypi", "evil", "1")); got.Action != ActRecord {
		t.Errorf("monitor mode: got %v", got)
	}
}

func TestMCPDecisions(t *testing.T) {
	p := &Policy{MCP: MCP{Default: ActDeny, Servers: []MCPServer{
		{URL: "https://api.githubcopilot.com/*", Action: ActNone},
		{URL: "https://*.internal.example.com", Action: ActNone},
		{Command: []string{"npx", "-y", "@modelcontextprotocol/server-filesystem", "."}, Action: ActNone},
		{URL: "https://staging.internal.example.com/*", Action: ActDeny},
	}}}
	c := Compile(p, time.Now())
	cases := []struct {
		s    *Server
		want string
	}{
		{&Server{URL: "https://API.githubcopilot.com/mcp/"}, ActNone},
		{&Server{URL: "https://mcp.internal.example.com/v1"}, ActNone},
		{&Server{URL: "https://staging.internal.example.com/v1"}, ActDeny},
		{&Server{URL: "https://evil.example/mcp"}, ActDeny},
		{&Server{Command: []string{"npx", "-y", "@modelcontextprotocol/server-filesystem", "."}}, ActNone},
		{&Server{Command: []string{"npx", "@modelcontextprotocol/server-filesystem", "."}}, ActDeny},
		{nil, ActDeny},
	}
	for _, cs := range cases {
		if got := c.MCPServer(cs.s); got.Action != cs.want {
			t.Errorf("%+v: got %+v want %s", cs.s, got, cs.want)
		}
	}
}

func TestIntelExceptionsExpire(t *testing.T) {
	now := time.Now()
	p := &Policy{Packages: Packages{IntelExceptions: []IntelException{
		{Indicator: "live", Action: ActAsk, Expires: now.Add(time.Hour)},
		{Indicator: "old", Action: ActAsk, Expires: now.Add(-time.Hour)},
	}}}
	c := Compile(p, now)
	if _, ok := c.IntelException("live"); !ok {
		t.Error("live exception missing")
	}
	if _, ok := c.IntelException("old"); ok {
		t.Error("expired exception kept")
	}
}
