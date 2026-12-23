// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package rules

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/aiaiowe/sensor/internal/orgpolicy"
)

func TestPolicyChanges(t *testing.T) {
	parse := func(s string) *orgpolicy.Policy {
		var p orgpolicy.Policy
		if err := json.Unmarshal([]byte(s), &p); err != nil {
			t.Fatal(err)
		}
		return &p
	}
	cases := []struct {
		prev, next string
		weaker     bool
		want       string
	}{
		// The dashboard's old starter, as a first policy.
		{"", `{"mcp":{"mode":"monitor","default":"none","servers":[]}}`, true, "MCP: unlisted servers are now allowed with no record, were denied unless approved on this machine"},
		{`{"mcp":{"default":"deny"}}`, `{"mcp":{"mode":"monitor","default":"deny"}}`, true, "MCP: unlisted servers are now allowed and recorded, were denied"},
		{`{"mcp":{"servers":[{"url":"https://a.example/*","action":"none"}]}}`, `{}`, false, `MCP server "https://a.example/*" removed (was none)`},
		{`{}`, `{"mcp":{"servers":[{"url":"https://a.example/*","action":"none"}]}}`, true, `MCP server "https://a.example/*" added: none`},
		{`{}`, `{"rules":{"overrides":{"` + BashForcePush + `":"record"}}}`, true, `rule "` + BashForcePush + `": record, was`},
		{`{}`, `{"rules":{"egress_allow":["paste.example"]}}`, true, `egress: "paste.example" is now allowed without asking`},
		{`{"rules":{"protected_branches":["release"]}}`, `{}`, true, `branches: "release" is no longer protected`},
		{`{"packages":{"default":"ask"}}`, `{"packages":{"default":"none"}}`, true, "packages: unlisted installs are now none, were ask"},
		{`{}`, `{"packages":{"default":"ask"}}`, false, "packages: unlisted installs are now ask, were none"},
		{`{"packages":{"rules":[{"eco":"npm","name":"lodash","action":"deny"}]}}`, `{"packages":{"rules":[{"eco":"npm","name":"lodash","action":"ask"}]}}`, true, `package "npm:lodash": ask, was deny`},
		{`{}`, `{"packages":{"intel_exceptions":[{"indicator":"01JF0000000000000000000001","action":"ask","expires":"2027-01-01T00:00:00Z"}]}}`, true, `intel: indicator "01JF0000000000000000000001" lowered to ask`},
		{`{"claude_code":{"permissions_deny":["Bash(curl:*)"]}}`, `{}`, true, `Claude Code: no longer denies "Bash(curl:*)"`},
		{`{"claude_code":{"disable_bypass_permissions":true}}`, `{}`, true, "bypass-permissions mode is allowed again"},
		{`{}`, `{"claude_code":{"disable_bypass_permissions":true}}`, false, "bypass-permissions mode is now disabled"},
	}
	for _, c := range cases {
		var prev *orgpolicy.Policy
		if c.prev != "" {
			prev = parse(c.prev)
		}
		got := PolicyChanges(prev, parse(c.next))
		var texts []string
		for _, g := range got {
			texts = append(texts, g.Text)
		}
		joined := strings.Join(texts, "\n")
		if !strings.Contains(joined, c.want) || Weaker(got) != c.weaker {
			t.Errorf("%s -> %s: weaker=%v %q, want weaker=%v %q", c.prev, c.next, Weaker(got), joined, c.weaker, c.want)
		}
	}
	// The starter without mcp only switches an empty section to monitor.
	if got := PolicyChanges(nil, parse(`{"packages":{"mode":"monitor","default":"none","rules":[]},"rules":{},"claude_code":{}}`)); len(got) != 1 || Weaker(got) {
		t.Errorf("starter without mcp: %v", got)
	}
	if got := PolicyChanges(parse(`{"rules":{}}`), parse(`{}`)); len(got) != 0 {
		t.Errorf("no change: %v", got)
	}
}

// Changes a policy service might try to slip past the person.
func TestPolicyChangesHard(t *testing.T) {
	parse := func(s string) *orgpolicy.Policy {
		var p orgpolicy.Policy
		if err := json.Unmarshal([]byte(s), &p); err != nil {
			t.Fatal(err)
		}
		return &p
	}
	key := func(n int) string {
		return fmt.Sprintf(`{"id":"k%d","name":"k","alg":"ES256","spki":"S%d"}`, n, n)
	}
	admins := func(th int, origin string, keys ...int) string {
		var ks []string
		for _, k := range keys {
			ks = append(ks, key(k))
		}
		return fmt.Sprintf(`{"admins":{"threshold":%d,"rp_id":"m.example","origin":%q,"keys":[%s]}}`, th, origin, strings.Join(ks, ","))
	}
	cases := []struct {
		name, prev, next string
		want             string
	}{
		{"intel expiry extended",
			`{"packages":{"intel_exceptions":[{"indicator":"01JF0000000000000000000001","action":"ask","expires":"2027-01-01T00:00:00Z"}]}}`,
			`{"packages":{"intel_exceptions":[{"indicator":"01JF0000000000000000000001","action":"ask","expires":"2037-01-01T00:00:00Z"}]}}`,
			"until 2037-01-01, was ask until 2027-01-01"},
		{"admin key added", admins(2, "https://m.example", 1, 2), admins(2, "https://m.example", 1, 2, 3), "2 of 3 passkeys, was 2 of 2 (1 added)"},
		{"admin key swapped", admins(1, "https://m.example", 1), admins(1, "https://m.example", 2), "(1 added)"},
		{"admin origin moved", admins(1, "https://m.example", 1), admins(1, "https://evil.example", 1), `now for "m.example" at "https://evil.example"`},
		{"marketplace removed from a list", // not weaker: checked below
			`{"claude_code":{"strict_known_marketplaces":[{"source":"github","repo":"a/b"},{"source":"github","repo":"c/d"}]}}`,
			`{"claude_code":{"strict_known_marketplaces":[{"source":"github","repo":"a/b"},{"source":"github","repo":"e/f"}]}}`,
			`e/f`},
		{"mcp command words",
			`{"mcp":{"default":"deny","servers":[{"command":["npx","a b"],"action":"deny"}]}}`,
			`{"mcp":{"default":"deny","servers":[{"command":["npx","a","b"],"action":"none"}]}}`,
			`command ["npx" "a" "b"] added: none`},
	}
	for _, c := range cases {
		got := PolicyChanges(parse(c.prev), parse(c.next))
		var texts []string
		for _, g := range got {
			texts = append(texts, g.Text)
		}
		if j := strings.Join(texts, "\n"); !Weaker(got) || !strings.Contains(j, c.want) {
			t.Errorf("%s: weaker=%v %q, want weaker and %q", c.name, Weaker(got), j, c.want)
		}
	}
	// Removing a marketplace from a list that stays non-empty is reported.
	got := PolicyChanges(
		parse(`{"claude_code":{"strict_known_marketplaces":[{"source":"github","repo":"a/b"},{"source":"github","repo":"c/d"}]}}`),
		parse(`{"claude_code":{"strict_known_marketplaces":[{"source":"github","repo":"a/b"}]}}`))
	if len(got) != 1 || Weaker(got) || !strings.Contains(got[0].Text, "no longer allowed") {
		t.Errorf("marketplace removed: %v", got)
	}
	// Strings from the policy cannot carry control characters or lines.
	got = PolicyChanges(nil, parse(`{"mcp":{"servers":[{"url":"https://x.example/\u001b[2J","action":"none"}]},"packages":{"rules":[{"eco":"npm","name":"a\nNo rule changes from policy 1.","action":"none"}]}}`))
	for _, g := range got {
		if strings.ContainsAny(g.Text, "\x1b\n") {
			t.Errorf("raw control character: %q", g.Text)
		}
	}
	// A difference no rule above describes is still reported, as weaker.
	a, b := parse(`{}`), parse(`{}`)
	b.Admins.Threshold = 1 // only threshold, with no keys: not described above
	if got := PolicyChanges(a, b); !Weaker(got) || !strings.Contains(got[0].Text, "cannot describe") {
		t.Errorf("undescribed change: %v", got)
	}
}
