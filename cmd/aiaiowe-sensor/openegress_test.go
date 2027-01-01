// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"strings"
	"testing"
	"time"

	"github.com/aiaiowe/sensor/internal/intel"
	"github.com/aiaiowe/sensor/internal/rules"
)

// Without a feed, -open-egress opens the sites of -reading-sites and no other,
// says why, and only where nobody can be asked. What a feed opens is tested in
// internal/rules (TestAnyPage, TestPlainDownload).
func TestHookEvalOpenEgressWithoutFeed(t *testing.T) {
	bin := buildHookEval(t)
	page := pre("WebFetch", `{"url":"https://docs.example/a","prompt":"x"}`)
	known := pre("WebFetch", `{"url":"https://en.wikipedia.org/wiki/A_page","prompt":"x"}`)
	get := pre("Bash", `{"command":"curl -s https://docs.example/a"}`)
	const why = "the threat feed is missing"
	for _, c := range []struct {
		event, want string
		says        bool
		args        []string
	}{
		{page, "deny", true, []string{"-open-egress", "-unattended"}},
		{page, "deny", true, []string{"-open-egress", "-unattended", "-intel-dir", t.TempDir()}},
		{get, "deny", true, []string{"-open-egress", "-unattended"}},
		{known, "allow", false, []string{"-open-egress", "-unattended"}},
		{page, "ask", false, []string{"-open-egress"}},
		{get, "ask", false, []string{"-open-egress"}},
		{known, "ask", false, []string{"-open-egress"}},
		{page, "deny", false, []string{"-unattended"}},
	} {
		out := runWithEnv(t, bin, c.event, nil, c.args...)
		if dec, _ := decision(t, out); dec != c.want || strings.Contains(out, why) != c.says {
			t.Errorf("%v %s: %q, want %q: %s", c.args, c.event, dec, c.want, out)
		}
	}
}

// The hint at the open form comes only where the form was all that was wrong.
func TestOnlyTheForm(t *testing.T) {
	site := rules.Hit{RuleID: rules.EgressUnknownHost, Action: rules.ActionAsk}
	for _, c := range []struct {
		name string
		res  rules.Result
		want bool
	}{
		{"a public site", rules.Result{NewHosts: []string{"docs.example"}, Hits: []rules.Hit{site}}, true},
		{"and a note", rules.Result{NewHosts: []string{"docs.example"}, Hits: []rules.Hit{site, {RuleID: "aiw.other", Action: rules.ActionRecord}}}, true},
		{"and another rule", rules.Result{NewHosts: []string{"docs.example"}, Hits: []rules.Hit{site, {RuleID: "aiw.other", Action: rules.ActionAsk}}}, false},
		{"and a local name", rules.Result{NewHosts: []string{"docs.example", "printer.local"}, Hits: []rules.Hit{site}}, false},
		{"an address", rules.Result{NewHosts: []string{"203.0.113.9"}, Hits: []rules.Hit{site}}, false},
		{"no name", rules.Result{Hits: []rules.Hit{site}}, false},
	} {
		if got := onlyTheForm(&c.res); got != c.want {
			t.Errorf("%s: %v", c.name, got)
		}
	}
}

func TestOpenFeedAge(t *testing.T) {
	now := time.Date(2027, 1, 1, 9, 0, 0, 0, time.UTC)
	for age, want := range map[time.Duration]bool{time.Hour: true, 44 * 24 * time.Hour: true, 46 * 24 * time.Hour: false} {
		if got := freshFeed(&intel.Feed{Issued: now.Add(-age)}, now); got != want {
			t.Errorf("a feed of %v: %v", age, got)
		}
	}
	if freshFeed(nil, now) {
		t.Error("no feed is fresh")
	}
}
