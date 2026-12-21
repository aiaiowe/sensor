// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"slices"
	"testing"

	"github.com/aiaiowe/sensor/internal/endpoint"
)

func TestCIDRsAndDrift(t *testing.T) {
	doc := "### IPv4\n```text wrap\n160.79.104.0/23\n153.61.224.0/22\n```\nnot a range: 1.2.3.4/33 or 10.0.0.1/8\n### IPv6\n```\n2607:6bc0::/48\n```"
	got := CIDRs(doc)
	want := []string{"153.61.224.0/22", "160.79.104.0/23", "2607:6bc0::/48"}
	if !slices.Equal(got, want) {
		t.Fatalf("CIDRs = %v", got)
	}
	added, removed := diff([]string{"160.79.104.0/23", "34.162.46.92/32"}, got)
	if !slices.Equal(added, []string{"153.61.224.0/22", "2607:6bc0::/48"}) || !slices.Equal(removed, []string{"34.162.46.92/32"}) {
		t.Errorf("diff added=%v removed=%v", added, removed)
	}
	m := endpoint.Builtin()
	page := "| URL | Required for |\n| - | - |\n| `api.anthropic.com` | x |\n| `new.anthropic.com` | y |\n| `registry.npmjs.org` | z |\n"
	gone, fresh := hostDrift(m, page)
	if slices.Contains(gone, "api.anthropic.com") || !slices.Contains(gone, "claude.ai") {
		t.Errorf("gone = %v", gone)
	}
	if !slices.Equal(fresh, []string{"new.anthropic.com"}) {
		t.Errorf("fresh = %v", fresh)
	}
}
