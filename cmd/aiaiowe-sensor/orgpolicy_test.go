// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aiaiowe/sensor/internal/orgpolicy"
	"github.com/aiaiowe/sensor/internal/rules"
)

func helperDoc(t *testing.T, out []byte) map[string]any {
	t.Helper()
	var top map[string]map[string]any
	if err := json.Unmarshal(out, &top); err != nil {
		t.Fatalf("helper output not JSON: %v\n%s", err, out)
	}
	if len(top) != 1 || top["managedSettings"] == nil {
		t.Fatalf("helper output must be exactly {managedSettings}: %s", out)
	}
	if len(out) > 1<<20 {
		t.Fatalf("helper output %d bytes, Claude Code caps it at 1 MiB", len(out))
	}
	doc := top["managedSettings"]
	if doc["hooks"] == nil {
		t.Fatalf("helper output lost the sensor hooks: %s", out)
	}
	return doc
}

func TestPolicyHelperNoConfig(t *testing.T) {
	out, warn := policyHelperOutput(filepath.Join(t.TempDir(), "missing.json"), "/usr/local/bin/aiaiowe-sensor", time.Now())
	if warn == nil {
		t.Error("missing config gave no warning")
	}
	helperDoc(t, out)
}

func TestPolicyHelperNoPolicy(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "sensor.json")
	if err := os.WriteFile(cfg, []byte(`{"tenant_id":"t_aaaaaaaaaaaaaaaa","sensor_id":"s_aaaaaaaaaaaaaaaa"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	out, warn := policyHelperOutput(cfg, "/usr/local/bin/aiaiowe-sensor", time.Now())
	if warn != nil {
		t.Errorf("no policy should not warn: %v", warn)
	}
	doc := helperDoc(t, out)
	if doc["allowedMcpServers"] != nil || doc["deniedMcpServers"] != nil {
		t.Errorf("organisation keys without a policy: %s", out)
	}
}

func TestPolicyHelperBadPolicyFallsBack(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "sensor.json")
	if err := os.WriteFile(cfg, []byte(`{"tenant_id":"t_aaaaaaaaaaaaaaaa","sensor_id":"s_aaaaaaaaaaaaaaaa"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	pdir := filepath.Join(dir, "policy")
	os.MkdirAll(filepath.Join(pdir, "policy-1-aa"), 0o700)
	os.WriteFile(filepath.Join(pdir, "current"), []byte("policy-1-aa\n"), 0o600)
	os.WriteFile(filepath.Join(pdir, "policy-1-aa", "policy.json"), []byte(`{"type":"forged"}`), 0o600)
	out, warn := policyHelperOutput(cfg, "/usr/local/bin/aiaiowe-sensor", time.Now())
	if warn == nil || !strings.Contains(warn.Error(), "organisation policy") {
		t.Errorf("unverifiable policy: warning %v", warn)
	}
	helperDoc(t, out)
}

func TestPolicyChangeTextOrderAndLimit(t *testing.T) {
	var rs []string
	for i := 0; i < 5000; i++ {
		rs = append(rs, fmt.Sprintf(`{"eco":"npm","name":"p%d","action":"ask"}`, i))
	}
	var next orgpolicy.Policy
	body := `{"serial":2,"packages":{"rules":[` + strings.Join(rs, ",") + `]},"rules":{"egress_allow":["paste.example"]}}`
	if err := json.Unmarshal([]byte(body), &next); err != nil {
		t.Fatal(err)
	}
	prev := &orgpolicy.Verified{Policy: orgpolicy.Policy{Serial: 1}}
	nv := &orgpolicy.Verified{Policy: next}
	changes := rules.PolicyChanges(&prev.Policy, &nv.Policy)
	short := policyChangeText(prev, nv, changes, strings.Repeat("a", 64), "/p", noticeLines)
	lines := strings.Split(short, "\n")
	if len(lines) > noticeLines+6 {
		t.Fatalf("notice has %d lines", len(lines))
	}
	// The one weaker change comes first, before 5000 stricter ones.
	if !strings.Contains(lines[2], "paste.example") || !strings.Contains(short, "and 4981 more") {
		t.Fatalf("order or count:\n%s", short)
	}
	full := policyChangeText(prev, nv, changes, strings.Repeat("a", 64), "/p", 0)
	if strings.Count(full, "\n  - ") != 5001 {
		t.Fatalf("evidence text lacks changes: %d", strings.Count(full, "\n  - "))
	}
	// Policy text cannot forge a line or send escape codes.
	var evil orgpolicy.Policy
	json.Unmarshal([]byte(`{"serial":3,"mcp":{"servers":[{"url":"https://x.example/\u001b[2J","action":"none"}]},"packages":{"rules":[{"eco":"npm","name":"a\nNo rule changes from policy 1.","action":"none"}]}}`), &evil)
	ev := &orgpolicy.Verified{Policy: evil}
	text := policyChangeText(prev, ev, rules.PolicyChanges(&prev.Policy, &evil), strings.Repeat("a", 64), "/p", noticeLines)
	if strings.Contains(text, "\x1b") || strings.Contains(text, "\nNo rule changes") {
		t.Fatalf("unsafe text:\n%q", text)
	}
}
