// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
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
