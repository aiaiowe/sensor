// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestMergeUserSettings(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, ".claude", "settings.json")
	os.MkdirAll(filepath.Dir(p), 0o755)
	os.WriteFile(p, []byte(`{"model":"opus","env":{"FOO":"bar"},"permissions":{"allow":["Bash(ls)"]}}`), 0o644)

	tok := strings.Repeat("a", 64)
	if err := mergeUserSettings(p, "AIAIOWE_SENSOR_TOKEN", tok); err != nil {
		t.Fatal(err)
	}
	fi, _ := os.Stat(p)
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v, want 0600", fi.Mode().Perm())
	}
	var doc map[string]any
	b, _ := os.ReadFile(p)
	json.Unmarshal(b, &doc)
	env := doc["env"].(map[string]any)
	if env["AIAIOWE_SENSOR_TOKEN"] != tok || env["FOO"] != "bar" || doc["model"] != "opus" || doc["permissions"] == nil {
		t.Fatalf("keys not kept: %s", b)
	}

	if err := mergeUserSettings(p, "AIAIOWE_SENSOR_TOKEN", ""); err != nil {
		t.Fatal(err)
	}
	b, _ = os.ReadFile(p)
	if strings.Contains(string(b), tok) || !strings.Contains(string(b), "FOO") {
		t.Fatalf("remove: %s", b)
	}

	// A symlinked settings file is refused, not written through.
	link := filepath.Join(dir, "link.json")
	os.Symlink(p, link)
	if err := mergeUserSettings(link, "AIAIOWE_SENSOR_TOKEN", tok); err == nil {
		t.Fatal("wrote through a symlink")
	}
	// A new file and directory are created.
	fresh := filepath.Join(dir, "new", ".claude", "settings.json")
	if err := mergeUserSettings(fresh, "AIAIOWE_SENSOR_TOKEN", tok); err != nil {
		t.Fatal(err)
	}
}

func TestLoadTokenFallsBackToFile(t *testing.T) {
	f := filepath.Join(t.TempDir(), "token")
	os.WriteFile(f, []byte(strings.Repeat("b", 64)+"\n"), 0o600)
	t.Setenv("AIW_TEST_TOKEN", "")
	got, err := loadToken("AIW_TEST_TOKEN", f)
	if err != nil || got != strings.Repeat("b", 64) {
		t.Fatalf("file fallback: %q %v", got, err)
	}
	t.Setenv("AIW_TEST_TOKEN", strings.Repeat("c", 64))
	if got, _ := loadToken("AIW_TEST_TOKEN", f); got != strings.Repeat("c", 64) {
		t.Fatal("env must win over the file")
	}
	t.Setenv("AIW_TEST_TOKEN", "short")
	if _, err := loadToken("AIW_TEST_TOKEN", f); err == nil {
		t.Fatal("short env token accepted")
	}
	t.Setenv("AIW_TEST_TOKEN", "")
	if _, err := loadToken("AIW_TEST_TOKEN", filepath.Join(t.TempDir(), "none")); err == nil {
		t.Fatal("missing file accepted")
	}
}
