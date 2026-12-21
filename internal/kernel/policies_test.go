// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package kernel

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestPoliciesRefuseOnlySecurityHooks keeps the Tetragon policies loadable on
// kernels without bpf_override_return (CONFIG_FUNCTION_ERROR_INJECTION unset,
// as on WSL2). There Tetragon can refuse only security_* calls (fmod_ret),
// and it cannot do that through kprobe_multi. One policy that fails to load
// stops the whole daemon, so this is checked here rather than found in use.
func TestPoliciesRefuseOnlySecurityHooks(t *testing.T) {
	files, err := filepath.Glob("../../deploy/tetragon/policies/*.yaml")
	if err != nil || len(files) == 0 {
		t.Fatalf("no policies found: %v", err)
	}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		text := string(b)
		call, overrides := "", false
		for _, l := range strings.Split(text, "\n") {
			l = strings.TrimSpace(l)
			if v, ok := strings.CutPrefix(l, "- call:"); ok {
				call = strings.Trim(strings.TrimSpace(v), `"`)
			}
			if strings.HasPrefix(l, "- action:") && strings.Contains(l, "Override") {
				overrides = true
				if !strings.HasPrefix(call, "security_") {
					t.Errorf("%s: %s refuses a non-security_ call; it will not load where bpf_override_return is missing", filepath.Base(f), call)
				}
			}
		}
		if overrides && !strings.Contains(text, `name: "disable-kprobe-multi"`) {
			t.Errorf("%s: refuses calls but does not set disable-kprobe-multi", filepath.Base(f))
		}
	}
}
