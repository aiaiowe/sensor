// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/aiaiowe/sensor/internal/knowntargets"
)

func TestTargetsCommand(t *testing.T) {
	s, err := knowntargets.Open(filepath.Join(t.TempDir(), "t.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ args, want string }{
		{"", "No test targets"}, {"trust profile:dev", "profile:dev"}, {"trust profile:dev", "already"}, {"list", "profile:dev"},
		{"forget context:x", "nothing to forget"}, {"forget -all", "forgot profile:dev"}, {"list", "No test targets"}, {"forget -all", "nothing to forget"},
	} {
		var b strings.Builder
		if err := targets(&b, s, strings.Fields(c.args)); err != nil || !strings.Contains(b.String(), c.want) {
			t.Errorf("targets %s: %q %v", c.args, b.String(), err)
		}
	}
	for _, args := range []string{"trust", "trust prod", "drop x"} {
		if err := targets(&strings.Builder{}, s, strings.Fields(args)); err == nil {
			t.Errorf("targets %s: no error", args)
		}
	}
}
