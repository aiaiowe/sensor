// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"path/filepath"
	"slices"
	"testing"

	"github.com/aiaiowe/sensor/internal/config"
)

func TestSetChat(t *testing.T) {
	cfg := filepath.Join(t.TempDir(), "sensor.json")
	if err := cmdInit([]string{"-dir", filepath.Dir(cfg)}); err != nil {
		t.Fatal(err)
	}
	for _, s := range []struct {
		have, want []string
		mode       string
	}{
		{nil, nil, ""},
		{nil, nil, "off"},
		{nil, []string{"dynamic:hearthbot"}, "on"},
		{[]string{"github", "dynamic:hearthbot"}, []string{"github", "dynamic:hearthbot"}, "on"},
		{[]string{"hearthbot", "github"}, []string{"hearthbot", "github"}, ""},
		{[]string{"hearthbot", "github"}, []string{"github", "dynamic:hearthbot"}, "on"},
		{[]string{"hearthbot", "github", "dynamic:hearthbot"}, []string{"github"}, "off"},
		{[]string{"github", "dynamic:hearthbot"}, []string{"github", "hearthbot"}, "name"},
		{[]string{"hearthbot"}, []string{"hearthbot"}, "name"},
		{[]string{"github"}, []string{"github"}, "yes"},
	} {
		c, err := config.Load(cfg)
		if err != nil {
			t.Fatal(err)
		}
		c.Rules.MCPApproved = s.have
		if err := saveConfig(cfg, c); err != nil {
			t.Fatal(err)
		}
		if err := setChat(cfg, s.mode); err != nil {
			t.Fatal(err)
		}
		if c, err = config.Load(cfg); err != nil || !slices.Equal(c.Rules.MCPApproved, s.want) {
			t.Errorf("%v, %q: got %v, want %v (%v)", s.have, s.mode, c.Rules.MCPApproved, s.want, err)
		}
	}
}
