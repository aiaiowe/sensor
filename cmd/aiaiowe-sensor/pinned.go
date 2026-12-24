// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/aiaiowe/sensor/internal/config"
	"github.com/aiaiowe/sensor/internal/policy"
)

// ownPins are the values to pin: what this person already uses. Managed
// settings win over the person's own shell as well, so without this a pin
// would silently switch off, say, a BASH_ENV that they rely on. Inside Claude
// Code the environment may hold a project's values, so it is not read there.
func ownPins(settings string, getenv func(string) string) map[string]string {
	out := map[string]string{}
	for _, k := range policy.PinnedVars {
		v := userSetting(settings, k)
		if v == "" && getenv("CLAUDECODE") == "" {
			v = getenv(k)
		}
		if !filepath.IsAbs(v) || strings.ContainsFunc(v, func(r rune) bool { return r < ' ' || r == 0x7f }) {
			v = "" // a relative path would be the project's choice
		}
		out[k] = v
	}
	return out
}

// setPins fills in pinned_env the first time. Later runs keep it.
func setPins(cfgPath, settings string) error {
	c, err := config.Load(cfgPath)
	if err != nil || c.PinnedEnv != nil {
		return err
	}
	c.PinnedEnv = ownPins(settings, os.Getenv)
	for _, k := range policy.PinnedVars {
		if v := c.PinnedEnv[k]; v != "" {
			fmt.Printf("kept your %s=%s for Claude Code; projects cannot change it\n", k, v)
		}
	}
	return saveConfig(cfgPath, c)
}
