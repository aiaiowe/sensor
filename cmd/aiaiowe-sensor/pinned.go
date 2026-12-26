// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/aiaiowe/sensor/internal/config"
	"github.com/aiaiowe/sensor/internal/policy"
)

// ownPins are the values to pin: what this person already uses. Managed
// settings win over the person's own shell as well, so without this a pin
// would silently switch off, say, a BASH_ENV that they rely on. Inside Claude
// Code the environment may hold a project's values, so it is not read there.
//
// dropped names those with a value that cannot be kept.
func ownPins(settings string, getenv func(string) string) (out map[string]string, dropped []string) {
	out = map[string]string{}
	for _, k := range policy.PinnedVars {
		v := userSetting(settings, k)
		if v == "" && getenv("CLAUDECODE") == "" {
			v = getenv(k)
		}
		if !canPin(k, v) {
			if v != "" {
				dropped = append(dropped, k)
			}
			v = ""
		}
		out[k] = v
	}
	return out, dropped
}

var (
	reMemLimit = regexp.MustCompile(`^(?:off|[0-9]{1,18}(?:B|[KMGT]iB)?)$`)
	reGoDebug  = regexp.MustCompile(`^[a-z0-9]+=[A-Za-z0-9.]+(?:,[a-z0-9]+=[A-Za-z0-9.]+)*$`)
)

// canPin reports whether v is a value that name can keep. Go stops a program
// at once, or after seconds, with some values of its own variables.
func canPin(name, v string) bool {
	switch name {
	case "GOMAXPROCS":
		n, err := strconv.Atoi(v)
		return err == nil && n > 0 && n <= 1024
	case "GOMEMLIMIT":
		return reMemLimit.MatchString(v)
	case "GODEBUG":
		return reGoDebug.MatchString(v) && !strings.Contains(v, "cgocheck")
	}
	// A relative path would be the project's choice.
	return filepath.IsAbs(v) && !strings.ContainsFunc(v, func(r rune) bool { return r < ' ' || r == 0x7f })
}

// setPins fills in what pinned_env does not name yet. Later runs keep it.
func setPins(cfgPath, settings string) error {
	c, err := config.Load(cfgPath)
	if err != nil {
		return err
	}
	add, dropped := newPins(c, settings)
	if len(add) == 0 {
		return nil
	}
	if c.PinnedEnv == nil {
		c.PinnedEnv = map[string]string{}
	}
	for _, k := range policy.PinnedVars {
		v, ok := add[k]
		if !ok {
			continue
		}
		c.PinnedEnv[k] = v
		if v != "" {
			fmt.Printf("kept your %s=%s for Claude Code; projects cannot change it\n", k, v)
		}
	}
	for _, k := range dropped {
		fmt.Printf("did not keep your %s for Claude Code: %s\n", k, whyDropped(k))
	}
	return saveConfig(cfgPath, c)
}

// whyDropped says why canPin refuses a value of the variable name.
func whyDropped(name string) string {
	if strings.HasPrefix(name, "GO") {
		return "its value could stop the checks"
	}
	return "it is not a full path"
}

// newPins are the values for the variables that pinned_env does not name.
func newPins(c *config.Config, settings string) (out map[string]string, dropped []string) {
	out, dropped = ownPins(settings, os.Getenv)
	named := func(k string) bool { _, ok := c.PinnedEnv[k]; return ok }
	maps.DeleteFunc(out, func(k, _ string) bool { return named(k) })
	return out, slices.DeleteFunc(dropped, named)
}
