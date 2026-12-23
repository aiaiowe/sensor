// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/aiaiowe/sensor/internal/config"
)

// cmdUserSettings puts the sensor token into the env block of the user's
// Claude Code settings (~/.claude/settings.json). Claude Code applies that
// block to its own environment at start, and the managed hooks interpolate
// $AIAIOWE_SENSOR_TOKEN from it, so a session started from a GUI app, an
// IDE or a shell that never exported the variable still authenticates to
// the sensor instead of failing every fail-closed hook (Bash, Write, ...).
//
// The file is written 0600: it then holds the same secret, with the same
// protection, as ~/.aiaiowe/token. Other keys in the file are kept.
func cmdUserSettings(args []string) error {
	fls := flag.NewFlagSet("user-settings", flag.ExitOnError)
	cfgPath := fls.String("config", "", "sensor config")
	path := fls.String("settings", "", "Claude Code user settings (default ~/.claude/settings.json)")
	remove := fls.Bool("remove", false, "remove the token from the settings instead")
	fls.Parse(args)
	c, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}
	if *path == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return err
		}
		*path = filepath.Join(home, ".claude", "settings.json")
	}
	token := ""
	if !*remove {
		token, err = loadToken(c.TokenEnv, filepath.Join(filepath.Dir(*cfgPath), "token"))
		if err != nil {
			return fmt.Errorf("user-settings: %w", err)
		}
	}
	if err := mergeUserSettings(*path, c.TokenEnv, token); err != nil {
		return fmt.Errorf("user-settings: %w", err)
	}
	if *remove {
		fmt.Printf("removed $%s from %s\n", c.TokenEnv, *path)
	} else {
		fmt.Printf("set $%s in the env block of %s (mode 0600); restart open Claude Code sessions\n", c.TokenEnv, *path)
	}
	return nil
}

// userSetting returns env[name] in the JSON settings file at path, or "".
func userSetting(path, name string) string {
	var doc struct {
		Env map[string]any `json:"env"`
	}
	b, err := os.ReadFile(path)
	if err != nil || json.Unmarshal(b, &doc) != nil {
		return ""
	}
	v, _ := doc.Env[name].(string)
	return v
}

// mergeUserSettings sets (or, with an empty value, deletes) env[name] in
// the JSON settings file at path, keeping every other key, and writes it
// back atomically with mode 0600. It refuses a symlink or a non-object.
func mergeUserSettings(path, name, value string) error {
	doc := map[string]any{}
	fi, err := os.Lstat(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return err
	case !fi.Mode().IsRegular():
		return fmt.Errorf("%s is not a regular file; refusing to write through it", path)
	default:
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if len(bytes.TrimSpace(b)) > 0 {
			if err := json.Unmarshal(b, &doc); err != nil {
				return fmt.Errorf("%s: %w", path, err)
			}
		}
	}
	env, _ := doc["env"].(map[string]any)
	if env == nil {
		if _, ok := doc["env"]; ok {
			return fmt.Errorf("%s: env is not an object", path)
		}
		env = map[string]any{}
	}
	if value == "" {
		delete(env, name)
	} else {
		env[name] = value
	}
	if len(env) == 0 {
		delete(doc, "env")
	} else {
		doc["env"] = env
	}
	out, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".settings-*.json")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(append(out, '\n')); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
