// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"fmt"
	"slices"

	"github.com/aiaiowe/sensor/internal/config"
)

// A thread of a Claude project reaches the person through an MCP server that
// is added when Claude starts, called hearthbot. Claude Code reports its source
// as dynamic, which a server of that name in a project's files does not get. A
// program that starts Claude can add one too.
const (
	chatEnv    = "AIAIOWE_PROJECT_CHAT"
	chatName   = "hearthbot"
	chatServer = "dynamic:" + chatName
)

// chatState says how project chat is allowed: "app" only as added when Claude
// starts,
// "name" for any server of that name, "" not at all.
func chatState(c *config.Config) string {
	switch {
	case slices.Contains(c.Rules.MCPApproved, chatName):
		return "name"
	case slices.Contains(c.Rules.MCPApproved, chatServer):
		return "app"
	}
	return ""
}

// setChat allows project chat or stops allowing it. "on" also replaces the
// bare name, "off" removes both, "name" puts the bare name back after a failed
// upgrade; anything else changes nothing.
func setChat(cfgPath, mode string) error {
	entry, ok := map[string]string{"on": chatServer, "off": "", "name": chatName}[mode]
	if !ok {
		return nil
	}
	c, err := config.Load(cfgPath)
	if err != nil {
		return err
	}
	if chatState(c) == map[string]string{"on": "app", "off": "", "name": "name"}[mode] {
		return nil
	}
	list := slices.DeleteFunc(slices.Clone(c.Rules.MCPApproved), func(s string) bool { return s == chatName || s == chatServer })
	if entry != "" {
		list = append(list, entry)
	}
	c.Rules.MCPApproved = list
	fmt.Printf("project chat %s\n", mode)
	return saveConfig(cfgPath, c)
}
