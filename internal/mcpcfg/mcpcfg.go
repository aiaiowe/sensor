// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

// Package mcpcfg resolves the label in an MCP tool name (mcp__<label>__tool)
// to the server Claude Code actually runs: its URL or its command line.
//
// The label is whatever the developer typed in `claude mcp add`, so any
// server can be called "github". Claude Code's own documentation says a
// serverName entry "is not a security control". Policy therefore matches
// what the label resolves to, read from the same files Claude Code reads.
//
// Sources, in Claude Code's precedence order: managed-mcp.json, then the
// local scope (~/.claude.json projects[<dir>].mcpServers), then the
// project scope (.mcp.json in the working directory or a parent), then the
// user scope (~/.claude.json mcpServers). Servers from plugins and claude.ai
// connectors are not in these files and resolve to nothing; policy treats
// an unresolved server by its default.
package mcpcfg

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// Server is a resolved MCP server.
type Server struct {
	URL     string
	Command []string
}

type entry struct {
	Type    string   `json:"type"`
	URL     string   `json:"url"`
	Command string   `json:"command"`
	Args    []string `json:"args"`
}

type file struct {
	MCPServers map[string]entry `json:"mcpServers"`
	Projects   map[string]struct {
		MCPServers map[string]entry `json:"mcpServers"`
	} `json:"projects"`
}

// Resolver reads MCP configuration. Zero value uses the real paths.
type Resolver struct {
	Home       string // default os.UserHomeDir
	ManagedMCP string // default per OS
}

// ManagedPath is where Claude Code reads managed-mcp.json on this OS.
func ManagedPath() string {
	switch runtime.GOOS {
	case "darwin":
		return "/Library/Application Support/ClaudeCode/managed-mcp.json"
	case "windows":
		return `C:\Program Files\ClaudeCode\managed-mcp.json`
	}
	return "/etc/claude-code/managed-mcp.json"
}

// Resolve finds the server behind a label for a session in cwd. Claude Code
// turns characters outside [A-Za-z0-9_-] in a label into "_" in tool names,
// so the match is on that normalised form.
func (r Resolver) Resolve(label, cwd string) (*Server, bool) {
	home := r.Home
	if home == "" {
		home, _ = os.UserHomeDir()
	}
	managed := r.ManagedMCP
	if managed == "" {
		managed = ManagedPath()
	}
	if s, ok := lookup(readFile(managed).MCPServers, label); ok {
		return s, true
	}
	user := readFile(filepath.Join(home, ".claude.json"))
	if cwd != "" {
		for dir := filepath.Clean(cwd); ; dir = filepath.Dir(dir) {
			if p, ok := user.Projects[dir]; ok {
				if s, ok := lookup(p.MCPServers, label); ok {
					return s, true
				}
			}
			if s, ok := lookup(readFile(filepath.Join(dir, ".mcp.json")).MCPServers, label); ok {
				return s, true
			}
			if dir == filepath.Dir(dir) || dir == home {
				break
			}
		}
	}
	return lookup(user.MCPServers, label)
}

func readFile(path string) file {
	var f file
	b, err := os.ReadFile(path)
	if err != nil || len(b) > 16<<20 {
		return f
	}
	_ = json.Unmarshal(b, &f)
	return f
}

func lookup(m map[string]entry, label string) (*Server, bool) {
	for name, e := range m {
		if Normalise(name) != label {
			continue
		}
		if e.URL != "" {
			return &Server{URL: os.ExpandEnv(e.URL)}, true
		}
		if e.Command != "" {
			return &Server{Command: append([]string{e.Command}, e.Args...)}, true
		}
	}
	return nil, false
}

// Normalise maps a configured server name to the form used in tool names.
func Normalise(name string) string {
	var b strings.Builder
	for _, c := range name {
		if c == '-' || c == '_' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' {
			b.WriteRune(c)
		} else {
			b.WriteByte('_')
		}
	}
	return b.String()
}
