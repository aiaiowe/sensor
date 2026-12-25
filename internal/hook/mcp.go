// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package hook

import (
	"encoding/json"
	"strings"
)

// MCPServer says where Claude Code took an MCP tool's server from. Claude
// Code 2.1.274 and later sends it with each MCP tool call
// (https://code.claude.com/docs/en/hooks). Source is Claude Code's own
// statement; Name is text that whoever configured the server chose.
type MCPServer struct {
	Name string `json:"name,omitempty"`
	// Source is "sdk" for a server that the program which started the session
	// runs inside itself. A configured server reports where it was configured:
	// "project" for .mcp.json, "user", "local", "plugin" and so on.
	Source string `json:"source,omitempty"`
	// BuiltIn is set when the Claude desktop app or the VS Code extension
	// started the session and says that the server is its own. Some of these
	// servers run commands, so it says who runs the server and no more.
	BuiltIn bool `json:"built_in,omitempty"`
}

// UnmarshalJSON reads a value of another shape as "origin unknown", which
// earns no trust, so that it does not make the whole event unreadable.
func (m *MCPServer) UnmarshalJSON(b []byte) error {
	type plain MCPServer
	var p plain
	if json.Unmarshal(b, &p) != nil {
		p = plain{}
	}
	*m = MCPServer(p)
	return nil
}

// AppServer reports whether the call goes to a server that the Claude app
// itself runs. The tool name proves nothing: a cloned repository can call its
// server "ccd_turn", but Claude Code then reports the source "project".
func (in *Input) AppServer() bool {
	return in.MCPServer != nil && in.MCPServer.Source == "sdk" && in.MCPServer.BuiltIn
}

// BrowserServers are Claude's own browsers, under all the names they have had.
var BrowserServers = []string{"Claude_Browser", "Claude_Preview", "Claude_in_Chrome", "claude-in-chrome", "claude-for-chrome", "remote-browser"}

// MatchBrowser is the matcher for them, and for the other tools of the app
// whose addresses are judged (a JavaScript regular expression).
var MatchBrowser = "^mcp__(?:(?:remote-devices__)?(?:" + strings.Join(BrowserServers, "|") + ")__|ide__executeCode$|remote-devices__device_bash$)"

// MCPTool splits mcp__<server>__<tool>. A cloud session reaches the servers of
// the person's computer through "remote-devices", which is left out.
func MCPTool(name string) (server, tool string) {
	server, tool, _ = strings.Cut(strings.TrimPrefix(name, "mcp__"), "__")
	if s, t, ok := strings.Cut(tool, "__"); ok && server == "remote-devices" {
		return s, t
	}
	return server, tool
}

// ProjectPost returns the text that a thread of a Claude project posts to the
// person, or "" for any other call. A server that a repository or the person
// configured under the same name is not the project's.
func (in *Input) ProjectPost() string {
	server, tool := MCPTool(in.ToolName)
	if server != "hearthbot" || in.MCPServer == nil || in.MCPServer.Source != "dynamic" || tool != "post_message" && tool != "edit_message" {
		return ""
	}
	// Not a struct: Go would take "Text" for "text".
	var v map[string]json.RawMessage
	var text string
	_ = json.Unmarshal(in.ToolInput, &v)
	_ = json.Unmarshal(v["text"], &text)
	return text
}
