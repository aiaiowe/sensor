// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

// Package hook defines the wire types for Claude Code HTTP hooks.
//
// Reference: https://code.claude.com/docs/en/hooks (fetched 2026-12-19).
// Claude Code POSTs the hook input as JSON; the response body uses the
// same JSON output schema as command hooks. A 2xx response with an empty
// body means "no opinion": the normal Claude Code permission flow applies.
package hook

import (
	"encoding/json"
	"strings"
)

// Event names the sensor handles.
const (
	EventPreToolUse       = "PreToolUse"
	EventUserPromptSubmit = "UserPromptSubmit"
	// Together these show that a person answered Yes to a sensor ask:
	// PermissionRequest fires when the dialog is about to appear, and a
	// PostToolUse event only if the call then ran.
	EventPermissionRequest  = "PermissionRequest"
	EventPostToolUse        = "PostToolUse"
	EventPostToolUseFailure = "PostToolUseFailure"
	// EventStop fires when the agent has finished its reply.
	EventStop = "Stop"
)

// Input is the union of the fields the sensor reads from any hook event.
// Unknown fields are ignored. Raw content fields (ToolInput, Prompt) never
// leave the customer boundary; see package features.
type Input struct {
	SessionID      string          `json:"session_id"`
	PromptID       string          `json:"prompt_id,omitempty"`
	TranscriptPath string          `json:"transcript_path,omitempty"`
	CWD            string          `json:"cwd,omitempty"`
	PermissionMode string          `json:"permission_mode,omitempty"`
	HookEventName  string          `json:"hook_event_name"`
	AgentID        string          `json:"agent_id,omitempty"`
	AgentType      string          `json:"agent_type,omitempty"`
	ToolName       string          `json:"tool_name,omitempty"`
	ToolInput      json.RawMessage `json:"tool_input,omitempty"`
	ToolUseID      string          `json:"tool_use_id,omitempty"`
	MCPServer      *MCPServer      `json:"mcp_server,omitempty"`
	Prompt         string          `json:"prompt,omitempty"`
}

// StopInput is what the sensor reads from a Stop event. It is a type of its
// own so that a reply cannot end up in the evidence log with an Input.
type StopInput struct {
	SessionID     string `json:"session_id"`
	HookEventName string `json:"hook_event_name"`
	// Again is set when a Stop hook already sent this turn back.
	Again bool   `json:"stop_hook_active"`
	Reply string `json:"last_assistant_message"`
}

// coworkTools are the tools Cowork, in the Claude desktop app, provides in
// place of Claude Code's own
// (https://code.claude.com/docs/en/permissions#mcp).
var coworkTools = map[string]string{
	"mcp__workspace__bash":      "Bash",
	"mcp__workspace__web_fetch": "WebFetch",
}

// AsBuiltin returns the call under the name of the Claude Code tool that does
// the same work, or in itself. Only the name changes. The name alone does not
// prove that the call is Cowork's: anyone can call an MCP server "workspace".
func (in *Input) AsBuiltin() *Input {
	name, ok := coworkTools[in.ToolName]
	if !ok {
		return in
	}
	c := *in
	c.ToolName = name
	return &c
}

// Readable reports whether a Bash or WebFetch call holds the text that the
// rules read. A Cowork call that keeps it in another field must not pass as
// harmless.
func (in *Input) Readable() bool {
	key := map[string]string{"Bash": "command", "WebFetch": "url"}[in.ToolName]
	var m map[string]any
	_ = json.Unmarshal(in.ToolInput, &m)
	v, _ := m[key].(string)
	return strings.TrimSpace(v) != ""
}

// Cowork reports whether the session is a Cowork task on this computer. The
// desktop app keeps the transcripts of those under local-agent-mode-sessions.
func (in *Input) Cowork() bool {
	return strings.Contains(strings.ReplaceAll(in.TranscriptPath, `\`, "/"), "/local-agent-mode-sessions/")
}

// PreToolUseOutput is returned to deny or escalate a tool call.
type PreToolUseOutput struct {
	HookSpecificOutput PreToolUseDecision `json:"hookSpecificOutput"`
	SystemMessage      string             `json:"systemMessage,omitempty"`
}

// PreToolUseDecision carries permissionDecision: "deny" or "ask".
// The sensor never returns "allow": that would bypass Claude Code's own
// permission prompts, making the sensor a way to widen access rather than
// narrow it.
type PreToolUseDecision struct {
	HookEventName            string `json:"hookEventName"`
	PermissionDecision       string `json:"permissionDecision"`
	PermissionDecisionReason string `json:"permissionDecisionReason"`
}

// NoticeOutput shows the person a message without a decision.
type NoticeOutput struct {
	SystemMessage string `json:"systemMessage"`
}

// BlockOutput is the top-level decision used by UserPromptSubmit.
type BlockOutput struct {
	Decision string `json:"decision"`
	Reason   string `json:"reason"`
}

// PostToolUseOutput tells the agent something after a tool ran. It holds no
// decision.
type PostToolUseOutput struct {
	HookSpecificOutput PostToolUseContext `json:"hookSpecificOutput"`
}

// PostToolUseContext is shown to the agent next to the tool's result.
type PostToolUseContext struct {
	HookEventName     string `json:"hookEventName"`
	AdditionalContext string `json:"additionalContext"`
}
