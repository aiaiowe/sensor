// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

// Package hook defines the wire types for Claude Code HTTP hooks.
//
// Reference: https://code.claude.com/docs/en/hooks (fetched 2026-12-19).
// Claude Code POSTs the hook input as JSON; the response body uses the
// same JSON output schema as command hooks. A 2xx response with an empty
// body means "no opinion": the normal Claude Code permission flow applies.
package hook

import "encoding/json"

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
	Prompt         string          `json:"prompt,omitempty"`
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
