// Package policy generates the Claude Code managed settings that wire hooks
// to the sensor and encode the risk-split failure policy.
//
// Failure policy (decided 2026-12-19, docs/threat-model.md section F):
//   - Shell, web and MCP tools fail CLOSED (onFailure: block): if the
//     sensor is down, these calls stop.
//   - Read and edit tools fail OPEN (onFailure: continue): developers keep
//     working; the gap is detected on restart and raised to the SIEM.
//   - UserPromptSubmit fails OPEN unless the org opts in to prompt
//     blocking, which switches that hook to onFailure: block.
//
// Paths: macOS /Library/Application Support/ClaudeCode/managed-settings.json,
// Linux/WSL /etc/claude-code/managed-settings.json,
// Windows C:\Program Files\ClaudeCode\managed-settings.json
// (https://code.claude.com/docs/en/managed-settings, fetched 2026-12-19).
package policy

import (
	"encoding/json"
	"fmt"
	"strings"
)

// Matchers. A matcher with only letters, digits, _ and | is an exact list;
// anything else is an unanchored JavaScript regex.
const (
	MatchFailClosed = "Bash|WebFetch|WebSearch"
	MatchMCP        = "^mcp__.*"
	MatchFailOpen   = "Read|Grep|Glob|Edit|MultiEdit|Write|NotebookEdit"
	// MatchOther catches every other tool (Task, Agent, Skill, future
	// tools). Unknown tools fail closed: a new tool should not be an
	// unmonitored path by default.
	MatchOther = "^(?!(Bash|WebFetch|WebSearch|Read|Grep|Glob|Edit|MultiEdit|Write|NotebookEdit)$)(?!mcp__).*"
)

// Options for generation.
type Options struct {
	Listen         string // host:port, loopback
	TokenEnv       string
	PromptBlocking bool
	TimeoutSeconds int
}

type httpHook struct {
	Type           string            `json:"type"`
	URL            string            `json:"url"`
	Timeout        int               `json:"timeout"`
	Headers        map[string]string `json:"headers"`
	AllowedEnvVars []string          `json:"allowedEnvVars"`
	OnFailure      string            `json:"onFailure"`
}

type matcherGroup struct {
	Matcher string     `json:"matcher,omitempty"`
	Hooks   []httpHook `json:"hooks"`
}

// ManagedSettings returns the managed-settings.json document.
func ManagedSettings(o Options) ([]byte, error) {
	if o.TimeoutSeconds <= 0 {
		o.TimeoutSeconds = 5
	}
	if !strings.HasPrefix(o.Listen, "127.0.0.1:") && !strings.HasPrefix(o.Listen, "[::1]:") {
		return nil, fmt.Errorf("policy: sensor must listen on loopback, got %q", o.Listen)
	}
	base := "http://" + o.Listen
	mk := func(path, onFailure string) httpHook {
		return httpHook{
			Type: "http", URL: base + path, Timeout: o.TimeoutSeconds,
			Headers:        map[string]string{"Authorization": "Bearer $" + o.TokenEnv},
			AllowedEnvVars: []string{o.TokenEnv},
			OnFailure:      onFailure,
		}
	}
	promptFailure := "continue"
	if o.PromptBlocking {
		promptFailure = "block"
	}
	doc := map[string]any{
		"$schema":                "https://json.schemastore.org/claude-code-settings.json",
		"allowManagedHooksOnly":  true,
		"allowedHttpHookUrls":    []string{base + "/*"},
		"httpHookAllowedEnvVars": []string{o.TokenEnv},
		"hooks": map[string][]matcherGroup{
			"PreToolUse": {
				{Matcher: MatchFailClosed, Hooks: []httpHook{mk("/v0/hook/pre-tool-use", "block")}},
				{Matcher: MatchMCP, Hooks: []httpHook{mk("/v0/hook/pre-tool-use", "block")}},
				{Matcher: MatchOther, Hooks: []httpHook{mk("/v0/hook/pre-tool-use", "block")}},
				{Matcher: MatchFailOpen, Hooks: []httpHook{mk("/v0/hook/pre-tool-use", "continue")}},
			},
			"UserPromptSubmit": {
				{Hooks: []httpHook{mk("/v0/hook/user-prompt-submit", promptFailure)}},
			},
		},
	}
	return json.MarshalIndent(doc, "", "  ")
}
