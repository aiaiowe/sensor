// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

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
	"maps"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/aiaiowe/sensor/internal/hook"
)

var reEnvName = regexp.MustCompile(`^[A-Z_][A-Z0-9_]{0,63}$`)

// Matchers. A matcher with only letters, digits, _ and | is an exact list;
// anything else is an unanchored JavaScript regex.
const (
	MatchFailClosed = "Bash|WebFetch|WebSearch"
	MatchMCP        = "^mcp__.*"
	MatchFailOpen   = "Read|Grep|Glob|Edit|MultiEdit|Write|NotebookEdit"
	// MatchNetwork and hook.MatchBrowser are the tools whose hosts the sensor
	// reads.
	MatchNetwork = "Bash|PowerShell|Monitor|WebFetch"
	// MatchEdit are the tools that write files. A Yes to a question about one
	// goes into the evidence log.
	MatchEdit = "Edit|MultiEdit|Write|NotebookEdit"
	// MatchOther catches every other tool (Task, Agent, Skill, future
	// tools). Unknown tools fail closed: a new tool should not be an
	// unmonitored path by default.
	MatchOther = "^(?!(Bash|WebFetch|WebSearch|Read|Grep|Glob|Edit|MultiEdit|Write|NotebookEdit)$)(?!mcp__).*"
)

// RunHeader carries the launcher's run ID on every hook call.
const RunHeader = "X-Aiaiowe-Run"

// PinnedVars choose a program that runs with, or instead of, every Bash
// command, or can stop a Go program such as hook-send before its first line
// (GO...). A project's settings could set them, and managed settings win over
// a project's, so they are always given a value here. PATH, SHELL and the
// server addresses are not pinned: many people and companies set those. The
// sensor asks about them instead (docs/project-settings.md).
var PinnedVars = []string{"CLAUDE_CODE_SHELL_PREFIX", "CLAUDE_CODE_SHELL", "BASH_ENV",
	"GOMAXPROCS", "GOMEMLIMIT", "GODEBUG"}

// loaderVars make macOS load a library into the programs that Claude Code
// starts, and so into hook-send. A project could set them. They never reached
// a command anyway: macOS drops them when a system shell starts. On Linux the
// sensor is a static program, which LD_PRELOAD does not touch.
var loaderVars = []string{"DYLD_INSERT_LIBRARIES", "DYLD_LIBRARY_PATH", "DYLD_FRAMEWORK_PATH",
	"DYLD_VERSIONED_LIBRARY_PATH", "DYLD_VERSIONED_FRAMEWORK_PATH"}

// Options for generation.
type Options struct {
	Listen         string // host:port, loopback
	TokenEnv       string
	PromptBlocking bool
	// RunEnv is set by the aiaiowe-run launcher; its value is sent as the
	// X-Aiaiowe-Run header so hook records can be matched with kernel
	// events. Empty when Claude Code was started without the launcher.
	RunEnv         string
	TimeoutSeconds int
	// CertStore, if set, pins CLAUDE_CODE_CERT_STORE ("bundled" or
	// "system"): which CA store Claude Code trusts for Anthropic and every
	// other TLS host. "bundled" stops a root added to the OS store from
	// intercepting Claude Code (docs/endpoints.md).
	CertStore string
	// Usage wires Claude Code's OpenTelemetry export to the sensor's OTLP
	// receiver (docs/usage.md).
	Usage bool
	// ReplyCheck sends the finished reply to the sensor (docs/replies.md).
	ReplyCheck bool
	// OutsideOff leaves out the results that only aiw.bash.command_origin
	// reads.
	OutsideOff bool
	// SensorPath is the installed sensor binary. Claude Code runs it for
	// every hook call (hook-send) and as otelHeadersHelper.
	SensorPath string
	// Pinned are the values for PinnedVars. A missing one is pinned empty,
	// which Claude Code, bash and Go treat as unset.
	Pinned map[string]string
	// Org holds keys compiled from the organisation policy (OrgSettings).
	// They are added to the document; a key that would replace one this
	// package sets is refused.
	Org map[string]any
	// Helper, if set, adds policyHelper pointing at this executable, so
	// Claude Code asks it for the current settings at start and every
	// HelperRefresh (docs/policy.md).
	Helper        string
	HelperRefresh time.Duration
}

// DefaultSensorPath is where install scripts put the sensor; the kernel
// port policy allows only this binary to bind the sensor port.
const DefaultSensorPath = "/usr/local/bin/aiaiowe-sensor"

// telemetryEnv sends Claude Code's metrics and events to the sensor as
// OTLP/HTTP JSON, delta temporality, with every content-bearing option
// forced off. The sensor drops content anyway; this is defence in depth,
// and stops Claude Code serialising it at all.
func telemetryEnv(base string) map[string]string {
	return map[string]string{
		"CLAUDE_CODE_ENABLE_TELEMETRY":                      "1",
		"OTEL_METRICS_EXPORTER":                             "otlp",
		"OTEL_LOGS_EXPORTER":                                "otlp",
		"OTEL_TRACES_EXPORTER":                              "none",
		"OTEL_EXPORTER_OTLP_PROTOCOL":                       "http/json",
		"OTEL_EXPORTER_OTLP_ENDPOINT":                       base,
		"OTEL_EXPORTER_OTLP_METRICS_TEMPORALITY_PREFERENCE": "delta",
		"OTEL_LOG_USER_PROMPTS":                             "0",
		"OTEL_LOG_ASSISTANT_RESPONSES":                      "0",
		"OTEL_LOG_TOOL_DETAILS":                             "0",
		"OTEL_LOG_TOOL_CONTENT":                             "0",
		"OTEL_LOG_RAW_API_BODIES":                           "0",
	}
}

// sendHook is a command hook that runs `aiaiowe-sensor hook-send`. With args,
// Claude Code starts the program directly, without a shell.
type sendHook struct {
	Type      string   `json:"type"`
	Command   string   `json:"command"`
	Args      []string `json:"args"`
	Timeout   int      `json:"timeout"`
	OnFailure string   `json:"onFailure"`
}

type matcherGroup struct {
	Matcher string     `json:"matcher,omitempty"`
	Hooks   []sendHook `json:"hooks"`
}

// ManagedSettings returns the managed-settings.json document.
func ManagedSettings(o Options) ([]byte, error) {
	doc, err := ManagedSettingsDoc(o)
	if err != nil {
		return nil, err
	}
	return json.MarshalIndent(doc, "", "  ")
}

// ManagedSettingsDoc returns the managed settings as a map.
func ManagedSettingsDoc(o Options) (map[string]any, error) {
	if o.TimeoutSeconds <= 0 {
		o.TimeoutSeconds = 5
	}
	if o.RunEnv == "" {
		o.RunEnv = "AIAIOWE_RUN"
	}
	if !strings.HasPrefix(o.Listen, "127.0.0.1:") && !strings.HasPrefix(o.Listen, "[::1]:") {
		return nil, fmt.Errorf("policy: sensor must listen on loopback, got %q", o.Listen)
	}
	base := "http://" + o.Listen
	if o.SensorPath == "" {
		o.SensorPath = DefaultSensorPath
	}
	if !strings.HasPrefix(o.SensorPath, "/") && !filepath.IsAbs(o.SensorPath) {
		return nil, fmt.Errorf("policy: sensor path must be absolute, got %q", o.SensorPath)
	}
	mk := func(path, onFailure string) sendHook {
		return sendHook{
			Type: "command", Command: o.SensorPath, Timeout: o.TimeoutSeconds,
			Args:      []string{"hook-send", "-env", o.TokenEnv, "-run-env", o.RunEnv, base + path},
			OnFailure: onFailure,
		}
	}
	promptFailure := "continue"
	if o.PromptBlocking {
		promptFailure = "block"
	}
	switch o.CertStore {
	case "", "bundled", "system":
	default:
		return nil, fmt.Errorf("policy: cert store must be bundled or system, got %q", o.CertStore)
	}
	hosts := func(path string) []matcherGroup {
		h := []sendHook{mk(path, "continue")}
		return []matcherGroup{{Matcher: MatchNetwork, Hooks: h}, {Matcher: hook.MatchBrowser, Hooks: h}, {Matcher: MatchEdit, Hooks: h}}
	}
	// What pages, searches and MCP servers bring back, for the names in it
	// (docs/command-origin.md). Never a gate either.
	results := func() []matcherGroup {
		h := []sendHook{mk("/v0/hook/post-tool-use", "continue")}
		if o.OutsideOff {
			return hosts("/v0/hook/post-tool-use")
		}
		return []matcherGroup{{Matcher: MatchNetwork + "|WebSearch|AskUserQuestion|ReadMcpResourceTool", Hooks: h}, {Matcher: MatchMCP, Hooks: h}, {Matcher: MatchEdit, Hooks: h}}
	}
	doc := map[string]any{
		"$schema":                "https://json.schemastore.org/claude-code-settings.json",
		"allowManagedHooksOnly":  true,
		"allowedHttpHookUrls":    []string{base + "/*"},
		"httpHookAllowedEnvVars": []string{},
		"hooks": map[string][]matcherGroup{
			"PreToolUse": {
				{Matcher: MatchFailClosed, Hooks: []sendHook{mk("/v0/hook/pre-tool-use", "block")}},
				{Matcher: MatchMCP, Hooks: []sendHook{mk("/v0/hook/pre-tool-use", "block")}},
				{Matcher: MatchOther, Hooks: []sendHook{mk("/v0/hook/pre-tool-use", "block")}},
				{Matcher: MatchFailOpen, Hooks: []sendHook{mk("/v0/hook/pre-tool-use", "continue")}},
			},
			// How the sensor learns that a person said Yes (docs/known-hosts.md,
			// docs/dockerfiles.md). Never a gate: if one fails, the Yes is
			// not logged and a new host is simply asked about again.
			"PermissionRequest":  hosts("/v0/hook/permission-request"),
			"PostToolUse":        results(),
			"PostToolUseFailure": results(),
			"UserPromptSubmit": {
				{Hooks: []sendHook{mk("/v0/hook/user-prompt-submit", promptFailure)}},
			},
		},
	}
	if o.ReplyCheck {
		// Never a gate: without the sensor, the reply stands as it is.
		doc["hooks"].(map[string][]matcherGroup)["Stop"] = []matcherGroup{{Hooks: []sendHook{mk("/v0/hook/stop", "continue")}}}
	}
	env := map[string]string{}
	for _, k := range PinnedVars {
		env[k] = o.Pinned[k]
	}
	for _, k := range loaderVars {
		env[k] = ""
	}
	doc["env"] = env
	if o.Usage {
		// Claude Code gives this one to a shell.
		if strings.ContainsAny(o.SensorPath, " \t\"'$`;&|<>") {
			return nil, fmt.Errorf("policy: with usage reporting on, the sensor path must have no spaces or shell characters, got %q", o.SensorPath)
		}
		if !reEnvName.MatchString(o.TokenEnv) {
			return nil, fmt.Errorf("policy: env name %q must match %s", o.TokenEnv, reEnvName)
		}
		maps.Copy(env, telemetryEnv(base))
		// The helper prints the bearer token from $TokenEnv, so the
		// token never sits in this world-readable file.
		doc["otelHeadersHelper"] = o.SensorPath + " otel-headers -env " + o.TokenEnv
	}
	if o.CertStore != "" {
		env["CLAUDE_CODE_CERT_STORE"] = o.CertStore
	}
	for k, v := range o.Org {
		if _, taken := doc[k]; taken {
			return nil, fmt.Errorf("policy: organisation setting %q collides with a sensor setting", k)
		}
		doc[k] = v
	}
	if o.Helper != "" {
		if strings.ContainsAny(o.Helper, " \t\"'$`;&|<>") || !strings.HasPrefix(o.Helper, "/") {
			return nil, fmt.Errorf("policy: helper path must be absolute with no spaces or shell characters, got %q", o.Helper)
		}
		if o.HelperRefresh <= 0 {
			o.HelperRefresh = 5 * time.Minute
		}
		doc["policyHelper"] = map[string]any{"path": o.Helper, "timeoutMs": 5000, "refreshIntervalMs": o.HelperRefresh.Milliseconds()}
	}
	return doc, nil
}
