// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

// Package features turns a local hook event into the egress record: the
// only data that ever leaves the customer boundary.
//
// The egress contract (schema/egress-event.v9.json, docs/schema.md) is
// enforced three ways:
//  1. The Event type has no free-text fields. Every string field carries an
//     `egress` tag naming its validator (enum, hex64, rule, ...).
//  2. Validate() checks every field at runtime; the sender drops any record
//     that fails, and counts the drop.
//  3. egress_test.go fails CI if a field is added without a validator, and
//     fuzzes the extractor with secret-laden input to prove none leaks.
package features

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math/bits"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/aiaiowe/sensor/internal/hook"
	"github.com/aiaiowe/sensor/internal/rules"
)

// SchemaVersion is the published egress schema identifier.
const SchemaVersion = "aiaiowe.egress.v9"

// Event is the egress record. Adding a field is a schema change: update
// schema/egress-event.v9.json, docs/schema.md and Validate together.
type Event struct {
	SchemaVersion   string   `json:"schema_version" egress:"enum"`
	EventID         string   `json:"event_id" egress:"uuid"`
	TenantID        string   `json:"tenant_id" egress:"id"`
	SensorID        string   `json:"sensor_id" egress:"id"`
	SensorVersion   string   `json:"sensor_version" egress:"semver"`
	Time            string   `json:"time" egress:"time"`
	Kind            string   `json:"kind" egress:"enum"`
	HookEvent       string   `json:"hook_event,omitempty" egress:"enum"`
	ToolClass       string   `json:"tool_class,omitempty" egress:"enum"`
	ToolName        string   `json:"tool_name,omitempty" egress:"enum"`
	MCPServerHMAC   string   `json:"mcp_server_hmac,omitempty" egress:"hex64"`
	PermissionMode  string   `json:"permission_mode,omitempty" egress:"enum"`
	Subagent        bool     `json:"subagent,omitempty"`
	Decision        string   `json:"decision" egress:"enum"`
	RuleIDs         []string `json:"rule_ids,omitempty" egress:"rule"`
	RiskScore       int      `json:"risk_score"`
	InputSizeBucket int      `json:"input_size_bucket"`
	DestHostHMACs   []string `json:"dest_host_hmacs,omitempty" egress:"hex64"`
	SessionHMAC     string   `json:"session_hmac,omitempty" egress:"hex64"`
	ActorHMAC       string   `json:"actor_hmac,omitempty" egress:"hex64"`
	PromptBlocking  bool     `json:"prompt_blocking,omitempty"`
	LatencyMicros   int      `json:"latency_us"`
	GapSeconds      int      `json:"gap_seconds,omitempty"`
	EvidenceHash    string   `json:"evidence_hash,omitempty" egress:"hex64"`

	// Claude Code's own sandbox (shell calls only, egress v7), as its settings
	// describe it: never a path, host, command or project.
	Sandbox         string   `json:"sandbox,omitempty" egress:"enum"`
	SandboxLeft     bool     `json:"sandbox_left,omitempty"`
	SandboxLoosened []string `json:"sandbox_loosened,omitempty" egress:"enum"`

	// Usage fields (kind usage only, egress v3): one-minute rollups of
	// Claude Code's OpenTelemetry data. Counts and enums only.
	Model             string `json:"model,omitempty" egress:"model"`
	QuerySource       string `json:"query_source,omitempty" egress:"enum"`
	Speed             string `json:"speed,omitempty" egress:"enum"`
	Effort            string `json:"effort,omitempty" egress:"enum"`
	Requests          int    `json:"requests,omitempty"`
	APIErrors         int    `json:"api_errors,omitempty"`
	RateLimited       int    `json:"rate_limited,omitempty"`
	TokensIn          int    `json:"tokens_in,omitempty"`
	TokensOut         int    `json:"tokens_out,omitempty"`
	TokensCacheRead   int    `json:"tokens_cache_read,omitempty"`
	TokensCacheWrite  int    `json:"tokens_cache_write,omitempty"`
	CostMicros        int    `json:"cost_usd_micros,omitempty"`
	DurationMSP50     int    `json:"duration_ms_p50,omitempty"`
	TTFTMSP50         int    `json:"ttft_ms_p50,omitempty"`
	ActiveSecondsUser int    `json:"active_seconds_user,omitempty"`
	ActiveSecondsCLI  int    `json:"active_seconds_cli,omitempty"`
	LinesAdded        int    `json:"lines_added,omitempty"`
	LinesRemoved      int    `json:"lines_removed,omitempty"`
	Commits           int    `json:"commits,omitempty"`
	PRs               int    `json:"prs,omitempty"`
	EditsAccepted     int    `json:"edits_accepted,omitempty"`
	EditsRejected     int    `json:"edits_rejected,omitempty"`
}

// Kinds of egress event.
const (
	KindToolCall    = "tool_call"
	KindPrompt      = "prompt"
	KindCoverageGap = "coverage_gap"
	KindSensorStart = "sensor_start"
	KindKernelEvent = "kernel_event"
	KindUsage       = "usage"
	KindEndpoint    = "endpoint_check"
)

var enums = map[string]map[string]bool{
	"SchemaVersion":  set(SchemaVersion),
	"Kind":           set(KindToolCall, KindPrompt, KindCoverageGap, KindSensorStart, KindKernelEvent, KindUsage, KindEndpoint),
	"HookEvent":      set("", hook.EventPreToolUse, hook.EventUserPromptSubmit),
	"ToolClass":      set("", "shell", "web_fetch", "web_search", "mcp", "file_read", "file_write", "agent", "other"),
	"ToolName":       set(append([]string{""}, builtinTools...)...),
	"PermissionMode": set("", "default", "plan", "acceptEdits", "auto", "dontAsk", "bypassPermissions", "other"),
	"Decision":       set("none", "ask", "deny", "block"),
	"QuerySource":    set("", "main", "subagent", "auxiliary", "plugin_model_complete", "plugin_model_classify", "other"),
	"Speed":          set("", "fast", "normal"),
	"Sandbox":        set("", rules.SandboxOn, rules.SandboxOff, rules.SandboxCannotStart, rules.SandboxUnknown),
	"SandboxLoosened": set(rules.LooseCommands, rules.LooseCommands+rules.ByProject, rules.LooseWrites, rules.LooseWrites+rules.ByProject,
		rules.LooseNetwork, rules.LooseNetwork+rules.ByProject, rules.LooseMode, rules.LooseMode+rules.ByProject),
	"Effort": set("", "low", "medium", "high", "xhigh", "max"),
}

// builtinTools are Claude Code tool names published by Anthropic. Anything
// else maps to "mcp" or "other" so customer-defined names never leave.
var builtinTools = []string{"Bash", "Read", "Write", "Edit", "MultiEdit", "NotebookEdit", "Grep", "Glob",
	"WebFetch", "WebSearch", "Task", "Agent", "TodoWrite", "Skill", "mcp", "other"}

var toolClass = map[string]string{
	"Bash": "shell", "WebFetch": "web_fetch", "WebSearch": "web_search",
	"Read": "file_read", "Grep": "file_read", "Glob": "file_read",
	"Write": "file_write", "Edit": "file_write", "MultiEdit": "file_write", "NotebookEdit": "file_write",
	"Task": "agent", "Agent": "agent",
}

var (
	reHex64  = regexp.MustCompile(`^[0-9a-f]{64}$`)
	reUUID   = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	reID     = regexp.MustCompile(`^[a-z]{1,3}_[a-z0-9]{16,32}$`)
	reSemver = regexp.MustCompile(`^\d+\.\d+\.\d+(-[0-9A-Za-z.]{1,20})?$`)
	reTime   = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$`)
)

// Extractor holds the tenant-local keys used to hash identifiers. The key
// never leaves the customer boundary, so the SaaS cannot dictionary-attack
// hashed hostnames or user names.
type Extractor struct {
	TenantID      string
	SensorID      string
	SensorVersion string
	key           []byte
}

// NewExtractor builds an extractor. key must be at least 32 random bytes.
func NewExtractor(tenantID, sensorID, version string, key []byte) (*Extractor, error) {
	if len(key) < 32 {
		return nil, fmt.Errorf("features: HMAC key must be >= 32 bytes, got %d", len(key))
	}
	return &Extractor{TenantID: tenantID, SensorID: sensorID, SensorVersion: version, key: key}, nil
}

// HMAC returns the keyed hash of a local identifier, domain-separated.
func (x *Extractor) HMAC(domain, v string) string {
	m := hmac.New(sha256.New, x.key)
	m.Write([]byte("aiaiowe/v0/" + domain + "\x00"))
	m.Write([]byte(v))
	return hex.EncodeToString(m.Sum(nil))
}

// FromHook builds the egress event for one decided hook call.
func (x *Extractor) FromHook(in *hook.Input, res rules.Result, decision string, actor string,
	promptBlocking bool, latency time.Duration, evidenceHash string, now time.Time) Event {
	ev := x.base(now)
	ev.HookEvent = in.HookEventName
	ev.Decision = decision
	ev.RiskScore = res.Score
	ev.LatencyMicros = int(latency / time.Microsecond)
	ev.PermissionMode = normMode(in.PermissionMode)
	ev.Subagent = in.AgentID != ""
	ev.SessionHMAC = x.HMAC("session", in.SessionID)
	if actor != "" {
		ev.ActorHMAC = x.HMAC("actor", actor)
	}
	ev.EvidenceHash = evidenceHash
	// A full list ends early: first what stops the call, and the new hosts.
	hits := slices.Clone(res.Hits)
	slices.SortStableFunc(hits, func(a, b rules.Hit) int { return int(b.Action) - int(a.Action) })
	if len(hits) <= maxList {
		hits = res.Hits
	}
	for _, h := range hits[:min(len(hits), maxList)] {
		ev.RuleIDs = append(ev.RuleIDs, h.RuleID)
	}
	hosts := res.DestHosts
	if len(hosts) > maxList {
		// A new host in a package file is none that the call reaches.
		hosts = slices.DeleteFunc(slices.Clone(res.NewHosts), func(h string) bool { return !slices.Contains(res.DestHosts, h) })
		for _, h := range res.DestHosts {
			if !slices.Contains(res.NewHosts, h) {
				hosts = append(hosts, h)
			}
		}
	}
	for _, h := range hosts[:min(len(hosts), maxList)] {
		ev.DestHostHMACs = append(ev.DestHostHMACs, x.HMAC("host", h))
	}
	switch in.HookEventName {
	case hook.EventUserPromptSubmit:
		ev.Kind = KindPrompt
		ev.PromptBlocking = promptBlocking
		ev.InputSizeBucket = sizeBucket(len(in.Prompt))
	default:
		ev.Kind = KindToolCall
		ev.InputSizeBucket = sizeBucket(len(in.ToolInput))
		name, class := classify(in.AsBuiltin().ToolName)
		ev.ToolName, ev.ToolClass = name, class
		if name == "mcp" {
			ev.MCPServerHMAC = x.HMAC("mcp", mcpServer(in.ToolName))
		}
		if b := res.Sandbox; b != nil && ev.ToolClass == "shell" {
			ev.Sandbox, ev.SandboxLeft, ev.SandboxLoosened = b.State, res.LeavesSandbox, b.Kinds()
		}
	}
	return ev
}

// CoverageGap builds the event raised when the sensor finds it was down.
func (x *Extractor) CoverageGap(gap time.Duration, now time.Time) Event {
	ev := x.base(now)
	ev.Kind = KindCoverageGap
	ev.Decision = "none"
	ev.GapSeconds = int(gap / time.Second)
	return ev
}

// KernelEvent builds the egress record for one kernel-layer finding. The
// path, command or address behind it stays in local evidence; a destination
// IP leaves only as an HMAC under the tenant key.
func (x *Extractor) KernelEvent(rule string, run, dest, actor, evidenceHash string, now time.Time) Event {
	ev := x.base(now)
	ev.Kind = KindKernelEvent
	ev.Decision = "none"
	ev.RuleIDs = []string{rule}
	ev.RiskScore = rules.Registry[rule].Severity
	if run != "" {
		ev.SessionHMAC = x.HMAC("run", run)
	}
	if dest != "" {
		ev.DestHostHMACs = []string{x.HMAC("host", dest)}
	}
	if actor != "" {
		ev.ActorHMAC = x.HMAC("actor", actor)
	}
	ev.EvidenceHash = evidenceHash
	return ev
}

// EndpointCheck builds the egress record for one Anthropic endpoint
// finding. The host leaves only as an HMAC; the address, issuer and file
// behind the finding stay in local evidence.
func (x *Extractor) EndpointCheck(rule, host, evidenceHash string, now time.Time) Event {
	ev := x.base(now)
	ev.Kind = KindEndpoint
	ev.Decision = "none"
	ev.RuleIDs = []string{rule}
	ev.RiskScore = rules.Registry[rule].Severity
	if host != "" {
		ev.DestHostHMACs = []string{x.HMAC("host", host)}
	}
	ev.EvidenceHash = evidenceHash
	return ev
}

// SensorStart builds the start-up heartbeat event.
func (x *Extractor) SensorStart(now time.Time) Event {
	ev := x.base(now)
	ev.Kind = KindSensorStart
	ev.Decision = "none"
	return ev
}

func (x *Extractor) base(now time.Time) Event {
	return Event{
		SchemaVersion: SchemaVersion,
		EventID:       newUUID(),
		TenantID:      x.TenantID,
		SensorID:      x.SensorID,
		SensorVersion: x.SensorVersion,
		Time:          now.UTC().Truncate(time.Second).Format("2006-01-02T15:04:05Z"),
	}
}

// maxList is how many rules or hosts one event names.
const maxList = 16

// Validate enforces the egress contract on one record.
func (e *Event) Validate() error {
	checkEnum := func(field, v string) error {
		if !enums[field][v] {
			return fmt.Errorf("egress: %s not in enum", field)
		}
		return nil
	}
	for field, v := range map[string]string{
		"SchemaVersion": e.SchemaVersion, "Kind": e.Kind, "HookEvent": e.HookEvent,
		"ToolClass": e.ToolClass, "ToolName": e.ToolName, "PermissionMode": e.PermissionMode,
		"Decision": e.Decision, "QuerySource": e.QuerySource, "Speed": e.Speed, "Effort": e.Effort, "Sandbox": e.Sandbox,
	} {
		if err := checkEnum(field, v); err != nil {
			return err
		}
	}
	if !reUUID.MatchString(e.EventID) {
		return fmt.Errorf("egress: event_id")
	}
	if !reID.MatchString(e.TenantID) || !reID.MatchString(e.SensorID) {
		return fmt.Errorf("egress: tenant_id/sensor_id")
	}
	if !reSemver.MatchString(e.SensorVersion) {
		return fmt.Errorf("egress: sensor_version")
	}
	if !reTime.MatchString(e.Time) {
		return fmt.Errorf("egress: time")
	}
	for _, h := range append([]string{e.MCPServerHMAC, e.SessionHMAC, e.ActorHMAC, e.EvidenceHash}, e.DestHostHMACs...) {
		if h != "" && !reHex64.MatchString(h) {
			return fmt.Errorf("egress: hash field not hex64")
		}
	}
	if len(e.DestHostHMACs) > maxList || len(e.RuleIDs) > maxList {
		return fmt.Errorf("egress: list too long")
	}
	for _, id := range e.RuleIDs {
		if _, ok := rules.Registry[id]; !ok {
			return fmt.Errorf("egress: unknown rule id")
		}
	}
	if (e.Sandbox != "" || e.SandboxLeft || e.SandboxLoosened != nil) && e.ToolClass != "shell" {
		return fmt.Errorf("egress: sandbox field on a call that is no shell command")
	}
	if len(e.SandboxLoosened) > len(enums["SandboxLoosened"]) {
		return fmt.Errorf("egress: list too long")
	}
	for _, k := range e.SandboxLoosened {
		if err := checkEnum("SandboxLoosened", k); err != nil {
			return err
		}
	}
	if err := e.validateUsage(); err != nil {
		return err
	}
	if e.RiskScore < 0 || e.RiskScore > 100 || e.InputSizeBucket < 0 || e.InputSizeBucket > 40 ||
		e.LatencyMicros < 0 || e.GapSeconds < 0 {
		return fmt.Errorf("egress: numeric field out of range")
	}
	return nil
}

func classify(tool string) (name, class string) {
	if strings.HasPrefix(tool, "mcp__") {
		return "mcp", "mcp"
	}
	for _, b := range builtinTools {
		if b == tool && b != "mcp" && b != "other" {
			c := toolClass[tool]
			if c == "" {
				c = "other"
			}
			return tool, c
		}
	}
	return "other", "other"
}

func mcpServer(tool string) string {
	rest := strings.TrimPrefix(tool, "mcp__")
	if i := strings.Index(rest, "__"); i >= 0 {
		return rest[:i]
	}
	return rest
}

func normMode(m string) string {
	if enums["PermissionMode"][m] {
		return m
	}
	return "other"
}

// sizeBucket is ceil(log2(n)): coarse enough not to leak exact lengths.
func sizeBucket(n int) int {
	if n <= 1 {
		return 0
	}
	return bits.Len(uint(n - 1))
}

func newUUID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	h := hex.EncodeToString(b[:])
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
}

func set(vs ...string) map[string]bool {
	m := make(map[string]bool, len(vs))
	for _, v := range vs {
		m[v] = true
	}
	return m
}
