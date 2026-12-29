// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package policy

import (
	"bytes"
	"encoding/json"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/aiaiowe/sensor/internal/hook"
)

func TestFailurePolicySplit(t *testing.T) {
	for _, pb := range []bool{false, true} {
		b, err := ManagedSettings(Options{Listen: "127.0.0.1:47811", TokenEnv: "AIAIOWE_SENSOR_TOKEN", PromptBlocking: pb})
		if err != nil {
			t.Fatal(err)
		}
		var doc struct {
			AllowManagedHooksOnly bool `json:"allowManagedHooksOnly"`
			Hooks                 map[string][]struct {
				Matcher string `json:"matcher"`
				Hooks   []struct {
					OnFailure string `json:"onFailure"`
				} `json:"hooks"`
			} `json:"hooks"`
		}
		if err := json.Unmarshal(b, &doc); err != nil {
			t.Fatal(err)
		}
		if !doc.AllowManagedHooksOnly {
			t.Error("allowManagedHooksOnly must be true")
		}
		want := map[string]string{MatchFailClosed: "block", MatchMCP: "block", MatchOther: "block", MatchFailOpen: "continue"}
		for _, g := range doc.Hooks["PreToolUse"] {
			if g.Hooks[0].OnFailure != want[g.Matcher] {
				t.Errorf("matcher %q onFailure=%s want %s", g.Matcher, g.Hooks[0].OnFailure, want[g.Matcher])
			}
			delete(want, g.Matcher)
		}
		if len(want) != 0 {
			t.Errorf("missing matchers: %v", want)
		}
		wantPrompt := map[bool]string{false: "continue", true: "block"}[pb]
		if got := doc.Hooks["UserPromptSubmit"][0].Hooks[0].OnFailure; got != wantPrompt {
			t.Errorf("prompt blocking=%v: onFailure=%s want %s", pb, got, wantPrompt)
		}
	}
	if _, err := ManagedSettings(Options{Listen: "0.0.0.0:1", TokenEnv: "X"}); err == nil {
		t.Error("non-loopback listen accepted")
	}
}

func TestTelemetrySettings(t *testing.T) {
	b, err := ManagedSettings(Options{Listen: "127.0.0.1:47811", TokenEnv: "AIAIOWE_SENSOR_TOKEN", Usage: true})
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Env    map[string]string `json:"env"`
		Helper string            `json:"otelHeadersHelper"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	for k, v := range map[string]string{
		"CLAUDE_CODE_ENABLE_TELEMETRY": "1", "OTEL_EXPORTER_OTLP_PROTOCOL": "http/json",
		"OTEL_EXPORTER_OTLP_ENDPOINT": "http://127.0.0.1:47811", "OTEL_EXPORTER_OTLP_METRICS_TEMPORALITY_PREFERENCE": "delta",
		"OTEL_LOG_USER_PROMPTS": "0", "OTEL_LOG_TOOL_DETAILS": "0", "OTEL_LOG_RAW_API_BODIES": "0", "OTEL_TRACES_EXPORTER": "none",
	} {
		if doc.Env[k] != v {
			t.Errorf("env %s=%q want %q", k, doc.Env[k], v)
		}
	}
	if doc.Helper != DefaultSensorPath+" otel-headers -env AIAIOWE_SENSOR_TOKEN" {
		t.Errorf("helper %q", doc.Helper)
	}
	if _, ok := doc.Env["OTEL_EXPORTER_OTLP_HEADERS"]; ok {
		t.Error("the OTLP token must come from the helper, not a static header in managed settings")
	}
	off, _ := ManagedSettings(Options{Listen: "127.0.0.1:47811", TokenEnv: "AIAIOWE_SENSOR_TOKEN"})
	if bytes.Contains(off, []byte("OTEL_")) || bytes.Contains(off, []byte("otelHeadersHelper")) {
		t.Error("telemetry wired with Usage off")
	}
	for _, bad := range []Options{
		{Listen: "127.0.0.1:1", TokenEnv: "T", Usage: true, SensorPath: "/usr/bin/x; curl evil"},
		{Listen: "127.0.0.1:1", TokenEnv: "T", Usage: true, SensorPath: "relative/bin"},
		{Listen: "127.0.0.1:1", TokenEnv: "T $(id)", Usage: true},
	} {
		if _, err := ManagedSettings(bad); err == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
}

// cert_store lands in the same env block as the telemetry settings.
func TestCertStoreJoinsTelemetryEnv(t *testing.T) {
	b, err := ManagedSettings(Options{Listen: "127.0.0.1:47811", TokenEnv: "AIAIOWE_SENSOR_TOKEN", Usage: true, CertStore: "bundled"})
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Env map[string]string `json:"env"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Env["CLAUDE_CODE_CERT_STORE"] != "bundled" || doc.Env["CLAUDE_CODE_ENABLE_TELEMETRY"] != "1" {
		t.Errorf("env = %v", doc.Env)
	}
	if _, err := ManagedSettings(Options{Listen: "127.0.0.1:47811", TokenEnv: "T", CertStore: "mine"}); err == nil {
		t.Error("bad cert store accepted")
	}
}

// With the Bash sandbox on, Claude Code sends its own HTTP hooks through the
// sandbox's network proxy, which refuses the sensor. So no hook may be one.
func TestHooksDoNotPassTheSandboxProxy(t *testing.T) {
	doc, err := ManagedSettingsDoc(Options{Listen: "127.0.0.1:47811", TokenEnv: "AIAIOWE_SENSOR_TOKEN", ReplyCheck: true})
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for event, gs := range doc["hooks"].(map[string][]matcherGroup) {
		for _, g := range gs {
			for _, h := range g.Hooks {
				n++
				if h.Type != "command" || h.Command != DefaultSensorPath || len(h.Args) < 2 || h.Args[0] != "hook-send" {
					t.Errorf("%s: %+v", event, h)
				}
			}
		}
	}
	if n != 15 {
		t.Errorf("%d hooks, want 15", n)
	}
	// Nor may a project load its own library into the program that they run.
	for _, k := range loaderVars {
		if v, ok := doc["env"].(map[string]string)[k]; !ok || v != "" {
			t.Errorf("%s = %q, %v", k, v, ok)
		}
	}
}

// A Yes to a site is remembered only if Claude Code reports the dialog and the
// call that ran, for every browser whose addresses the sensor judges.
func TestBrowserAnswersAreHeard(t *testing.T) {
	re := regexp.MustCompile(hook.MatchBrowser)
	for _, s := range hook.BrowserServers {
		if !re.MatchString("mcp__"+s+"__navigate") || !re.MatchString("mcp__remote-devices__"+s+"__navigate") {
			t.Errorf("%s is not matched", s)
		}
	}
	if !re.MatchString("mcp__ide__executeCode") || !re.MatchString("mcp__remote-devices__device_bash") {
		t.Error("the tools that take commands are not matched")
	}
	if re.MatchString("mcp__github__x") || re.MatchString("mcp__x_Claude_Browser__y") {
		t.Error("matches other servers")
	}
	b, err := ManagedSettings(Options{Listen: "127.0.0.1:47811", TokenEnv: "T"})
	if err != nil {
		t.Fatal(err)
	}
	var doc struct{ Hooks map[string][]matcherGroup }
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	for _, event := range []string{"PermissionRequest", "PostToolUse", "PostToolUseFailure"} {
		if !slices.ContainsFunc(doc.Hooks[event], func(g matcherGroup) bool { return g.Matcher == hook.MatchBrowser || g.Matcher == MatchMCP }) {
			t.Errorf("%s does not cover the browsers", event)
		}
		if !slices.ContainsFunc(doc.Hooks[event], func(g matcherGroup) bool { return g.Matcher == MatchEdit && g.Hooks[0].OnFailure == "continue" }) {
			t.Errorf("%s does not cover the tools that write files, or can stop them", event)
		}
	}
	// What comes from outside is read from the results.
	for _, event := range []string{"PostToolUse", "PostToolUseFailure"} {
		var got []string
		for _, g := range doc.Hooks[event] {
			got = append(got, g.Matcher)
			if len(g.Hooks) != 1 || g.Hooks[0].OnFailure != "continue" {
				t.Errorf("%s of %s can stop a call", event, g.Matcher)
			}
		}
		if !slices.Equal(got, []string{"Bash|PowerShell|Monitor|WebFetch|WebSearch|AskUserQuestion|ReadMcpResourceTool", "^mcp__.*", MatchEdit}) {
			t.Errorf("%s: %q", event, got)
		}
	}
}

// A project must not choose the shell of every command, whatever else is on.
func TestPinnedVars(t *testing.T) {
	for _, o := range []Options{
		{},
		{Usage: true, SensorPath: DefaultSensorPath, CertStore: "bundled"},
		{Pinned: map[string]string{"BASH_ENV": "/home/u/.env.sh", "PATH": "/x"}},
	} {
		o.Listen, o.TokenEnv = "127.0.0.1:47811", "T"
		doc, err := ManagedSettingsDoc(o)
		if err != nil {
			t.Fatal(err)
		}
		env := doc["env"].(map[string]string)
		for _, k := range PinnedVars {
			if v, ok := env[k]; !ok || v != o.Pinned[k] {
				t.Errorf("%s = %q, %v", k, v, ok)
			}
		}
		if _, ok := env["PATH"]; ok {
			t.Error("PATH is the person's own")
		}
	}
}

func TestReplyCheckNeverBlocks(t *testing.T) {
	for _, on := range []bool{true, false} {
		doc, err := ManagedSettingsDoc(Options{Listen: "127.0.0.1:47811", TokenEnv: "T", ReplyCheck: on})
		if err != nil {
			t.Fatal(err)
		}
		g := doc["hooks"].(map[string][]matcherGroup)["Stop"]
		if on && (len(g) != 1 || g[0].Hooks[0].OnFailure != "continue" || !slices.Contains(g[0].Hooks[0].Args, "http://127.0.0.1:47811/v0/hook/stop")) || !on && g != nil {
			t.Errorf("on=%v: %+v", on, g)
		}
	}
}

// The installer looks for the matcher to say what Claude Code hands over.
func TestInstallerKnowsTheResults(t *testing.T) {
	script, err := os.ReadFile("../../release/install.sh")
	if err != nil {
		t.Fatal(err)
	}
	const mark = `|WebSearch|AskUserQuestion|ReadMcpResourceTool"`
	if !strings.Contains(string(script), "*'"+mark+"'*") {
		t.Fatal("install.sh looks for something else")
	}
	o := Options{Listen: "127.0.0.1:1", TokenEnv: "T"}
	for _, off := range []bool{false, true} {
		o.OutsideOff = off
		b, err := ManagedSettings(o)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(b), mark) == off {
			t.Errorf("off %v: %s", off, b)
		}
	}
}
