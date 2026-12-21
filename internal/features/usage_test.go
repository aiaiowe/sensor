// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package features

import (
	"strings"
	"testing"
	"time"

	"github.com/aiaiowe/sensor/internal/usage"
)

func TestNormModel(t *testing.T) {
	for in, want := range map[string]string{
		"":                           "",
		"claude-opus-5-5":            "claude-opus-5-5",
		"claude-sonnet-5":            "claude-sonnet-5",
		"claude-sonnet-4-5-20250929": "claude-sonnet-4-5",
		"claude-opus-4-6[1m]":        "claude-opus-4-6",
		"us.anthropic.claude-sonnet-4-5-20250929-v1:0": "claude-sonnet-4-5",
		"claude-haiku-4-5@20251001":                    "claude-haiku-4-5",
		"claude-3-5-sonnet":                            "claude-3-5-sonnet",
		"Claude-Fable-5-2":                             "claude-fable-5-2",
		"my-company-finetune":                          "other",
		"claude-opus-5-5 && rm -rf /":                  "other",
		"claude-opus-canaryproject":                    "other",
	} {
		if got := NormModel(in); got != want {
			t.Errorf("NormModel(%q)=%q want %q", in, got, want)
		}
	}
}

func TestFromUsage(t *testing.T) {
	x := mustExtractor(t)
	min := time.Date(2026, 12, 21, 10, 7, 0, 0, time.UTC)
	ev := x.FromUsage(usage.Rollup{Minute: min, SessionID: "canary_session_id", Model: "claude-opus-5-5[1m]",
		QuerySource: "canary-agent-name", Speed: "warp", Effort: "max", Requests: 2, TokensIn: 10, CostMicros: 99,
		DurationMSP50: 1200}, "canaryuser", strings.Repeat("b", 64))
	if err := ev.Validate(); err != nil {
		t.Fatal(err)
	}
	if ev.Kind != KindUsage || ev.Time != "2026-12-21T10:07:00Z" || ev.Model != "claude-opus-5-5" ||
		ev.QuerySource != "other" || ev.Speed != "" || ev.Effort != "max" || ev.Requests != 2 || ev.CostMicros != 99 {
		t.Errorf("bad usage event: %+v", ev)
	}
	if ev.SessionHMAC != x.HMAC("session", "canary_session_id") {
		t.Error("usage session must hash in the hook session domain so they join")
	}
}

func TestUsageFieldsOnlyOnUsage(t *testing.T) {
	x := mustExtractor(t)
	ev := x.SensorStart(time.Now())
	ev.TokensIn = 5
	if ev.Validate() == nil {
		t.Error("usage count accepted on sensor_start")
	}
	ev = x.SensorStart(time.Now())
	ev.Model = "claude-opus-5-5"
	if ev.Validate() == nil {
		t.Error("model accepted on sensor_start")
	}
	u := x.FromUsage(usage.Rollup{Minute: time.Now()}, "", "")
	for name, mut := range map[string]func(*Event){
		"free-text model": func(e *Event) { e.Model = "claude opus from acme" },
		"negative count":  func(e *Event) { e.TokensOut = -1 },
		"huge count":      func(e *Event) { e.CostMicros = maxUsageCount + 1 },
		"rule on usage":   func(e *Event) { e.RuleIDs = []string{"aiw.bash.destructive"} },
		"bad enum":        func(e *Event) { e.Effort = "ludicrous" },
	} {
		e := u
		mut(&e)
		if e.Validate() == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestNormQuerySource(t *testing.T) {
	for in, want := range map[string]string{"": "", "main": "main", "sdk": "main", "repl_main_thread": "main",
		"generate_session_title": "auxiliary", "compact": "auxiliary", "agent:custom": "subagent", "acme-secret": "other"} {
		if got := normQuerySource(in); got != want {
			t.Errorf("normQuerySource(%q)=%q want %q", in, got, want)
		}
	}
}
