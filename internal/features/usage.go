// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package features

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/aiaiowe/sensor/internal/usage"
)

// maxUsageCount bounds every usage counter: far above any real minute,
// low enough that a corrupt value cannot skew a tenant's totals.
const maxUsageCount = 1 << 40

var (
	// reModel accepts published Claude model IDs after normalisation:
	// claude-<family>-<major>[-<minor>] and the older claude-<v>-<family>.
	reModel     = regexp.MustCompile(`^claude-(opus|sonnet|haiku|fable)-[0-9]{1,2}(-[0-9]{1,2})?$|^claude-[0-9](-[0-9])?-(opus|sonnet|haiku)$`)
	reDateTail  = regexp.MustCompile(`[-@][0-9]{8}$`)
	reBedrockV  = regexp.MustCompile(`-v[0-9]+(:[0-9]+)?$`)
	reBracketed = regexp.MustCompile(`\[[^\]]*\]$`)
)

// NormModel maps a model ID as Claude Code reports it to the egress form:
// a published Claude model ID, "other", or "" when none was given. Cloud
// prefixes (Bedrock, Vertex), date stamps and context-window suffixes such
// as "[1m]" are removed so the same model counts as one.
func NormModel(m string) string {
	m = strings.ToLower(strings.TrimSpace(m))
	if m == "" {
		return ""
	}
	m = reBracketed.ReplaceAllString(m, "")
	for _, p := range []string{"global.", "us.", "eu.", "apac.", "jp.", "au."} {
		m = strings.TrimPrefix(m, p)
	}
	m = strings.TrimPrefix(m, "anthropic.")
	m = reBedrockV.ReplaceAllString(m, "")
	m = reDateTail.ReplaceAllString(m, "")
	if reModel.MatchString(m) {
		return m
	}
	return "other"
}

// querySourceAlias folds the finer query_source values that Claude Code
// puts on events into the five it documents for metrics. Seen on Claude
// Code 2.1.353: sdk, generate_session_title.
var querySourceAlias = map[string]string{
	"repl_main_thread": "main", "sdk": "main",
	"compact": "auxiliary", "generate_session_title": "auxiliary",
}

func normQuerySource(v string) string {
	if a, ok := querySourceAlias[v]; ok {
		return a
	}
	if strings.HasPrefix(v, "agent") {
		return "subagent"
	}
	return normEnum("QuerySource", v)
}

func normEnum(field, v string) string {
	if v == "" || enums[field][v] {
		return v
	}
	return "other"
}

// FromUsage builds the egress record for one usage rollup. The session ID
// is hashed in the same domain as hook calls, so usage and findings for a
// session join in the SaaS without the ID leaving.
func (x *Extractor) FromUsage(r usage.Rollup, actor, evidenceHash string) Event {
	ev := x.base(r.Minute)
	ev.Kind = KindUsage
	ev.Decision = "none"
	if r.SessionID != "" {
		ev.SessionHMAC = x.HMAC("session", r.SessionID)
	}
	if actor != "" {
		ev.ActorHMAC = x.HMAC("actor", actor)
	}
	ev.EvidenceHash = evidenceHash
	ev.Model = NormModel(r.Model)
	ev.QuerySource = normQuerySource(r.QuerySource)
	ev.Speed = normEnum("Speed", r.Speed)
	if ev.Speed == "other" {
		ev.Speed = ""
	}
	ev.Effort = normEnum("Effort", r.Effort)
	if ev.Effort == "other" {
		ev.Effort = ""
	}
	c := func(v int64) int {
		if v < 0 {
			return 0
		}
		if v > maxUsageCount {
			return maxUsageCount
		}
		return int(v)
	}
	ev.Requests, ev.APIErrors, ev.RateLimited = c(r.Requests), c(r.APIErrors), c(r.RateLimited)
	ev.TokensIn, ev.TokensOut = c(r.TokensIn), c(r.TokensOut)
	ev.TokensCacheRead, ev.TokensCacheWrite = c(r.TokensCacheRead), c(r.TokensCacheWrite)
	ev.CostMicros = c(r.CostMicros)
	ev.DurationMSP50, ev.TTFTMSP50 = c(r.DurationMSP50), c(r.TTFTMSP50)
	ev.ActiveSecondsUser, ev.ActiveSecondsCLI = c(r.ActiveSecondsUser), c(r.ActiveSecondsCLI)
	ev.LinesAdded, ev.LinesRemoved = c(r.LinesAdded), c(r.LinesRemoved)
	ev.Commits, ev.PRs = c(r.Commits), c(r.PRs)
	ev.EditsAccepted, ev.EditsRejected = c(r.EditsAccepted), c(r.EditsRejected)
	return ev
}

func (e *Event) usageInts() []int {
	return []int{e.Requests, e.APIErrors, e.RateLimited, e.TokensIn, e.TokensOut, e.TokensCacheRead,
		e.TokensCacheWrite, e.CostMicros, e.DurationMSP50, e.TTFTMSP50, e.ActiveSecondsUser,
		e.ActiveSecondsCLI, e.LinesAdded, e.LinesRemoved, e.Commits, e.PRs, e.EditsAccepted, e.EditsRejected}
}

// validateUsage checks the usage fields: valid on kind usage only, model
// in its published form, every count in range.
func (e *Event) validateUsage() error {
	ints := e.usageInts()
	if e.Kind != KindUsage {
		if e.Model != "" || e.QuerySource != "" || e.Speed != "" || e.Effort != "" {
			return fmt.Errorf("egress: usage field on kind %s", e.Kind)
		}
		for _, v := range ints {
			if v != 0 {
				return fmt.Errorf("egress: usage field on kind %s", e.Kind)
			}
		}
		return nil
	}
	if e.Model != "" && e.Model != "other" && !reModel.MatchString(e.Model) {
		return fmt.Errorf("egress: model")
	}
	for _, v := range ints {
		if v < 0 || v > maxUsageCount {
			return fmt.Errorf("egress: usage count out of range")
		}
	}
	if len(e.RuleIDs) > 0 || len(e.DestHostHMACs) > 0 || e.ToolName != "" || e.HookEvent != "" {
		return fmt.Errorf("egress: hook field on kind usage")
	}
	return nil
}
