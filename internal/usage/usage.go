// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

// Package usage rolls Claude Code telemetry up into one record per
// (minute, session, model, query source, speed, effort). Rolling up cuts
// egress volume about tenfold and blurs per-request timing, which could
// otherwise hint at prompt length.
package usage

import (
	"sort"
	"sync"
	"time"

	"github.com/aiaiowe/sensor/internal/otlp"
)

// MaxBuckets caps open buckets so a flood of telemetry cannot exhaust
// memory. Signals beyond it are counted and dropped.
const MaxBuckets = 20000

// Grace is how long after a minute ends its bucket stays open for late
// signals. Claude Code exports metrics every 60 s and logs every 5 s.
const Grace = 90 * time.Second

// Rollup is one closed bucket. Strings are Claude Code's own values; the
// egress extractor normalises them. It is also the local evidence body.
type Rollup struct {
	Minute      time.Time `json:"minute"`
	SessionID   string    `json:"session_id,omitempty"`
	Model       string    `json:"model,omitempty"`
	QuerySource string    `json:"query_source,omitempty"`
	Speed       string    `json:"speed,omitempty"`
	Effort      string    `json:"effort,omitempty"`

	Requests          int64 `json:"requests,omitempty"`
	APIErrors         int64 `json:"api_errors,omitempty"`
	RateLimited       int64 `json:"rate_limited,omitempty"`
	TokensIn          int64 `json:"tokens_in,omitempty"`
	TokensOut         int64 `json:"tokens_out,omitempty"`
	TokensCacheRead   int64 `json:"tokens_cache_read,omitempty"`
	TokensCacheWrite  int64 `json:"tokens_cache_write,omitempty"`
	CostMicros        int64 `json:"cost_usd_micros,omitempty"`
	DurationMSP50     int64 `json:"duration_ms_p50,omitempty"`
	TTFTMSP50         int64 `json:"ttft_ms_p50,omitempty"`
	ActiveSecondsUser int64 `json:"active_seconds_user,omitempty"`
	ActiveSecondsCLI  int64 `json:"active_seconds_cli,omitempty"`
	LinesAdded        int64 `json:"lines_added,omitempty"`
	LinesRemoved      int64 `json:"lines_removed,omitempty"`
	Commits           int64 `json:"commits,omitempty"`
	PRs               int64 `json:"prs,omitempty"`
	EditsAccepted     int64 `json:"edits_accepted,omitempty"`
	EditsRejected     int64 `json:"edits_rejected,omitempty"`
}

type key struct {
	minute                                int64
	session, model, source, speed, effort string
}

type bucket struct {
	r          Rollup
	durs, ttft []int64
}

// Aggregator is safe for concurrent use.
type Aggregator struct {
	mu      sync.Mutex
	buckets map[key]*bucket
	dropped uint64
}

// New returns an empty aggregator.
func New() *Aggregator { return &Aggregator{buckets: map[key]*bucket{}} }

// Add folds signals in. A signal with no time, or a time more than an hour
// from now, is counted at now: a skewed clock must not open old buckets.
func (a *Aggregator) Add(sigs []otlp.Signal, now time.Time) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, s := range sigs {
		t := s.Time
		if t.IsZero() || t.Sub(now) > time.Hour || now.Sub(t) > time.Hour {
			t = now
		}
		k := key{minute: t.UTC().Truncate(time.Minute).Unix(), session: s.SessionID}
		if s.Kind == otlp.APIRequest || s.Kind == otlp.APIError {
			k.model, k.source, k.speed, k.effort = s.Model, s.QuerySource, s.Speed, s.Effort
		}
		b := a.buckets[k]
		if b == nil {
			if len(a.buckets) >= MaxBuckets {
				a.dropped++
				continue
			}
			b = &bucket{r: Rollup{Minute: time.Unix(k.minute, 0).UTC(), SessionID: k.session,
				Model: k.model, QuerySource: k.source, Speed: k.speed, Effort: k.effort}}
			a.buckets[k] = b
		}
		r := &b.r
		switch s.Kind {
		case otlp.APIRequest:
			r.Requests++
			r.TokensIn += s.InputTokens
			r.TokensOut += s.OutputTokens
			r.TokensCacheRead += s.CacheReadTokens
			r.TokensCacheWrite += s.CacheWriteTokens
			r.CostMicros += s.CostMicros
			if s.DurationMS > 0 {
				b.durs = append(b.durs, s.DurationMS)
			}
			if s.TTFTMS > 0 {
				b.ttft = append(b.ttft, s.TTFTMS)
			}
		case otlp.APIError:
			r.APIErrors++
			if s.StatusCode == 429 {
				r.RateLimited++
			}
		case otlp.ActiveTime:
			switch s.Subtype {
			case "user":
				r.ActiveSecondsUser += s.Value
			case "cli":
				r.ActiveSecondsCLI += s.Value
			}
		case otlp.LinesOfCode:
			switch s.Subtype {
			case "added":
				r.LinesAdded += s.Value
			case "removed":
				r.LinesRemoved += s.Value
			}
		case otlp.Commits:
			r.Commits += s.Value
		case otlp.PullRequests:
			r.PRs += s.Value
		case otlp.EditDecision:
			switch s.Subtype {
			case "accept":
				r.EditsAccepted += s.Value
			case "reject":
				r.EditsRejected += s.Value
			}
		}
	}
}

// Flush closes and returns every bucket whose minute ended more than
// Grace ago, or every bucket when all is true (shutdown). Output is sorted
// by minute so records leave in time order.
func (a *Aggregator) Flush(now time.Time, all bool) []Rollup {
	a.mu.Lock()
	defer a.mu.Unlock()
	cut := now.Add(-Grace).Add(-time.Minute).Unix()
	var out []Rollup
	for k, b := range a.buckets {
		if !all && k.minute > cut {
			continue
		}
		delete(a.buckets, k)
		b.r.DurationMSP50 = median(b.durs)
		b.r.TTFTMSP50 = median(b.ttft)
		if b.r != (Rollup{Minute: b.r.Minute, SessionID: b.r.SessionID, Model: b.r.Model,
			QuerySource: b.r.QuerySource, Speed: b.r.Speed, Effort: b.r.Effort}) {
			out = append(out, b.r)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].Minute.Equal(out[j].Minute) {
			return out[i].Minute.Before(out[j].Minute)
		}
		return out[i].SessionID+out[i].Model < out[j].SessionID+out[j].Model
	})
	return out
}

// Dropped counts signals refused because MaxBuckets was reached.
func (a *Aggregator) Dropped() uint64 {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.dropped
}

func median(v []int64) int64 {
	if len(v) == 0 {
		return 0
	}
	sort.Slice(v, func(i, j int) bool { return v[i] < v[j] })
	n := len(v)
	if n%2 == 1 {
		return v[n/2]
	}
	return (v[n/2-1] + v[n/2]) / 2
}
