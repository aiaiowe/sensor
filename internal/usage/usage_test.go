// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package usage

import (
	"testing"
	"time"

	"github.com/aiaiowe/sensor/internal/otlp"
)

func TestRollupAndFlush(t *testing.T) {
	a := New()
	t0 := time.Date(2026, 12, 21, 10, 0, 5, 0, time.UTC)
	req := func(at time.Time, d int64) otlp.Signal {
		return otlp.Signal{Kind: otlp.APIRequest, Time: at, SessionID: "s1", Model: "claude-opus-5-5",
			InputTokens: 100, OutputTokens: 10, CostMicros: 1000, DurationMS: d}
	}
	a.Add([]otlp.Signal{
		req(t0, 100), req(t0.Add(10*time.Second), 300), req(t0.Add(20*time.Second), 200),
		{Kind: otlp.APIError, Time: t0, SessionID: "s1", Model: "claude-opus-5-5", StatusCode: 429},
		{Kind: otlp.ActiveTime, Time: t0, SessionID: "s1", Subtype: "user", Value: 30},
		req(t0.Add(time.Minute), 50),
	}, t0)

	if got := a.Flush(t0.Add(time.Minute), false); len(got) != 0 {
		t.Fatalf("flushed inside grace: %+v", got)
	}
	got := a.Flush(t0.Add(time.Minute+Grace), false)
	if len(got) != 2 {
		t.Fatalf("want 2 closed buckets for minute 10:00 (model and session-level), got %+v", got)
	}
	var m, s Rollup
	for _, r := range got {
		if r.Model != "" {
			m = r
		} else {
			s = r
		}
	}
	if m.Requests != 3 || m.TokensIn != 300 || m.CostMicros != 3000 || m.DurationMSP50 != 200 ||
		m.APIErrors != 1 || m.RateLimited != 1 || !m.Minute.Equal(t0.Truncate(time.Minute)) {
		t.Errorf("model bucket wrong: %+v", m)
	}
	if s.ActiveSecondsUser != 30 || s.Requests != 0 {
		t.Errorf("session bucket wrong: %+v", s)
	}
	if rest := a.Flush(t0, true); len(rest) != 1 || rest[0].Requests != 1 {
		t.Errorf("shutdown flush: %+v", rest)
	}
}

func TestSkewedClockUsesNow(t *testing.T) {
	a := New()
	now := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	a.Add([]otlp.Signal{{Kind: otlp.Commits, Time: now.Add(-48 * time.Hour), Value: 1}, {Kind: otlp.Commits, Value: 1}}, now)
	got := a.Flush(now, true)
	if len(got) != 1 || got[0].Commits != 2 || !got[0].Minute.Equal(now) {
		t.Errorf("got %+v", got)
	}
}

func TestBucketCap(t *testing.T) {
	a := New()
	now := time.Now()
	var sigs []otlp.Signal
	for i := 0; i < MaxBuckets+5; i++ {
		sigs = append(sigs, otlp.Signal{Kind: otlp.Commits, Value: 1, SessionID: string(rune('a'+i%26)) + time.Duration(i).String()})
	}
	a.Add(sigs, now)
	if a.Dropped() != 5 {
		t.Errorf("dropped %d, want 5", a.Dropped())
	}
}

func TestMedian(t *testing.T) {
	for _, c := range []struct {
		in   []int64
		want int64
	}{{nil, 0}, {[]int64{5}, 5}, {[]int64{9, 1, 5}, 5}, {[]int64{1, 2, 3, 10}, 2}} {
		if got := median(c.in); got != c.want {
			t.Errorf("median(%v)=%d want %d", c.in, got, c.want)
		}
	}
}
