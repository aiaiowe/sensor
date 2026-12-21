// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package otlp

import (
	"os"
	"testing"
	"time"
)

func TestDecodeLogs(t *testing.T) {
	b, err := os.ReadFile("testdata/logs.json")
	if err != nil {
		t.Fatal(err)
	}
	sigs, st, err := DecodeLogs(b)
	if err != nil {
		t.Fatal(err)
	}
	if st.Records != 3 || len(sigs) != 2 {
		t.Fatalf("records %d signals %d, want 3 and 2 (user_prompt ignored)", st.Records, len(sigs))
	}
	r := sigs[0]
	if r.Kind != APIRequest || r.Model != "claude-opus-5-5" || r.SessionID != "canary-session-1" ||
		r.InputTokens != 1200 || r.OutputTokens != 340 || r.CacheReadTokens != 5000 || r.CacheWriteTokens != 800 ||
		r.CostMicros != 12300 || r.DurationMS != 2100 || r.TTFTMS != 450 || r.QuerySource != "main" || r.Effort != "high" {
		t.Errorf("api_request decoded wrong: %+v", r)
	}
	if !r.Time.Equal(time.Unix(0, 1797840000000000000)) {
		t.Errorf("time %v", r.Time)
	}
	if e := sigs[1]; e.Kind != APIError || e.StatusCode != 429 {
		t.Errorf("api_error decoded wrong: %+v", e)
	}
}

func TestCostFallsBackToDollars(t *testing.T) {
	b := []byte(`{"resourceLogs":[{"scopeLogs":[{"logRecords":[{"attributes":[{"key":"event.name","value":{"stringValue":"api_request"}},{"key":"cost_usd","value":{"doubleValue":0.25}}]}]}]}]}`)
	sigs, _, err := DecodeLogs(b)
	if err != nil || len(sigs) != 1 || sigs[0].CostMicros != 250000 {
		t.Fatalf("got %+v %v", sigs, err)
	}
}

func TestDecodeMetrics(t *testing.T) {
	b, err := os.ReadFile("testdata/metrics.json")
	if err != nil {
		t.Fatal(err)
	}
	sigs, _, err := DecodeMetrics(b, nil)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]int64{}
	for _, s := range sigs {
		if s.SessionID != "canary-session-1" {
			t.Errorf("session from resource not applied: %+v", s)
		}
		got[kindName(s.Kind)+"/"+s.Subtype] += s.Value
	}
	want := map[string]int64{"active/user": 43, "active/cli": 7, "lines/added": 30, "lines/removed": 4,
		"commits/": 1, "edit/accept": 3, "edit/reject": 1}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s = %d, want %d (all: %v)", k, got[k], v, got)
		}
	}
	if len(got) != len(want) {
		t.Errorf("unexpected signals: %v", got)
	}
}

func TestCumulativeToDelta(t *testing.T) {
	doc := func(v string) []byte {
		return []byte(`{"resourceMetrics":[{"scopeMetrics":[{"metrics":[{"name":"claude_code.commit.count","sum":{"aggregationTemporality":2,"dataPoints":[{"asInt":"` + v + `","attributes":[{"key":"session.id","value":{"stringValue":"s"}}]}]}}]}]}]}`)
	}
	var c Cumulative
	for i, tc := range []struct {
		v    string
		want int64
		n    int
	}{{"5", 0, 0}, {"8", 3, 1}, {"8", 0, 0}, {"2", 0, 0}, {"4", 2, 1}} {
		sigs, _, err := DecodeMetrics(doc(tc.v), &c)
		if err != nil {
			t.Fatal(err)
		}
		if len(sigs) != tc.n || (tc.n == 1 && sigs[0].Value != tc.want) {
			t.Errorf("step %d: got %+v want %d", i, sigs, tc.want)
		}
	}
	if sigs, _, _ := DecodeMetrics(doc("9"), nil); len(sigs) != 0 {
		t.Error("cumulative points must be skipped without a converter")
	}
}

func TestDecodeRejectsGarbage(t *testing.T) {
	if _, _, err := DecodeLogs([]byte("not json")); err == nil {
		t.Error("garbage accepted")
	}
	if _, _, err := DecodeMetrics([]byte(`{"resourceMetrics":[{"scopeMetrics":[{"metrics":[{"name":"claude_code.commit.count","sum":{"dataPoints":[{"asInt":"x1"}]}}]}]}]}`), nil); err == nil {
		t.Error("bad integer accepted")
	}
}

func kindName(k SignalKind) string {
	return map[SignalKind]string{ActiveTime: "active", LinesOfCode: "lines", Commits: "commits", PullRequests: "prs", EditDecision: "edit"}[k]
}
