// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

// Package otlp decodes the OTLP/HTTP JSON that Claude Code exports
// (OTEL_EXPORTER_OTLP_PROTOCOL=http/json) into a small set of usage
// signals. Everything else in the payload, including any prompt, tool or
// error text, is ignored here and never reaches egress.
//
// Only the fields listed in Signal are read. The decoder is deliberately
// narrow: it does not model OTLP, it picks known numbers out of it.
// Reference: https://code.claude.com/docs/en/monitoring-usage (fetched
// 2026-12-21) and the OTLP JSON encoding (opentelemetry-proto, proto3 JSON:
// 64-bit integers may arrive as strings).
package otlp

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Signal is one usage observation. Strings hold Claude Code's own values;
// the caller normalises them before they go anywhere.
type Signal struct {
	Time      time.Time
	SessionID string
	// What happened.
	Kind SignalKind
	// API request attributes.
	Model       string
	QuerySource string
	Speed       string
	Effort      string
	// Numbers. Which ones are set depends on Kind.
	InputTokens      int64
	OutputTokens     int64
	CacheReadTokens  int64
	CacheWriteTokens int64
	CostMicros       int64
	DurationMS       int64
	TTFTMS           int64
	StatusCode       int64
	Value            int64 // metric data point value (delta), rounded
	Subtype          string
}

// SignalKind names what a Signal carries.
type SignalKind int

const (
	APIRequest SignalKind = iota + 1
	APIError
	ActiveTime   // Subtype "user" or "cli"; Value in seconds
	LinesOfCode  // Subtype "added" or "removed"
	Commits      // Value
	PullRequests // Value
	EditDecision // Subtype "accept" or "reject"
)

// Stats counts what the decoder saw and skipped.
type Stats struct {
	Records    int // log records or data points read
	Signals    int // signals produced
	Cumulative int // cumulative data points converted to deltas
}

type keyValue struct {
	Key   string   `json:"key"`
	Value anyValue `json:"value"`
}

type anyValue struct {
	StringValue *string  `json:"stringValue"`
	IntValue    flexInt  `json:"intValue"`
	DoubleValue *float64 `json:"doubleValue"`
	BoolValue   *bool    `json:"boolValue"`
}

// flexInt accepts a JSON number or a decimal string (proto3 JSON int64).
type flexInt struct {
	v   int64
	set bool
}

func (f *flexInt) UnmarshalJSON(b []byte) error {
	s := strings.Trim(string(b), `"`)
	if s == "null" || s == "" {
		return nil
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		x, ferr := strconv.ParseFloat(s, 64)
		if ferr != nil {
			return fmt.Errorf("otlp: bad integer %q", s)
		}
		n = int64(x)
	}
	f.v, f.set = n, true
	return nil
}

type attrs []keyValue

func (a attrs) str(k string) string {
	for _, kv := range a {
		if kv.Key == k && kv.Value.StringValue != nil {
			return *kv.Value.StringValue
		}
	}
	return ""
}

// num reads an integer attribute whether it was sent as int, double or a
// decimal string.
func (a attrs) num(k string) int64 {
	for _, kv := range a {
		if kv.Key != k {
			continue
		}
		v := kv.Value
		switch {
		case v.IntValue.set:
			return v.IntValue.v
		case v.DoubleValue != nil:
			return int64(*v.DoubleValue + 0.5)
		case v.StringValue != nil:
			if n, err := strconv.ParseFloat(*v.StringValue, 64); err == nil {
				return int64(n + 0.5)
			}
		}
	}
	return 0
}

func (a attrs) has(k string) bool {
	for _, kv := range a {
		if kv.Key == k {
			return true
		}
	}
	return false
}

// lookup reads k from the record first, then its resource.
type scope struct{ rec, res attrs }

func (s scope) str(k string) string {
	if v := s.rec.str(k); v != "" {
		return v
	}
	return s.res.str(k)
}

func unixNano(v flexInt) time.Time {
	if !v.set || v.v <= 0 {
		return time.Time{}
	}
	return time.Unix(0, v.v).UTC()
}

// DecodeLogs reads an ExportLogsServiceRequest.
func DecodeLogs(b []byte) ([]Signal, Stats, error) {
	var req struct {
		ResourceLogs []struct {
			Resource struct {
				Attributes attrs `json:"attributes"`
			} `json:"resource"`
			ScopeLogs []struct {
				LogRecords []struct {
					TimeUnixNano         flexInt  `json:"timeUnixNano"`
					ObservedTimeUnixNano flexInt  `json:"observedTimeUnixNano"`
					EventName            string   `json:"eventName"`
					Body                 anyValue `json:"body"`
					Attributes           attrs    `json:"attributes"`
				} `json:"logRecords"`
			} `json:"scopeLogs"`
		} `json:"resourceLogs"`
	}
	var st Stats
	if err := json.Unmarshal(b, &req); err != nil {
		return nil, st, fmt.Errorf("otlp: logs: %w", err)
	}
	var out []Signal
	for _, rl := range req.ResourceLogs {
		for _, sl := range rl.ScopeLogs {
			for _, r := range sl.LogRecords {
				st.Records++
				sc := scope{rec: r.Attributes, res: rl.Resource.Attributes}
				name := eventName(r.EventName, r.Attributes, r.Body)
				t := unixNano(r.TimeUnixNano)
				if t.IsZero() {
					t = unixNano(r.ObservedTimeUnixNano)
				}
				s := Signal{Time: t, SessionID: sc.str("session.id")}
				a := r.Attributes
				switch name {
				case "api_request":
					s.Kind = APIRequest
					s.Model, s.QuerySource, s.Speed, s.Effort = a.str("model"), a.str("query_source"), a.str("speed"), a.str("effort")
					s.InputTokens = a.num("input_tokens")
					s.OutputTokens = a.num("output_tokens")
					s.CacheReadTokens = a.num("cache_read_tokens")
					s.CacheWriteTokens = a.num("cache_creation_tokens")
					if a.has("cost_usd_micros") {
						s.CostMicros = a.num("cost_usd_micros")
					} else {
						s.CostMicros = costMicros(a)
					}
					s.DurationMS = a.num("duration_ms")
					s.TTFTMS = a.num("ttft_ms")
				case "api_error":
					s.Kind = APIError
					s.Model, s.QuerySource, s.Speed, s.Effort = a.str("model"), a.str("query_source"), a.str("speed"), a.str("effort")
					s.StatusCode = a.num("status_code")
					s.DurationMS = a.num("duration_ms")
				default:
					continue
				}
				out = append(out, s)
				st.Signals++
			}
		}
	}
	return out, st, nil
}

// costMicros reads cost_usd (a double) as micro-dollars.
func costMicros(a attrs) int64 {
	for _, kv := range a {
		if kv.Key == "cost_usd" {
			if kv.Value.DoubleValue != nil {
				return int64(*kv.Value.DoubleValue*1e6 + 0.5)
			}
			if kv.Value.StringValue != nil {
				if f, err := strconv.ParseFloat(*kv.Value.StringValue, 64); err == nil {
					return int64(f*1e6 + 0.5)
				}
			}
		}
	}
	return 0
}

func eventName(field string, a attrs, body anyValue) string {
	n := field
	if n == "" {
		n = a.str("event.name")
	}
	if n == "" && body.StringValue != nil {
		n = *body.StringValue
	}
	return strings.TrimPrefix(n, "claude_code.")
}

// Cumulative converts cumulative data points to deltas. It keeps the last
// value per series; the first point of a series yields no delta.
// It is safe for concurrent use and holds at most maxSeries series.
type Cumulative struct {
	mu   sync.Mutex
	last map[string]float64
}

const maxSeries = 10000

func (c *Cumulative) delta(key string, v float64) (float64, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.last == nil || len(c.last) >= maxSeries {
		c.last = map[string]float64{}
	}
	prev, ok := c.last[key]
	c.last[key] = v
	if !ok || v < prev { // first sight, or a counter reset
		return 0, false
	}
	return v - prev, true
}

// DecodeMetrics reads an ExportMetricsServiceRequest. cum may be nil, in
// which case cumulative points are skipped.
func DecodeMetrics(b []byte, cum *Cumulative) ([]Signal, Stats, error) {
	type point struct {
		Attributes   attrs    `json:"attributes"`
		TimeUnixNano flexInt  `json:"timeUnixNano"`
		AsInt        flexInt  `json:"asInt"`
		AsDouble     *float64 `json:"asDouble"`
	}
	var req struct {
		ResourceMetrics []struct {
			Resource struct {
				Attributes attrs `json:"attributes"`
			} `json:"resource"`
			ScopeMetrics []struct {
				Metrics []struct {
					Name string `json:"name"`
					Sum  *struct {
						DataPoints             []point `json:"dataPoints"`
						AggregationTemporality int     `json:"aggregationTemporality"`
					} `json:"sum"`
				} `json:"metrics"`
			} `json:"scopeMetrics"`
		} `json:"resourceMetrics"`
	}
	var st Stats
	if err := json.Unmarshal(b, &req); err != nil {
		return nil, st, fmt.Errorf("otlp: metrics: %w", err)
	}
	var out []Signal
	for _, rm := range req.ResourceMetrics {
		for _, sm := range rm.ScopeMetrics {
			for _, m := range sm.Metrics {
				kind, subKey := metricKind(m.Name)
				if kind == 0 || m.Sum == nil {
					continue
				}
				for _, p := range m.Sum.DataPoints {
					st.Records++
					v := 0.0
					if p.AsDouble != nil {
						v = *p.AsDouble
					} else if p.AsInt.set {
						v = float64(p.AsInt.v)
					}
					sc := scope{rec: p.Attributes, res: rm.Resource.Attributes}
					s := Signal{Kind: kind, Time: unixNano(p.TimeUnixNano), SessionID: sc.str("session.id")}
					if subKey != "" {
						s.Subtype = p.Attributes.str(subKey)
					}
					if m.Sum.AggregationTemporality == 2 { // CUMULATIVE
						if cum == nil {
							continue
						}
						d, ok := cum.delta(m.Name+"\x00"+s.SessionID+"\x00"+s.Subtype+"\x00"+p.Attributes.str("tool_name")+"\x00"+p.Attributes.str("language"), v)
						st.Cumulative++
						if !ok {
							continue
						}
						v = d
					}
					if v <= 0 {
						continue
					}
					s.Value = int64(v + 0.5)
					out = append(out, s)
					st.Signals++
				}
			}
		}
	}
	return out, st, nil
}

func metricKind(name string) (SignalKind, string) {
	switch strings.TrimPrefix(name, "claude_code.") {
	case "active_time.total":
		return ActiveTime, "type"
	case "lines_of_code.count":
		return LinesOfCode, "type"
	case "commit.count":
		return Commits, ""
	case "pull_request.count":
		return PullRequests, ""
	case "code_edit_tool.decision":
		return EditDecision, "decision"
	}
	return 0, ""
}
