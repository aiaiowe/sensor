// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package server

import (
	"compress/gzip"
	"errors"
	"io"
	"mime"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/aiaiowe/sensor/internal/loop"
	"github.com/aiaiowe/sensor/internal/otlp"
	"github.com/aiaiowe/sensor/internal/rules"
	"github.com/aiaiowe/sensor/internal/usage"
)

// MaxOTLPBody caps one OTLP export, after decompression. Claude Code
// batches every 5 s (logs) or 60 s (metrics); 8 MiB is far above that.
const MaxOTLPBody = 8 << 20

// otlpState is the usage side of the server. It lives in its own struct so
// the hook path is untouched when telemetry is off.
type otlpState struct {
	agg       *usage.Aggregator
	cum       otlp.Cumulative
	rejected  atomic.Uint64
	signals   atomic.Uint64
	flushed   atomic.Uint64
	cumulated atomic.Uint64
}

// EnableUsage turns on the OTLP receiver (/v1/logs, /v1/metrics). Call
// before Handler.
func (s *Server) EnableUsage() {
	s.usage = &otlpState{agg: usage.New()}
}

func (s *Server) handleOTLP(metrics bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ct, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if ct != "application/json" {
			// Managed settings set http/json. Protobuf would need a
			// third-party module, which the sensor does not take (T25).
			s.usage.rejected.Add(1)
			http.Error(w, "send OTLP as http/json", http.StatusUnsupportedMediaType)
			return
		}
		body, err := readOTLP(w, r)
		if err != nil {
			s.usage.rejected.Add(1)
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		var sigs []otlp.Signal
		var st otlp.Stats
		if metrics {
			sigs, st, err = otlp.DecodeMetrics(body, &s.usage.cum)
		} else {
			sigs, st, err = otlp.DecodeLogs(body)
		}
		if err != nil {
			s.usage.rejected.Add(1)
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		for _, g := range sigs {
			s.loops.Spend(g.SessionID, g.CostMicros, s.Now())
		}
		s.usage.agg.Add(sigs, s.Now()) // after Spend: its record takes the sign
		s.usage.signals.Add(uint64(st.Signals))
		s.usage.cumulated.Add(uint64(st.Cumulative))
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, "{}")
	}
}

func readOTLP(w http.ResponseWriter, r *http.Request) ([]byte, error) {
	var src io.Reader = http.MaxBytesReader(w, r.Body, MaxOTLPBody)
	switch r.Header.Get("Content-Encoding") {
	case "", "identity":
	case "gzip":
		zr, err := gzip.NewReader(src)
		if err != nil {
			return nil, err
		}
		defer zr.Close()
		src = zr
	default:
		return nil, errors.New("unsupported content encoding")
	}
	b, err := io.ReadAll(io.LimitReader(src, MaxOTLPBody+1))
	if err != nil {
		return nil, err
	}
	if len(b) > MaxOTLPBody {
		return nil, errors.New("body too large")
	}
	return b, nil
}

// usageEvidence is the local record of one rollup. It keeps Claude Code's
// raw session ID and model name; only the normalised form leaves.
type usageEvidence struct {
	Kind  string       `json:"kind"`
	Usage usage.Rollup `json:"usage"`
	Actor string       `json:"actor,omitempty"`
	// Loop: the session spent much since the person's last message.
	Loop []loop.Finding `json:"loop,omitempty"`
}

// FlushUsage closes finished minutes, records each in local evidence and
// emits its egress record. all closes every open minute (shutdown).
func (s *Server) FlushUsage(all bool) int {
	if s.usage == nil {
		return 0
	}
	now := s.Now()
	rs := s.usage.agg.Flush(now, all)
	for _, r := range rs {
		h, err := s.Evidence.Append(usageEvidence{Kind: "usage", Usage: r, Actor: s.actor, Loop: s.loops.TakeSpend(r.SessionID)}, now)
		if err != nil {
			s.evidenceErrs.Add(1)
			s.Log.Error("evidence append failed", "err", err)
		}
		ev := s.Extractor.FromUsage(r, s.actor, h)
		s.emit(&ev, rules.Result{})
	}
	s.usage.flushed.Add(uint64(len(rs)))
	return len(rs)
}

// UsageLoop runs FlushUsage every period until done is closed.
func (s *Server) UsageLoop(done <-chan struct{}, period time.Duration) {
	if s.usage == nil {
		return
	}
	t := time.NewTicker(period)
	defer t.Stop()
	for {
		select {
		case <-done:
			s.FlushUsage(true)
			return
		case <-t.C:
			s.FlushUsage(false)
		}
	}
}

func (s *Server) usageStats(m map[string]uint64) {
	if s.usage == nil {
		return
	}
	m["otlp_rejected"] = s.usage.rejected.Load()
	m["otlp_signals"] = s.usage.signals.Load()
	m["otlp_cumulative_points"] = s.usage.cumulated.Load()
	m["usage_records"] = s.usage.flushed.Load()
	m["usage_dropped"] = s.usage.agg.Dropped()
}
