// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package server

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/aiaiowe/sensor/internal/hook"
	"github.com/aiaiowe/sensor/internal/knownhosts"
	"github.com/aiaiowe/sensor/internal/notice"
)

const (
	// askTTL is how long a question may wait for its answer: a dialog left
	// open overnight still counts.
	askTTL  = 24 * time.Hour
	maxAsks = 1024
)

// approval is the evidence of one remembered Yes.
type approval struct {
	Hosts      []string `json:"hosts"`
	SessionID  string   `json:"session_id"`
	ToolUseID  string   `json:"tool_use_id"`
	AgentID    string   `json:"agent_id,omitempty"`
	Mode       string   `json:"permission_mode,omitempty"`
	Entrypoint string   `json:"entrypoint"`
}

// ask is one open first-contact question.
type ask struct {
	id      string // tool_use_id
	session string
	call    [32]byte
	hosts   []string
	at      time.Time
	shown   bool // Claude Code put a permission dialog up for it
}

type asks struct {
	mu   sync.Mutex
	open []*ask
}

// callID ties a PermissionRequest, which has no tool_use_id, to its call.
func callID(in *hook.Input) [32]byte {
	var b bytes.Buffer
	b.WriteString(in.ToolName)
	b.WriteByte(0)
	var v any
	if json.Unmarshal(in.ToolInput, &v) == nil {
		_ = json.NewEncoder(&b).Encode(v) // sorts keys
	} else {
		b.Write(in.ToolInput)
	}
	return sha256.Sum256(b.Bytes())
}

func (a *asks) add(in *hook.Input, hosts []string, now time.Time) {
	if in.ToolUseID == "" || in.SessionID == "" {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.open = slices.DeleteFunc(a.open, func(q *ask) bool {
		return now.Sub(q.at) > askTTL || q.id == in.ToolUseID && q.session == in.SessionID
	})
	if len(a.open) >= maxAsks {
		a.open = a.open[1:]
	}
	a.open = append(a.open, &ask{id: in.ToolUseID, session: in.SessionID, call: callID(in), hosts: slices.Clone(hosts), at: now})
}

// seen records that a dialog appeared for this call.
func (a *asks) seen(in *hook.Input) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.open) == 0 {
		return
	}
	id := callID(in)
	for _, q := range a.open {
		if q.session == in.SessionID && q.call == id {
			q.shown = true
		}
	}
}

// ran closes the question for a call that ran, and returns the hosts it
// approved: none unless a dialog had appeared for the same call.
func (a *asks) ran(in *hook.Input, now time.Time) []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	i := slices.IndexFunc(a.open, func(q *ask) bool { return q.id == in.ToolUseID && q.session == in.SessionID })
	if i < 0 {
		return nil
	}
	q := a.open[i]
	a.open = slices.Delete(a.open, i, i+1)
	if !q.shown || q.call != callID(in) || now.Sub(q.at) > askTTL {
		return nil
	}
	return q.hosts
}

// personAt reports whether Claude Code was started somewhere a person
// answers its dialogs. An SDK program answers them with its own code.
func personAt(term string) (string, bool) {
	e, _, _ := strings.Cut(term, ";")
	return e, e != "" && !strings.HasPrefix(e, "$") && !strings.HasPrefix(e, "sdk")
}

// entrypoint is the first part of a notice.Header value, or "" if unset.
func entrypoint(term string) string {
	e, _, _ := strings.Cut(term, ";")
	if strings.HasPrefix(e, "$") {
		return ""
	}
	return notice.Printable(e, 40)
}

// handleAnswer follows a first-contact question to its answer. It never
// decides anything: it answers with an empty object or a notice.
func (s *Server) handleAnswer(events ...string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var in hook.Input
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, MaxBody)).Decode(&in); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		if !slices.Contains(events, in.HookEventName) {
			http.Error(w, "event mismatch", http.StatusBadRequest)
			return
		}
		var out any = struct{}{}
		if in.HookEventName == hook.EventPermissionRequest {
			s.asks.seen(&in)
		} else if hosts := s.approve(&in, r.Header.Get(notice.Header)); len(hosts) > 0 {
			out = hook.NoticeOutput{SystemMessage: notice.Remembered(hosts, notice.Style{Colour: notice.ColourFor(r.Header.Get(notice.Header))})}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(out)
	}
}

// approve keeps the hosts a person has just said Yes to. The evidence
// record comes first: an approval that cannot be logged is not kept.
func (s *Server) approve(in *hook.Input, term string) []string {
	now := s.Now()
	hosts := s.asks.ran(in, now)
	entry, person := personAt(term)
	if len(hosts) == 0 || s.Known == nil || !person {
		return nil
	}
	if _, err := s.Evidence.Append(evidenceBody{Kind: "host_approval", Decision: "none", Actor: s.actor, Approval: &approval{
		Hosts: hosts, SessionID: in.SessionID, ToolUseID: in.ToolUseID, AgentID: in.AgentID, Mode: in.PermissionMode, Entrypoint: notice.Printable(entry, 40),
	}}, now); err != nil {
		s.evidenceErrs.Add(1)
		s.Log.Error("evidence append failed; host not remembered", "err", err)
		return nil
	}
	added, err := s.Known.Add(knownhosts.SourcePrompt, hosts...)
	if err != nil {
		s.Log.Error("approved host not saved", "err", err)
		return nil
	}
	return added
}
