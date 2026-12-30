// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package server

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/aiaiowe/sensor/internal/hook"
	"github.com/aiaiowe/sensor/internal/knownhosts"
	"github.com/aiaiowe/sensor/internal/knownprojects"
	"github.com/aiaiowe/sensor/internal/notice"
	"github.com/aiaiowe/sensor/internal/rules"
)

const (
	// askTTL is how long a question may wait for its answer: a dialog left
	// open overnight still counts.
	askTTL  = 24 * time.Hour
	maxAsks = 1024
)

// approval is the evidence of a person's Yes.
type approval struct {
	At time.Time `json:"at,omitzero"`
	// Rules and Challenges are what the question was about.
	Rules      []string          `json:"rules,omitempty"`
	Challenges []rules.Challenge `json:"challenges,omitempty"`
	Hosts      []string          `json:"hosts,omitempty"`
	// Projects are the settings accepted (kind "project_approval").
	Projects   []rules.ProjectSettings `json:"projects,omitempty"`
	SessionID  string                  `json:"session_id"`
	ToolUseID  string                  `json:"tool_use_id"`
	AgentID    string                  `json:"agent_id,omitempty"`
	Mode       string                  `json:"permission_mode,omitempty"`
	Entrypoint string                  `json:"entrypoint"`
}

// ask is one open question. A Yes about hosts or a project's settings is
// remembered; any other is only logged.
type ask struct {
	id      string // tool_use_id
	session string
	call    [32]byte
	hosts   []string
	proj    []rules.ProjectSettings
	rules   []string
	chal    []rules.Challenge
	outside []string // names that a Yes covers for the session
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

// askFor is the question that a result puts to the person.
func askFor(res *rules.Result, chal []rules.Challenge) ask {
	q := ask{chal: chal}
	switch {
	case res.Remember:
		q.hosts = res.ToRemember()
	case res.RememberProjects:
		q.proj = res.Projects
	}
	if res.KeepOutside {
		for _, f := range res.Outside {
			q.outside = append(q.outside, f.Name)
		}
	}
	for _, h := range res.Hits {
		if h.Action == rules.ActionAsk && !slices.Contains(q.rules, h.RuleID) {
			q.rules = append(q.rules, h.RuleID)
		}
	}
	return q
}

func (a *asks) add(in *hook.Input, q ask, now time.Time) {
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
	q.id, q.session, q.call, q.at = in.ToolUseID, in.SessionID, callID(in), now
	a.open = append(a.open, &q)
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

// ran closes the question for a call that ran, and returns it if the answer
// was a person's: nil unless a dialog had appeared for the same call.
func (a *asks) ran(in *hook.Input, now time.Time) *ask {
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
	return q
}

// personAt reports whether Claude Code was started somewhere a person
// answers its dialogs. An SDK program answers them with its own code, and in
// a GitHub Action nobody does.
func personAt(term string) (string, bool) {
	e, _, _ := strings.Cut(term, ";")
	return e, e != "" && !strings.HasPrefix(e, "$") && !strings.HasPrefix(e, "sdk") && e != "claude-code-github-action" && e != "mcp"
}

// entrypoint is the first part of a notice.Header value, or "" if unset.
func entrypoint(term string) string {
	e, _, _ := strings.Cut(term, ";")
	if strings.HasPrefix(e, "$") {
		return ""
	}
	return notice.Printable(e, 40)
}

// handleAnswer follows a question to its answer. It never
// decides anything: it answers with an empty object or a notice.
func (s *Server) handleAnswer(events ...string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var in hook.Input
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, MaxBody))
		if big := (*http.MaxBytesError)(nil); errors.As(err, &big) && s.Engine.OutsideOn() {
			s.unread(body)
		}
		if err != nil || json.Unmarshal(body, &in) != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		if !slices.Contains(events, in.HookEventName) {
			http.Error(w, "event mismatch", http.StatusBadRequest)
			return
		}
		var out any = struct{}{}
		var read func()
		if in.HookEventName == hook.EventPermissionRequest {
			s.asks.seen(&in)
		} else {
			if _, person := personAt(r.Header.Get(notice.Header)); person && answeredQuestion(&in, body) {
				s.loops.Message(in.SessionID) // the person is there
			}
			read = s.readOutside(&in, body)
			if read != nil {
				defer read()
			}
			style := notice.Style{Colour: notice.ColourFor(r.Header.Get(notice.Header))}
			hosts, dirs := s.approve(&in, r.Header.Get(notice.Header))
			if len(hosts) > 0 {
				out = hook.NoticeOutput{SystemMessage: notice.Remembered(hosts, style)}
			} else if len(dirs) > 0 {
				out = hook.NoticeOutput{SystemMessage: notice.RememberedProject(dirs[0], style)}
			}
		}
		w.Header().Set("Content-Type", "application/json")
		b, _ := json.Marshal(out)
		// With its length known, the answer is complete before the reading.
		w.Header().Set("Content-Length", strconv.Itoa(len(b)))
		_, _ = w.Write(b)
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
	}
}

// answeredQuestion reports whether a question that Claude asked got an answer.
// Claude Code goes on without one after a while, or if the person skips it.
func answeredQuestion(in *hook.Input, body []byte) bool {
	if in.ToolName != "AskUserQuestion" || in.HookEventName != hook.EventPostToolUse {
		return false
	}
	var a struct {
		Response struct {
			Answers map[string]any `json:"answers"`
		} `json:"tool_response"`
	}
	_ = json.Unmarshal(body, &a)
	for _, v := range a.Response.Answers {
		if t, ok := v.(string); ok && strings.TrimSpace(t) != "" && !strings.HasPrefix(t, "[") {
			return true
		}
	}
	return false
}

// approve logs a person's Yes, and keeps the hosts or project settings that it
// was about. The evidence record comes first: an approval that cannot be logged is
// not kept.
func (s *Server) approve(in *hook.Input, term string) (hosts, dirs []string) {
	now := s.Now()
	q := s.asks.ran(in, now)
	entry, person := personAt(term)
	if q == nil || !person || len(q.hosts) > 0 && s.Known == nil || len(q.proj) > 0 && s.Engine.Projects == nil {
		return nil, nil
	}
	yes := approval{At: now.UTC().Truncate(time.Second), Rules: q.rules, Challenges: q.chal, Hosts: q.hosts, Projects: q.proj, SessionID: in.SessionID,
		ToolUseID: in.ToolUseID, AgentID: in.AgentID, Mode: in.PermissionMode, Entrypoint: notice.Printable(entry, 40)}
	s.settled.add(in, q.chal)
	if len(q.outside) > 0 && s.Engine.Origin != nil {
		s.Engine.Origin.Approve(in.SessionID, q.outside)
	}
	if len(q.hosts)+len(q.proj) == 0 {
		s.answers.add(yes)
		return nil, nil
	}
	kind := "host_approval"
	if len(q.proj) > 0 {
		kind = "project_approval"
	}
	if _, err := s.Evidence.Append(evidenceBody{Kind: kind, Decision: "none", Actor: s.actor, Approval: &yes}, now); err != nil {
		s.evidenceErrs.Add(1)
		s.Log.Error("evidence append failed; approval not remembered", "err", err)
		return nil, nil
	}
	if len(q.proj) > 0 {
		var es []knownprojects.Entry
		for _, p := range q.proj {
			es = append(es, p.Entry())
		}
		added, err := s.Engine.Projects.Add(knownprojects.SourcePrompt, es...)
		if err != nil {
			s.Log.Error("accepted project settings not saved", "err", err)
			return nil, nil
		}
		for _, e := range added {
			dirs = append(dirs, e.Dir)
		}
		return nil, dirs
	}
	added, err := s.Known.Add(knownhosts.SourcePrompt, q.hosts...)
	if err != nil {
		s.Log.Error("approved host not saved", "err", err)
		return nil, nil
	}
	return added, nil
}
