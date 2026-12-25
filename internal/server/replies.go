// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package server

import (
	"encoding/json"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/aiaiowe/sensor/internal/hook"
	"github.com/aiaiowe/sensor/internal/notice"
	"github.com/aiaiowe/sensor/internal/readable"
)

// replyFinding is what evidence keeps about a reply that a person could not
// read: why, and what the sensor did. Never the text.
type replyFinding struct {
	Kinds []string `json:"kinds"`
	Bytes int      `json:"bytes"`
}

// handleStop reads the agent's finished reply. One that hands the person
// something unreadable goes back once; after that the person is warned.
// Nothing about it goes to egress.
func (s *Server) handleStop(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	var in hook.StopInput
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, MaxBody)).Decode(&in); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if in.HookEventName != hook.EventStop {
		http.Error(w, "event mismatch", http.StatusBadRequest)
		return
	}
	var fs []readable.Finding
	if s.ReplyCheck { // Claude Code may still send replies after it was turned off
		fs = readable.Check(in.Reply)
	}
	w.Header().Set("Content-Type", "application/json")
	if len(fs) == 0 {
		return
	}
	decision, out := "block", any(hook.BlockOutput{Decision: "block", Reason: notice.AskAgain(fs)})
	if in.Again {
		// Whoever sent it back, another round could go on for ever.
		decision, out = "none", hook.NoticeOutput{SystemMessage: notice.StillUnreadable(fs, notice.Style{Colour: notice.ColourFor(r.Header.Get(notice.Header))}, notice.ReplyCheckOff)}
	}
	_ = json.NewEncoder(w).Encode(out)
	s.replyEvidence(in.SessionID, decision, fs, len(in.Reply), time.Since(start))
}

func (s *Server) replyEvidence(session, decision string, fs []readable.Finding, size int, took time.Duration) {
	if _, err := s.Evidence.Append(evidenceBody{Kind: "reply", Input: &hook.Input{SessionID: session, HookEventName: hook.EventStop}, Decision: decision,
		Reply: &replyFinding{Kinds: readable.Kinds(fs), Bytes: size}, LatencyUS: took.Microseconds(), Actor: s.actor}, s.Now()); err != nil {
		s.evidenceErrs.Add(1)
		s.Log.Error("evidence append failed", "err", err)
	}
}

// posts remembers for which prompts a message was already sent back.
type posts struct {
	mu   sync.Mutex
	seen []string
}

// first reports whether key is new, and keeps it.
func (p *posts) first(key string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if slices.Contains(p.seen, key) {
		return false
	}
	if p.seen = append(p.seen, key); len(p.seen) > 256 {
		p.seen = slices.Delete(p.seen, 0, 128)
	}
	return true
}

// unreadablePost adds a warning to the question about a message that a rule
// already asks about.
func (s *Server) unreadablePost(in *hook.Input, decision string, style notice.Style) string {
	if !s.ReplyCheck || decision != "ask" {
		return ""
	}
	fs := readable.Check(in.ProjectPost())
	if len(fs) == 0 {
		return ""
	}
	return "\n\n" + notice.StillUnreadable(fs, style, notice.ReplyCheckOff)
}

// checkPost judges a message that a thread of a Claude project posts to the
// person. There the reply is a tool call, so it is stopped before the person
// sees it. It returns nil if there is nothing to say.
func (s *Server) checkPost(in *hook.Input, style notice.Style) (out any, decision string, fs []readable.Finding) {
	text := in.ProjectPost()
	if text == "" {
		return nil, "", nil
	}
	if fs = readable.Check(text); len(fs) == 0 {
		return nil, "", nil
	}
	if s.posts.first(in.SessionID + "\x00" + in.PromptID) {
		return hook.PreToolUseOutput{HookSpecificOutput: hook.PreToolUseDecision{HookEventName: hook.EventPreToolUse,
			PermissionDecision: "deny", PermissionDecisionReason: notice.AskAgain(fs)}}, "deny", fs
	}
	return hook.NoticeOutput{SystemMessage: notice.StillUnreadable(fs, style, notice.ReplyCheckOff)}, "none", fs
}
