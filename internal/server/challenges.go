// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package server

import (
	"cmp"
	"encoding/json"
	"os"
	"slices"
	"sync"

	"github.com/aiaiowe/sensor/internal/hook"
	"github.com/aiaiowe/sensor/internal/notice"
	"github.com/aiaiowe/sensor/internal/rules"
)

// settled holds the challenges that a person has said Yes to, for the rest of
// the session.
type settled struct {
	mu   sync.Mutex
	keys []string
}

func challengeKey(in *hook.Input, c rules.Challenge) string {
	return in.SessionID + "\x00" + c.Kind + "\x00" + cmp.Or(c.Release, c.What)
}

func (d *settled) add(in *hook.Input, cs []rules.Challenge) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, c := range cs {
		if c.Kind != rules.ChallengeOldImage {
			continue // a yes to a package is for one call
		}
		if d.keys = append(d.keys, challengeKey(in, c)); len(d.keys) > 1024 {
			d.keys = slices.Delete(d.keys, 0, 512)
		}
	}
}

// open are the challenges without a Yes.
func (d *settled) open(in *hook.Input, cs []rules.Challenge) (out []rules.Challenge) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, c := range cs {
		if !slices.Contains(d.keys, challengeKey(in, c)) {
			out = append(out, c)
		}
	}
	return out
}

// challenge handles a call that no rule stops, but that the agent should
// explain or put right. The first time it goes back to the agent. If the
// agent insists, the person decides. Where nobody can answer, an old image
// passes and local evidence says so, but a package that may come with a
// backdoor stays refused: fetching the list first is all it takes. decision is
// "" if there is nothing to say.
func (s *Server) challenge(in *hook.Input, res rules.Result, style notice.Style, term string) (out any, decision string) {
	cs := s.settled.open(in, res.Challenges)
	if len(cs) == 0 {
		return nil, ""
	}
	first := false
	var file struct {
		Path string `json:"file_path"`
	}
	_ = json.Unmarshal(in.ToolInput, &file)
	for _, c := range cs {
		// An agent that writes two files at once has not seen the answer to
		// the first yet. So without a reason, each file goes back once.
		session := s.challenged.first(challengeKey(in, c))
		again := s.challenged.first(challengeKey(in, c) + "\x00" + file.Path)
		first = first || session || again && c.Kind == rules.ChallengeOldImage && c.Reason == ""
	}
	_, person := personAt(term)
	risky := slices.DeleteFunc(slices.Clone(cs), func(c rules.Challenge) bool { return c.Kind != rules.ChallengeStaleList })
	if !first && !person && len(risky) > 0 {
		first, cs = true, risky
	}
	if first {
		return hook.PreToolUseOutput{HookSpecificOutput: hook.PreToolUseDecision{HookEventName: hook.EventPreToolUse,
			PermissionDecision: "deny", PermissionDecisionReason: notice.ChallengeAgent(cs)},
			SystemMessage: notice.ChallengeSent(cs, style)}, "deny"
	}
	if !person {
		return nil, "none"
	}
	s.asks.add(in, ask{chal: cs}, s.Now())
	return hook.PreToolUseOutput{HookSpecificOutput: hook.PreToolUseDecision{HookEventName: hook.EventPreToolUse,
		PermissionDecision: "ask", PermissionDecisionReason: notice.ChallengeQuestion(cs)},
		SystemMessage: notice.ChallengePerson(cs, s.Engine.Policy() != nil, style)}, "ask"
}

// answers holds what a person said Yes to until the next record of a call. A
// record of its own would change how many records there are, and the hourly
// anchor sends that number to our server.
type answers struct {
	mu   sync.Mutex
	list []approval
}

func (a *answers) add(as ...approval) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.list = append(a.list, as...); len(a.list) > maxAsks {
		a.list = a.list[len(a.list)-maxAsks:]
	}
}

func (a *answers) take() []approval {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := a.list
	a.list = nil
	return out
}

// SaveAnswers keeps the last answers for the next start of the sensor, when it
// stops before another call. LoadAnswers takes them up again.
func (s *Server) SaveAnswers() {
	as := s.answers.take()
	if len(as) == 0 || s.AnswersFile == "" {
		return
	}
	b, err := json.Marshal(as)
	if err == nil {
		err = os.WriteFile(s.AnswersFile, b, 0o600)
	}
	if err != nil {
		s.Log.Error("the last answers are not in the log", "err", err)
	}
}

// LoadAnswers reads what SaveAnswers wrote, and removes it.
func (s *Server) LoadAnswers() {
	b, err := os.ReadFile(s.AnswersFile)
	if err != nil {
		return
	}
	_ = os.Remove(s.AnswersFile)
	var as []approval
	if json.Unmarshal(b, &as) == nil {
		s.answers.add(as...)
	}
}
