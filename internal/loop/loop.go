// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

// Package loop notices an agent that repeats itself, or that spends money
// while nobody looks. It only counts: what to do about a Finding is the
// caller's choice. Calls are kept in memory as hashes, never as text.
package loop

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/aiaiowe/sensor/internal/hook"
)

const (
	// Line and Ask are how often the same call has to come in a row before a
	// person is told, and before the next one would be a question. In our own
	// logs no run ended between the two.
	Line = 5
	Ask  = 20
	// A circle is Window calls with at most Few different ones among them.
	Window = 30
	Few    = 4
	// Edits is how many edits are remembered, to know one that comes again.
	Edits = 8
	// SpendMicros is the estimate since the last message that is worth a line,
	// in millionths of a dollar. The next lines come at each doubling.
	SpendMicros = 10_000_000
	// Idle ends a run: the same call an hour later is a habit, not a loop.
	Idle = time.Hour

	maxStreams = 2000
)

// Finding is one sign of a loop. Would is what the alarm is to do once it is
// switched on: "line" or "ask".
type Finding struct {
	Sign      string `json:"sign"` // "repeat", "circle" or "spend"
	Would     string `json:"would"`
	SessionID string `json:"session_id,omitempty"`
	AgentID   string `json:"agent_id,omitempty"`
	Tool      string `json:"tool,omitempty"`
	Count     int    `json:"count,omitempty"`   // calls in the run or window
	Kinds     int    `json:"kinds,omitempty"`   // different calls in the window
	Seconds   int64  `json:"seconds,omitempty"` // from the first call of the run to this one
	Micros    int64  `json:"cost_usd_micros,omitempty"`
}

type key struct{ session, agent string }

// stream is what one agent did since the last message or new edit.
type stream struct {
	edits       [][32]byte // the last few different ones
	last        [32]byte
	n           int
	start, seen time.Time
	window      []call
	circled     int       // calls since the circle began, 0 outside one
	circleStart time.Time // its first call
}

type call struct {
	sum [32]byte
	at  time.Time
}

type spent struct {
	micros, next int64
	seen         time.Time
}

// Counter is safe for concurrent use. Its zero value is ready.
type Counter struct {
	mu      sync.Mutex
	streams map[key]*stream
	spend   map[string]*spent
	due     map[string]Finding // spend signs that TakeSpend has not given out
}

// Call counts one tool call. An edit starts the counts again, because the same
// call may now end differently. An edit that was refused, or that
// is one of the last few once more, counts like any other call: the agent goes
// back and forth.
func (c *Counter) Call(in *hook.Input, refused bool, now time.Time) []Finding {
	c.mu.Lock()
	defer c.mu.Unlock()
	k := key{in.SessionID, in.AgentID}
	h := digest(in)
	s := c.streams[k]
	if s == nil || now.Sub(s.seen) > Idle {
		if c.streams == nil {
			c.streams = map[key]*stream{}
		}
		room(c.streams, func(s *stream) time.Time { return s.seen })
		s = &stream{}
		c.streams[k] = s
	}
	switch in.ToolName {
	case "Edit", "MultiEdit", "Write", "NotebookEdit":
		if !refused && !slices.Contains(s.edits, h) {
			*s = stream{edits: append(s.edits[max(0, len(s.edits)-Edits+1):], h)}
		}
	}
	if s.n == 0 || h != s.last {
		s.last, s.n, s.start = h, 0, now
	}
	s.n++
	s.seen = now
	if len(s.window) == Window {
		s.window = append(s.window[:0], s.window[1:]...)
	}
	s.window = append(s.window, call{h, now})

	f := Finding{SessionID: in.SessionID, AgentID: in.AgentID, Tool: in.ToolName, Count: s.n}
	var out []Finding
	// 5, 20, then each doubling, so that a night of it is a few records.
	if s.n == Line || s.n >= Ask && s.n%Ask == 0 && power(s.n/Ask) {
		f.Sign, f.Would, f.Seconds = "repeat", "line", int64(now.Sub(s.start).Seconds())
		if s.n >= Ask {
			f.Would = "ask"
		}
		out = append(out, f)
	}
	kinds := map[[32]byte]bool{}
	for _, w := range s.window {
		kinds[w.sum] = true
	}
	// One call alone is a run and is counted above.
	if len(s.window) < Window || len(kinds) == 1 || len(kinds) > Few {
		s.circled = 0
		return out
	}
	if s.circled++; s.circled == 1 {
		s.circled, s.circleStart = Window, s.window[0].at
	}
	if s.circled%Window == 0 && power(s.circled/Window) {
		out = append(out, Finding{Sign: "circle", Would: "ask", SessionID: in.SessionID, AgentID: in.AgentID,
			Tool: in.ToolName, Count: s.circled, Kinds: len(kinds), Seconds: int64(now.Sub(s.circleStart).Seconds())})
	}
	return out
}

// Message says that a person wrote something: all counts of the session start
// again.
func (c *Counter) Message(session string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for k := range c.streams {
		if k.session == session {
			delete(c.streams, k)
		}
	}
	delete(c.spend, session)
}

// Spend adds what Claude Code says that a request cost.
func (c *Counter) Spend(session string, micros int64, now time.Time) {
	if session == "" || micros <= 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	s := c.spend[session]
	if s == nil {
		if c.spend == nil {
			c.spend = map[string]*spent{}
		}
		room(c.spend, func(s *spent) time.Time { return s.seen })
		s = &spent{next: SpendMicros}
		c.spend[session] = s
	}
	s.micros += min(micros, 1<<50) // a corrupt value must not wrap round
	s.seen = now
	if s.micros < s.next {
		return
	}
	for s.next <= s.micros && s.next < 1<<60 {
		s.next *= 2
	}
	if c.due == nil || len(c.due) >= maxStreams { // nobody takes them
		c.due = map[string]Finding{}
	}
	c.due[session] = Finding{Sign: "spend", Would: "line", SessionID: session, Micros: s.micros}
}

// TakeSpend gives the newest spend sign of a session, once.
func (c *Counter) TakeSpend(session string) []Finding {
	c.mu.Lock()
	defer c.mu.Unlock()
	f, ok := c.due[session]
	if !ok {
		return nil
	}
	delete(c.due, session)
	return []Finding{f}
}

// salt is new at each start, so that a hash can't be compared with guesses
// made elsewhere.
var salt = func() (b [32]byte) {
	_, _ = rand.Read(b[:]) // never fails
	return b
}()

// digest leaves out what does not change a command: the description, which
// the agent words anew each time, the time limit, and spaces around it.
func digest(in *hook.Input) [32]byte {
	b := []byte(in.ToolInput)
	var m map[string]json.RawMessage
	if json.Unmarshal(b, &m) == nil {
		switch in.AsBuiltin().ToolName {
		case "Bash", "PowerShell", "Monitor", "mcp__remote-devices__device_bash":
			delete(m, "description")
			delete(m, "timeout")
			delete(m, "timeout_ms")
			var cmd string
			if json.Unmarshal(m["command"], &cmd) == nil {
				m["command"], _ = json.Marshal(strings.TrimSpace(cmd))
			}
		}
		b, _ = json.Marshal(m) // sorts the names
	}
	return sha256.Sum256(slices.Concat(salt[:], []byte(in.ToolName+"\x00"), b))
}

func power(n int) bool { return n > 0 && n&(n-1) == 0 }

// room drops the entry that was quiet longest if m is full.
func room[K comparable, V any](m map[K]V, seen func(V) time.Time) {
	if len(m) < maxStreams {
		return
	}
	var oldest K
	var at time.Time
	for k, v := range m {
		if t := seen(v); at.IsZero() || t.Before(at) {
			oldest, at = k, t
		}
	}
	delete(m, oldest)
}
