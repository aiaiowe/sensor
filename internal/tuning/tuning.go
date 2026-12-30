// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

// Package tuning measures a change of the rules on the calls that this machine
// really made. A person marks questions and blocks in the evidence log as
// needed or not, and Replay lets this version's rules judge the logged calls
// again. Nothing is run, and nothing leaves the machine.
package tuning

import (
	"bufio"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/aiaiowe/sensor/internal/hook"
	"github.com/aiaiowe/sensor/internal/origin"
	"github.com/aiaiowe/sensor/internal/rules"
	"github.com/aiaiowe/sensor/internal/store"
	"github.com/aiaiowe/sensor/internal/watch"
)

// Call is one tool call in the log, with what was decided about it then.
type Call struct {
	Seq     uint64
	Time    time.Time
	Hash    string // of the log record: the key of a verdict
	Input   *hook.Input
	Hits    []rules.Hit
	Scripts []rules.Script
	// Projects are project settings that nobody had accepted.
	Projects []rules.ProjectSettings
	Version  string // of the sensor; empty before it was logged
	// Passed is what the call handed to an MCP server; nil if nobody looked.
	Passed *origin.Note
}

// Read calls f for each tool call in the log at path, oldest first, leaving
// out the session skip. Only one call at a time is in memory.
func Read(path, skip string, f func(*Call)) error {
	// Tail takes a missing file for an empty one. Here that would look like a
	// log in which nothing changed.
	if _, err := os.Stat(path); err != nil {
		return err
	}
	return (&watch.Tail{Path: path}).Poll(func(line []byte) {
		var rec store.Record
		var b struct {
			Kind    string         `json:"kind"`
			Input   *hook.Input    `json:"input"`
			Hits    []rules.Hit    `json:"hits"`
			Scripts []rules.Script `json:"scripts"`
			Version string         `json:"sensor_version"`

			Projects []rules.ProjectSettings `json:"project_settings"`
			Passed   *origin.Note            `json:"passed"`
		}
		// A damaged line is verify-evidence's job.
		if json.Unmarshal(line, &rec) != nil || json.Unmarshal(rec.Body, &b) != nil {
			return
		}
		if b.Kind != "hook" || b.Input == nil || b.Input.HookEventName != hook.EventPreToolUse || b.Input.SessionID == skip {
			return
		}
		f(&Call{rec.Seq, rec.Time, rec.Hash, b.Input, b.Hits, b.Scripts, b.Projects, b.Version, b.Passed})
	})
}

// elsewhere are the rules that answer from something other than the call: the
// feed, the hosts and projects a person accepted, the organisation's lists.
// All of that may have changed since, so a new answer says nothing about the
// rules.
func elsewhere(id string) bool {
	switch id {
	case rules.EgressUnknownHost, rules.EgressGitOwner, rules.SecretInPush, rules.BashCommandOrigin, rules.MCPUnapproved, rules.EndpointSpoofActive, rules.SandboxLeave, rules.SandboxProject:
		return true
	}
	return strings.HasPrefix(id, "aiw.intel.") || strings.HasPrefix(id, "aiw.policy.")
}

// Stopped are the rules that asked or refused, sorted, and the strongest
// answer among them.
func Stopped(hits []rules.Hit) (ids []string, top rules.Action) {
	for _, h := range hits {
		if h.Action >= rules.ActionAsk {
			ids = append(ids, h.RuleID)
			top = max(top, h.Action)
		}
	}
	slices.Sort(ids)
	return slices.Compact(ids), top
}

// Judged is what one call drew then, and what it draws from Replay's rules.
type Judged struct {
	*Call
	Was, Now         []string
	WasTop, NowTop   rules.Action
	Moved            bool // a file that the command runs is not what it was
	Weaker, Stricter bool
}

// Replay judges a logged call again.
func Replay(e *rules.Engine, c *Call) Judged {
	in := *c.Input
	// Claude Code's environment is not in the log. Most people set none of
	// the three variables, so that is what a replay takes.
	in.Env = hook.Env{Known: true}
	res := e.Evaluate(&in)
	own := func(hits []rules.Hit) []rules.Hit {
		return slices.DeleteFunc(slices.Clone(hits), func(h rules.Hit) bool {
			// These two also speak about a project's settings, which are not
			// read again. The log does not say which of the two it was.
			return elsewhere(h.RuleID) || len(c.Projects) > 0 && (h.RuleID == rules.GuardAgentSettings || h.RuleID == rules.EndpointRedirect)
		})
	}
	j := Judged{Call: c}
	j.Was, j.WasTop = Stopped(own(c.Hits))
	j.Now, j.NowTop = Stopped(own(res.Hits))
	j.Weaker = j.NowTop < j.WasTop
	j.Stricter = j.NowTop > j.WasTop
	if j.Weaker || j.Stricter {
		j.Moved = moved(c, res.Scripts, e.SkipScript)
	}
	return j
}

// moved looks at the files, not only at the two lists: a version that no
// longer reads a script has a shorter list, and that is a change of the rules.
func moved(c *Call, now []rules.Script, skip func(string) bool) bool {
	for _, s := range c.Scripts {
		if s.SHA256 != "" && !slices.ContainsFunc(now, func(n rules.Script) bool { return n.Path == s.Path && n.SHA256 == s.SHA256 }) && !s.Same(skip) {
			return true
		}
	}
	for _, n := range now {
		if slices.ContainsFunc(c.Scripts, func(s rules.Script) bool { return s.Path == n.Path }) {
			continue
		}
		// Not read then. The file may not have been there yet.
		if fi, err := os.Stat(n.Path); err != nil || fi.ModTime().After(c.Time) {
			return true
		}
	}
	return false
}

// Verdict is a person's word on one question or block.
type Verdict struct {
	Hash   string    `json:"hash"` // of the log record
	Seq    uint64    `json:"seq"`
	Needed bool      `json:"needed"`
	At     time.Time `json:"at"`
}

// Verdicts reads the file at path. The last word on a call counts. No file
// means no verdicts.
func Verdicts(path string) (map[string]Verdict, error) {
	out := map[string]Verdict{}
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return out, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for n := 1; sc.Scan(); n++ {
		var v Verdict
		if err := json.Unmarshal(sc.Bytes(), &v); err != nil || v.Hash == "" {
			return nil, fmt.Errorf("%s, line %d: %w", path, n, cmp.Or(err, errors.New("no hash")))
		}
		out[v.Hash] = v
	}
	return out, sc.Err()
}

// Save adds verdicts to the file at path. It holds no text of a call.
func Save(path string, vs ...Verdict) error {
	if len(vs) == 0 {
		return nil
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	w := bufio.NewWriter(f)
	enc := json.NewEncoder(w)
	for _, v := range vs {
		err = cmp.Or(err, enc.Encode(v))
	}
	return cmp.Or(err, w.Flush(), f.Close())
}
