// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package loop

import (
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/aiaiowe/sensor/internal/hook"
)

type rig struct {
	Counter
	now     time.Time
	refused bool
}

func (r *rig) call(agent, tool, input string) string {
	r.now = r.now.Add(10 * time.Second)
	out := ""
	for _, f := range r.Call(&hook.Input{SessionID: "s", AgentID: agent, ToolName: tool, ToolInput: json.RawMessage(input)}, r.refused, r.now) {
		out += fmt.Sprintf("%s:%s:%d:%d ", f.Sign, f.Would, f.Count, f.Kinds)
	}
	return out
}

func cmd(s string) string { return fmt.Sprintf(`{"command":%q}`, s) }

func want(t *testing.T, got, want string) {
	t.Helper()
	if got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestRepeat(t *testing.T) {
	r, got := &rig{now: time.Unix(1e9, 0)}, ""
	for i := range 100 {
		got += r.call("", "Bash", fmt.Sprintf(`{"command":"npm test","description":"try %d"}`, i))
	}
	want(t, got, "repeat:line:5:0 repeat:ask:20:0 repeat:ask:40:0 repeat:ask:80:0 ")
}

func TestWhatEndsARun(t *testing.T) {
	for name, between := range map[string]func(*rig){
		"edit":         func(r *rig) { r.call("", "Edit", fmt.Sprintf(`{"new_string":"%d"}`, r.now.Unix())) },
		"message":      func(r *rig) { r.Message("s") },
		"other call":   func(r *rig) { r.call("", "Bash", cmd("ls")) },
		"an hour idle": func(r *rig) { r.now = r.now.Add(Idle + time.Minute) },
	} {
		r, got := &rig{now: time.Unix(1e9, 0)}, ""
		for range 4 {
			for range 4 {
				got += r.call("", "Bash", cmd("npm test"))
			}
			between(r)
		}
		if got != "" {
			t.Errorf("%s: %q", name, got)
		}
	}
}

func TestAgentsCountApart(t *testing.T) {
	r, got := &rig{now: time.Unix(1e9, 0)}, ""
	for i := range 5 {
		got += r.call("a", "Read", `{"file_path":"x"}`)
		got += r.call("b", "Read", fmt.Sprintf(`{"file_path":"%d"}`, i))
	}
	want(t, got, "repeat:line:5:0 ")
}

func TestCircle(t *testing.T) {
	r, got := &rig{now: time.Unix(1e9, 0)}, ""
	for i := range 100 {
		got += r.call("", "Bash", cmd(fmt.Sprint(i%3)))
	}
	want(t, got, "circle:ask:30:3 circle:ask:60:3 ")
	r, got = &rig{now: time.Unix(1e9, 0)}, ""
	for i := range 60 {
		got += r.call("", "Bash", cmd(fmt.Sprint(i%5)))
	}
	want(t, got, "")
}

// The time must tell waiting from spinning.
func TestCircleHasItsTime(t *testing.T) {
	c, now := &Counter{}, time.Unix(1e9, 0)
	for i := range Window {
		now = now.Add(time.Minute)
		for _, f := range c.Call(&hook.Input{ToolName: "Bash", ToolInput: json.RawMessage(cmd(fmt.Sprint(i % 2)))}, false, now) {
			if f.Seconds != 29*60 {
				t.Error(f.Seconds)
			}
		}
	}
}

func TestEditsThatChangeNothing(t *testing.T) {
	r, got := &rig{now: time.Unix(1e9, 0)}, ""
	for range 10 {
		got += r.call("", "Edit", `{"old_string":"not there"}`)
	}
	want(t, got, "repeat:line:5:0 ")
	r, got = &rig{now: time.Unix(1e9, 0)}, ""
	for range 20 {
		got += r.call("", "Edit", `{"old_string":"not there"}`) + r.call("", "Bash", cmd("npm test"))
	}
	want(t, got, "circle:ask:30:2 ")
	r, got = &rig{now: time.Unix(1e9, 0)}, "" // there and back again
	for i := range 20 {
		got += r.call("", "Edit", fmt.Sprintf(`{"new_string":"%d"}`, i%2)) + r.call("", "Bash", cmd("npm test"))
	}
	want(t, got, "circle:ask:30:3 ")
	r, got = &rig{now: time.Unix(1e9, 0)}, "" // new edits are work
	for i := range 60 {
		got += r.call("", "Edit", fmt.Sprintf(`{"new_string":"%d"}`, i)) + r.call("", "Bash", cmd("npm test"))
	}
	want(t, got, "")
	if n := len(r.streams[key{"s", ""}].edits); n != Edits {
		t.Error("edits kept:", n)
	}
	r, got = &rig{now: time.Unix(1e9, 0), refused: true}, ""
	for i := range 30 {
		got += r.call("", "Bash", cmd("npm test"))
		if i%6 == 5 {
			got += r.call("", "Write", fmt.Sprintf(`{"content":"%d"}`, i%12))
		}
	}
	want(t, got, "repeat:line:5:0 repeat:line:5:0 repeat:line:5:0 repeat:line:5:0 circle:ask:30:3 repeat:line:5:0 ")
}

func TestWhatIsTheSameCall(t *testing.T) {
	for _, c := range []struct {
		tool, a, b string
		same       bool
	}{
		{"Bash", `{"command":"a && b","timeout":1}`, `{"description":"x","command":" a && b "}`, true},
		{"Bash", `{"command":"a","run_in_background":true}`, `{"command":"a"}`, false},
		{"Bash", `{"command":"a  b"}`, `{"command":"a b"}`, false},
		{"Monitor", `{"command":"a","timeout_ms":1}`, `{"command":"a","timeout_ms":2}`, true},
		{"mcp__workspace__bash", `{"command":"a","description":"x"}`, `{"command":"a","description":"y"}`, true},
		{"mcp__remote-devices__device_bash", `{"command":"a","timeout_ms":1}`, `{"command":"a"}`, true},
		{"mcp__jira__create", `{"title":"a","description":"x"}`, `{"title":"a","description":"y"}`, false},
		{"Read", `{"file_path":"a", "limit":1}`, `{"limit":1,"file_path":"a"}`, true},
	} {
		sum := func(in string) [32]byte { return digest(&hook.Input{ToolName: c.tool, ToolInput: json.RawMessage(in)}) }
		if (sum(c.a) == sum(c.b)) != c.same {
			t.Error(c)
		}
	}
	for _, in := range []string{"", "null", "[]", `{"command":7}`, `{"command":null}`} {
		digest(&hook.Input{ToolName: "Bash", ToolInput: json.RawMessage(in)})
	}
}

func TestSpend(t *testing.T) {
	r, got := &rig{now: time.Unix(1e9, 0)}, ""
	for range 45 {
		r.Spend("s", 1_000_000, r.now)
		for _, f := range r.TakeSpend("s") {
			got += fmt.Sprint(f.Micros/1e6, " ")
		}
	}
	want(t, got, "10 20 40 ")
	r.Message("s")
	r.Spend("s", 9_000_000, r.now)
	if r.TakeSpend("s") != nil {
		t.Error("a message did not start the sum again")
	}
	r.Spend("big", 1<<62, r.now)
	if f := r.TakeSpend("big"); len(f) != 1 || f[0].Micros <= 0 {
		t.Error("a corrupt amount", f)
	}
}

func TestMemoryIsBounded(t *testing.T) {
	c, now := &Counter{}, time.Unix(1e9, 0)
	for i := range 3 * maxStreams {
		now = now.Add(time.Second)
		s := fmt.Sprint(i)
		c.Call(&hook.Input{SessionID: s, ToolName: "Bash", ToolInput: json.RawMessage(`{}`)}, false, now)
		c.Spend(s, SpendMicros, now)
	}
	if len(c.streams) > maxStreams || len(c.spend) > maxStreams || len(c.due) > maxStreams {
		t.Error(len(c.streams), len(c.spend), len(c.due))
	}
	if c.streams[key{fmt.Sprint(3*maxStreams - 1), ""}] == nil {
		t.Error("dropped the newest")
	}
}

func BenchmarkCall(b *testing.B) {
	c, in := &Counter{}, &hook.Input{SessionID: "s", ToolName: "Bash", ToolInput: json.RawMessage(cmd("npm test"))}
	for b.Loop() {
		c.Call(in, false, time.Unix(1e9, 0))
	}
}
