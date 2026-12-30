// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package server

import (
	"encoding/json"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/aiaiowe/sensor/internal/hook"
	"github.com/aiaiowe/sensor/internal/notice"
)

// The loop alarm is silent: it changes no answer and sends nothing, and only
// the local log knows of it.
func TestLoopIsOnlyLogged(t *testing.T) {
	s, ts, spool, evPath, _ := newUsageRig(t)
	ask := func(path, event, extra string) string {
		req, _ := http.NewRequest("POST", ts.URL+path, strings.NewReader(`{"session_id":"s1","hook_event_name":"`+event+`"`+extra+`}`))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set(notice.Header, "cli;xterm;")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return string(b)
	}
	call := func() string {
		return ask("/v0/hook/pre-tool-use", "PreToolUse", `,"tool_name":"Bash","tool_input":{"command":"npm test"}`)
	}
	otlp := func(micros string) {
		b := `{"resourceLogs":[{"scopeLogs":[{"logRecords":[{"eventName":"claude_code.api_request","attributes":[` +
			`{"key":"session.id","value":{"stringValue":"s1"}},{"key":"cost_usd_micros","value":{"intValue":"` + micros + `"}}]}]}]}]}`
		if code := postOTLP(t, ts, "/v1/logs", []byte(b), nil); code != 200 {
			t.Fatal(code)
		}
	}
	first, calls := call(), 1
	again := func(n int) {
		for range n {
			calls++
			if got := call(); got != first {
				t.Fatalf("call %d drew another answer: %q", calls, got)
			}
		}
	}
	again(20) // signs at 5 and 20
	otlp("6000000")
	ask("/v0/hook/user-prompt-submit", "UserPromptSubmit", `,"prompt":"go on","source":"schedule_wakeup"`)
	otlp("6000000") // with the first: the wake-up was no message
	ask("/v0/hook/user-prompt-submit", "UserPromptSubmit", `,"prompt":"go on"`)
	again(4)
	ask("/v0/hook/post-tool-use", "PostToolUse", `,"tool_name":"AskUserQuestion","tool_input":{},"tool_response":{"answers":{"a":"b"}}`)
	again(4)
	ts.Close() // waits for the handlers, which log after they answer
	s.FlushUsage(true)
	if err := s.Evidence.Sync(); err != nil {
		t.Fatal(err)
	}

	b, err := os.ReadFile(evPath)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	kinds := map[string]int{}
	for line := range strings.Lines(string(b)) {
		var r struct{ Body evidenceBody }
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			t.Fatal(err)
		}
		kinds[r.Body.Kind]++
		for _, f := range r.Body.Loop {
			got = append(got, r.Body.Kind+" "+f.Sign+" "+f.Would)
		}
	}
	if s := strings.Join(got, ", "); s != "hook repeat line, hook repeat ask, usage spend line" {
		t.Errorf("logged %q", s)
	}
	// The number of records is sent, so a loop must not add any.
	if len(kinds) != 2 || kinds["hook"] != calls+2 || kinds["usage"] != 1 {
		t.Errorf("records: %v for %d calls", kinds, calls)
	}
	for _, w := range []string{"loop", "repeat", "spend"} {
		if strings.Contains(spool.String(), w) {
			t.Error("the finding left the machine")
		}
	}
}

func TestAnsweredQuestion(t *testing.T) {
	for body, want := range map[string]bool{
		`{"tool_response":{"answers":{"a":"Yes"}}}`:             true,
		`{"tool_response":{"answers":{}}}`:                      false,
		`{"tool_response":{"answers":{"a":"[No preference]"}}}`: false,
		`{"tool_response":{"answers":{"a":" "}}}`:               false,
		`{"tool_response":"skipped"}`:                           false,
		``:                                                      false,
	} {
		in := hook.Input{HookEventName: hook.EventPostToolUse, ToolName: "AskUserQuestion"}
		if answeredQuestion(&in, []byte(body)) != want {
			t.Error(body)
		}
	}
}
