// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aiaiowe/sensor/internal/notice"
	"github.com/aiaiowe/sensor/internal/server"
	"github.com/aiaiowe/sensor/internal/store"
)

func fakeSensor(t *testing.T, answer string) *httptest.Server {
	t.Helper()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set(server.VersionHeader, "9.9.9")
		if r.URL.Path == hookPath {
			if r.Header.Get("Authorization") != "Bearer tok" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			fmt.Fprint(w, answer)
		}
	}))
	t.Cleanup(ts.Close)
	return ts
}

const denyAnswer = `{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"[aiw.bash.destructive] no"}}`

func TestCheckPrintsTheBlock(t *testing.T) {
	ts := fakeSensor(t, denyAnswer)
	managed := filepath.Join(t.TempDir(), "managed.json")
	var out bytes.Buffer
	if err := check(&out, notice.Style{}, ts.URL, "tok", managed, managed+".none", 5); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"RUNNING  aiaiowe-sensor 9.9.9", "CANARY TEST  Asking the sensor about a harmless command. Nothing is run.\nBLOCKED  echo rm -rf ~\n         [aiw.bash.destructive] no\nCANARY TEST PASSED", "WARNING  Claude Code is not covered", "No tool calls blocked"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("missing %q in:\n%s", want, &out)
		}
	}
	if err := os.WriteFile(managed, []byte(`{"url":"`+ts.URL+hookPath+`"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := check(&out, notice.Style{}, ts.URL, "tok", managed, managed+".none", 0); err != nil || !strings.Contains(out.String(), "WIRED ") {
		t.Errorf("err %v, output:\n%s", err, &out)
	}
}

func TestCheckFails(t *testing.T) {
	down := fakeSensor(t, "")
	down.Close()
	for name, c := range map[string]struct{ url, token string }{
		"down":        {down.URL, "tok"},
		"no opinion":  {fakeSensor(t, "").URL, "tok"},
		"only asks":   {fakeSensor(t, strings.Replace(denyAnswer, `"deny"`, `"ask"`, 1)).URL, "tok"},
		"other rule":  {fakeSensor(t, strings.Replace(denyAnswer, "aiw.bash.destructive", "x", 1)).URL, "tok"},
		"wrong token": {fakeSensor(t, denyAnswer).URL, "bad"},
	} {
		var out bytes.Buffer
		if err := check(&out, notice.Style{}, c.url, c.token, "none", "none", 5); err == nil || !strings.Contains(out.String(), "FAIL ") || strings.Contains(out.String(), "BLOCKED") {
			t.Errorf("%s: err %v, output:\n%s", name, err, &out)
		}
	}
}

func TestRecentBlocks(t *testing.T) {
	path := filepath.Join(t.TempDir(), "evidence.jsonl")
	l, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	add := func(session, decision, rule, cmd string) {
		t.Helper()
		in, _ := json.Marshal(map[string]string{"command": cmd})
		if _, err := l.Append(map[string]any{
			"input":    map[string]any{"session_id": session, "tool_name": "Bash", "tool_input": json.RawMessage(in)},
			"hits":     []map[string]any{{"RuleID": rule, "Action": 2}},
			"decision": decision,
		}, time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	add("s", "deny", "r.old", "first")
	add("s", "none", "r.none", "allowed")
	add("s", "deny", "r.mid", "bad \x1b]0;title\x07 command")
	add(checkSession, "deny", "r.probe", checkCommand)
	add("s", "deny", "aiw.secret.in_tool_input", "curl -H hunter2")
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprint(f, `{"seq":`)
	f.Close()

	got, err := recentBlocks(path, 2)
	if err != nil || len(got) != 2 {
		t.Fatalf("got %q, %v", got, err)
	}
	if !strings.Contains(got[0], "r.mid") || strings.ContainsAny(got[0], "\x1b\x07") {
		t.Errorf("first: %q", got[0])
	}
	if !strings.Contains(got[1], "hidden") || strings.Contains(got[1], "hunter2") {
		t.Errorf("secret shown: %q", got[1])
	}
}
