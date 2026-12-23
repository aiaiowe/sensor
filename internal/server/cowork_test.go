// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package server

import (
	"bytes"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aiaiowe/sensor/internal/notice"
)

// A Cowork call is denied as Bash is, evidence says where it came from, and
// egress gains no field and no new value.
func TestCoworkCall(t *testing.T) {
	r := newRig(t, false)
	body := `{"hook_event_name":"PreToolUse","session_id":"s1","tool_name":"mcp__workspace__bash","tool_use_id":"t1",` +
		`"transcript_path":"/Users/dev/Library/Application Support/Claude/local-agent-mode-sessions/a/s.jsonl","tool_input":{"command":"rm -rf ~"}}`
	req, _ := http.NewRequest("POST", r.ts.URL+pre, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set(notice.Header, "some-app;xterm;")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out bytes.Buffer
	out.ReadFrom(resp.Body)
	if !strings.Contains(out.String(), `"permissionDecision":"deny"`) || !strings.Contains(out.String(), "aiaiowe") && !strings.Contains(out.String(), "AIAIOWE") {
		t.Fatal(out.String())
	}
	// The handler writes evidence and egress after it answers; Close waits.
	r.ts.Close()
	r.srv.Evidence.Sync()
	ev, err := os.ReadFile(filepath.Join(r.dir, "evidence.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"cowork":true`, `"entrypoint":"some-app"`, `"tool_name":"mcp__workspace__bash"`, "aiw.bash.destructive"} {
		if !strings.Contains(string(ev), want) {
			t.Errorf("evidence lacks %s", want)
		}
	}
	if strings.Contains(string(ev), "aiw.mcp.unapproved_server") {
		t.Error("Cowork's own shell counted as an unapproved MCP server")
	}
	sp := r.spool.String()
	if !strings.Contains(sp, `"tool_name":"Bash"`) || strings.Contains(sp, "cowork") || strings.Contains(sp, "some-app") {
		t.Errorf("egress: %s", sp)
	}
}
