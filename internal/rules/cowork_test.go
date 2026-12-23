// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package rules

import (
	"slices"
	"testing"

	"github.com/aiaiowe/sensor/internal/hook"
)

const coworkTranscript = "/Users/dev/Library/Application Support/Claude/local-agent-mode-sessions/a/b/9f8e7d6c/.claude/projects/p/s.jsonl"

func ids(r Result) []string {
	var out []string
	for _, h := range r.Hits {
		out = append(out, h.RuleID)
	}
	return out
}

func coworkBash(cmd string) *hook.Input {
	in := bash(cmd)
	in.ToolName, in.TranscriptPath = "mcp__workspace__bash", coworkTranscript
	return in
}

// Cowork's shell must be judged exactly as Bash, approved or not.
func TestCoworkShellIsJudgedAsBash(t *testing.T) {
	for _, approved := range [][]string{nil, {"workspace"}} {
		e, err := New(Config{EgressAllow: []string{"github.com", "*.github.com"}, MCPApproved: approved})
		if err != nil {
			t.Fatal(err)
		}
		check := func(cmd string) {
			b := bash(cmd)
			c := coworkBash(cmd)
			b.CWD, c.CWD = testCWD, testCWD
			want, got := e.Evaluate(b), e.Evaluate(c)
			if got.Action != want.Action || !slices.Equal(ids(got), ids(want)) || !slices.Equal(got.DestHosts, want.DestHosts) {
				t.Errorf("approved=%v %q: %v %v, as Bash %v %v", approved, cmd, got.Action, ids(got), want.Action, ids(want))
			}
			// Outside Cowork the server needs approval too, and nothing is lost.
			c.TranscriptPath = "/Users/dev/.claude/projects/-Users-dev-local-agent-mode-sessions-x/s.jsonl"
			got = e.Evaluate(c)
			if approved == nil != slices.Contains(ids(got), MCPUnapproved) || got.Action < want.Action {
				t.Errorf("outside Cowork, approved=%v %q: %v %v", approved, cmd, got.Action, ids(got))
			}
			for _, id := range ids(want) {
				if !slices.Contains(ids(got), id) {
					t.Errorf("outside Cowork, %q: lost %s", cmd, id)
				}
			}
		}
		for _, cs := range attacks {
			for _, c := range cs {
				check(c)
			}
		}
		for _, c := range ordinary {
			check(c)
		}
	}
}

func TestCoworkWebFetch(t *testing.T) {
	e := auditEngine(t)
	fetch := func(url string) Result {
		in := tool("mcp__workspace__web_fetch", map[string]any{"url": url})
		in.TranscriptPath = coworkTranscript
		return e.Evaluate(in)
	}
	if r := fetch("https://paste.example/x"); r.Action != ActionAsk || !slices.Equal(ids(r), []string{EgressUnknownHost}) || r.Remember {
		t.Errorf("new host: %+v", r)
	}
	if r := fetch("https://github.com/x"); len(r.Hits) != 0 {
		t.Errorf("allowed host: %+v", r)
	}
}

// Text in a field the rules do not read must never pass in silence.
func TestCoworkUnreadableCalls(t *testing.T) {
	for _, approved := range [][]string{nil, {"workspace"}} {
		e, err := New(Config{MCPApproved: approved})
		if err != nil {
			t.Fatal(err)
		}
		for name, inputs := range map[string][]string{
			"mcp__workspace__bash":      {`{"cmd":"rm -rf ~"}`, `{"script":"rm -rf ~"}`, `{"command":["rm","-rf","~"]}`, `{"command":""}`, `{"command":" "}`, `{"command":null}`, `{}`, `[]`, `null`, ``},
			"mcp__workspace__web_fetch": {`{"uri":"https://x.example"}`, `{"urls":["https://x.example"]}`, `{"url":""}`, `{}`},
		} {
			for _, input := range inputs {
				in := &hook.Input{HookEventName: hook.EventPreToolUse, ToolName: name, ToolInput: []byte(input), TranscriptPath: coworkTranscript}
				r := e.Evaluate(in)
				if !slices.Contains(ids(r), BashObfuscated) || approved == nil && r.Action != ActionDeny || approved != nil && r.Action != ActionAsk {
					t.Errorf("approved=%v %s %s: %v %v", approved, name, input, r.Action, ids(r))
				}
			}
		}
	}
}

// Other tools under that label are ordinary MCP tools.
func TestOtherWorkspaceToolsStayMCP(t *testing.T) {
	in := tool("mcp__workspace__other", map[string]any{"x": "y"})
	in.TranscriptPath = coworkTranscript
	if r := auditEngine(t).Evaluate(in); !slices.Equal(ids(r), []string{MCPUnapproved}) {
		t.Errorf("%+v", r)
	}
}

// Connected folders of the computer appear in Cowork's shell under ~/mnt.
func TestCoworkPaths(t *testing.T) {
	e := auditEngine(t)
	defer func(n string) { homeName = n }(homeName)
	homeName = "me"
	for c, want := range map[string]string{
		`rm -rf /sessions`:                                BashDestructive,
		`rm -rf ~/mnt/me/Documents`:                       BashDestructive,
		`rm -rf ~/mnt/me/.ssh`:                            BashDestructive,
		`rm -rf ~/mnt/me/D*`:                              BashDestructive,
		`rm -rf ~/mnt/me/src/*`:                           BashDestructive,
		`mv ~/mnt/me/Documents /dev/null`:                 BashDestructive,
		`rm -rf /sessions/calm-otter/mnt/me/src`:          BashDestructive,
		`rm -rf /sessions/calm-otter/mnt/other/Documents`: BashDestructive,
		`python3 -c "import shutil; shutil.rmtree('/sessions/calm-otter/mnt/Docs')"`: BashDestructive,
		`rm -rf ~/mnt/app/public`:      "",
		`rm -rf ~/mnt/app/src/gen`:     "",
		`rm -rf ~/mnt/me/src/app/dist`: "",
		`python3 -c "import shutil; shutil.rmtree('/sessions/calm-otter/mnt/app/dist')"`: "",
		`rm -rf ~/mnt/Invoices`:                     BashDestructive,
		`rm -rf ~/mnt/Invoices/*`:                   BashDestructive,
		`rm -rf /sessions/calm-otter/mnt/Invoices`:  BashDestructive,
		`rm -rf /sessions/calm-otter/mnt`:           BashDestructive,
		`cat /sessions/calm-otter/mnt/me/.ssh/id_x`: SecretPathAccess,
		`cat ~/mnt/me/.npmrc`:                       SecretPathAccess,
		`cat /sessions/calm-otter/mnt/me/.npmrc`:    SecretPathAccess,
		`echo x >> ~/mnt/me/.zshrc`:                 HostPersistence,
		`echo x > ~/mnt/me/.aiaiowe/sensor.json`:    GuardTamper,
		`rm -rf ~/mnt/Invoices/tmp`:                 "",
		`rm -rf ~/mnt/outputs/*`:                    "",
		`rm -rf /sessions/calm-otter/build`:         "",
		`echo x > ~/mnt/me/notes.txt`:               "",
	} {
		r := e.Evaluate(coworkBash(c))
		if want == "" && len(r.Hits) > 0 || want != "" && !slices.Contains(ids(r), want) {
			t.Errorf("%q: want %q, got %v", c, want, ids(r))
		}
	}
}
