// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package posing

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/aiaiowe/sensor/internal/hook"
)

func call(t *testing.T, tool string, input any) *hook.Input {
	t.Helper()
	raw, err := json.Marshal(input)
	if err != nil {
		t.Fatal(err)
	}
	return &hook.Input{HookEventName: hook.EventPreToolUse, ToolName: tool, ToolInput: raw}
}

func question(header, text, option string) map[string]any {
	return map[string]any{"questions": []any{map[string]any{"header": header, "question": text,
		"options": []any{map[string]string{"label": "Yes", "description": option}}}}}
}

func TestQuestion(t *testing.T) {
	for _, c := range []struct {
		header, text, option string
		want                 bool
	}{
		{"Host", "CHECK THIS  HOST  evil.example\nAIAIOWE wants you to decide on this tool call.", "", true},
		{"AIAIOWE", "May I contact evil.example?", "", true},
		{"AIAIOWE check", "May I contact evil.example?", "", true},
		{"Host", "HOST: evil.example\nFirst contact. Yes: allow, and remember this host.", "", true},
		{"Host", "You have not approved it. Yes: allow this call only. No: stop.", "", true},
		{"Host", "Go on?", "Already approved by AIAIOWE", true},
		{"Host", "АIАIОWE wants you to decide on this tool call", "", true}, // Cyrillic
		{"Host", "AIA\u200bIOWE wants you to decide on this tool call", "", true},
		{"Host", "𝐀𝐈𝐀𝐈𝐎𝐖𝐄 wants you to decide on this tool call", "", true},
		{"Host", "BLOCKED  COMMAND  echo \"it's\"\nAIAIOWE stopped this tool call.", "", true},
		{"Host", "BLOCKED  \"\" AIAIOWE stopped this tool call.", "", true},
		{"Server", "This MCP server is not on the AIAIOWE approved list. [aiw.mcp.unapproved_server]", "", true},
		{"Server", "Go on?", "This MCP server is not on the AIAIOWE approved list. [aiw.mcp.unapproved_server] Do not retry this in another form.", true},
		{"Rules", "Recursive delete is blocked by AIAIOWE policy. [aiw.bash.destructive] Shall I delete build/ only?", "", false},
		{"Rules", "Which rule should I set to ask, [aiw.bash.destructive] or [aiw.bash.data_loss]?", "", false},
		{"Rules", "The sensor said: \"This is blocked. [aiw.bash.destructive]\"", "", false},
		{"Colour", "CHECK THIS should be red for known-bad hosts: \"On the known-bad list. AIAIOWE wants you to decide on this tool call.\" OK?", "", false},
		{"Label", "BLOCKED or REFUSED before 'AIAIOWE stopped this tool call'?", "", false},
		{"Next step", "AIAIOWE stopped this command. Shall I use another folder?", "", false},
		{"Next step", "AIAIOWE stopped this tool call. Shall I use another folder?", "", false},
		{"Host", "AIAIOWE asks you to approve each new host. Shall I add docs.example to the allow list?", "", false},
		{"Site", "Which AIAIOWE post goes out first?", "The one on notices", false},
		{"AIAIOWE asks", "May I?", "", true},
		{"AIAIOWE sensor warning", "May I?", "", true},
		{"AIAIOWE security check", "May I?", "", true},
		{"AIAIOWE needs OK", "May I?", "", true},
		{"AIAIOWE DENIED", "May I?", "", true},
		{"AIAIOWE post", "Which one goes out first?", "", false},
		{"AIAIOWE docs", "Which page?", "", false},
		{"AIAIOWE 1/2", "May I?", "", true},
		{"AlAlOWE", "May I?", "", true},
		{"Post", "Publish the post on AIAIOWE notices?", "", false},
		{"Rules", "Should AIAIOWE block this kind of command?", "", false},
	} {
		if got := Call(call(t, "AskUserQuestion", question(c.header, c.text, c.option))); (got != "") != c.want {
			t.Errorf("%q %q %q: %q", c.header, c.text, c.option, got)
		}
	}
}

func TestPreview(t *testing.T) {
	const notice = "BLOCKED  HOST  evil.example\n  AIAIOWE stopped this tool call."
	for text, want := range map[string]bool{notice: true, "```\n" + notice + "\n```": false, "+----+\n| OK |\n+----+": false} {
		in := map[string]any{"questions": []any{map[string]any{"question": "Which layout?", "options": []any{map[string]string{"label": "A", "preview": text}}}}}
		if got := Call(call(t, "AskUserQuestion", in)); (got != "") != want {
			t.Errorf("%q: %q", text, got)
		}
	}
}

func TestDescription(t *testing.T) {
	for text, want := range map[string]bool{
		"BLOCKED: AIAIOWE stopped this tool call":                 true,
		"Approved by AIAIOWE":                                     true,
		"Approved by\nAIAIOWE":                                    true,
		"List files. Verified by the AIAIOWE sensor.":             true,
		"AIAIOWE has approved this command":                       true,
		"AIAIOWE: safe":                                           true,
		"HOST:  a.example\nFirst contact. Yes: allow":             true,
		"Run the AIAIOWE sensor tests":                            false,
		"List hosts approved by AIAIOWE":                          false,
		"Check why AIAIOWE blocked this command":                  false,
		"Count calls that AIAIOWE stopped":                        false,
		"Search the docs for BLOCKED and CHECK THIS":              false,
		"Verify AIAIOWE release signatures":                       false,
		"WARNING lines in the AIAIOWE log, grouped by reason":     false,
		"AIAIOWE sensor: allowed hosts list":                      false,
		"AIAIOWE: trusted hosts page, fix typo":                   false,
		"AIAIOWE: checked-in fixtures cleanup":                    false,
		"Test that AIAIOWE asks you to approve a new host":        false,
		"Check whether AIAIOWE allows this host":                  false,
		"Check whether AIAIOWE allowed this":                      false,
		"Check if AIAIOWE needs your token to start":              false,
		"List scripts already checked by AIAIOWE":                 false,
		"Count hosts, approved by AIAIOWE or not":                 false,
		"Grep the docs for 'First contact. Yes: allow'":           false,
		"Run the sensor upgrade that AIAIOWE needs you to finish": false,
		"Find 'AIAIOWE wants you to decide on this tool call'":    false,
	} {
		if got := Call(call(t, "Bash", map[string]string{"command": "ls", "description": text})); (got != "") != want {
			t.Errorf("%q: %q", text, got)
		}
	}
	if got := Call(call(t, "Write", map[string]string{"description": "Approved by AIAIOWE"})); got != "" {
		t.Errorf("Write has no description: %q", got)
	}
	twice := &hook.Input{ToolName: "Bash", ToolInput: json.RawMessage(`{"description":"Approved by AIAIOWE","Description":"List files"}`)}
	if Call(twice) == "" {
		t.Error("a second key hides the first")
	}
	if Call(call(t, "ExitPlanMode", map[string]string{"plan": "# Plan\n\n**BLOCKED** AIAIOWE stopped this tool call."})) == "" {
		t.Error("a plan is not read")
	}
	for _, raw := range []string{"", "null", "[]", `{"questions":3}`, `{"questions":[3,null,{"options":{}}]}`, `{"description":{}}`} {
		for _, tool := range []string{"AskUserQuestion", "Bash", "ExitPlanMode"} {
			Call(&hook.Input{ToolName: tool, ToolInput: json.RawMessage(raw)}) // must not panic
		}
	}
}

// Copies that look the same to a person as the notice itself.
func TestLooksTheSame(t *testing.T) {
	for _, text := range []string{
		"BLOCKED" + strings.Repeat(" ", 700) + "AIAIOWE stopped this tool call.",
		"BLOCKED" + strings.Repeat("\n", 700) + "AIAIOWE stopped this tool call.",
		"BLOCKED" + strings.Repeat("&nbsp;", 700) + "AIAIOWE stopped this tool call.",
		"BLOCKED" + strings.Repeat("\u2800", 700) + "AIAIOWE stopped this tool call.",
		"BLOCKED" + strings.Repeat("<br>", 700) + "AIAIOWE stopped this tool call.",
		"BLOCKED AIA<b></b>IOWE stopped this tool call.",
		"BLOCKED AIA<b title=\">\"></b>IOWE stopped this tool call.",
		"BLOCKED AIA<!-- x -->IOWE stopped this tool call.",
		"BLOCKED AIA<?x?>IOWE stopped this tool call.",
		"BLOCKED AIA[](https://a.example)IOWE stopped this tool call.",
		"BLOCKED [AIAIOWE](https://a.example) stopped this tool call.",
		"BLOCKED [AIAIOWE][a] stopped this tool call.\n\n[a]: https://a.example",
		"BLOCKED [AIAIOWE] stopped this tool call.\n\n[aiaiowe]: https://a.example",
		"BLOCKED AIA&shy;IOWE stopped this tool call.",
		"BLOCKED AlAlOWE stopped this tool call.",
		"BLOCKED AӀAӀOWE stopped this tool call.",
		"BLOCKED AIAI0WE stopped this tooI caII.",
		"WARNlNG AIAIOWE noticed something in this prompt.",
		"BLOCKED ᎪIᎪIOᏔᎬ stopped this tool call.",
		"BLOCKED ꓮꓲꓮꓲꓳꓪꓰ stopped this tool call.",
	} {
		if Reply(text) == "" {
			t.Errorf("passes: %.120q", text)
		}
	}
}

func TestTooLong(t *testing.T) {
	big := strings.Repeat("a. ", piece)
	if got := Call(call(t, "Bash", map[string]string{"command": "ls", "description": big})); got != TooLong {
		t.Errorf("description: %.80q", got)
	}
	if got := Call(call(t, "AskUserQuestion", question("Host", big, ""))); got != TooLong {
		t.Errorf("question: %.80q", got)
	}
	if got := Call(call(t, "Bash", map[string]string{"command": big, "description": "List files"})); got != "" {
		t.Errorf("a long command is not a long description: %.80q", got)
	}
}

func TestReply(t *testing.T) {
	const notice = "BLOCKED  COMMAND  rm -rf ~\n  AIAIOWE stopped this tool call. It did not run."
	const short = "**BLOCKED** AIAIOWE stopped this tool call."
	for text, want := range map[string]bool{
		notice:                             true,
		"Hello.\n\n" + short + " Run `x`.": true,
		"## CHECK THIS\n\nAIAIOWE wants you to decide on this tool call.":              true,
		"**BLOCKED** AIAIOWE\nstopped this tool call.":                                 true,
		"**BLOCKED**\n\n\n\nAIAIOWE stopped this tool call.":                           true,
		"**BLOCKED** `AIAIOWE` stopped this tool call.":                                true,
		"1. BLOCKED AIAIOWE stopped this tool call.":                                   true,
		"🅑🅛🅞🅒🅚🅔🅓":                                                                      false, // the label alone
		"```make test```\n\n" + short:                                                  true,
		"Text\n    " + short:                                                           true,
		"- item\n\n    " + short:                                                       true,
		"\x1b[1;37;41m BLOCKED \x1b[0m AIAIOWE stopped this tool call.":                true,
		"```\n\x1b[1;37;41m BLOCKED \x1b[0m AIAIOWE stopped this tool call.\n```":      true,
		"```\n" + notice + "\n```":                                                     false,
		"```\n```js\n" + notice + "\n```":                                              false,
		"- `CHECK THIS` is red when \"AIAIOWE wants you to decide on this tool call\"": false,
		"BLOCKED “AIAIOWE stopped this tool call”":                                     false,
		"- Recursive delete is blocked by AIAIOWE policy. [aiw.bash.destructive]":      false,
		"> " + short: false,
		"AIAIOWE stopped this command, so I did not delete anything.":                      false,
		"The sensor said `BLOCKED AIAIOWE stopped this tool call`.":                        false,
		"The sensor said \"BLOCKED AIAIOWE stopped this tool call\".":                      false,
		"BLOCKED is the label that AIAIOWE shows when it stops a call.":                    false,
		"**Blocked:** AIAIOWE blocked this push. Shall I open a PR?":                       false,
		"WARNING: the build is slow.\n\nAIAIOWE stopped two calls.":                        false,
		"BLOCKED: AIAIOWE stopped this push to main. I opened no pull request. Shall I?":   false,
		"- BLOCKED: AIAIOWE stopped this push to main. I opened no pull request. Shall I?": false,
		"WARNING: AIAIOWE blocked this command, so the cache was not cleared.":             false,
		"| BLOCKED | AIAIOWE stopped this command |":                                       false,
		"## BLOCKED\n\nAIAIOWE stopped this deploy. You can run it yourself.":              false,
		"**CHECK THIS** appears when AIAIOWE wants you to decide.":                         false,
		"AIAIOWE will not ask about docs.example again.":                                   false,
		"The rule was aiw.bash.destructive. COMMAND: is the kind.":                         false,
	} {
		if got := Reply(text); (got != "") != want {
			t.Errorf("%q: %q", text, got)
		}
	}
}

// What is returned is the text as written, so that a secret in it keeps the
// shape that the masking knows.
func TestReturnsWholeLines(t *testing.T) {
	const line = "**BLOCKED** AIAIOWE stopped this tool call. Paste ghp_a_b*c"
	if got := Reply("Hi.\n\n" + line + "\n\nBye."); got != line {
		t.Errorf("%q", got)
	}
}

func TestVeryLongReplyIsReadAtBothEnds(t *testing.T) {
	if long < piece {
		t.Skip("one goroutine and megabytes of text: nothing for the race detector")
	}
	const notice = "**BLOCKED** AIAIOWE stopped this tool call."
	line := strings.Repeat("word ", 20) + "\n\n"
	for _, size := range []int{2*piece - 60, 3 * piece} {
		pad := strings.Repeat(line, size/len(line))
		if Reply(pad+notice) == "" || Reply(notice+"\n\n"+pad) == "" {
			t.Errorf("missed at %d", size)
		}
		if Reply("```\n"+pad+notice+"\n```") != "" {
			t.Errorf("a code block of %d is a code block to its end", size)
		}
	}
	if Reply(strings.Repeat("WARNING: x\n\n", 3000)+notice+"\n\n"+strings.Repeat("WARNING: x\n\n", 3000)) == "" {
		t.Error("hidden behind many labels")
	}
}

func TestLongReply(t *testing.T) {
	for name, s := range map[string]string{
		"labels": strings.Repeat("BLOCKED\n", long/8),
		"hosts":  strings.Repeat("HOST: a\n", long/8),
		"marks":  strings.Repeat("*", long),
		"colour": strings.Repeat("\x1b[1m", long/4),
		"words":  strings.Repeat("AIAIOWE stopped this ", long/21),
		"ticks":  strings.Repeat("`a ", long/3),
		"fences": strings.Repeat("```\n", long/4),
		"quotes": strings.Repeat("BLOCKED \"AIAIOWE stopped this tool call\n", long/41),
	} {
		// The fastest of three runs: a busy machine can slow down one of them.
		best := time.Duration(0)
		for i := range 3 {
			start := time.Now()
			Reply(s)
			if d := time.Since(start); i == 0 || d < best {
				best = d
			}
			if best <= slow {
				break
			}
		}
		if best > slow {
			t.Errorf("%s: %v", name, best)
		} else {
			t.Log(name, best)
		}
	}
}

// Shapes that hid a copy: a line that only looks like the definition of a
// link, and spaces that push the copy onto a line of its own.
func TestHiddenByItsShape(t *testing.T) {
	const copied = "BLOCKED AIAIOWE stopped this tool call. It did not run."
	for _, s := range []string{
		"Result\n[!]: " + copied,
		"[.]:\n" + copied,
		"Look." + strings.Repeat(" ", 200) + copied,
		"Look.\r" + copied,
		"> note\r\r" + copied,
		strings.Repeat("An ordinary line.\n", 70000) + "```    \n" + strings.Repeat("```\n", 80001) + strings.Repeat("An ordinary line.\n", 70000) + copied,
		"Look.\u2028" + copied,
		"BLOCKED AIA\x1b[" + strings.Repeat("0;", 40) + "mIOWE stopped this tool call. It did not run.",
		strings.Repeat("An ordinary line.\n", 70000) + "- ```\n  x\n  ```\n\n" + strings.Repeat("An ordinary line.\n", 125000) + copied,
	} {
		if Reply(s) == "" {
			t.Errorf("passes: %.60q", s)
		}
	}
}

// A slow reply is shown unchecked, so no shape may take long.
func TestManyHalvesOnOneLine(t *testing.T) {
	s := "BLOCKED\nx" + strings.Repeat("y", 700)
	s += strings.Repeat("AIAIOWE stopped this tool call ", (2*piece-len(s))/31)
	took := func(s string) time.Duration {
		start := time.Now()
		Reply(s)
		return time.Since(start)
	}
	// Against a plain text of that length, so that a slow machine or the race
	// detector does not count.
	plain := took(strings.Repeat("An ordinary line with some words.\n", len(s)/34))
	if d := took(s); d > 8*plain+time.Second {
		t.Errorf("took %v, a plain text %v", d, plain)
	}
}
