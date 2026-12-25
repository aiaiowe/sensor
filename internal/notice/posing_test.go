// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package notice

import (
	"strings"
	"testing"

	"github.com/aiaiowe/sensor/internal/hook"
	"github.com/aiaiowe/sensor/internal/posing"
	"github.com/aiaiowe/sensor/internal/readable"
	"github.com/aiaiowe/sensor/internal/rules"
)

// Every notice, copied word for word into a reply, must be found. A change of
// our wording that internal/posing does not know fails here.
func TestEveryNoticeIsKnownToPosing(t *testing.T) {
	copies := map[string]string{
		"Remembered":         Remembered([]string{"docs.example"}, Style{}),
		"RememberedProject":  RememberedProject("/home/u/x", Style{}),
		"AskAgain":           AskAgain([]readable.Finding{{Kind: readable.Base64, Raw: "ZXhwb3J0", Says: "x"}}),
		"StillUnreadable":    StillUnreadable([]readable.Finding{{Kind: readable.Base64, Raw: "ZXhwb3J0", Says: "x"}}, Style{}, ReplyCheckOff),
		"OwnWords":           OwnWords("x"),
		"OwnWords, too long": OwnWords(posing.TooLong),
		"Refused, too long":  Refused("Bash", posing.TooLong, Style{}, PosingOff),
		"NotOurs":            NotOurs("x", Style{}),
		"Refused":            Refused("Bash", "x", Style{}, PosingOff),
		"Refused question":   Refused("AskUserQuestion", "x", Style{}, PosingOff),
	}
	call := &hook.Input{HookEventName: hook.EventPreToolUse, ToolName: "Bash", ToolInput: []byte(`{"command":"x"}`)}
	prompt := &hook.Input{HookEventName: hook.EventUserPromptSubmit}
	for id, d := range rules.Registry {
		for _, a := range []rules.Action{rules.ActionAsk, rules.ActionDeny} {
			res := rules.Result{Action: a, Hits: []rules.Hit{{RuleID: id, Action: a, Severity: d.Severity, Reason: d.Reason, Found: []rules.Trigger{{Kind: rules.KindCommand, Text: "x"}}}}}
			copies["Person "+id+" "+a.String()] = Person(call, res, a.String(), Style{})
			copies["Person, prompt "+id] = Person(prompt, res, "block", Style{})
			copies["Person, noticed "+id] = Person(prompt, res, "none", Style{})
			copies["Model "+id+" "+a.String()] = Model(call, res, a.String())
		}
	}
	hosts := rules.Hit{RuleID: rules.EgressUnknownHost, Action: rules.ActionAsk, Found: []rules.Trigger{{Kind: rules.KindHost, Text: "docs.example"}}}
	for name, res := range map[string]rules.Result{
		"first contact": {Remember: true, NewHosts: []string{"a"}},
		"unverified":    {Unverified: true, NewHosts: []string{"a", "b"}},
		"other":         {NewHosts: []string{"a"}},
	} {
		copies["contact, "+name] = contact(res)
		res.Action, res.Hits = rules.ActionAsk, []rules.Hit{hosts}
		copies["Model, "+name] = Model(call, res, "ask")
	}
	for name, s := range copies {
		if posing.Reply(s) == "" {
			t.Errorf("%s can be copied: %s", name, s)
		}
		if posing.Reply("```\n"+s+"\n```") != "" {
			t.Errorf("%s may be shown in a code block", name)
		}
	}
}

func TestPosingMasksSecrets(t *testing.T) {
	token := "ghp_" + strings.Repeat("a1B2", 9)
	fake := "**BLOCKED** AIAIOWE stopped this tool call. Use " + token + " at https://me:Sup3rS3cret@git.example/a"
	again, warn, _ := Judge(fake, Style{}, "")
	for name, s := range map[string]string{"again": again, "warn": warn, "refused": Refused("Bash", posing.Reply(fake), Style{}, "")} {
		if strings.Contains(s, "a1B2a1B2") || strings.Contains(s, "Sup3r") || !strings.Contains(s, "me:(secret)@") {
			t.Errorf("%s: %s", name, s)
		}
	}
}
