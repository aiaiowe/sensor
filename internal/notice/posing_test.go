// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package notice

import (
	"encoding/json"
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
		"Tip":                Tip([]string{"x"}, Style{}),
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
		"opened":        {Remember: true, NewHosts: []string{"a"}, Opened: []string{"a"}},
		"opened once":   {NewHosts: []string{"a.example"}, Opened: []string{"a.example"}},
		"one opened":    {NewHosts: []string{"a", "b"}, Opened: []string{"b"}},
	} {
		copies["contact, "+name] = contact(res, "")
		res.Action, res.Hits = rules.ActionAsk, []rules.Hit{hosts}
		copies["Model, "+name] = Model(call, res, "ask")
	}
	at := rules.Hit{RuleID: rules.EgressGitOwner, Action: rules.ActionAsk, Reason: rules.Registry[rules.EgressGitOwner].Reason, Found: []rules.Trigger{{Kind: rules.KindOwner, Text: "github.com/acme  https://github.com/acme/x"}}}
	for name, res := range map[string]rules.Result{
		"owner":      {Remember: true, NewOwners: []string{"github.com/acme"}},
		"owner once": {NewOwners: []string{"github.com/acme"}},
		"no owner":   {},
	} {
		copies["owner, "+name] = owner(at, res)
		for _, why := range []string{"This makes a repository that anyone can read.", "The project's code would go to a place that AIAIOWE can't name.", "This changes where git sends code later, to an owner that you have not approved yet."} {
			h := at
			h.Shown = why
			copies["owner, "+name+", "+why] = owner(h, res)
		}
		res.Action, res.Hits = rules.ActionAsk, []rules.Hit{at}
		copies["Model, "+name] = Model(call, res, "ask")
		if s := owner(at, res); strings.Contains(s, "and remember github.com/acme so") != res.Remember || strings.Contains(s, "hosts trust github.com/acme") != (name == "owner once") {
			t.Errorf("%s: %s", name, s)
		}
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

// Where a Yes is not remembered, the question names the way to accept a host
// for good, if there is one.
func TestOpenedHostNamesTheWayOut(t *testing.T) {
	const way = "aiaiowe-sensor hosts trust a.example"
	for name, c := range map[string]struct {
		res  rules.Result
		want bool
	}{
		"once":       {rules.Result{NewHosts: []string{"a.example"}, Opened: []string{"a.example"}}, true},
		"remembered": {rules.Result{Remember: true, NewHosts: []string{"a.example"}, Opened: []string{"a.example"}}, false},
		"pattern":    {rules.Result{NewHosts: []string{"*.a.example"}, Opened: []string{"*.a.example"}}, false},
		"unreadable": {rules.Result{NewHosts: []string{"(unreadable)"}, Opened: []string{"(unreadable)"}}, false},
		"two":        {rules.Result{NewHosts: []string{"a.example", "b"}, Opened: []string{"a.example", "b"}}, false},
	} {
		s := contact(c.res, "")
		if strings.Contains(s, way) != c.want || strings.Contains(s, "hosts trust") != c.want || !strings.Contains(s, "its sandbox, if that is on, to this host") && !strings.Contains(s, "to these hosts") {
			t.Errorf("%s: %s", name, s)
		}
	}
}

// Our own word for an address that cannot be read is nothing odd.
func TestUnreadableHostIsShownPlainly(t *testing.T) {
	e, err := rules.New(rules.Config{})
	if err != nil {
		t.Fatal(err)
	}
	in, _ := json.Marshal(map[string]any{"command": "make", "allowed_domains": []string{"fix the login bug *"}})
	call := &hook.Input{HookEventName: hook.EventPreToolUse, ToolName: "Bash", ToolInput: in}
	res := e.Evaluate(call)
	for _, s := range []string{Model(call, res, "ask"), Person(call, res, "ask", Style{})} {
		if !strings.Contains(s, "(unreadable)") || strings.Contains(s, "hidden characters") || strings.Contains(s, "U+") || strings.Contains(s, "login") {
			t.Error(s)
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
