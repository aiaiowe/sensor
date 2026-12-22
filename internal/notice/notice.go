// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

// Package notice writes the message a person sees when the sensor stops,
// questions or notices something. Colour is added only for a terminal: the
// words always carry the meaning on their own.
package notice

import (
	"encoding/json"
	"fmt"
	"strings"
	"unicode"

	"github.com/aiaiowe/sensor/internal/hook"
	"github.com/aiaiowe/sensor/internal/rules"
)

// Header tells the sensor where Claude Code shows its output. The managed
// settings fill it from Claude Code's environment (TermValue).
const Header = "X-Aiaiowe-Term"

// TermEnv are the variables behind Header.
var TermEnv = []string{"CLAUDE_CODE_ENTRYPOINT", "TERM", "NO_COLOR"}

// TermValue is the header's template in the managed settings.
const TermValue = "$CLAUDE_CODE_ENTRYPOINT;$TERM;$NO_COLOR"

// ColourFor reads a Header value. Colour needs Claude Code's own terminal
// interface ("cli"): IDEs, the desktop app and scripts would show the codes
// as text. A missing or odd value means plain.
func ColourFor(v string) bool {
	p := strings.Split(v, ";")
	return len(p) == 3 && p[0] == "cli" && p[1] != "" && p[1] != "dumb" && !strings.HasPrefix(p[1], "$") &&
		(p[2] == "" || p[2] == "$NO_COLOR")
}

// Style paints text, or leaves it alone when Colour is false.
type Style struct{ Colour bool }

func (s Style) paint(code, t string) string {
	if !s.Colour {
		return t
	}
	return "\x1b[" + code + "m" + t + "\x1b[0m"
}

// Bad, Warn, Good, Bold and Dim style text; the Tag forms are solid labels.
func (s Style) Bad(t string) string     { return s.paint("1;31", t) }
func (s Style) Warn(t string) string    { return s.paint("1;33", t) }
func (s Style) Good(t string) string    { return s.paint("1;32", t) }
func (s Style) Bold(t string) string    { return s.paint("1", t) }
func (s Style) Dim(t string) string     { return s.paint("2", t) }
func (s Style) BadTag(t string) string  { return s.paint("1;37;41", t) }
func (s Style) WarnTag(t string) string { return s.paint("1;30;43", t) }

// Person is the message for the person at the keyboard. decision is "deny",
// "ask", "block" (a prompt) or "none" (noticed, not stopped).
func Person(in *hook.Input, res rules.Result, decision string, s Style) string {
	var b strings.Builder
	what := "tool call"
	if in.HookEventName == hook.EventUserPromptSubmit {
		what = "prompt"
	}
	switch decision {
	case "deny", "block":
		fmt.Fprintf(&b, "%s %s\n", s.BadTag(" BLOCKED "), s.Bold("AIAIOWE stopped this "+what+". It did not run."))
	case "ask":
		fmt.Fprintf(&b, "%s %s\n", s.WarnTag(" CHECK THIS "), s.Bold("AIAIOWE wants you to decide on this "+what+"."))
	default:
		fmt.Fprintf(&b, "%s %s\n", s.WarnTag(" WARNING "), s.Bold("AIAIOWE noticed something in this "+what+". It was not stopped."))
	}
	if t := subject(in, res); t != "" {
		fmt.Fprintf(&b, "  %s %s\n", s.Dim("What: "), t)
	}
	for _, h := range shown(res) {
		colour := s.Warn
		if h.Action == rules.ActionDeny {
			colour = s.Bad
		}
		fmt.Fprintf(&b, "  %s %s\n", s.Dim("Why:  "), h.Reason)
		fmt.Fprintf(&b, "  %s %s %s\n", s.Dim("Rule: "), colour(h.RuleID), s.Dim(fmt.Sprintf("(severity %d of 100)", h.Severity)))
		a := rules.Advice[h.RuleID]
		if h.RuleID == rules.EgressUnknownHost && decision == "ask" {
			fmt.Fprintf(&b, "  %s %s\n", s.Dim("Host: "), contact(res))
		}
		if a != "" {
			fmt.Fprintf(&b, "  %s %s\n", s.Dim("Next: "), a)
		}
	}
	b.WriteString("  " + s.Dim("Logged on this machine. See recent blocks: aiaiowe-sensor check"))
	return b.String()
}

// NoRetry tells the agent not to look for a way round a block.
const NoRetry = " Do not retry this in another form. Tell the user what you were trying to do and let them decide."

// Model is the reason given to the agent, and shown in the permission
// dialog. Always plain text.
func Model(res rules.Result, decision string) string {
	var parts []string
	for _, h := range shown(res) {
		t := h.Reason + " [" + h.RuleID + "]"
		if h.RuleID == rules.EgressUnknownHost && decision == "ask" {
			parts = append(parts, contact(res)+" ["+h.RuleID+"]")
			continue
		}
		if a := rules.Advice[h.RuleID]; a != "" && decision == "ask" {
			t += " " + a
		}
		parts = append(parts, t)
	}
	t := strings.Join(parts, " ")
	if decision == "deny" {
		t += NoRetry
	}
	return t
}

// contact asks about hosts the way ssh does on first contact: it names them
// and says what each answer does.
func contact(res rules.Result) string {
	hosts := HostList(res.NewHosts)
	switch {
	case res.Remember:
		it := "this host"
		if len(res.NewHosts) > 1 {
			it = "these hosts"
		}
		return "First contact with " + hosts + ". Yes: allow, and remember " + it + " so later calls pass. No: stop."
	case res.Unverified:
		return "This contacts " + hosts + " in a way that cannot prove it is the real host, so any earlier approval does not count. Yes: allow this call only. No: stop."
	}
	return "This contacts " + hosts + ", which you have not approved. Yes: allow this call only. No: stop."
}

// HostList joins host names for display. They come from the agent's command.
func HostList(hosts []string) string {
	var out []string
	for i, h := range hosts {
		if i == 8 {
			out = append(out, fmt.Sprintf("and %d more", len(hosts)-i))
			break
		}
		out = append(out, Printable(h, 80))
	}
	return strings.Join(out, ", ")
}

// Remembered confirms an approval that was kept.
func Remembered(hosts []string, s Style) string {
	return s.Good("REMEMBERED") + " AIAIOWE will not ask about " + HostList(hosts) + " again. Undo: aiaiowe-sensor hosts forget " + Printable(hosts[0], 80)
}

// shown are the hits that led to the decision.
func shown(res rules.Result) []rules.Hit {
	var out []rules.Hit
	for _, h := range res.Hits {
		if h.Action >= res.Action {
			out = append(out, h)
		}
	}
	return out
}

// subject names what was stopped, without repeating a secret.
func subject(in *hook.Input, res rules.Result) string {
	for _, h := range res.Hits {
		if h.RuleID == rules.SecretInToolInput || h.RuleID == rules.SecretInPrompt {
			return "(hidden: it holds a secret)"
		}
	}
	if in.HookEventName != hook.EventPreToolUse {
		return ""
	}
	var t struct {
		Command  string `json:"command"`
		FilePath string `json:"file_path"`
		Path     string `json:"path"`
		URL      string `json:"url"`
	}
	_ = json.Unmarshal(in.ToolInput, &t)
	name := Printable(in.ToolName, 60)
	for _, v := range []string{t.Command, t.FilePath, t.Path, t.URL} {
		if v != "" {
			return name + ": " + Printable(v, 160)
		}
	}
	return name
}

// Printable keeps agent-written text from driving the terminal.
func Printable(s string, limit int) string {
	r := []rune(strings.Map(func(r rune) rune {
		switch {
		case r == '\n' || r == '\t':
			return ' '
		case !unicode.IsPrint(r):
			return -1
		}
		return r
	}, s))
	if len(r) > limit {
		return string(r[:limit]) + "..."
	}
	return string(r)
}
