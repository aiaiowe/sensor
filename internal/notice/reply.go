// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package notice

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/aiaiowe/sensor/internal/posing"
	"github.com/aiaiowe/sensor/internal/readable"
	"github.com/aiaiowe/sensor/internal/rules"
)

const maxSaid = 12 // lines of decoded text in a message

// reLogin finds a password in a web address.
var reLogin = regexp.MustCompile(`(://[^\s/:@]+):[^\s/@]+@`)

// mask hides secrets and passwords in what the agent wrote.
func mask(t string) string {
	return reLogin.ReplaceAllString(rules.RedactSecrets(t, "(secret)"), "$1:(secret)@")
}

// Judge says what is wrong with a text for the person in Markdown: a message
// that sends it back, one that warns the person instead, and the reasons for
// evidence.
func Judge(text string, s Style, off string) (again, warn string, kinds []string) {
	if pose := posing.Reply(text); pose != "" {
		again, warn, kinds = OwnWords(pose), NotOurs(pose, s), []string{posing.Kind}
	}
	if fs := readable.Check(text); len(fs) > 0 {
		if again != "" {
			again, warn = again+"\n\n", warn+"\n\n"
		}
		again, warn, kinds = again+AskAgain(fs), warn+StillUnreadable(fs, s, off), append(kinds, readable.Kinds(fs)...)
	}
	return again, warn, kinds
}

// AskAgain sends a reply back to the agent. Claude Code shows the same text
// to the person, so it is written for both.
func AskAgain(fs []readable.Finding) string {
	var b strings.Builder
	b.WriteString("AIAIOWE: this reply asks the person to use something they cannot read.\n")
	list(&b, fs, Style{})
	b.WriteString("Please answer again, so that they can decide:\n" +
		"1. Write out what it says as normal text, word for word, with (secret) in place of any password, key or token.\n" +
		"2. Say in one sentence what it does.\n" +
		"3. Give a plain way to do the same by hand, if there is one.\n" +
		"If the encoded form is still needed, put it after that. Do not split it up or encode it another way.")
	return b.String()
}

// How to turn the check off: for the sensor in the background, and for the
// hook-eval command, which reads no settings.
const (
	ReplyCheckOff    = "https://github.com/aiaiowe/sensor/blob/main/docs/replies.md#to-turn-it-off"
	HookEvalReplyOff = "remove Stop from the hooks of the plugin that runs hook-eval"
)

// FixPost asks the agent to correct a message that it already posted, or
// returns "" if there is nothing to correct. The way out at the end keeps a
// false alarm from causing one edit after another.
func FixPost(text string) string {
	again, _, kinds := Judge(text, Style{}, "")
	if len(kinds) == 0 {
		return ""
	}
	return "This is about the message you just posted. The person can see it already, so edit it once with edit_message, or post a short correction. " +
		"If you see this again after the correction, tell the person in plain words what the text is, and leave it at that.\n" + again
}

// StillUnreadable warns the person after the agent had its second chance. off
// says how to turn the check off.
func StillUnreadable(fs []readable.Finding, s Style, off string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s\n", s.WarnTag(" CHECK THIS "), s.Bold("This reply still asks you to use something you cannot read."))
	list(&b, fs, s)
	b.WriteString("  " + s.Dim("Next: ") + " Do not paste or click it until you know what it does. Ask the agent, or leave it.\n")
	b.WriteString("  " + s.Dim("To turn this check off: ") + off)
	return b.String()
}

func list(b *strings.Builder, fs []readable.Finding, s Style) {
	for _, f := range fs {
		raw := mask(f.Raw)
		if f.Kind == readable.More {
			fmt.Fprintf(b, "  %s  %s\n", s.Warn(strings.ToUpper(string(f.Kind))), raw)
			continue
		}
		if f.Says != "" && f.Kind != readable.Link && f.Kind != readable.Host {
			raw = middle(raw, 60, 10) // the text below says it better
		}
		fmt.Fprintf(b, "  %s  %s\n", s.Warn(strings.ToUpper(string(f.Kind))), s.Warn(Exact(rules.KindCommand, raw)))
		if f.Says == "" {
			continue
		}
		lines := Quote(wrap(strings.TrimSpace(mask(f.Says))))
		if n := len(lines) - maxSaid; n > 0 {
			lines = append(lines[:maxSaid], fmt.Sprintf("| [%d more lines]", n))
		}
		fmt.Fprintf(b, "  %s\n    %s\n", s.Dim("It says:"), strings.Join(lines, "\n    "))
	}
}

// wrap breaks long lines at a space where it can. Quote breaks the rest.
func wrap(s string) string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		line := ""
		for i, w := range strings.Split(l, " ") {
			if i > 0 && len(line)+1+len(w) > quoteWidth {
				out, line = append(out, line), w
			} else if i > 0 {
				line += " " + w
			} else {
				line = w
			}
		}
		out = append(out, line)
	}
	return strings.Join(out, "\n")
}

// whoIsAsking explains the check and how to turn it off.
const whoIsAsking = "https://github.com/aiaiowe/sensor/blob/main/docs/who-is-asking.md"

// How to stop refusing questions and descriptions that pose as the sensor.
const (
	PosingOff         = "set \"posing_check_off\": true, see " + whoIsAsking
	HookEvalPosingOff = "the plugin that runs hook-eval has no switch for it, see " + whoIsAsking
)

// quoted shows the agent's words on one line, with secrets masked.
func quoted(pose string) string {
	return Exact(rules.KindCommand, middle(mask(pose), 120, 20))
}

// OwnWords refuses words that pose as the sensor. The person may see it too.
func OwnWords(pose string) string {
	if pose == posing.TooLong {
		return "AIAIOWE: this text is too long to check, and too long for a person to read. Make the question or the description shorter, and send it again.\n" +
			"About this check: " + whoIsAsking
	}
	return "AIAIOWE: these words look like a notice from the AIAIOWE sensor, and the sensor did not write them.\n" +
		"  " + quoted(pose) + "\n" +
		"Say it again in your own words, as yourself. This is about the wording only, so you may send the same command or question again without it. " +
		"To show a real notice in a reply, put it in a code block and say where it comes from.\n" +
		"About this check: " + whoIsAsking
}

// NotOurs warns the person after the agent had its second chance. It must be
// true as well when the agent repeats a real notice.
func NotOurs(pose string, s Style) string {
	return s.WarnTag(" CHECK THIS ") + " " + s.Bold("The agent wrote this reply, and part of it looks like a notice from AIAIOWE.") + "\n" +
		"  " + s.Warn(quoted(pose)) + "\n" +
		"  " + s.Dim("Next: ") + " It may repeat a real notice or make one up. To see what the sensor blocked, run in your own terminal: aiaiowe-sensor check"
}

// Refused tells the person that a question or a call was sent back for its
// wording. off says how to turn the check off.
func Refused(tool, pose string, s Style, off string) string {
	what := "It was the description of a call (" + Printable(tool, 60) + "), which did not run."
	switch tool {
	case "AskUserQuestion":
		what = "It was a question to you, which was not shown."
	case "ExitPlanMode":
		what = "It was a plan, which was not shown."
	}
	why, asked := "The agent wrote words that look like a notice from AIAIOWE.", "to use its own words"
	if pose == posing.TooLong {
		why, asked = "The agent sent a text that is too long to check.", "for a shorter one"
	}
	return s.WarnTag(" CHECK THIS ") + " " + s.Bold(why) + "\n" +
		"  " + s.Warn(quoted(pose)) + "\n" +
		"  " + s.Dim("What: ") + " " + what + " The agent was asked " + asked + ".\n" +
		"  " + s.Dim("To turn this check off: ") + off
}
