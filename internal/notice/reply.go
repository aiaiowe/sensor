// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package notice

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/aiaiowe/sensor/internal/readable"
	"github.com/aiaiowe/sensor/internal/rules"
)

const maxSaid = 12 // lines of decoded text in a message

// reLogin finds a password in a web address.
var reLogin = regexp.MustCompile(`(://[^\s/:@]+):[^\s/@]+@`)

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

// FixPost asks the agent to correct a message that it already posted. The way
// out at the end keeps a false alarm from causing one edit after another.
func FixPost(fs []readable.Finding) string {
	var b strings.Builder
	b.WriteString("AIAIOWE: the message you just posted asks the person to use something they cannot read.\n")
	list(&b, fs, Style{})
	b.WriteString("It is already posted. Edit it once with edit_message, or post a short correction:\n" +
		"1. Write out what it says as normal text, word for word, with (secret) in place of any password, key or token.\n" +
		"2. Say in one sentence what it does.\n" +
		"3. Give a plain way to do the same by hand, if there is one.\n" +
		"If the encoded form is still needed, put it after that. Do not split it up or encode it another way. " +
		"If you see this again after the correction, tell the person in plain words what the text is, and leave it at that.")
	return b.String()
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
		raw := reLogin.ReplaceAllString(rules.RedactSecrets(f.Raw, "(secret)"), "$1:(secret)@")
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
		lines := Quote(wrap(strings.TrimSpace(reLogin.ReplaceAllString(rules.RedactSecrets(f.Says, "(secret)"), "$1:(secret)@"))))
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
