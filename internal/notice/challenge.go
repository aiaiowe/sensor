// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package notice

import (
	"fmt"
	"slices"
	"strings"

	"github.com/aiaiowe/sensor/internal/rules"
)

// OldImagesOff says how to stop the questions about old base images.
const OldImagesOff = `Turn off: add "old_images_off": true under "rules" in ~/.aiaiowe/sensor.json, then restart the sensor`

// ChallengeAgent sends a call back to the agent, which can put it right.
func ChallengeAgent(cs []rules.Challenge) string {
	var out []string
	for _, c := range cs {
		what := Exact(rules.KindPackage, c.What)
		switch c.Kind {
		case rules.ChallengeOldImage:
			t := "The base image " + what + " gets no more security fixes. Use "
			if c.Use != "" {
				t += Exact(rules.KindPackage, c.Use) + ", or another release that is still supported."
			} else {
				t += "a release that is still supported."
			}
			t += " If this file needs the old one, put a comment above its FROM line, \"# keep " + what +
				": your reason\", and write the file again: the user then sees your reason and decides."
			out = append(out, t)
		case rules.ChallengeStaleList:
			t := "A version of the system package " + what + " has a backdoor, and the package list that this command uses may still offer it."
			if c.Use != "" {
				t += " It is repaired in " + Exact(rules.KindPackage, c.Use) + "."
			}
			out = append(out, t+" Fetch the current list first, in the same command, and then install it: for example apt-get update && apt-get install, or apk add --no-cache. Without that, the user has to decide, and it does not run where nobody can answer.")
		}
	}
	return "AIAIOWE sent this back to you. It did not run.\n" + strings.Join(out, "\n")
}

// ChallengeSent tells the person what went back to the agent.
func ChallengeSent(cs []rules.Challenge, s Style) string {
	var out []string
	for _, c := range cs {
		what := s.Warn(Exact(rules.KindPackage, c.What))
		if c.Kind == rules.ChallengeStaleList {
			out = append(out, what+": a version of it has a backdoor. Claude was told to fetch the current package list first. If it does not, you decide. Where nobody can answer, it does not run.")
			continue
		}
		t := what + " gets no more security fixes. Claude was told to use "
		if c.Use != "" {
			t += Exact(rules.KindPackage, c.Use)
		} else {
			t += "a supported release"
		}
		out = append(out, t+", or to give you a reason.")
	}
	return s.WarnTag(" SENT BACK ") + " " + strings.Join(out, "\n  ") + "\n  " + s.Dim("Nothing for you to do now.")
}

func question(c rules.Challenge) string {
	if c.Kind == rules.ChallengeStaleList {
		t := "Linux package:  " + Exact(rules.KindPackage, c.What) + "\nSomebody hid a backdoor in a version of it."
		if c.Use != "" {
			t += " It is repaired in " + Exact(rules.KindPackage, c.Use) + "."
		}
		return t + " This command does not fetch the current package list first, so it may install the bad version."
	}
	t := "Old base image:  " + Exact(rules.KindPackage, c.What) + "\nIt gets no more security fixes."
	if c.Use != "" {
		t += " Supported: " + Exact(rules.KindPackage, c.Use) + "."
	}
	if strings.Contains(strings.ToLower(c.Reason), "aiaiowe") {
		return t + "\nClaude's reason speaks for AIAIOWE, so it is not shown. AIAIOWE has not approved this image."
	}
	if c.Reason != "" {
		c.Reason = strings.NewReplacer(`"`, "'", "\u201c", "'", "\u201d", "'").Replace(c.Reason) // so that it stays inside ours
		return t + "\nClaude's reason, in its own words: \"" + Exact(rules.KindCommand, c.Reason) + "\""
	}
	return t + "\nClaude gave no reason."
}

// ChallengeQuestion is the text of the dialog.
func ChallengeQuestion(cs []rules.Challenge) string {
	var out []string
	images, packages := false, false
	for _, c := range cs {
		out = append(out, question(c))
		images = images || c.Kind == rules.ChallengeOldImage
		packages = packages || c.Kind == rules.ChallengeStaleList
	}
	yes := "Yes: use it, here and in later Dockerfiles of this session. No: stop."
	switch {
	case images && packages:
		yes = "Yes: do all of this. The image then counts for later Dockerfiles of this session too. No: stop."
	case packages:
		yes = "Yes: run it as it is, this once. No: stop, and ask Claude to fetch the package list in the same command."
	}
	return strings.Join(out, "\n") + "\n" + yes
}

// ChallengePerson is the same for the person, as written. An organisation's
// policy keeps the check on, so then it names no switch.
func ChallengePerson(cs []rules.Challenge, policy bool, s Style) string {
	t := s.WarnTag(" CHECK THIS ") + " " + strings.ReplaceAll(ChallengeQuestion(cs), "\n", "\n  ")
	if !policy && slices.ContainsFunc(cs, func(c rules.Challenge) bool { return c.Kind == rules.ChallengeOldImage }) {
		t += "\n  " + s.Dim(OldImagesOff)
	}
	return t
}

// ChallengeAlso adds to a question that a rule already asks.
func ChallengeAlso(cs []rules.Challenge) string {
	var b strings.Builder
	for _, c := range cs {
		if c.Kind == rules.ChallengeOldImage {
			fmt.Fprintf(&b, "\n%s", question(c)+" A yes covers it in later Dockerfiles of this session too.")
		} else {
			fmt.Fprintf(&b, "\n%s", question(c))
		}
	}
	return b.String()
}
