// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package help

import (
	"bytes"
	"strings"
	"testing"
)

// canary is wrong for every card there is: only "chowder" is on the word
// list. If it is ever accepted, the check is not checking.
const canary = ExampleWords

// Two versions of the sensor must read out the same words for a card.
func TestWordsStayTheSame(t *testing.T) {
	c := Card{bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, sealSize)}
	if got := c.Words(); got != "darkened rubber scoop utensil" {
		t.Errorf("the words changed: %s", got)
	}
}

func TestWords(t *testing.T) {
	_, k := person(t)
	_, k2 := person(t)
	c := k.Card()
	w := c.words(16) // cheap: TestWordsStayTheSame runs at full strength
	if len(strings.Fields(w)) != 4 {
		t.Fatal(w)
	}
	if !SameWords("  "+strings.ToUpper(strings.ReplaceAll(w, " ", "-"))+".", w) {
		t.Error("refused the right words")
	}
	f := strings.Fields(w)
	for _, typed := range []string{canary, "", strings.Join(f[:3], " "), w + " " + f[0], f[1] + " " + f[0] + " " + f[2] + " " + f[3] + " x"} {
		if SameWords(typed, w) {
			t.Errorf("accepted %q for %q", typed, w)
		}
	}
	// Either half of the card changes the words.
	for _, mixed := range []Card{{c.Sign, k2.Card().Seal}, {k2.Card().Sign, c.Seal}} {
		if mixed.words(16) == w {
			t.Error("a mixed card has the same words")
		}
	}
}
