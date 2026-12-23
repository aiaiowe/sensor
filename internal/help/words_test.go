// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package help

import (
	"bytes"
	"encoding/hex"
	"strings"
	"testing"
)

// canary is wrong for every card there is: only "chowder" is on the word
// list. If it is ever accepted, the check is not checking.
const canary = ExampleWords

// The published vectors of RFC 7914, section 12, that have p = 1.
func TestScryptVectors(t *testing.T) {
	for _, c := range []struct {
		password, salt string
		n, r           int
		want           string
	}{
		{"", "", 16, 1, "77d6576238657b203b19ca42c18a0497f16b4844e3074ae8dfdffa3fede21442fcd0069ded0948f8326a753a0fc81f17e8d3e0fb2e0d3628cf35e20c38d18906"},
		{"pleaseletmein", "SodiumChloride", 16384, 8, "7023bdcb3afd7348461c06cd81fd38ebfda8fbba904f8e3ea9b543f6545da1f2d5432955613f0fcf62d49705242a9af9e61e85dc0d651e40dfcf017b45575887"},
	} {
		got, err := scrypt([]byte(c.password), []byte(c.salt), c.n, c.r, 64)
		if err != nil || hex.EncodeToString(got) != c.want {
			t.Errorf("%q: %x %v", c.password, got, err)
		}
	}
}

// Two versions of the sensor must read out the same words for a card.
func TestWordsStayTheSame(t *testing.T) {
	c := Card{bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, sealSize)}
	if got := c.Words(); got != "darkened rubber scoop utensil" {
		t.Errorf("the words changed: %s", got)
	}
}

func TestWords(t *testing.T) {
	list := strings.Fields(wordText)
	seen := map[string]bool{}
	for _, w := range list {
		if seen[w] || w != strings.ToLower(w) {
			t.Errorf("bad word %q", w)
		}
		seen[w] = true
	}
	if len(list) != 7776 || seen["clam"] || !seen["chowder"] {
		t.Fatal(len(list))
	}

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
