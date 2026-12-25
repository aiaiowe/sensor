// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package help

import (
	"strings"
	"unicode"

	"github.com/aiaiowe/sensor/internal/words"
)

// ExampleWords is what people are shown as an example. It is safe to print:
// only "chowder" is on the word list, so it can never be right for a card.
const ExampleWords = "new england clam chowder"

// IsExample reports whether someone typed the example back.
func IsExample(typed string) bool { return letters(typed) == letters(ExampleWords) }

// Words are the four words a person reads aloud to show that a card is
// theirs. They come from this card alone. Words made from both people's cards
// would let someone in the middle search both sides at once.
func (c Card) Words() string { return c.words(words.Cost) }

func (c Card) words(cost int) string {
	return words.Four(c.bytes(), context+"card words\n", cost)
}

// SameWords compares what a person typed with a card's words, by the letters
// alone: nobody can hear a capital, a space or a hyphen.
func SameWords(typed, words string) bool { return words != "" && letters(typed) == letters(words) }

func letters(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsLetter(r) {
			return unicode.ToLower(r)
		}
		return -1
	}, s)
}
