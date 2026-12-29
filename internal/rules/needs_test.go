// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package rules

import (
	"regexp"
	"slices"
	"testing"
)

func TestNeeds(t *testing.T) {
	for re, want := range map[string][]string{
		`ab|cd`: {"ab", "cd"}, `\bfoo(?:bar|baz)?x*`: {"foo"}, `(?i)abc`: nil, `[0-9]*>&[0-9-]|&>`: {"&>", ">&"},
		`(?:^|\s)\.(?:pem|p12)$`: {".p12", ".pem"}, `x*|abc`: nil, `(?:ab){0,2}`: nil, `(?:ab){1,2}`: {"ab"}, `a?b`: {"b"}, `(?:abc|b)`: {"b"}, `\w+`: nil,
	} {
		got := needs(regexp.MustCompile(re)).words
		slices.Sort(got)
		if !slices.Equal(got, want) {
			t.Errorf("%s: %q, want %q", re, got, want)
		}
	}
	for _, n := range []needed{fastSecretPath, fastHasBody, fastToOutput} {
		if len(n.words) == 0 {
			t.Errorf("no pieces for %s", n)
		}
	}
}

// Whatever a pattern finds holds one of its pieces.
func FuzzNeeds(f *testing.F) {
	for _, s := range []string{"cat ~/.ssh/id_rsa", "a .env b", "x.pem", "/proc/self/environ", "~/.npmrc", "Chromium/Login Data", "f() { do", "2>&1 &> x", "/etc/shadow", "Library/Keychains/x"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		for _, n := range []needed{fastSecretPath, fastHasBody, fastToOutput} {
			if n.MatchString(s) && !n.in(s) {
				t.Errorf("%q: found by %s, but no piece of it", s, n)
			}
		}
	})
}
