// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package rules

import (
	"regexp"
	"regexp/syntax"
	"testing"
)

// branches writes out every branch of a pattern: each alternative, each
// optional part with and without, each repeat zero times and once, and the
// first letter of each class.
func branches(t *testing.T, re *syntax.Regexp) []string {
	switch re.Op {
	case syntax.OpLiteral:
		return []string{string(re.Rune)}
	case syntax.OpCharClass:
		return []string{string(re.Rune[:1])}
	case syntax.OpAnyChar, syntax.OpAnyCharNotNL:
		return []string{"x"}
	case syntax.OpEmptyMatch, syntax.OpBeginText, syntax.OpEndText:
		return []string{""}
	case syntax.OpCapture, syntax.OpPlus:
		return branches(t, re.Sub[0])
	case syntax.OpStar, syntax.OpQuest:
		return append([]string{""}, branches(t, re.Sub[0])...)
	case syntax.OpAlternate:
		var all []string
		for _, s := range re.Sub {
			all = append(all, branches(t, s)...)
		}
		return all
	case syntax.OpConcat:
		all := []string{""}
		for _, s := range re.Sub {
			var next []string
			for _, tail := range branches(t, s) {
				for _, head := range all {
					next = append(next, head+tail)
				}
			}
			all = next
		}
		return all
	}
	t.Fatalf("a kind of pattern this test does not know: %v in %s", re.Op, re)
	return nil
}

// pathRule looks for a word before it tries a pattern. A branch without any of
// the words would never be found.
func TestPathWordsAreNeeded(t *testing.T) {
	for name, c := range map[string]struct {
		re    *regexp.Regexp
		words []string
	}{
		"guard": {reGuardPath, guardPathWords}, "privilege": {rePrivPath, privPathWords},
		"persistence": {rePersistPath, persistPathWords}, "agent": {reAgentPath, agentPathWords},
	} {
		tree, err := syntax.Parse(c.re.String(), syntax.Perl)
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, s := range branches(t, tree) {
			if !c.re.MatchString(s) { // "(?:^|/)x" also gives "x" behind other text
				continue
			}
			n++
			if !hasAny(s, c.words...) {
				t.Errorf("%s: %q has none of the words %q", name, s, c.words)
			}
		}
		if n < 9 {
			t.Errorf("%s: only %d branches", name, n)
		}
		t.Logf("%s: %d branches", name, n)
	}
}
