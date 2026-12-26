// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package rules

import (
	"regexp"
	"strings"
	"unicode/utf8"
)

// A scrambled script holds no long encoded text. A tool, an obfuscator, has
// taken every name and text apart so that nobody can read it. A minifier makes
// code short, and an obfuscator makes it longer, so it leaves signs that
// neither a person nor a minifier writes. Each sign counts by itself and in
// whole numbers, not as a share of the file, because attackers put scrambled
// code in front of an ordinary library.

// How often a sign must be there. In 70,000 ordinary files the highest was 1
// name, 1 parsed look-up, no nested one, no odd sum, and 3 escaped letters in JavaScript.
const (
	minHexNames  = 8   // _0x3f2a
	minParsed    = 4   // parseInt(f(0x1a)), which sorts the table of texts
	minNested    = 4   // a[f(0x1a)] or a[t[0x1a]], where a person writes a.name
	minOddSums   = 4   // a- -0x1b, where a person writes a+27
	minEscaped   = 20  // letters written as \x61
	minSymbols   = 500 // characters of code without a letter or a digit
	minAlikeUses = 20  // O0O0OO0, IlIlIl
	minAlike     = 5   // different ones
	// minScrambled is the length of the shortest code worth a look.
	minScrambled = 100
)

// scrambled finds code that an obfuscator wrote. what says by which sign, and
// at is where the first one stands.
func scrambled(lang, s string) (what string, at int, ok bool) {
	if len(s) < minScrambled {
		return "", 0, false
	}
	js := isJavaScript(lang)
	if n, at := hexNames(s); n >= minHexNames {
		return "names like _0x12ab", at, true
	}
	if ok, at := alikeNames(s); ok {
		return "names of O and 0 or l and 1", at, true
	}
	if !js {
		return "", 0, false
	}
	if at := packerAt(s); at >= 0 {
		return "a packer", at, true
	}
	if at, ok := onlySymbols(s); ok {
		return "code without letters", at, true
	}
	if n, at := escapedLetters(s); n >= minEscaped {
		return "letters written as numbers", at, true
	}
	if at := turnsTable(s); at >= 0 {
		return "a list of texts that it shuffles", at, true
	}
	if strings.Count(s, "- -0x") >= minOddSums {
		return "numbers written as sums", strings.Index(s, "- -0x"), true
	}
	if n, at := parsedLookups(s); n >= minParsed {
		return "a number in place of each text", at, true
	}
	if n, at := nestedLookups(s); n >= minNested {
		return "a number in place of each text", at, true
	}
	return "", 0, false
}

var (
	rePackerBody = regexp.MustCompile(`\bp\s*\.\s*replace\s*\(\s*new\s+RegExp\b`)
	// reRunsText is something that runs text, and not the start of a string.
	reRunsText = regexp.MustCompile("(?:^|[^\"'`\\w]|\\[\\s*[\"'`])(?:eval|execScript|Function|constructor|setTimeout|setInterval|runInThisContext|runInNewContext|runInContext|_compile|Script)\\b")
)

// packerAt finds code that a packer has written. A tool that unpacks such code
// holds the first line of it, or samples, in a string, a pattern or a comment.
// Those count only with the part that puts the words back. A string counts
// only if it is handed to something, as in f("..."), or if something in the
// file runs text.
func packerAt(s string) int {
	const head, most = "(p,a,c,k,e,", 800
	// What stands before the match, on its line: quotes of each kind and a
	// comment. block is a comment over several lines.
	var quotes [3]int
	slashes, block := false, false
	line := 0
	if !strings.Contains(s, head) {
		return -1
	}
	bodies := rePackerBody.FindAllStringIndex(s, -1)
	runs := len(bodies) > 0 && reRunsText.MatchString(s)
	for i, seen := 0, 0; ; {
		k := strings.Index(s[i:], head)
		if k < 0 {
			return -1
		}
		i += k
		before := strings.TrimSuffix(strings.TrimSuffix(s[:i], "function"), "eval(")
		for ; seen < len(before); seen++ {
			switch c := s[seen]; c {
			case '\n':
				quotes, slashes, line = [3]int{}, false, seen+1
			case '"', '\'', '`':
				quotes[strings.IndexByte("\"'`", c)]++
			case '/':
				switch {
				case strings.HasPrefix(s[seen:], "//"):
					slashes = true
				case strings.HasPrefix(s[seen:], "/*"):
					block = true
				case seen > 0 && s[seen-1] == '*':
					block = false
				}
			}
		}
		opened := before != "" && strings.IndexByte("\"'`", before[len(before)-1]) >= 0
		quoted := opened || quotes[0]%2+quotes[1]%2+quotes[2]%2 > 0
		if !quoted && !slashes && !block && !strings.HasPrefix(strings.TrimSpace(before[min(line, len(before)):]), "*") && !strings.HasSuffix(before, `\`) {
			return i
		}
		for len(bodies) > 0 && bodies[0][0] < i {
			bodies = bodies[1:]
		}
		if len(bodies) > 0 && bodies[0][1] <= i+most &&
			(!quoted || opened && strings.HasSuffix(strings.TrimRight(before[:len(before)-1], " \t\r\n"), "(") || runs) {
			return i
		}
		i += len(head)
	}
}

func isHex(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

// hexNames counts names such as _0x3f2a.
func hexNames(s string) (n, at int) {
	for i := 0; ; {
		k := strings.Index(s[i:], "_0x")
		if k < 0 {
			return n, at
		}
		i += k
		j := i + len("_0x")
		for j < len(s) && isHex(s[j]) {
			j++
		}
		if j-i >= len("_0x")+3 && (i == 0 || !inName(s[i-1])) {
			if n++; n == 1 {
				at = i
			}
		}
		i = j
	}
}

// alikeNames reports several names made of two letters that look the same.
func alikeNames(s string) (ok bool, at int) {
	uses, names := 0, map[string]bool{}
	for i := 0; i < len(s); i++ {
		if !strings.ContainsRune("Oo0Il1_", rune(s[i])) || i > 0 && (inName(s[i-1]) || s[i-1] == '#') {
			continue
		}
		j, round, tall := i, 0, 0
		for ; j < len(s) && inName(s[j]); j++ {
			switch s[j] {
			case 'O', 'o', '0':
				round++
			case 'I', 'l', '1':
				tall++
			case '_':
			default:
				round, tall = -1<<30, -1<<30
			}
		}
		if s[i] != '0' && s[i] != '1' && (round >= 6 && tall == 0 || tall >= 6 && round == 0) && strings.Trim(s[i:j], s[i:i+1]) != "" {
			if uses++; uses == 1 {
				at = i
			}
			names[s[i:j]] = true
			if uses >= minAlikeUses && len(names) >= minAlike {
				return true, at
			}
		}
		i = j
	}
	return false, 0
}

// escapedLetters counts letters of plain English that are written as \x61 or
// \u0061, three or more in a row.
func escapedLetters(s string) (n, at int) {
	run, from := 0, 0
	end := func() {
		if run >= 3 {
			if n == 0 {
				at = from
			}
			n += run
		}
		run = 0
	}
	for i := 0; i < len(s); {
		k := strings.IndexByte(s[i:], '\\')
		if k < 0 {
			break
		}
		if k > 0 {
			end()
			i += k
		}
		switch t := s[i:]; {
		case len(t) >= 4 && t[1] == 'x' && t[2] >= '4' && t[2] <= '7' && isHex(t[3]):
			i += 4
		case len(t) >= 6 && t[1:4] == "u00" && t[4] >= '4' && t[4] <= '7' && isHex(t[5]):
			i += 6
		default:
			end()
			i += 2
			continue
		}
		if run++; run == 1 {
			from = i
		}
	}
	end()
	return n, at
}

// onlySymbols finds a long stretch of code that has no letter and no digit of
// plain English, as JSFuck, JJEncode and AAEncode write it. Brackets and plus
// signs tell it from a drawing, a rule of dashes or text in another alphabet.
func onlySymbols(s string) (at int, ok bool) {
	all, plus, brackets, from := 0, 0, 0, 0
	for i := 0; i <= len(s); i++ {
		if i < len(s) {
			c := s[i]
			if c <= ' ' {
				continue
			}
			if c >= utf8.RuneSelf || !inName(c) || c == '_' || c == '$' {
				if all == 0 {
					from = i
				}
				if c < utf8.RuneSelf || utf8.RuneStart(c) {
					all++
				}
				switch c {
				case '+':
					plus++
				case '(', ')', '[', ']', '!', '$', '.':
					brackets++
				}
				continue
			}
		}
		if all >= minSymbols && plus*25 > all && brackets*5 > all {
			return from, true
		}
		all, plus, brackets = 0, 0, 0
	}
	return 0, false
}

// turnsTable finds the step that brings a shuffled list of texts back in order:
// a['push'](a['shift']()). People write the same step with dots.
func turnsTable(s string) int {
	const shift, push = "['shift']())", "['push']("
	for i := 0; ; {
		k := strings.Index(s[i:], shift)
		if k < 0 {
			return -1
		}
		i += k
		j := i
		for j > 0 && inName(s[j-1]) {
			j--
		}
		if j < i && strings.HasSuffix(s[:j], push) {
			return j
		}
		i += len(shift)
	}
}

// nestedLookups counts where the name of a member is looked up with a short
// hexadecimal number: a[f(0x1a)] and a[t[0x1a]]. Code that talks to a device
// has many like f(0x1a), but not as a name.
func nestedLookups(s string) (n, at int) {
	for i := 0; ; {
		k := strings.Index(s[i:], "0x")
		if k < 0 {
			return n, at
		}
		i += k
		from, j := i, i+2
		for j < len(s) && isHex(s[j]) {
			j++
		}
		i = j
		if d := j - from - 2; d < 1 || d > 4 || j == len(s) {
			continue
		}
		// Older tools write f('0x1a').
		if from > 0 && (s[from-1] == '\'' || s[from-1] == '"') && s[j] == s[from-1] {
			from--
			j++
		}
		if from > 0 && s[from-1] == '-' {
			from--
		}
		if from == 0 || s[from-1] != '(' && s[from-1] != '[' {
			continue
		}
		end := byte(')')
		if s[from-1] == '[' {
			end = ']'
		} else if j < len(s) && s[j] == ',' { // a second argument
			for stop := min(len(s), j+maxLookupArg); j < stop && s[j] != ')' && s[j] != '('; j++ {
			}
		}
		if j+1 >= len(s) || s[j] != end || s[j+1] != ']' {
			continue
		}
		name := from - 1
		for name > 0 && inName(s[name-1]) {
			name--
		}
		if name == from-1 {
			continue
		}
		if name > 0 && s[name-1] == '-' {
			name--
		}
		if name > 0 && s[name-1] == '[' {
			if n++; n == 1 {
				at = name
			}
		}
	}
}

const maxLookupArg = 24

// parsedLookups counts parseInt(f(0x1a)), also with a plain number.
func parsedLookups(s string) (n, at int) {
	const parse = "parseInt("
	for i := 0; ; {
		k := strings.Index(s[i:], parse)
		if k < 0 {
			return n, at
		}
		i += k + len(parse)
		j := i
		for j < len(s) && inName(s[j]) {
			j++
		}
		if j == i || j+1 >= len(s) || s[j] != '(' {
			continue
		}
		// A number, and not a name or a text: parseInt($("td").text()).
		if c := s[j+1]; c >= '0' && c <= '9' || c == '-' {
			if n++; n == 1 {
				at = i
			}
		}
	}
}
