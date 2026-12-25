// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package rules

import (
	"regexp"
	"strings"
)

// A packed script is mostly encoded text, with a few lines that turn it into
// code and run that. The decoder can be written in endless ways, so it is not
// looked for: what counts is that a person who opens the file cannot read what
// it does, and that it runs something put together at run time.

// minPacked is how much encoded text makes a file packed. Icons, keys and
// tables of numbers in ordinary code are often shorter.
const minPacked = 2000

// minPackedPart is the shortest piece of a text that is split over several
// strings, and maxJoint the longest gap between two pieces.
const (
	minPackedPart = 8
	maxJoint      = 64
	// minPackedLine is the shortest piece that counts whatever stands between
	// it and the next, as in p += "..." on every line.
	minPackedLine = 40
)

var (
	// Base64, hexadecimal, and escapes such as \x41 and %41.
	inEncoded = byteSet("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=_-\\%")
	// What stands between the pieces of a text: "4a4b" + "4c4d".
	inJoint = byteSet("\"'`,. \t\r\n()[]+\\")
	// A list of character codes, also as 0x41, 65n or "65|66".
	inNumbers = byteSet("0123456789abcdefABCDEFxXn,;:|- \t\r\n")
	// What squash shortens. No line break, so that lines keep their number.
	// No = either: name=eval//name gives a name away in the middle.
	inWord  = byteSet("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/_-%")
	inDigit = byteSet("0123456789, ")
)

func byteSet(s string) (out [256]bool) {
	for i := range len(s) {
		out[s[i]] = true
	}
	return out
}

// encodedBytes counts the bytes of s in stretches of encoded text, or of
// numbers, that are at least minPacked long, or in long pieces that make up as
// much together. rest is what the count is to be compared with: all of s, but
// no more white space than code usually has. More would hide the text from this
// check and not from an interpreter.
func encodedBytes(s string) (total, rest int) {
	counted := 0 // up to where s is counted
	for i := 0; i < len(s); {
		// The next list of numbers, and the encoded text before its end.
		n, digits := i, 0
		for ; n < len(s) && inNumbers[s[n]]; n++ {
			if s[n] >= '0' && s[n] <= '9' {
				digits++
			}
		}
		if n-i >= minPacked && digits*3 >= n-i {
			total += n - max(i, counted)
			counted = n
		}
		i = max(n, i+1)
	}
	numbers := total
	total = 0
	lines, run := 0, 0
	for i := 0; i <= len(s); i++ {
		if i < len(s) && inEncoded[s[i]] {
			run++
			rest++
			continue
		}
		if run >= minPackedLine {
			lines += run
		}
		run = 0
		if i < len(s) && s[i] != ' ' && s[i] != '\t' && s[i] != '\r' && s[i] != '\n' {
			rest++
		}
	}
	rest += min(len(s)-rest, rest/4)
	if lines < minPacked {
		lines = 0
	}
	for i := 0; i < len(s); {
		if !inEncoded[s[i]] {
			i++
			continue
		}
		size, end := 0, i
		for j := i; j < len(s); {
			k := j
			for k < len(s) && inEncoded[s[k]] {
				k++
			}
			end = k
			if k-j < minPackedPart {
				break
			}
			size += k - j
			for j = k; j < len(s) && j-k < maxJoint && inJoint[s[j]]; j++ {
			}
			if j == k || j == len(s) || !inEncoded[s[j]] {
				break
			}
		}
		if size >= minPacked {
			total += size
		}
		i = max(end, i+1)
	}
	return max(total, numbers, lines), rest
}

// mostlyEncoded reports that half of s or more is encoded text.
func mostlyEncoded(s string) bool {
	if len(s) < minPacked {
		return false
	}
	n, rest := encodedBytes(s)
	return n > 0 && n*2 >= rest
}

// What runs a text as code: in JavaScript, Ruby and PHP, in Python, and in
// Perl, where eval { ... } only catches errors. A method called eval, exec or
// compile is usually something else, such as net.eval() in PyTorch.
var (
	reRunsText = regexp.MustCompile(`(?:^|[^-.\w]|\b(?:globalThis|global|window|self)\s*\??\.\s*|\b(?:instance|class|module)_)eval\b|-eval\s*\(|(?:^|[^.\w])compile\s*\(` +
		`|\bFunction\s*(?:/\*[^*]*\*/\s*)?(?:\?\.\s*)?\(|\bFunction\s*\.\s*(?:apply|call|bind)\b|\(\s*Function\s*[,)]|=\s*Function\s*[;,\n]|\.\s*constructor\s*\(|\[\s*["'\x60]constructor["'\x60]\s*\]\s*\(` +
		`|\brunIn\w*Context\b|\bcompileFunction\b|\bvm\s*\.\s*Script\b|\._compile\b|\bdata:(?:text|application)/javascript`)
	rePythonRuns = regexp.MustCompile(`(?:^|[^.\w]|\b(?:builtins|__builtins__)\s*\.\s*)(?:eval|exec|compile)\s*(?:\\\r?\n\s*)?\(|=\s*(?:eval|exec)\s*[;#\r\n]|\(\s*(?:eval|exec)\s*[,)]|\bimport\s+builtins\s+as\b`)
	rePerlRuns   = regexp.MustCompile(`(?:^|[^-.\w$@%])eval\s*[^{\s]|/[a-z]*ee[a-z]*\s*;`)
)

// reStarts finds what starts a program, or loads a file whose name is in a
// variable. Many honest scripts hold a long list of names and start a program
// for each, so this counts only next to reDecodes.
var reStarts = regexp.MustCompile(`\bchild_process\b|\bworker_threads\b|\bBun\.(?:spawn|\$)|["']bun["']|\bDeno\.Command\b` +
	`|\bsubprocess\b|\bcreate_subprocess_|\bos\.(?:system|popen|exec\w+|spawn\w+|posix_spawn\w*)\b|\bfrom\s+os\s+import\b[^\n]*(?:\b(?:system|popen|exec|spawn|posix_spawn)|\*)|\bpty\.spawn\b|\brunpy\b|\b(?:pickle|marshal)\.loads\b` +
	`|(?:^|[^.\w])(?:exec|system|popen|shell_exec|passthru|proc_open|pcntl_exec)\s*\(|\.system\s*\(|\b(?:require|import)\s*\(\s*[A-Za-z_$][\w$.]*\s*\)`)

// reStartsBare finds the same in Ruby, PHP and Perl, which need no brackets.
var reStartsBare = regexp.MustCompile("(?:^|[^.\\w])(?:exec|system)\\s*[\"'$]|(?:^|\\W)(?:qx|%x)\\s*[{(\\[/!|]|\\b(?:include|require|load)(?:_once)?\\s*\\(?\\s*[\"']?\\$|`[^`\\n]*[$#][^`\\n]*`")

// reDecodes finds what turns encoded text into something else. Not .decode()
// alone, with which Python reads the output of a program.
var reDecodes = regexp.MustCompile(`(?i:\b[ab](?:16|32|64|85)decode|decode_?(?:base)?64|decodebytes|uudecode|decodeuri|decompress|uncompress|inflate|gunzip|unhexlify|fromhex|hex2bin|fromcharcode|fromcodepoint|rot_?13|base64)|\bcodecs\b|\bunescape\b|\bunpack1?\b|\bpack\s*\(?\s*["']|\batob\b|\bBuffer\.from\b|\bUint8Array\b|\bbytearray\b|\bchr\b|\b(?:parseInt|int)\s*\([^()\n]*,\s*16\s*\)|,\s*["'\x60]hex["'\x60]\s*\)|\bxxd\b`)

// reSourceMap is what a build tool leaves as the last line for a debugger. The
// base64 starts with {"version":3, with or without spaces.
var reSourceMap = regexp.MustCompile(`(?:^|\n)//[#@] sourceMappingURL=data:application/json;(?:charset=[\w-]+;)?base64,(?:eyJ2ZXJzaW9uIjo|ewogICJ2ZXJzaW9uIjog)[\w+/=]*\s*$`)

// reReadsFiles finds code that may take its text out of such a comment.
var reReadsFiles = regexp.MustCompile(`\b__filename\b|\bimport\.meta\b|\bargv\b|\breadFile|\bBun\.file\b|\breadTextFile`)

// squash cuts the middle out of long words and lists of numbers, which would
// make the searches slow. A call or a name that is given away stands at an end.
// back turns a place in the result into one in s.
func squash(s string) (out string, back func(int) int) {
	const keep = 24
	var b strings.Builder
	var cuts [][2]int // place in the result, bytes left out up to there
	from, gone := 0, 0
	for i := 0; i < len(s); {
		j, k := i, i
		for j < len(s) && inWord[s[j]] {
			j++
		}
		for k < len(s) && inDigit[s[k]] {
			k++
		}
		j = max(j, k)
		if j-i > 2*keep {
			b.WriteString(s[from : i+keep])
			from = j - keep
			gone += from - (i + keep)
			cuts = append(cuts, [2]int{b.Len(), gone})
		}
		i = max(j, i+1)
	}
	b.WriteString(s[from:])
	return b.String(), func(at int) int {
		n := 0
		for _, c := range cuts {
			if c[0] > at {
				break
			}
			n = c[1]
		}
		return at + n
	}
}

// packed finds a script that is mostly encoded text and runs what it makes of
// it. It returns the word that does so, and where it is.
func packed(lang, s string) (word string, at int, ok bool) {
	if !mostlyEncoded(s) {
		return "", 0, false
	}
	runs, bare := reRunsText, false
	switch lang {
	case "python":
		runs = rePythonRuns
	case "perl":
		runs, bare = rePerlRuns, true
	case "ruby", "php", "other":
		bare = true
	default: // JavaScript
		if loc := reSourceMap.FindStringIndex(s); loc != nil {
			rest := s[:loc[0]]
			if !strings.Contains(rest, "sourceMappingURL") && !(reReadsFiles.MatchString(rest) && reDecodes.MatchString(rest)) {
				if !mostlyEncoded(rest) {
					return "", 0, false
				}
				s = rest
			}
		}
	}
	short, back := squash(s)
	loc := runs.FindStringIndex(short)
	if loc == nil && reDecodes.MatchString(short) {
		if loc = reStarts.FindStringIndex(short); loc == nil && bare {
			loc = reStartsBare.FindStringIndex(short)
		}
	}
	if loc == nil {
		return "", 0, false
	}
	// The match may start with what stands before the word.
	const around = " \t\r\n([{=;,\"'`$|/!\\"
	word = strings.TrimLeft(short[loc[0]:loc[1]], around)
	at = back(loc[1] - len(word))
	// Only the name: a comment or an argument after it may hold a secret.
	if i := strings.IndexFunc(word, func(c rune) bool { return !strings.ContainsRune("._%:/ ", c) && !isWordRune(c) }); i > 0 {
		word = word[:i]
	}
	word, _, _ = strings.Cut(word, "/*")
	word, _, _ = strings.Cut(word, " import")
	return strings.TrimRight(word[:min(len(word), 40)], around), at, true
}

func isWordRune(c rune) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}
