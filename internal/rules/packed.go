// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package rules

import (
	"path/filepath"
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

// reFarLetter is the escape of a letter after \u00ff. Code that somebody hides
// has few of them, tables of letters many, as in iconv-lite, which is part of
// every web server built with Express.
var reFarLetter = regexp.MustCompile(`\\u(?:[1-9A-Fa-f][0-9A-Fa-f]|0[1-9A-Fa-f])[0-9A-Fa-f]{2}`)

// mostlyEncoded reports that half of s or more is encoded text.
func mostlyEncoded(s string) bool {
	if len(s) < minPacked {
		return false
	}
	if strings.Contains(s, `\u`) {
		s = reFarLetter.ReplaceAllString(s, "~~~~~~")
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
	rePythonRuns = regexp.MustCompile(`(?:^|[^.\w]|\b(?:builtins|__builtins__)\s*\.\s*)(?:eval|exec)\s*(?:\\\r?\n\s*)?\(|\bcompile\s*\([^\n]*["'](?:exec|eval|single)["']|=\s*(?:eval|exec)\s*[;#\r\n]|\(\s*(?:eval|exec)\s*[,)]|\bimport\s+builtins\s+as\b` +
		`|\b__import__\s*\(\s*["']builtins["']|\[\s*["'](?:eval|exec)["']\s*\]\s*\(|\bgetattr\s*\([^\n]*,\s*["'](?:eval|exec)["']\s*\)`)
	// A function of its own with that name.
	rePythonDef = regexp.MustCompile(`\bdef\s+(?:eval|exec)\b`)
	rePerlRuns  = regexp.MustCompile(`(?:^|[^-.\w$@%])eval\s*[^{\s]|/[msixpodualngcr]*ee[msixpodualngcr]*\s*;`)
)

// reStarts finds what starts a program, or loads a file whose name is in a
// variable. Many honest scripts hold a long list of names and start a program
// for each, so this counts only next to reDecodes.
var reStarts = regexp.MustCompile(`\bchild_process\b|\bworker_threads\b|\bBun\.(?:spawn|\$)|["']bun["']|\bDeno\.Command\b` +
	`|\bsubprocess\b|\bcreate_subprocess_|\bos\.(?:system|popen|exec\w+|spawn\w+|posix_spawn\w*)\b|\bfrom\s+os\s+import\b[^\n]*(?:\b(?:system|popen|exec|spawn|posix_spawn)|\*)|\bpty\.spawn\b|\brunpy\b|\b(?:pickle|marshal)\.loads\b` +
	`|(?:^|[^.\w])(?:exec|system|popen|shell_exec|passthru|proc_open|pcntl_exec)\s*\(|\.system\s*\(|\b(?:require|import)\s*\(\s*[A-Za-z_$][\w$.]*\s*\)`)

// reStartsBare finds the same in Ruby, PHP and Perl, which need no brackets.
var reStartsBare = regexp.MustCompile("(?:^|[^.\\w])(?:exec|system)\\s*[\"'$]|(?:^|\\W)(?:qx|%x)\\s*[{(\\[/!|]|\\b(?:include|require|load)(?:_once)?\\s*\\(?\\s*[\"']?\\$|`[^`\\n]*[$#][^`\\n]*`")

// reDecodes finds what turns encoded text into something else. Not what only
// encodes, .decode() alone, with which Python reads the output of a program, or
// a number such as int(x, 16) or chr(65).
var reDecodes = regexp.MustCompile(`(?i:\b[ab](?:16|32|64|85)decode|decode_?(?:base)?64|base64[._]?(?:strict_|urlsafe_)?decode|base64["',\s]+-(?:d|-decode)|decodebytes|uudecode|decodeuri|decompress|uncompress|inflate|gunzip|unhexlify|fromhex|hex2bin|fromcharcode|fromcodepoint|rot_?13)` +
	`|\bcodecs\b|\bunescape\b|\bunpack1?\b|\bpack\s*\(?\s*["']|\batob\b|\bBuffer\.from\b|\bUint8Array\b|\bbytearray\b|\bxxd\b|,\s*["'\x60](?:hex|base64(?:url)?)["'\x60]\s*\)` +
	`|\bchr\s*(?:[,)]|\(?\s*[^\s\d(,)])|\bbytes\s*\(\s*[\[(]?\s*int\b|\bint\s*\([^()\n]*\[[^\]\n]*:[^\]\n]*\]\s*,\s*16\s*\)|\bparseInt\s*\([^()\n]*,\s*16\s*\)`)

// reSourceMap is what a build tool leaves as the last line for a debugger. The
// base64 starts with {"version":3, with or without spaces.
var reSourceMap = regexp.MustCompile(`(?:^|\n)//[#@] sourceMappingURL=data:application/json;(?:charset=[\w-]+;)?base64,(?:eyJ2ZXJzaW9uIjo|ewogICJ2ZXJzaW9uIjog)[\w+/=]*\s*$`)

// readsMap reports that code may take its text out of such a comment at its own
// end: it names the comment, or opens the file that it is in. That a command
// line tool mentions argv or __filename says nothing.
func readsMap(name, code string) bool {
	if strings.Contains(code, "base64,") || strings.Contains(code, "sourceMapping") || reReadsSelf.MatchString(code) {
		return true
	}
	name = filepath.Base(name)
	for from := 0; ; {
		i := strings.Index(code[from:], name)
		if i < 0 {
			return false
		}
		from += i
		if reReader.MatchString(code[max(0, from-80):from]) {
			return true
		}
		from += len(name)
	}
}

var (
	reReader    = regexp.MustCompile(`(?:` + reader + `)[^\n]*$`)
	reReadsSelf = regexp.MustCompile(`(?:` + reader + `)[^\n]{0,60}(?:\b__filename\b|\bargv\s*\[\s*1\s*\]|\bimport\.meta\b)|=\s*(?:__filename|import\.meta\.(?:url|filename|path))\s*[;,\n]`)
)

const reader = `\breadFile|\bcreateReadStream|\breadTextFile|\bBun\.file|\b(?:open|exec|execFile|spawn)(?:Sync)?\s*\(|\bfetch\s*\(`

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
func packed(lang, name, s string) (word string, at int, ok bool) {
	if !mostlyEncoded(s) {
		return "", 0, false
	}
	runs, bare := reRunsText, false
	switch lang {
	case "python":
		runs = rePythonRuns
		s = rePythonDef.ReplaceAllStringFunc(s, func(d string) string { return strings.Repeat("_", len(d)) })
	case "perl":
		runs, bare = rePerlRuns, true
	case "ruby", "php", "other":
		bare = true
	default: // JavaScript
		if loc := reSourceMap.FindStringIndex(s); loc != nil {
			rest := s[:loc[0]]
			if !readsMap(name, rest) {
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
	word = wordFor(short[loc[0]:loc[1]])
	i := max(0, strings.Index(short[loc[0]:loc[1]], word))
	return word, back(loc[0] + i), true
}

// wordFor says what a match runs, in words that are not from the script: what
// stands around the name may be a secret.
func wordFor(match string) string {
	if m := strings.TrimSpace(match); len(m) > 1 && m[0] == '`' && m[len(m)-1] == '`' {
		return "a command in backticks"
	}
	for _, w := range []string{
		"child_process", "worker_threads", "create_subprocess", "subprocess", "compileFunction", "runInContext", "runInNewContext", "runInThisContext", "vm.Script", "_compile", "Function", "constructor", "data:text/javascript", "data:application/javascript",
		"builtins", "pickle", "marshal", "runpy", "pty.spawn", "Bun", "bun", "Deno.Command", "shell_exec", "passthru", "proc_open", "pcntl_exec", "from os import", "os.system", "os.popen", "os.exec", "os.spawn", "os.posix_spawn",
		"compile", "eval", "exec", "system", "popen", "qx", "%x", "require", "include", "import", "load",
	} {
		if strings.Contains(match, w) {
			return w
		}
	}
	return "s///ee" // all that is left
}
