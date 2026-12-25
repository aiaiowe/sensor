// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package rules

import (
	"regexp"
	"strconv"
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

// encoded is an amount of encoded text, and where most of it starts.
type encoded struct{ size, from, most int }

func (e *encoded) add(from, size int) {
	if e.size += size; size > e.most {
		e.from, e.most = from, size
	}
}

// encodedBytes counts the bytes of s in stretches of encoded text, or of
// numbers, that are at least minPacked long, or in long pieces that make up as
// much together. rest is what the count is to be compared with: all of s, but
// no more white space than code usually has. More would hide the text from this
// check and not from an interpreter.
func encodedBytes(s string) (out encoded, rest int) {
	var numbers, texts, lines encoded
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
			numbers.add(i, n-max(i, counted))
			counted = n
		}
		i = max(n, i+1)
	}
	run := 0
	for i := 0; i <= len(s); i++ {
		if i < len(s) && inEncoded[s[i]] {
			run++
			rest++
			continue
		}
		if run >= minPackedLine {
			lines.add(i-run, run)
		}
		run = 0
		if i < len(s) && s[i] != ' ' && s[i] != '\t' && s[i] != '\r' && s[i] != '\n' {
			rest++
		}
	}
	rest += min(len(s)-rest, rest/4)
	if lines.size < minPacked {
		lines = encoded{}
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
			if j == k { // up to three other signs
				for ; j < len(s) && j-k < 4 && s[j] > ' ' && s[j] < 0x7f && !inEncoded[s[j]]; j++ {
				}
			}
			if j == k || j == len(s) || !inEncoded[s[j]] {
				break
			}
		}
		if size >= minPacked {
			texts.add(i, size)
		}
		i = max(end, i+1)
	}
	for _, e := range []encoded{numbers, texts, lines, farLetters(s)} {
		if e.size > out.size {
			out = e
		}
	}
	return out, rest
}

// reFarLetter is the escape of a letter after \u00ff. Tables of letters have
// many, as in iconv-lite, which is part of every web server built with Express.
// They count only in one long piece.
var reFarLetter = regexp.MustCompile(`\\u(?:[1-9A-Fa-f][0-9A-Fa-f]|0[1-9A-Fa-f])[0-9A-Fa-f]{2}`)

// farLetters counts long pieces of letters that are not Western European, or of
// their escapes, without a space or a sign between them.
func farLetters(s string) (e encoded) {
	add := func(from, to int) {
		if to-from >= minPacked {
			e.add(from, to-from)
		}
	}
	from := 0
	for i := 0; i <= len(s); i++ {
		if i == len(s) || s[i] < 0x80 {
			add(from, i)
			from = i + 1
		}
	}
	if strings.Contains(s, `\u`) {
		from, to := 0, 0
		for _, m := range reFarLetter.FindAllStringIndex(s, -1) {
			if m[0] != to {
				add(from, to)
				from = m[0]
			}
			to = m[1]
		}
		add(from, to)
	}
	return e
}

// reNames finds a name in plain words, such as "payments-production-worker".
var reNames = regexp.MustCompile(`["'][a-z]{2,20}(?:[-_/. ][a-z]{2,20}){1,8}["']`)

// mostEncoded returns the encoded text in s, if it is half of s or more.
func mostEncoded(s string) (encoded, bool) {
	if len(s) < minPacked {
		return encoded{}, false
	}
	if n, rest := encodedBytes(s); n.size == 0 || n.size*2 < rest {
		return encoded{}, false
	}
	blank := func(m string) string { return strings.Repeat("~", len(m)) }
	n, rest := encodedBytes(reNames.ReplaceAllStringFunc(reFarLetter.ReplaceAllStringFunc(s, blank), blank))
	if far := farLetters(s); far.size > n.size {
		n = far
	}
	return n, n.size > 0 && n.size*2 >= rest
}

func mostlyEncoded(s string) bool {
	_, ok := mostEncoded(s)
	return ok
}

// What runs a text as code. A method called eval, exec or compile is usually
// something else, such as net.eval() in PyTorch, and so is a key or a word in a
// text.
var (
	reScriptRuns = regexp.MustCompile(`(?:^|[^-.\w"'\x60]|\b(?:globalThis|global|window|self)\s*\??\.\s*)eval\s*(?:$|[^\s\w"'\x60:.]|\n|\?|\.\s*(?:call|apply|bind)\b)|-eval\s*\(|\[\s*["'\x60]eval["'\x60]\s*\]\s*(?:\?\.\s*)?\(|\b(?:globalThis|global|window|self)\s*(?:\?\.\s*)?\[\s*["'\x60]eval["'\x60]|,\s*["'\x60]eval["'\x60]\s*\)|\?[^:?\n]*:\s*eval\b|\?\s*eval\s*:` +
		`|\b(?:globalThis|global|window|self)\s*\[\s*["'\x60][^"'\x60\n]*["'\x60]\s*\+` +
		`|\bextends\s+Function\b|\bFunction\s*(?:$|[^\s\w"'\x60.=>{]|\n|\x60|\.\s*(?:apply|call|bind)\b)|\b(?:require|import)\s*\(\s*["'\x60](?:node:)?vm["'\x60]|\bfrom\s*["'](?:node:)?vm["']|\.\s*constructor\s*\(|\(\s*\(\s*\)\s*=>\s*\{\s*\}\s*\)\s*\.\s*constructor\b|\bfunction\s*\(\s*\)\s*\{\s*\}\s*\)?\s*\.\s*constructor\b|\[\s*["'\x60]constructor["'\x60]\s*\]\s*\(` +
		`|\brunIn\w*Context\b|\bcompileFunction\b|\bvm\s*\.\s*Script\b|\._compile\b|\bdata:(?:text|application)/javascript`)
	// Ruby and PHP.
	reEval = regexp.MustCompile(`(?:^|[^-.\w"'\x60]|\b(?:instance|class|module)_|(?i:\bkernel|binding)(?:\(\))?\s*\.\s*)eval\b|-eval\s*\(|\bInstructionSequence\b|\bcreate_function\b`)
	// In Python the strings and comments are blanked for the first.
	rePythonRuns = regexp.MustCompile(`(?:^|[^.\w])(?:eval|exec)\s*(?:$|[^\s=\w:]|\n|==|\s(?:if|else|and|or|for|in|is|not|as)\b)|\bFunctionType\b|\.__code__\s*=[^=]|\bbuiltins\s*(?:\.\s*(?:eval|exec|__dict__)\b|\bas\b)|\b__builtins__\b`)
	rePythonText = regexp.MustCompile(`\bcompile\s*\([^\n]*["'](?:exec|eval|single)["']|\b__import__\s*\(\s*["']builtins["']|\[\s*["'](?:eval|exec)["']\s*\]\s*\(|\bgetattr\s*\([^\n]*,\s*["'](?:eval|exec)["']\s*\)|\bgetattr\s*\(\s*(?:__)?builtins\b`)
	// In Perl, eval { ... } only catches errors.
	rePerlRuns = regexp.MustCompile(`(?:^|[^-.\w$@%])eval\s*[^{\s]|\bdo\s*\\|[/}\])>|!#][msixpodualngcr]*ee[msixpodualngcr]*\s*[;})]`)

	// { eval: 1 } in JavaScript, and a function of its own in Python.
	reEvalKey = regexp.MustCompile(`[{,]\s*eval\s*:`)
	// const {eval: e} = globalThis, or the same for an argument.
	reEvalOut = regexp.MustCompile(`\{[^{}\n]*\beval\s*:\s*[\w$]+[^{}\n]*\}\s*(?:=[^=]|\)\s*(?:=>|\{))`)
	// What is said about Function without using it to make one.
	reFunctionIs = regexp.MustCompile(`\binstanceof\s+Function\b|[!=]==?\s*Function\b|@\w+\s+\{[^}\n]*\}|["']Function["']|\[object Function\]` +
		// A type in TypeScript, or in a list of types.
		`|(?:[^?:]:|[^|]\|)\s*Function(?:\[\])*\s*(?:[,;)}=\n]|\|[^|]|$)|\bFunction\s*\|[^|]|\b(?:String|Number|Object|Boolean|Array|Symbol|Date)\s*,\s*Function\b|\bFunction\s*,\s*(?:String|Number|Object|Boolean|Array|Symbol|Date)\b|[*/]\s*Function\s*:`)
	// A letter of a name as an escape, as JavaScript allows.
	reLetterEsc = regexp.MustCompile(`\\u(?:00([4-7][0-9a-fA-F])|\{0*([4-7][0-9a-fA-F])\})`)
	rePythonDef = regexp.MustCompile(`\b(?:def|class)\s+(?:eval|exec)\b`)
	// Another name for the global object, which has eval.
	reGlobalAs = regexp.MustCompile(`=\s*(?:globalThis|global|window|self)\s*[;,\n]`)
	reDotEval  = regexp.MustCompile(`\.\s*eval\s*\(`)
)

// reStarts finds what starts a program, or loads a file whose name is in a
// variable. Many honest scripts hold a long list of names and start a program
// for each, so this counts only next to reDecodes.
var reStarts = regexp.MustCompile(`\bchild_process\b|\bworker_threads\b|\bBun\.(?:spawn|\$)|["']bun["']|\bDeno\.Command\b` +
	`|\bsubprocess\b|\bcreate_subprocess_|\bos\.(?:system|popen|exec\w+|spawn\w+|posix_spawn\w*)\b|\bfrom\s+os\s+import\b[^\n]*(?:\b(?:system|popen|exec|spawn|posix_spawn)|\*)|\bpty\.spawn\b|\brunpy\b|\b(?:pickle|marshal)\.loads\b` +
	`|(?:^|[^.\w])(?:exec|system|popen|shell_exec|passthru|proc_open|pcntl_exec)\s*\(|\.system\s*\(|\b(?:require|import)\s*\(\s*[A-Za-z_$][\w$.]*\s*\)`)

// reStartsBare finds the same in Ruby, PHP and Perl, which need no brackets.
var reStartsBare = regexp.MustCompile("(?:^|[^.\\w])(?:exec|system)\\s*[\"'$]|(?:^|\\W)(?:qx|%x)\\s*[{(\\[/!|]|\\b(?:include|require|load)(?:_once)?\\s*\\(?\\s*[\"']?\\$|`[^`\\n]*[$#][^`\\n]*`" +
	"|\\b(?:include|require)(?:_once)?\\s*\\(?\\s*[\"'](?:php|data|phar):")

// reDecodes finds what turns encoded text into something else. Not what only
// encodes, .decode() alone, with which Python reads the output of a program, or
// a number such as int(x, 16) or chr(65).
var reDecodes = regexp.MustCompile(`(?i:\b[ab](?:16|32|64|85)decode|\ba2b_\w+|decode_?(?:base)?64|base64[-._:]{0,2}(?:strict_|urlsafe_)?decode|base64["',\s]+-(?:[a-z]*d|-decode)|decodebytes|uudecode|decodeuri|decompress|uncompress|inflate|gunzip|unhexlify|fromhex|hex2bin|fromcharcode|fromcodepoint|rot_?13)` +
	`|\bcodecs\b|\bunescape\b|\bunpack1?\b|\bpack\s*\(?\s*["']|\batob\b|\bBuffer\.from\s*\(\s*(?:[^J"'\x60\s]|J[^S])|\bUint8Array\b|\bbytearray\b|\bxxd\b|,\s*["'\x60](?:hex|base64(?:url)?)["'\x60]\s*\)|\bencoding["']?\s*:\s*["'\x60](?:hex|base64)|=\s*["'\x60](?:hex|base64(?:url)?)["'\x60]\s*[;,\n]` +
	`|\bchr\s*(?:[,)]|\(?\s*[^\s\d(,)])|\bbytes\s*\(\s*[\[(]?\s*int\b|\bbytes\s*\(\s*\w+\s*\)|\bint\s*\([^()\n]*\[[^\]\n]*:[^\]\n]*\+[^\]\n]*\]\s*,\s*16\s*\)|\bparseInt\s*\([^()\n]*,\s*16\s*\)`)

// A line that is only a comment, without anything that could end the comment
// or run inside a text: no quote, brace, star, question mark or odd letter.
var (
	reSlashLine = regexp.MustCompile(`(?m)^[ \t]*//[ \t!#-&(-),-;=@-Z\\\]^_a-z|~]*\r?$`)
	reHashLine  = regexp.MustCompile(`(?m)^[ \t]*#[ \t!#-&(-),-;=@-Z\\\]^_a-z|~]*\r?$`)
)

// ownEval blanks the calls of a function eval or exec that a Python script
// defines itself. Only in the plain case: nothing in the code may bring the
// built-in one back.
func ownEval(code string) string {
	d := reOwnDef.FindStringSubmatchIndex(code)
	if d != nil && !reNotOwn.MatchString(code) {
		name := code[d[2]:d[3]]
		code = code[:d[1]] + reOwnCall.ReplaceAllStringFunc(code[d[1]:], func(m string) string {
			if strings.HasPrefix(m, name) {
				return blank(m)
			}
			return m
		})
	}
	return rePythonDef.ReplaceAllStringFunc(code, blank)
}

var (
	reOwnDef  = regexp.MustCompile(`(?m)^def (eval|exec)\(`)
	reNotOwn  = regexp.MustCompile(`\bdel\b|builtins|__import__|\bimportlib\b|\bglobals\b|\blocals\b|\bvars\b|__dict__|\bimport\s*\*|\bimport[^\n]*\b(?:eval|exec)\b|\b(?:eval|exec)\s*=|=\s*(?:eval|exec)\b|\bas\s+(?:eval|exec)\b|\bfor\s+(?:eval|exec)\b|(?m:^@)`)
	reOwnCall = regexp.MustCompile(`\b(eval|exec)\s*\(`)
)

func blank(m string) string { return strings.Repeat("_", len(m)) }

// holdsName reports a word that could run something, standing by itself.
func holdsName(s string) bool {
	for _, w := range []string{"eval", "exec", "Function", "constructor", "system", "compile", "require", "import", "subprocess"} {
		for from := 0; ; {
			i := strings.Index(s[from:], w)
			if i < 0 {
				break
			}
			i += from
			from = i + len(w)
			if i > 0 && !inName(s[i-1]) && from < len(s) && !inName(s[from]) {
				return true
			}
		}
	}
	return false
}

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
		if j-i > 2*keep && !strings.ContainsAny(s[i:j], "/+-%") || j-i > 2*keep && !holdsName(s[i+keep/2:j-keep/2]) {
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

// packedAt is what packed found: the word that runs the text and where it is,
// and the size of the encoded text and where most of it starts.
type packedAt struct {
	word           string
	at, size, from int
}

// packed finds a script that is mostly encoded text and runs what it makes of
// it.
func packed(lang, s string) (p packedAt, ok bool) {
	e, ok := mostEncoded(s)
	if !ok {
		return p, false
	}
	p.size, p.from = e.size, e.from
	short, back := squash(s)
	var runs []*regexp.Regexp
	bare := false
	switch {
	case lang == "python":
		// The end of a long file may start inside a string, so it stays.
		head := short
		if len(s) > maxScriptBytes {
			head, _ = squash(s[:maxScriptBytes])
		}
		code, whole := pyCode(head)
		if len(s) > maxScriptBytes {
			code, whole = code+short[min(len(short), len(code)):], true
		}
		if !whole {
			code = short
		}
		runs, short = append(runs, rePythonText), ownEval(reHashLine.ReplaceAllStringFunc(short, keepBreak))
		if loc := rePythonRuns.FindStringIndex(ownEval(code)); loc != nil {
			m := code[loc[0]:loc[1]]
			p.word = wordFor(m)
			p.at = back(loc[0] + max(0, strings.Index(m, p.word)))
			return p, true
		}
	case lang == "perl":
		runs, bare = append(runs, rePerlRuns), true
	case lang == "ruby":
		runs, bare = append(runs, reEval), true
		short = reHashLine.ReplaceAllStringFunc(short, keepBreak)
	case !isJavaScript(lang):
		runs, bare = append(runs, reEval, reScriptRuns), true
	default:
		runs = append(runs, reScriptRuns)
		short = reSlashLine.ReplaceAllStringFunc(short, keepBreak)
		short = reFunctionIs.ReplaceAllStringFunc(short, blank)
		if loc := reEvalOut.FindStringIndex(short); loc != nil {
			p.word, p.at = "eval", back(loc[0])
			return p, true
		}
		short = reEvalKey.ReplaceAllStringFunc(short, blank)
		if reLetterEsc.MatchString(short) {
			plain := reLetterEsc.ReplaceAllStringFunc(short, func(m string) string {
				hex := strings.Trim(m, `\u{}`)
				n, _ := strconv.ParseUint(hex[max(0, len(hex)-2):], 16, 8)
				return string(rune(n))
			})
			if loc := reScriptRuns.FindStringIndex(plain); loc != nil && !reScriptRuns.MatchString(short) {
				p.word = wordFor(plain[loc[0]:loc[1]])
				// The same line, as the places have moved.
				for range strings.Count(plain[:loc[0]], "\n") {
					p.at += strings.IndexByte(short[p.at:], '\n') + 1
				}
				p.at = back(p.at)
				return p, true
			}
		}
		if reGlobalAs.MatchString(short) {
			runs = append(runs, reDotEval)
		}
	}
	starts := []*regexp.Regexp{reStarts}
	if bare {
		starts = append(starts, reStartsBare)
	}
	loc := first(runs, short)
	if loc == nil {
		if loc = first(starts, short); loc == nil || !reDecodes.MatchString(short) {
			return p, false
		}
	}
	m := short[loc[0]:loc[1]]
	p.word = wordFor(m)
	p.at = back(loc[0] + max(0, strings.Index(m, p.word)))
	return p, true
}

// first returns where the first of res that matches does.
func first(res []*regexp.Regexp, s string) []int {
	for _, re := range res {
		if loc := re.FindStringIndex(s); loc != nil {
			return loc
		}
	}
	return nil
}

// keepBreak blanks a comment, but not the carriage return after it.
func keepBreak(m string) string {
	if t, ok := strings.CutSuffix(m, "\r"); ok {
		return strings.Repeat(" ", len(t)) + "\r"
	}
	return strings.Repeat(" ", len(m))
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
		"InstructionSequence", "FunctionType", "__code__", "globalThis", "window", "global", "self", "getattr", "compile", "eval", "exec", "system", "popen", "qx", "%x", "require", "include", "import", "load", "vm",
	} {
		if strings.Contains(match, w) {
			return w
		}
	}
	return "s///ee" // all that is left
}
