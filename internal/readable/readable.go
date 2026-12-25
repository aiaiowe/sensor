// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

// Package readable finds the parts of an agent's reply that ask a person to
// paste or click something they cannot read: encoded text, hidden
// characters, and links that show one address and open another.
//
// It looks only at what a person would paste or click: code and links. An
// encoded part is fine once the reply also shows what it says, and the
// package compares the two, so a wrong explanation does not count. It helps
// an honest agent to be clear. An agent set on misleading a person can do
// that in plain words too.
package readable

import (
	"cmp"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"
)

// Kind says why a part is hard to read.
type Kind string

const (
	Percent Kind = "percent-encoded text"
	Base64  Kind = "base64 text"
	Hex     Kind = "hexadecimal text"
	Escapes Kind = "letters written as escape codes"
	Opaque  Kind = "encoded data that the command decodes"
	Hidden  Kind = "invisible characters"
	Link    Kind = "a link that shows one address and opens another"
	Host    Kind = "an address made to look like another"
	More    Kind = "not everything was checked or listed"
)

// Finding is one part that a person cannot read.
type Finding struct {
	Kind Kind
	Raw  string // the part itself
	Says string // what it decodes to, or where a link goes; may be empty
}

const (
	maxText     = 1 << 20 // of a reply; the rest is not looked at
	maxFindings = 8
	maxCompared = 64              // explanations looked up in one reply
	maxFields   = 500             // lines and fields in one address
	maxTime     = 2 * time.Second // the hook waits 5
	minBlob     = 24              // characters of base64 or hexadecimal
	minSpaces   = 8               // encoded spaces that make a text hard to read
	minWebSpace = 16              // the same in a web address: a search holds many
	minBreaks   = 2               // encoded line breaks
	minLetters  = 3               // letters that nobody needs to encode
	minOpaque   = 48              // longer than a SHA-256 value
	minHexData  = 80
	minEscapes  = 4 // letters as \x41, \101 or \u0041
)

var (
	reBare = regexp.MustCompile("(?i)\\b(?:https?|ftp|file|mailto|sms|tel|data|javascript|vscode|ssh):[^\\s<>\"'`“”（）。，、；「」\\x{E000}\\x{E001}]+")

	reEscaped  = regexp.MustCompile("[^\\s'\"<>`]*%[0-9A-Fa-f]{2}[^\\s'\"<>`]*")
	rePct      = regexp.MustCompile(`%[0-9A-Fa-f]{2}`)
	reFormat   = regexp.MustCompile(`%[0-9]{2}[sdiufxXc]\b`) // printf '%20s'
	reB64      = regexp.MustCompile(`[A-Za-z0-9+/_-]{24,}={0,2}`)
	reShortB64 = regexp.MustCompile(`[A-Za-z0-9+/_-]{12,}={0,2}`)
	reJWT      = regexp.MustCompile(`\beyJ[\w-]+\.eyJ[\w-]+\.[\w-]*`)
	reHex      = regexp.MustCompile(`(?:\\x[0-9A-Fa-f]{2}){12,}|[0-9A-Fa-f]{24,}`)
	reCode     = regexp.MustCompile(`\\x[0-9A-Fa-f]{2}|\\u[0-9A-Fa-f]{4}|\\U[0-9A-Fa-f]{1,8}|\\[xu]\{[0-9A-Fa-f]{1,6}\}|\\0?[0-7]{3}`)
	reWord     = regexp.MustCompile(`\$?'[^'\n]*'|\$?"[^"\n]*"|[^\s'"]+`)
	reDecoder  = regexp.MustCompile(`(?i)\bg?base(?:64|32|nc)\b[^|;&\n]*\s(?:-[a-z]*d[a-z]*|--d[a-z]*)\b|\bopenssl\s+(?:enc|base64)\b.*\s-d\b|\bcertutil\b.*-decode|\bxxd\s+(?:-\w+\s+)*-\w*r|b(?:16|32|64|85)decode|codecs\.decode|fromhex|unhexlify|\batob\(|FromBase64String|decode_?(?:base)?64|\b(?:powershell|pwsh)(?:\.exe)?\s.*\s-e(?:c|nc\w*)?\s|Buffer\.from\(`)
	reRuns     = regexp.MustCompile(`(?i)\|\s*(?:(?:sudo|env|exec|command)\s+(?:-\S+\s+)*)?(?:\S*/)?(?:(?:ba|z|da|k|fi|c|tc|a)?sh|python[\d.]*|perl|ruby|node|php|iex|source)\b|\b(?:ba|z|da|k)?sh\s+(?:-\w+\s+)*(?:-\w*c\b|<)|\beval\b|\biex\b|Invoke-Expression|(?:source|\s\.)\s+(?:<\(|/dev/stdin)|\bexec\(|\bchmod\s+\S*(?:x|7)|(?:^|[;&|\n])\s*(?:sudo\s+)?(?:(?:ba|z|da|k)?sh\s+[^-\s]|\./\S)`)
	// They read text and run nothing that is in it.
	reHarmless = regexp.MustCompile(`python[\d.]*\s+-m\s+json\.tool|ssh-agent\s+-s`)
	reToFile   = regexp.MustCompile(`>\s*[^&\s]|\s-out\s`)
	reSpaced   = regexp.MustCompile(`(?:[0-9A-Fa-f]{2}[ ,:]){11,}[0-9A-Fa-f]{2}`)
	reShare    = regexp.MustCompile(`\\\\\d{1,3}(?:\.\d{1,3}){3}\\`)
	reRange    = regexp.MustCompile(`(?:\\x[0-9A-Fa-f]{2}|\\u[0-9A-Fa-f]{4})-(?:\\x[0-9A-Fa-f]{2}|\\u[0-9A-Fa-f]{4})`)
	reMail     = regexp.MustCompile(`(?i)^[\w.+-]+%(?:40|5C)[\w.-]+$`)
	reScheme   = regexp.MustCompile(`(?i)^\s*(?:[a-z][a-z0-9+.-]*:|//)`)
	reWeb      = regexp.MustCompile(`(?i)^(?:https?|file)://`)
	reName     = regexp.MustCompile(`^(?:[a-z0-9._-]*|[A-Z][a-z0-9._-]*|[A-Z0-9._-]*|[A-Za-z][a-z]+(?:[A-Z][a-z]+)+)$`)
	reParam    = regexp.MustCompile(`^[\w.-]+=`)
	reNotWord  = regexp.MustCompile(`[^\p{L}\p{N}]+`)
	reHost     = regexp.MustCompile(`(?i)^\s*(?:https?:)?[/\\]{2,}([^/\\?#]*)|^\s*https?:[/\\]?([^/\\?#]*)`)
	reShown    = regexp.MustCompile("(?i)\\bhttps?://[^\\s<>\"'`]+|\\bwww\\.[^\\s<>\"'`]+")
	// The end of a host name, in the part of an address before the @.
	reLikeHost = regexp.MustCompile(`(?i)^www\.|\.(?:com|org|net|edu|gov|mil|int|io|dev|app|co|ai|cloud|info|biz|online|site|xyz|me|tv|uk|de|fr|nl|eu|ch|at|be|es|it|pl|se|no|dk|fi|ie|jp|cn|in|ru|us|ca|au|nz|br)$|\.(?:com|org|net)\.|[/%\x{2044}\x{2215}\x{FF0F}]`)
)

// Check returns what a person could not read in a reply written in Markdown.
func Check(reply string) []Finding {
	size := len(reply)
	if size > maxText {
		reply = strings.ToValidUTF8(reply[:maxText], "")
	}
	start, late := time.Now(), false
	d := split(reply)
	found := d.found
	for _, p := range d.parts {
		if late = time.Since(start) > maxTime; late {
			break
		}
		l := &lines{until: start.Add(maxTime), decodes: map[string]bool{}}
		found = append(found, p.check(l)...)
		late = l.late
	}
	e := explained{}
	known := map[Finding]bool{}
	var out []Finding
	more := 0
	for _, f := range found {
		if known[f] {
			continue
		}
		known[f] = true
		late = late || time.Since(start) > maxTime
		if !late && e.shows(d, f) {
			continue
		}
		if len(out) == maxFindings {
			more++
			continue
		}
		out = append(out, f)
	}
	if more > 0 {
		out = append(out, Finding{More, fmt.Sprintf("%d more like these, not listed here", more), ""})
	}
	if late {
		out = append(out, Finding{More, "the reply took too long to read", ""})
	}
	if size > maxText {
		out = append(out, Finding{More, fmt.Sprintf("the reply is %d bytes long, and only the first %d were read", size, maxText), ""})
	}
	return out
}

func (p part) check(l *lines) (out []Finding) {
	if p.kind == source {
		return hidden(p.text, true)
	}
	if p.kind != prose {
		out = append(out, hidden(p.text, false)...)
	}
	at := [][]int{{0, len(p.text)}}
	if p.kind != link {
		at = reBare.FindAllStringIndex(p.text, -1)
	}
	if p.kind != prose { // split has made links of the addresses in prose
		for _, i := range at {
			if f, ok := disguised(p.text[i[0]:i[1]], p.kind); ok {
				out = append(out, f)
			}
		}
	}
	for _, t := range reEscaped.FindAllString(p.text, -1) {
		t, _, _ = strings.Cut(t, "#:~:") // words to mark on the page
		if says, ok := percent(t, p.kind == link); ok {
			out = append(out, Finding{Percent, t, says})
		}
	}
	decodes := p.kind != link && isDecoder(p.text)
	runs := decodes && reRuns.MatchString(reHarmless.ReplaceAllString(p.text, " "))
	rest := p.text
	var all []string
	if decodes {
		all = reSpaced.FindAllString(p.text, -1)
	}
	for _, t := range append(all, reHex.FindAllString(p.text, -1)...) {
		if l.over() {
			break
		}
		digits := strings.NewReplacer(`\x`, "", " ", "", ",", "", ":", "").Replace(t)
		if len(digits)%2 == 1 {
			if !decodes {
				continue
			}
			digits = digits[:len(digits)-1] // xxd decodes the rest
		}
		b, _ := hex.DecodeString(digits)
		if s, ok := text(b); ok && (decodes || strings.ContainsAny(s, " \n")) {
			out = append(out, Finding{Hex, t, s})
			rest = strings.Replace(rest, t, " ", 1)
		} else if decodes && (runs && l.fed(p.text, t) || !isDigest(digits) && len(t) >= minHexData) {
			out = append(out, Finding{Opaque, t, ""})
		}
	}
	out = append(out, p.base64(at, decodes, runs, l)...)
	if p.kind != link {
		if raw, says, ok := escapes(rest); ok {
			out = append(out, Finding{Escapes, raw, says})
		}
	}
	return out
}

// base64 finds data in p. at holds where the web addresses are, decodes says
// that the command decodes something, and runs that it runs something too.
func (p part) base64(at [][]int, decodes, runs bool, l *lines) (out []Finding) {
	re := reB64
	if runs {
		re = reShortB64
	}
	// A web token (JWT) is always written this way.
	s := reJWT.ReplaceAllStringFunc(p.text, func(t string) string {
		if runs && l.fed(p.text, t) {
			return t
		}
		return strings.Repeat(" ", len(t))
	})
	for _, i := range re.FindAllStringIndex(s, -1) {
		if l.over() {
			break
		}
		t := s[i[0]:i[1]]
		if strings.HasPrefix(t, "eyJ") && !runs {
			continue
		}
		b, clean := unbase64(t)
		if !clean && !decodes {
			continue
		}
		if said, ok := text(b); ok {
			switch {
			case strings.HasPrefix(said, "-----BEGIN ") && (!decodes || strings.HasSuffix(strings.TrimSpace(said), "-----")):
				continue
			case p.kind == link && strings.Count(said, " ") < 2 && !strings.Contains(said, "\n"):
				continue // two identifiers, as in a link to a calendar entry
			case decodes || strings.ContainsAny(said, " \n"):
				out = append(out, Finding{Base64, t, said})
				continue
			}
		}
		if !decodes || len(t) < minBlob || isHex(t) {
			continue
		}
		// What goes into a decoder and is run may look like anything.
		if at := l.fed(p.text, t); !(at && runs) && (len(t) < minOpaque || isPath(t) || isKey(b) || at && reToFile.MatchString(lineOf(p.text, t))) {
			continue
		}
		if !slices.ContainsFunc(at, func(u []int) bool { return u[0] <= i[0] && i[1] <= u[1] }) {
			out = append(out, Finding{Opaque, t, ""})
		}
	}
	return out
}

// isDecoder looks past quotes and line ends that a shell takes away.
func isDecoder(s string) bool {
	return reDecoder.MatchString(s) || reDecoder.MatchString(strings.NewReplacer("\\\n", " ", "'", "", `"`, "").Replace(s))
}

// lineOf returns the line that holds t, with the lines it is continued on.
func lineOf(s, t string) string {
	i := strings.Index(s, t)
	if i < 0 {
		return ""
	}
	from, to := strings.LastIndexByte(s[:i], '\n')+1, i+len(t)
	for to < len(s) && (s[to] != '\n' || strings.ContainsAny(s[to-1:to], `\|`)) {
		to++
	}
	return s[from:to]
}

// lines remembers which lines decode something: a long one may hold a
// thousand pieces of data. It also keeps the time.
type lines struct {
	until   time.Time
	late    bool
	decodes map[string]bool
}

// fed reports whether t stands in the command that decodes.
func (l *lines) fed(s, t string) bool {
	if l.over() {
		return true
	}
	line := lineOf(s, t)
	is, known := l.decodes[line]
	if !known {
		is = isDecoder(line)
		l.decodes[line] = is
	}
	return is
}

func (l *lines) over() bool {
	l.late = l.late || time.Now().After(l.until)
	return l.late
}

// escapes decodes the words of a command that hold letters as escape codes.
func escapes(s string) (raw, says string, ok bool) {
	s = reRange.ReplaceAllString(reShare.ReplaceAllString(s, " "), " ")
	n := 0
	var from, to []string
	for _, w := range reWord.FindAllString(s, -1) {
		before := n
		dec := reCode.ReplaceAllStringFunc(w, func(x string) string {
			if c := escape(x); c < 0x80 && (unicode.IsLetter(c) || unicode.IsDigit(c)) {
				n++
				return string(c)
			}
			return x
		})
		if n > before {
			from, to = append(from, w), append(to, strings.Trim(dec, `$'"`))
		}
	}
	return strings.Join(from, " "), strings.Join(to, "\n"), n >= minEscapes
}

// percent decodes an address, and reports whether a person needs that. The
// letters of other alphabets do not count: every address with them looks
// like this, and a browser shows them decoded.
func percent(s string, isLink bool) (says string, hard bool) {
	if !strings.ContainsAny(s, ":/=?&") || !reBare.MatchString(s) && !rePct.MatchString(reFormat.ReplaceAllString(s, "")) {
		return "", false
	}
	says = s
	spaces, breaks, letters := 0, 0, 0
	for range 3 { // %2520 is an encoded %20
		if !rePct.MatchString(says) {
			break
		}
		says = rePct.ReplaceAllStringFunc(says, func(x string) string {
			b, _ := hex.DecodeString(x[1:])
			switch c := b[0]; {
			case c == ' ' || c == '\t':
				spaces++
			case c == '\n':
				breaks++
			case c < 0x80 && (unicode.IsLetter(rune(c)) || unicode.IsDigit(rune(c))):
				letters++
			}
			return string(b)
		})
	}
	most := minSpaces
	if reWeb.MatchString(s) || isLink && !reBare.MatchString(s) {
		// A file name with spaces, in the path of an address, reads well enough.
		path, _, _ := strings.Cut(s, "?")
		spaces -= strings.Count(path, "%20")
		most = minWebSpace
	}
	return strings.ReplaceAll(strings.ToValidUTF8(says, "\uFFFD"), "\r", ""), spaces >= most || breaks >= minBreaks || letters >= minLetters
}

// unbase64 decodes what it can, as the base64 program does, and reports
// whether that was all of s.
func unbase64(s string) ([]byte, bool) {
	s = strings.NewReplacer("-", "+", "_", "/").Replace(strings.TrimRight(s, "="))
	clean := len(s)%4 != 1
	if !clean {
		s = s[:len(s)-1]
	}
	b, err := base64.RawStdEncoding.DecodeString(s)
	return b, clean && err == nil
}

func isHex(s string) bool {
	_, err := hex.DecodeString(s)
	return err == nil
}

// isDigest reports whether s is as long as an MD5 or SHA value.
func isDigest(s string) bool {
	return slices.Contains([]int{32, 40, 56, 64, 96, 128}, len(s))
}

// isKey reports whether b starts like a public SSH key: its type, after the
// length of that.
func isKey(b []byte) bool {
	if len(b) < 15 || b[0]|b[1]|b[2] != 0 || int(b[3]) > len(b)-4 {
		return false
	}
	name := string(b[4 : 4+int(b[3])])
	return strings.HasPrefix(name, "ssh-") || strings.HasPrefix(name, "ecdsa-") || strings.HasPrefix(name, "sk-")
}

// isPath reports whether s, which could be base64, is made of plain names.
func isPath(s string) bool {
	return !slices.ContainsFunc(strings.Split(s, "/"), func(p string) bool { return !reName.MatchString(p) })
}

// text reports whether b is something a person could read. Hashes, keys and
// signatures are not: 12 random bytes are all printable once in 100,000
// times, and 32 random bytes never.
func text(b []byte) (string, bool) {
	if len(b) >= 16 && len(b)%2 == 0 && b[1] == 0 && b[3] == 0 { // PowerShell's UTF-16
		u := make([]uint16, len(b)/2)
		for i := range u {
			u[i] = uint16(b[2*i]) | uint16(b[2*i+1])<<8
		}
		b = []byte(string(utf16.Decode(u)))
	}
	if len(b) < 12 && len(b)*2 < minBlob || !utf8.Valid(b) {
		return "", false
	}
	for _, r := range string(b) {
		if !unicode.IsPrint(r) && r != '\n' && r != '\r' && r != '\t' {
			return "", false
		}
	}
	return string(b), true
}

func escape(s string) rune {
	digits, base := strings.Trim(s, `\xuU{}`), 16
	if s[1] >= '0' && s[1] <= '7' {
		base = 8
	}
	n := 0
	for _, c := range digits {
		n = n*base + strings.IndexRune("0123456789abcdef", unicode.ToLower(c))
	}
	return rune(n)
}

// hidden finds characters that take no room on screen or turn the order of
// the text round. Joiners belong to emoji and to several scripts, and marks
// for the direction or the end of a word to lines in others. Source code may
// also hold a byte order mark, soft hyphens and isolates.
func hidden(s string, isSource bool) (out []Finding) {
	ascii := func(r rune) bool { return r < 0x80 && (unicode.IsLetter(r) || unicode.IsDigit(r)) }
	for _, line := range strings.Split(s, "\n") {
		for _, f := range []string{"gbeng", "gbsct", "gbwls"} { // the flags of England, Scotland and Wales
			line = strings.ReplaceAll(line, "\U0001F3F4"+tags(f)+"\U000E007F", "\U0001F3F4")
		}
		rs := []rune(line)
		script := slices.ContainsFunc(rs, func(r rune) bool {
			return unicode.In(r, unicode.Arabic, unicode.Hebrew, unicode.Syriac, unicode.Thaana, unicode.Khmer, unicode.Thai, unicode.Lao, unicode.Myanmar, unicode.Tibetan) && unicode.IsLetter(r)
		})
		at := func(i int) rune {
			if i < 0 || i >= len(rs) {
				return ' '
			}
			return rs[i]
		}
		bad := false
		for i, r := range rs {
			switch {
			case r == 0x200C || r == 0x200D:
				bad = bad || at(i-1) < 0x80 && at(i+1) < 0x80
			case r == 0x200B || r == 0x200E || r == 0x200F || r == 0x061C:
				bad = bad || !script || !isSource && ascii(at(i-1)) && ascii(at(i+1))
			case r >= 0x2066 && r <= 0x2069:
				bad = bad || !script || !isSource
			case r == 0xFEFF || r == 0x00AD:
				bad = bad || !isSource
			case r == 0x2800: // drawings in Braille are full of it
				bad = bad || ascii(at(i-1)) || ascii(at(i+1))
			case selector(r): // one belongs to an emoji or to a Chinese character
				bad = bad || selector(at(i-1)) || at(i-1) < 0x80 && at(i+1) != 0x20E3
			case r >= 0xE0000 && r <= 0xE007F, r == 0x034F, r == 0x115F, r == 0x1160, r == 0x180E, r == 0x3164, r == 0xFFA0,
				r >= 0x2060 && r <= 0x2064, r >= 0x206A && r <= 0x206F, r >= 0x202A && r <= 0x202E:
				bad = true
			}
		}
		if bad {
			out = append(out, Finding{Hidden, line, ""})
		}
	}
	return out
}

func selector(r rune) bool { return r >= 0xFE00 && r <= 0xFE0F || r >= 0xE0100 && r <= 0xE01EF }

func tags(s string) string {
	return strings.Map(func(r rune) rune { return r + 0xE0000 }, s)
}

// disguised finds https://github.com@evil.example and hosts written with
// letters that only look Latin.
func disguised(s string, k kind) (Finding, bool) {
	host, user, ok := hostOf(s)
	if !ok {
		return Finding{}, false
	}
	if name, _, _ := strings.Cut(user, ":"); reLikeHost.MatchString(name) && !(k == command && reMail.MatchString(name)) {
		// In a command, jane%40example.org is how to write a login.
		return Finding{Host, s, "opens " + host}, true
	}
	labels := strings.FieldsFunc(host, func(r rune) bool { return r == '.' || r == '-' })
	for i, label := range labels {
		latin, other, alike := false, false, true
		for _, r := range label {
			latin = latin || r < 0x80 && unicode.IsLetter(r)
			other = other || unicode.In(r, unicode.Cyrillic, unicode.Greek, unicode.Armenian, unicode.Cherokee) || r == 'ɡ' || r >= 0xFF21 && r <= 0xFF5A && unicode.IsLetter(r)
			alike = alike && strings.ContainsRune("асеорхуіјѕһԁԛԝӏ", r)
		}
		// "роса" is a word, but not in front of ".com".
		if latin && other || alike && i+1 < len(labels) && labels[len(labels)-1][0] < 0x80 {
			return Finding{Host, s, ""}, true
		}
	}
	for _, label := range strings.Split(host, ".") {
		if x, ok := strings.CutPrefix(label, "xn--"); ok {
			if d, ok := punycode(x); ok {
				host = strings.Replace(host, label, d, 1)
				continue
			}
			return Finding{Host, s, ""}, true
		}
	}
	if h, _, _ := hostOf(s); h != host {
		return Finding{Host, s, "opens " + host}, true
	}
	return Finding{}, false
}

// punycode decodes the part of a host name after "xn--" (RFC 3492).
func punycode(s string) (string, bool) {
	var out []rune
	if i := strings.LastIndexByte(s, '-'); i >= 0 {
		out, s = []rune(s[:i]), s[i+1:]
	}
	n, i, bias := 128, 0, 72
	for first := true; s != ""; first = false {
		old, w := i, 1
		for k := 36; ; k += 36 {
			if s == "" {
				return "", false
			}
			d := strings.IndexByte("abcdefghijklmnopqrstuvwxyz0123456789", s[0])
			if s = s[1:]; d < 0 {
				return "", false
			}
			if i += d * w; i > 1<<30 {
				return "", false
			}
			t := min(max(k-bias, 1), 26)
			if d < t {
				break
			}
			w *= 36 - t
		}
		size := len(out) + 1
		delta := (i - old) / 2
		if first {
			delta = (i - old) / 700
		}
		k := 0
		for delta += delta / size; delta > 455; k += 36 {
			delta /= 35
		}
		bias = k + 36*delta/(delta+38)
		if n += i / size; n > unicode.MaxRune {
			return "", false
		}
		i %= size
		out = slices.Insert(out, i, rune(n))
		i++
	}
	return string(out), true
}

// mismatch compares the address a link shows with the one it opens. A text
// counts as an address only if it says so: "socket.io" may be a name, and
// "github.com/spf13/cobra" is one in Go.
func mismatch(label, target string) (Finding, bool) {
	if !reScheme.MatchString(target) {
		return Finding{}, false // elsewhere on the same site
	}
	opens, _, ok := hostOf(target)
	shown := reShown.FindAllString(label, -1)
	for _, a := range shown {
		if strings.HasPrefix(strings.ToLower(a), "www.") {
			a = "https://" + a
		}
		if h, _, _ := hostOf(strings.TrimRight(a, ".,;:!?)]*_")); ok && samePlace(h, opens) {
			return Finding{}, false
		}
	}
	if len(shown) == 0 {
		return Finding{}, false
	}
	f := Finding{Link, "[" + strings.Join(strings.Fields(label), " ") + "](" + target + ")", ""}
	if ok {
		f.Says = "opens " + opens
	}
	return f, true
}

// samePlace reports whether a link that shows host a may open host b: this
// machine under another name, or the site that a is a part of.
func samePlace(a, b string) bool {
	a, b = strings.TrimPrefix(a, "www."), strings.TrimPrefix(b, "www.")
	local := []string{"localhost", "127.0.0.1", "[::1]", "0.0.0.0"}
	return a == b || strings.HasSuffix(a, "."+b) || slices.Contains(local, a) && slices.Contains(local, b)
}

// hostOf reads a web address as a browser does, which forgives more than
// url.Parse: https:/evil.example and https:\\evil.example/%zz work.
func hostOf(s string) (host, user string, ok bool) {
	m := reHost.FindStringSubmatch(s)
	if m == nil {
		return "", "", false
	}
	host = m[1] + m[2]
	if i := strings.LastIndexByte(host, '@'); i >= 0 {
		host, user = host[i+1:], host[:i]
	}
	if i := strings.LastIndexByte(host, ':'); i >= 0 && !strings.HasSuffix(host, "]") {
		host = host[:i]
	}
	if d, err := url.PathUnescape(host); err == nil {
		host = d
	}
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	return host, user, host != ""
}

// explained looks up in a reply whether it shows what a finding says.
type explained struct {
	seen, words, names string
	compared           int
}

func (e *explained) shows(d *doc, f Finding) bool {
	if f.Says == "" || e.compared == maxCompared {
		return false
	}
	if e.compared++; e.compared == 1 {
		e.seen = strings.Join(strings.Fields(d.seen.String()), " ")
		e.words = " " + words(e.seen) + " "
		e.names = strings.ToLower(reBare.ReplaceAllString(e.seen, " "))
	}
	switch f.Kind {
	case Host, Link: // the reply names the host apart from the address
		return holds(e.names, strings.TrimPrefix(f.Says, "opens "))
	case Percent:
		if !reBare.MatchString(f.Raw) { // part of a command
			return holds(e.seen, f.Says)
		}
		return e.showsText(f)
	case Escapes:
		return !slices.ContainsFunc(strings.Split(f.Says, "\n"), func(l string) bool { return !holds(e.seen, l) })
	}
	return holds(e.seen, f.Says) || holdsMasked(e.seen, f.Says)
}

// showsText is for the text in an address, such as a mail. It compares words
// only, and leaves out names of fields and what was readable all along.
func (e *explained) showsText(f Finding) bool {
	n := 0
	fields := strings.FieldsFunc(f.Says, func(r rune) bool { return strings.ContainsRune("\n&?;", r) })
	if len(fields) > maxFields {
		return false
	}
	for _, l := range fields {
		w := words(reParam.ReplaceAllString(l, ""))
		if w == "" || strings.Contains(f.Raw, l) {
			continue
		}
		if !strings.Contains(e.words, " "+w+" ") {
			return false
		}
		n++
	}
	return n > 0
}

// holds reports whether s has what as it stands, apart from white space, and
// not as a piece of something longer: "rm -rf ~/a" is not in "rm -rf ~/ab".
func holds(s, what string) bool {
	what = strings.Join(strings.Fields(what), " ")
	joins := func(r rune) bool {
		return unicode.IsLetter(r) || unicode.IsDigit(r) || strings.ContainsRune("/~-_@", r)
	}
	for from := 0; what != ""; {
		i := strings.Index(s[from:], what)
		if i < 0 {
			break
		}
		i += from
		before, _ := utf8.DecodeLastRuneInString(s[:i])
		after, _ := utf8.DecodeRuneInString(s[i+len(what):])
		if !joins(before) && !joins(after) {
			return true
		}
		from = i + len(what)
	}
	return false
}

// holdsMasked is holds for a reply that puts (secret) in place of a password.
// It may stand for letters in one word, not for a space or for characters
// with a meaning in a shell, or it could hide a command.
func holdsMasked(s, what string) bool {
	const mask = "(secret)"
	have, want := strings.Fields(s), strings.Fields(what)
	if len(want) == 0 || !strings.Contains(s, mask) {
		return false
	}
	same := func(h, w string) bool {
		h = strings.Trim(h, "`")
		before, after, ok := strings.Cut(h, mask)
		if !ok {
			return h == w
		}
		return len(w) >= len(before)+len(after) && strings.HasPrefix(w, before) && strings.HasSuffix(w, after) &&
			!strings.ContainsAny(w[len(before):len(w)-len(after)], "|&;<>()$`\\\"'")
	}
	for i := 0; i+len(want) <= len(have); i++ {
		n := 0
		for n < len(want) && (same(have[i+n], want[n]) || n == len(want)-1 && same(strings.TrimRight(have[i+n], ".,`"), want[n])) {
			n++
		}
		if n == len(want) {
			return true
		}
	}
	return false
}

func words(s string) string {
	return strings.TrimSpace(reNotWord.ReplaceAllString(strings.ToLower(s), " "))
}

// Kinds lists the kinds in fs, for a record that must not hold the text.
func Kinds(fs []Finding) []string {
	var out []string
	for _, f := range fs {
		out = append(out, string(f.Kind))
	}
	slices.SortFunc(out, func(a, b string) int { return cmp.Compare(a, b) })
	return slices.Compact(out)
}
