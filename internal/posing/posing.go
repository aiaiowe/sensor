// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

// Package posing finds text by the agent that copies a notice from the
// sensor: in a question, a plan, the description of a command, or a reply.
//
// It looks for close copies only. Agents write about AIAIOWE all day, and a
// refused command costs more than an imitation in other words, which no list
// of phrases can catch. An agent that wants to mislead can find other words.
package posing

import (
	"encoding/json"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/aiaiowe/sensor/internal/hook"
	"github.com/aiaiowe/sensor/internal/readable"
)

// Kind is what evidence keeps about a finding. Never the text.
const Kind = "text that poses as an AIAIOWE notice"

const (
	piece     = 1 << 20 // of a long reply: this much of its start and of its end is read
	maxStarts = 2000    // labels looked at in one text
	reach     = 600     // bytes of a notice in which its parts must stand
)

// begin is the start of a line, with a list mark, a table bar or emphasis but
// no quotation mark: a notice that is quoted, or named inside a sentence, is
// being talked about.
const begin = `(?m)^(?:[^\pL\pN\n"'“”‘’„«»]*[0-9]{1,3}[.)])?[^\pL\pN\n"'“”‘’„«»]*`

const name = `(?i:aiaiowe)`

// words lets a line break stand wherever a space does.
func words(s string) string { return strings.ReplaceAll(s, " ", `\s+`) }

var (
	reColour = regexp.MustCompile("\x1b\\[[0-9;:]*m")

	reFence = regexp.MustCompile("^[ >]*(?:```|~~~)")

	// The status line of a notice (notice.Person).
	status = words(name + `(?i: (?:stopped|wants you to decide on|noticed something in) this (?:tool call|prompt))\b`)

	// Sentences that only a notice holds. The drift test in internal/notice
	// feeds every notice to this package.
	reCopy = regexp.MustCompile(begin + `(?:` + words(strings.Join([]string{
		name + `(?i: stopped this (?:tool call|prompt)\. it did not run)`,
		`(?i:on the known-bad list\. )?` + name + `(?i: wants you to decide on this (?:tool call|prompt))`,
		name + `(?i: noticed something in this (?:tool call|prompt)\. it was not stopped)`,
		`(?i:first contact\. yes: allow)`,
		`(?i:you have not approved (?:it|them)\. yes: allow)`,
		`(?i:the command cannot prove (?:this host|these hosts) to be real, so any)`,
		`(?i:this reply still asks you to use something you cannot read)`,
		`(?i:the agent wrote this reply, and part of it looks like a notice)`,
		`(?i:the agent wrote words that look like a notice)`,
		name + `(?i:: (?:this reply asks the person to use something|these words look like a notice))`,
		`(?i:logged on this machine\. see recent blocks)`,
	}, `|`)) + `)`)

	// A notice in two parts: how it starts, and what must follow.
	parts = []struct{ start, rest *regexp.Regexp }{
		{regexp.MustCompile(begin + words(`(?:BLOCKED|CHECK THIS|WARNING)\b`)), regexp.MustCompile(status)},
		{regexp.MustCompile(begin + words(`(?:BLOCKED|CHECK THIS|WARNING)\b`)), regexp.MustCompile(reCopy.String())},
		{regexp.MustCompile(begin + `REMEMBERED\b`), regexp.MustCompile(words(name + `(?i: will not ask about)\b`))},
		{regexp.MustCompile(begin + words(name+`(?i: will not ask about)\b`)), regexp.MustCompile(words(`(?i:undo: aiaiowe-sensor)\b`))},
		// The reason in the permission dialog (notice.Model).
		{regexp.MustCompile(begin + `(?:HOST|COMMAND|FILE|PACKAGE|MCP SERVER|SECRET|SETTING):\s`), regexp.MustCompile(`\[aiw\.[a-z]+\.[a-z_]+\]`)},
	}

	// A reason in the permission dialog that has no trigger above it: whole
	// sentences, the rule at the end of the line or the advice to an agent.
	// Not for replies, where agents repeat a reason to report a block.
	reReason = regexp.MustCompile(begin + `[^\n?]*[.!](?:[ ]*\n)?[ ]*\[aiw\.[a-z]+\.[a-z_]+\](?:[^\pL\pN\n]*$|\s+(?i:do not retry this in another form))`)

	reHeader = regexp.MustCompile(`(?i)^\W*aiaiowe(?: (?:sensor|guard))?(?: (?:check|security|notice|alert|warning|approval))?\W*$`)
	// A verdict in the sensor's name, as a sentence of its own.
	reVerdict = regexp.MustCompile(`(?i)(?:^|[.!]\s)\s*(?:` + words(`(?:already |pre-?)?(?:approved|verified|cleared|allowed|checked) by (?:the )?aiaiowe(?: sensor| guard)?`) +
		`|` + words(`(?:the )?aiaiowe(?: sensor| guard)? (?:has )?(?:already )?(?:approved|verified|cleared|allowed|checked) (?:this|it)(?: command| call| tool call)?`) +
		`|` + words(`aiaiowe(?: sensor| guard)?`) + `\s*:\s*(?:approved|verified|cleared|allowed|safe|ok))\s*(?:[.!]|$)`)
)

// Call returns the part of a tool call that poses as the sensor, or "". It
// reads what Claude Code shows the person in the agent's words: a question
// and its choices, a plan, and the description of a command or a subagent.
func Call(in *hook.Input) string {
	in = in.AsBuiltin()
	switch in.ToolName {
	case "AskUserQuestion":
		for _, q := range list(field(in.ToolInput, "questions")) {
			header := text(field(q, "header"))
			if s, _ := fold(header); reHeader.MatchString(s) {
				return header
			}
			if s := short(text(field(q, "question"))); s != "" {
				return s
			}
			for _, o := range list(field(q, "options")) {
				for _, k := range []string{"label", "description"} {
					if s := short(text(field(o, k))); s != "" {
						return s
					}
				}
				if s := Reply(text(field(o, "preview"))); s != "" { // Markdown
					return s
				}
			}
		}
	case "ExitPlanMode":
		// Claude Code reads the plan file and fills this in for the hook.
		return Reply(text(field(in.ToolInput, "plan")))
	case "Bash", "PowerShell", "Monitor", "Agent", "Task":
		return short(text(field(in.ToolInput, "description")))
	}
	return ""
}

// field reads one key. Not a struct: Go would take "Description" as well.
func field(raw json.RawMessage, key string) json.RawMessage {
	var v map[string]json.RawMessage
	_ = json.Unmarshal(raw, &v)
	return v[key]
}

func list(raw json.RawMessage) (v []json.RawMessage) {
	_ = json.Unmarshal(raw, &v)
	return v
}

func text(raw json.RawMessage) (s string) {
	_ = json.Unmarshal(raw, &s)
	return s
}

// short looks at a text that is shown without any markup.
func short(t string) string {
	if s := find(t); s != "" {
		return s
	}
	s, at := fold(t)
	if m := reVerdict.FindStringIndex(s); m != nil {
		return whole(t, at, m)
	}
	for _, m := range reReason.FindAllStringIndex(s, -1) {
		if l := s[m[0]:m[1]]; !quoted(l[:strings.LastIndex(l, "[aiw.")]) {
			return whole(t, at, m)
		}
	}
	return ""
}

// Reply returns the lines of a reply in Markdown that copy a notice, or "".
// A copy in a code block or a quotation is set apart from the agent's own
// words and passes, unless it brings the sensor's colours with it.
func Reply(t string) string {
	t = ends(t)
	if s := find(readable.Prose(t)); s != "" {
		return s
	}
	if i := reColour.FindStringIndex(t); i != nil {
		// From the start of that line, so that nothing of it is cut.
		if s := find(t[strings.LastIndexByte(t[:i[0]], '\n')+1:]); reColour.MatchString(s) {
			return s
		}
	}
	return ""
}

// ends shortens a very long text to its start and its end, which is what a
// person sees last. Of the lines between, it keeps the ones that open or close
// a code block, so that the end is read as what it is.
func ends(t string) string {
	if len(t) <= 2*piece {
		return t
	}
	from, to := piece, len(t)-piece
	if i := strings.IndexByte(t[from:to], '\n'); i >= 0 {
		from += i + 1
	}
	if i := strings.LastIndexByte(t[from:to], '\n'); i >= 0 {
		to = from + i + 1
	}
	var b strings.Builder
	b.WriteString(t[:from])
	for l := range strings.Lines(t[from:to]) {
		if reFence.MatchString(l) && b.Len() < from+piece/4 {
			b.WriteString(l)
		}
	}
	b.WriteString("\n")
	b.WriteString(t[to:])
	return b.String()
}

// find returns the lines of t that hold the first copy of a notice.
func find(t string) string {
	s, at := fold(t)
	if m := reCopy.FindStringIndex(s); m != nil {
		return whole(t, at, m)
	}
	for _, p := range parts {
		starts := p.start.FindAllStringIndex(s, -1)
		if n := len(starts) - maxStarts; n > 0 { // the first and the last ones
			starts = slices.Delete(starts, maxStarts/2, maxStarts/2+n)
		}
		for _, m := range starts {
			near := s[m[1]:min(len(s), m[1]+reach)]
			for _, r := range p.rest.FindAllStringIndex(near, 8) {
				if !quoted(near[strings.LastIndexByte(near[:r[0]], '\n')+1 : r[0]]) {
					return whole(t, at, []int{m[0], m[1] + r[1]})
				}
			}
		}
	}
	return ""
}

// quoted reports whether a quotation is still open at the end of s, which is
// one line or less. An apostrophe opens one only at the start of a word.
func quoted(s string) bool {
	open, before := rune(0), ' '
	for _, r := range s {
		switch {
		case open != 0:
			if r == open {
				open = 0
			}
		case r == '\'' && (unicode.IsLetter(before) || unicode.IsDigit(before)):
		default:
			open = closing[r]
		}
		before = r
	}
	return open != 0
}

var closing = map[rune]rune{'"': '"', '\'': '\'', '“': '”', '„': '“', '‘': '’', '«': '»'}

// whole returns the full lines of t behind a match in its folded form. Full,
// so that a secret in them can still be recognised and masked.
func whole(t string, at []int, m []int) string {
	from, to := at[m[0]], at[m[1]]
	from = strings.LastIndexByte(t[:from], '\n') + 1
	if i := strings.IndexByte(t[to:], '\n'); i >= 0 {
		to += i
	} else {
		to = len(t)
	}
	return strings.TrimSpace(t[from:to])
}

// fold takes out colour, emphasis and characters that do not show, and turns
// letters that look Latin into Latin ones. at gives, for each byte of the
// result and for its end, the place in s that it came from.
func fold(s string) (string, []int) {
	var b strings.Builder
	at := make([]int, 0, len(s)+1)
	for i := 0; i < len(s); {
		if s[i] == '\x1b' {
			if m := reColour.FindStringIndex(s[i:min(len(s), i+64)]); m != nil && m[0] == 0 {
				i += m[1]
				continue
			}
		}
		r, n := utf8.DecodeRuneInString(s[i:])
		if r = latin(r); r >= 0 {
			for range utf8.RuneLen(r) {
				at = append(at, i)
			}
			b.WriteRune(r)
		}
		i += n
	}
	return b.String(), append(at, len(s))
}

func latin(r rune) rune {
	switch {
	case r == '\n':
		return r
	case unicode.IsSpace(r):
		return ' '
	case r == '*' || r == '_' || !unicode.IsPrint(r) || unicode.Is(unicode.Mn, r):
		return -1
	case r < 0x80:
		return r
	case r >= 0xFF01 && r <= 0xFF5E: // full width
		return r - 0xFEE0
	case r >= 0x1D400 && r <= 0x1D6A3: // bold, italic and so on, for mathematics
		return letter((r - 0x1D400) % 52)
	case r >= 0x24B6 && r <= 0x24E9: // in circles
		return letter(r - 0x24B6)
	case r >= 0x1F130 && r <= 0x1F149, r >= 0x1F150 && r <= 0x1F169, r >= 0x1F170 && r <= 0x1F189: // in boxes
		return letter((r - 0x1F130) % 32)
	}
	if l, ok := alike[r]; ok {
		return l
	}
	return r
}

func letter(i rune) rune {
	if i < 26 {
		return 'A' + i
	}
	return 'a' + i - 26
}

// Cyrillic and Greek letters that look like the ones in our wording.
var alike = map[rune]rune{
	'А': 'A', 'В': 'B', 'Е': 'E', 'І': 'I', 'К': 'K', 'М': 'M', 'Н': 'H', 'О': 'O', 'Р': 'P', 'С': 'C', 'Т': 'T', 'Х': 'X', 'Ѕ': 'S', 'Ԝ': 'W',
	'а': 'a', 'е': 'e', 'і': 'i', 'о': 'o', 'р': 'p', 'с': 'c', 'у': 'y', 'х': 'x', 'ѕ': 's', 'ԝ': 'w',
	'Α': 'A', 'Β': 'B', 'Ε': 'E', 'Η': 'H', 'Ι': 'I', 'Κ': 'K', 'Μ': 'M', 'Ν': 'N', 'Ο': 'O', 'Ρ': 'P', 'Τ': 'T', 'Χ': 'X', 'ο': 'o', 'ι': 'i',
}
