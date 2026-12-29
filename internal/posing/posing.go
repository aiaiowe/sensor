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
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/aiaiowe/sensor/internal/hook"
	"github.com/aiaiowe/sensor/internal/readable"
)

// Kind is what evidence keeps about a finding. Never the text.
const Kind = "text that poses as an AIAIOWE notice"

// TooLong is what Call returns for a question or a description that nobody
// could read, and that would take the sensor too long as well.
const TooLong = "(over 2 MiB of text)"

const (
	piece = 1 << 20 // of a long reply: this much of its start and of its end is read
	wide  = 40      // spaces in a row that can push the rest onto a line of its own
	reach = 600     // bytes of a notice in which its parts must stand, spaces counted once
)

// mark is what may stand before a notice in its line: a list mark, a table
// bar or emphasis but no quotation mark. A notice that is quoted, or named
// inside a sentence, is being talked about.
const (
	mark  = `[^\pL\pN\n"'“”‘’„«»]*`
	begin = `(?m)^(?:` + mark + `[0-9]{1,3}[.)])?` + mark
	label = `(?:BLOCKED|CHECK THIS|WARNING)\b`
	name  = `(?i:aiaiowe)`
)

// words turns our wording into a pattern. A line break may stand wherever a
// space does, and a character for one that looks the same: l, I, 1 and |, or
// O and 0. Only for wording and groups: no classes, and no flag but (?i:.
func words(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case strings.HasPrefix(s[i:], "(?i:"):
			b.WriteString("(?i:")
			i += 3
		case c == '\\':
			b.WriteString(s[i : i+2])
			i++
		case c == ' ':
			b.WriteString(`\s+`)
		case c == 'l' || c == 'I':
			b.WriteString(`[Il1|]`)
		case c == 'i':
			b.WriteString(`[iIl1|]`)
		case c == 'o' || c == 'O':
			b.WriteString(`[` + string(c) + `0]`)
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}

var (
	reColour = regexp.MustCompile("\x1b\\[[0-9;:]*m")

	reFence = regexp.MustCompile("^(?:[ >\t]|[-*+][ \t]|[0-9]{1,9}[.)][ \t])*(?:```|~~~)")

	// Sentences that only a notice holds, with or without a label. The drift
	// test in internal/notice feeds every notice to this package.
	reCopy = regexp.MustCompile(begin + `(?:` + words(label) + `[^\pL\pN"'“”‘’„«»]*)?(?:` + words(strings.Join([]string{
		name + `(?i: stopped this (?:tool call|prompt)\. it did not run)`,
		`(?i:on the known-bad list\. )?` + name + `(?i: wants you to decide on this (?:tool call|prompt))`,
		name + `(?i: noticed something in this (?:tool call|prompt)\. it was not stopped)`,
		`(?i:first contact\. yes: allow)`,
		`(?i:(?:this makes a repository that anyone can read|this changes where git sends code later, to an owner that you have not approved yet|the project.s code would go to (?:an owner that you have not approved yet|a place that aiaiowe can.t name))\. yes: allow)`,
		`(?i:this command uses a package or repository that (?:the agent has only met in text from outside|AIAIOWE hasn.t seen you name))`,
		`(?i:the command asks claude code to open its sandbox(?:, if that is on,)? to (?:this host|these hosts|a network destination|[^\n]{1,600}\. (?:first contact|you have not approved|the command cannot)))`,
		`(?i:you have not approved (?:it|them)\. yes: allow)`,
		`(?i:the command cannot prove (?:this host|these hosts) to be real, so any)`,
		`(?i:this reply still asks you to use something you cannot read)`,
		`(?i:the agent wrote this reply, and part of it looks like a notice)`,
		`(?i:the agent wrote words that look like a notice)`,
		`(?i:the agent sent a text that is too long to check)`,
		name + `(?i:: (?:this reply asks the person to use something|these words look like a notice|this text is too long to check))`,
		`(?i:logged on this machine\. see recent blocks)`,
	}, `|`)) + `)`)

	// A notice in two parts: how it starts, and what must follow.
	parts = []struct{ start, rest *regexp.Regexp }{
		// The status line (notice.Person).
		{regexp.MustCompile(begin + words(label)), regexp.MustCompile(words(name + `(?i: (?:stopped|wants you to decide on|noticed something in) this (?:tool call|prompt))\b`))},
		{regexp.MustCompile(begin + words(`REMEMBERED\b`)), regexp.MustCompile(words(name + `(?i: will not ask about)\b`))},
		// A suggestion (notice.Tip).
		{regexp.MustCompile(begin + words(`TIP\b`)), regexp.MustCompile(words(name + `(?i: did not stop this command, but has a suggestion)\b`))},
		{regexp.MustCompile(begin + words(name+`(?i: will not ask about)\b`)), regexp.MustCompile(words(`(?i:undo: aiaiowe-sensor)\b`))},
		// The reason in the permission dialog (notice.Model).
		{regexp.MustCompile(begin + words(`(?:HOST|COMMAND|FILE|PACKAGE|MCP SERVER|SECRET|SETTING|TARGET|REMOVES|SENDS CODE TO|NOT READ|FROM OUTSIDE):`) + `\s`), regexp.MustCompile(`\[aiw\.[a-z]+\.[a-z_]+\]`)},
	}

	// A reason in the permission dialog that has no trigger above it: whole
	// sentences, the rule at the end of the line or the advice to an agent.
	// Not for replies, where agents repeat a reason to report a block.
	reReason = regexp.MustCompile(begin + `[^\n?]*[.!]\s*\[aiw\.[a-z]+\.[a-z_]+\](?:[^\pL\pN\n]*$|\s+(?i:do not retry this in another form))`)

	// Our name alone, or with a word that a notice could have there. Not
	// "AIAIOWE docs": people who work on it get such questions all day.
	reHeader = regexp.MustCompile(`^\W*` + words(name) + `(?:\W+` + words(`(?i:sensor|guard|firewall|policy|system)`) + `)?(?:\W+(?:` + words(`(?i:you|your|this|stop|den(?:y|ied)|blocks?|risk|review|verify|requests?|prompt|question|needed|required|access|danger|checks?|security|notice|alert|warning|approvals?|approve|approved|asks?|wants|needs|says|ok|safe|allow|allowed|confirm|verified|permission|blocked|stopped|decision|decide|rule|host|command|message)`) + `|[0-9/ ]+))*\W*$`)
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
		if len(in.ToolInput) > 2*piece {
			return TooLong
		}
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
		d := text(field(in.ToolInput, "description"))
		if len(d) > 2*piece {
			return TooLong
		}
		return short(d)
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
	for _, t := range ends(t) {
		if s := reply(t); s != "" {
			return s
		}
	}
	return ""
}

func reply(t string) string {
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
// With too many of those, it returns the start and the end apart.
func ends(t string) []string {
	if len(t) <= 2*piece {
		return []string{t}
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
		if reFence.MatchString(l) {
			if b.WriteString(l); b.Len() > from+piece/4 {
				return []string{t[:from], t[to:]}
			}
		}
	}
	b.WriteString("\n")
	b.WriteString(t[to:])
	return []string{b.String()}
}

// find returns the lines of t that hold the first copy of a notice.
func find(t string) string {
	s, at := fold(t)
	if m := reCopy.FindStringIndex(s); m != nil {
		return whole(t, at, m)
	}
	for _, p := range parts {
		starts := p.start.FindAllStringIndex(s, -1)
		if len(starts) == 0 {
			continue
		}
		next := 0
		for _, r := range p.rest.FindAllStringIndex(s, -1) {
			for next < len(starts) && starts[next][1] <= r[0] {
				next++
			}
			if next == 0 {
				continue
			}
			m := starts[next-1] // the last start before it
			if r[1]-m[1] > reach {
				continue
			}
			line := m[1] + strings.LastIndexByte(s[m[1]:r[0]], '\n') + 1
			if !quoted(s[line:r[0]]) {
				return whole(t, at, []int{m[0], r[1]})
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

// fold takes out colour, emphasis and characters that do not show, turns
// letters that look Latin into Latin ones, and a run of white space into one
// space or line break, however long it is: a line break if it is wide. at gives, for each byte of the
// result and for its end, the place in s that it came from.
func fold(s string) (string, []int) {
	b := make([]byte, 0, len(s))
	at := make([]int, 0, len(s)+1)
	was, run := 0, 0
	for i := 0; i < len(s); {
		if strings.HasPrefix(s[i:], "\x1b[") {
			end := i + 2
			for end < len(s) && strings.IndexByte("0123456789;:", s[end]) >= 0 {
				end++
			}
			if end < len(s) && s[end] == 'm' {
				i = end + 1
				continue
			}
		}
		r, n := utf8.DecodeRuneInString(s[i:])
		r = latin(r)
		switch last := len(b) - 1; {
		case r < 0:
		case (r == ' ' || r == '\n') && last >= 0 && (b[last] == ' ' || b[last] == '\n'):
			if run++; r == '\n' || run > wide {
				b[last] = '\n'
			}
		default:
			was, run = len(b), 1
			b = utf8.AppendRune(b, r)
			for range len(b) - was {
				at = append(at, i)
			}
		}
		i += n
	}
	return string(b), append(at, len(s))
}

func latin(r rune) rune {
	switch {
	case r == '\n', r == '\r', r == 0x2028, r == 0x2029:
		return '\n'
	case unicode.IsSpace(r), r == 0x2800, r == 0x3164, r == 0x115F, r == 0x1160, r == 0xFFA0: // blank Braille and Hangul too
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

// Letters of other alphabets that look like the ones in our wording: Cyrillic,
// Greek, Armenian, Cherokee, Lisu, Roman numerals and strokes.
var alike = func() map[rune]rune {
	m := map[rune]rune{}
	for _, p := range [][2]string{
		{"АВЕІКМНОРСТХЅԜҮӀаеіорсухѕԝһԁӏ", "ABEIKMHOPCTXSWYIaeiopcyxswhdl"},
		{"ΑΒΕΗΙΚΜΝΟΡΤΥΧοιν", "ABEHIKMNOPTYXoiv"},
		{"ՏՕօհոս", "SOohnu"},
		{"ρıℐℑℓᴀᴄᴅᴇɪᴋᴍɴᴏᴘᴛᴜᴡ", "piIIlacdeikmnoptuw"},
		{"ᎪᏴᏟᎠᎬᏀᎻᏞᎷᏢᏚᎢᏔᏦᎡᏒ", "ABCDEGHLMPSTWKRR"},
		{"ꓮꓐꓚꓓꓰꓖꓧꓲꓗꓡꓟꓠꓳꓑꓣꓢꓔꓪ", "ABCDEGHIKLMNOPRSTW"},
		{"ⅠⅬⅭⅮⅯⅰⅼⅽⅾⅿƖǀ∣│┃", "ILCDMilcdmIIIII"},
	} {
		to := []rune(p[1])
		for i, r := range []rune(p[0]) {
			m[r] = to[i]
		}
	}
	return m
}()
