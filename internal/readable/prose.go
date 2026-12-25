// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package readable

import (
	"regexp"
	"strings"
)

const maxName = 2 // words in a piece of code that reads as part of a sentence

var (
	// A tag as CommonMark reads it: a quoted value may hold a >.
	reAnyTag = regexp.MustCompile("(?s)</?([A-Za-z][A-Za-z0-9-]*)(?:\\s+[^\\s\"'=<>`/]+(?:\\s*=\\s*(?:\"[^\"]*\"|'[^']*'|[^\\s\"'=<>`]+))?)*\\s*/?>")
	// The other things in angle brackets that do not show.
	reUnseen = regexp.MustCompile(`(?s)<\?.*?\?>|<!\[CDATA\[.*?\]\]>|<![A-Za-z][^>]*>`)
	// These start a new line or cell. Any other tag leaves the word whole.
	reBreaks   = regexp.MustCompile(`(?i)^(?:br|p|div|li|[uo]l|d[ltd]|table|t[rdh]|thead|tbody|hr|h[1-6]|pre|blockquote|section|article|header|footer|details|summary)$`)
	reTwoParts = regexp.MustCompile(`\[([^\[\]]*)\]\[[^\[\]]*\]`)
	reOnePart  = regexp.MustCompile(`\[([^\[\]]+)\]`)
)

// Prose returns the text of a reply in Markdown that a person reads as the
// agent's own words. Code blocks, quotations and longer pieces of code in a
// line are left out. Paragraphs are separated by an empty line.
func Prose(reply string) string {
	lines := strings.Split(strings.NewReplacer("\r\n", "\n", "\r", "\n").Replace(reply), "\n")
	for i, l := range lines {
		if strings.HasPrefix(strings.TrimLeft(l, " \t"), ">") {
			lines[i] = "" // in a code block it does not count either
		}
	}
	texts := split(strings.Join(lines, "\n")).texts
	named := map[string]bool{} // [name] is a link if the reply defines it
	for i, t := range texts {
		text := reNote.ReplaceAllString(strings.Join(t, "\n"), "")
		text = reDef.ReplaceAllStringFunc(text, func(s string) string {
			named[strings.ToLower(reDef.FindStringSubmatch(s)[1])] = true
			return s // not every such line is a definition, and the others show
		})
		texts[i] = []string{text}
	}
	var out strings.Builder
	for _, t := range texts {
		d := &doc{}
		text, back := d.spans(t[0])
		text = noSpans.ReplaceAllStringFunc(text, func(mark string) string {
			if code := back.Replace(mark); len(strings.Fields(code)) <= maxName {
				return code
			}
			return `"..."`
		})
		text = reLink.ReplaceAllString(reImage.ReplaceAllString(text, "$1"), "$1")
		text = reTwoParts.ReplaceAllString(text, "$1")
		if len(named) > 0 {
			text = reOnePart.ReplaceAllStringFunc(text, func(s string) string {
				if label := s[1 : len(s)-1]; named[strings.ToLower(label)] {
					return label
				}
				return s
			})
		}
		text = reAnyTag.ReplaceAllStringFunc(reUnseen.ReplaceAllString(text, ""), func(s string) string {
			if reBreaks.MatchString(reAnyTag.FindStringSubmatch(s)[1]) {
				return "\n"
			}
			return ""
		})
		out.WriteString(plain(text) + "\n\n")
	}
	return out.String()
}
