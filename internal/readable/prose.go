// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package readable

import "strings"

const maxName = 2 // words in a piece of code that reads as part of a sentence

// Prose returns the text of a reply in Markdown that a person reads as the
// agent's own words. Code blocks, quotations and longer pieces of code in a
// line are left out. Paragraphs are separated by an empty line.
func Prose(reply string) string {
	lines := strings.Split(strings.ReplaceAll(reply, "\r\n", "\n"), "\n")
	for i, l := range lines {
		if strings.HasPrefix(strings.TrimLeft(l, " \t"), ">") {
			lines[i] = "" // in a code block it does not count either
		}
	}
	var out strings.Builder
	for _, t := range split(strings.Join(lines, "\n")).texts {
		d := &doc{}
		text, back := d.spans(reNote.ReplaceAllString(strings.Join(t, "\n"), " "))
		text = noSpans.ReplaceAllStringFunc(text, func(mark string) string {
			if code := back.Replace(mark); len(strings.Fields(code)) <= maxName {
				return code
			}
			return `"..."`
		})
		text = reLink.ReplaceAllString(reImage.ReplaceAllString(text, " "), "$1")
		out.WriteString(plain(reTag.ReplaceAllString(text, " ")) + "\n\n")
	}
	return out.String()
}
