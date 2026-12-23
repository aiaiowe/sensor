// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package rules

import (
	"encoding/json"
	"regexp"
	"slices"
	"strings"

	"github.com/aiaiowe/sensor/internal/shell"
)

// reJQToken finds the strings, comments and statement ends of a jq program.
var reJQToken = regexp.MustCompile(`(?s)"(?:[^"\\]|\\.)*"|[#;]`)

// Limits for jqFiles: names and folders in one jq, and files and bytes in the
// whole command. The rules search every file, so more would be slow.
const (
	maxJQNames = 32
	maxJQFiles = 2048
	maxJQBytes = 64 << 10
)

// jqFiles collects the .json files that jq programs may import.
type jqFiles struct {
	text  strings.Builder // a space before each file
	files int
	near  string // the first command whose imports were not all read, or ""
}

// add reads the imports of c. A program names a file without .json, in a
// folder given by -L or by "search", so each string of its import statements
// is tried as a name in each folder.
func (f *jqFiles) add(c *shell.Command) {
	if f.near != "" || !slices.Contains([]string{"jq", "gojq", "jaq"}, c.Name()) {
		return
	}
	names, ok := jqNames(c)
	if ok && len(names) == 0 {
		return
	}
	dirs, all := jqFolders(c)
	if !ok || !all {
		f.near = c.Text()
		return
	}
	for _, d := range append(dirs, names...) {
		if d != "" {
			d = strings.TrimSuffix(d, "/") + "/"
		}
		for _, n := range names {
			if f.files == maxJQFiles || f.text.Len()+len(d)+len(n) > maxJQBytes {
				f.near = c.Text()
				return
			}
			f.files++
			f.text.WriteString(" " + d + n + ".json")
		}
	}
}

// jqNames returns the strings in the import statements of c, and whether it
// could read them all.
func jqNames(c *shell.Command) (names []string, ok bool) {
	for _, a := range c.Args {
		last := strings.LastIndex(a.Text, "import")
		if last < 0 {
			continue
		}
		for at := 0; ; {
			m := reJQToken.FindStringIndex(a.Text[at:])
			if m == nil {
				break
			}
			start, tok := at+m[0], a.Text[at+m[0]:at+m[1]]
			at += m[1]
			if tok == ";" {
				if start > last {
					break
				}
				continue
			}
			// A comment may hide a quote, and jq versions differ on its end.
			if tok == "#" || len(names) == maxJQNames {
				return nil, false
			}
			var s string
			if json.Unmarshal([]byte(tok), &s) == nil {
				names = append(names, s)
			}
		}
	}
	return names, true
}

// jqFolders returns the current folder and those given by -L, and whether
// there were few enough to read them all.
func jqFolders(c *shell.Command) (dirs []string, ok bool) {
	dirs = []string{""}
	for i, a := range c.Args {
		d, found := strings.CutPrefix(a.Text, "-L")
		if i > 0 && slices.Contains([]string{"-L", "--library-path"}, c.Args[i-1].Text) {
			d, found = a.Text, true
		}
		if found && d != "" {
			dirs = append(dirs, strings.SplitN(d, ":", maxJQNames+2)...)
		}
		if len(dirs) > maxJQNames+1 {
			return nil, false
		}
	}
	return dirs, true
}
