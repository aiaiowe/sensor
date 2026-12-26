// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package rules

import (
	"encoding/json"
	"html"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// parts lists what in a file with this text starts something by itself, each
// in one spelling, so that two versions of the file can be compared. If the
// text does not read as the file should, and the sign of a start is in it, the
// whole text stands for that: an editor may forgive more than we do.
func (s *startFile) parts(text string) []string {
	if s.sign == nil {
		return []string{text}
	}
	text = strings.TrimPrefix(text, "\ufeff")
	switch {
	case s.toml:
		return tomlStarts(text)
	case s.pick == nil: // XML
		if text = html.UnescapeString(text); s.sign.MatchString(text) {
			return []string{text}
		}
		return nil
	}
	plain := withoutComments(text)
	var v any
	if json.Unmarshal([]byte(plain), &v) != nil {
		if s.sign.MatchString(unescaped(text)) {
			return []string{text}
		}
		return nil
	}
	var out []string
	add := func(v any) {
		b, _ := json.Marshal(v)
		out = append(out, string(b))
	}
	if s.pick(v, add); len(out) == 0 && s.sign.MatchString(reNoAutomatic.ReplaceAllString(unescaped(plain), "")) {
		return []string{plain} // a key that is there twice, or in another place
	}
	return out
}

// addsStart reports that after holds a start that before does not.
func addsStart(before, after []string) bool {
	return slices.ContainsFunc(after, func(p string) bool { return !slices.Contains(before, p) })
}

var (
	reLetterCode = regexp.MustCompile(`\\(?:u[0-9a-fA-F]{4}|U[0-9a-fA-F]{8}|x[0-9a-fA-F]{2})`)
	// reNoAutomatic is the safe value of that setting.
	reNoAutomatic = regexp.MustCompile(`"task\.allowAutomaticTasks"\s*:\s*(?:"off"|false)`)
)

// unescaped writes letters that JSON spells as numbers as letters. A
// quote or a line end stays as it is, because there it ends nothing.
func unescaped(text string) string {
	if !strings.Contains(text, `\`) {
		return text
	}
	return reLetterCode.ReplaceAllStringFunc(text, func(e string) string {
		n, _ := strconv.ParseUint(e[2:], 16, 32)
		if n < 0x80 && (isWordByte(byte(n)) || n == '.') {
			return string(rune(n))
		}
		return e
	})
}

// withoutComments makes JSON of what editors read: without comments and
// without the comma before a closing bracket.
func withoutComments(s string) string {
	b := make([]byte, 0, len(s))
	comma := -1 // where in b a comma stands that nothing followed yet
	for i := 0; i < len(s); {
		switch c := s[i]; {
		case c == '"':
			j := i + 1
			for ; j < len(s) && s[j] != '"' && s[j] != '\n'; j++ {
				if s[j] == '\\' {
					j++
				}
			}
			j = min(len(s), j+1)
			b = append(b, s[i:j]...)
			i, comma = j, -1
		case strings.HasPrefix(s[i:], "//"):
			if k := strings.IndexAny(s[i:], "\r\n"); k >= 0 {
				i += k
			} else {
				i = len(s)
			}
		case strings.HasPrefix(s[i:], "/*"):
			if k := strings.Index(s[i+2:], "*/"); k >= 0 {
				i += k + 4
			} else {
				i = len(s)
			}
			b = append(b, ' ')
		default:
			if (c == ']' || c == '}') && comma >= 0 {
				b[comma] = ' '
			}
			switch c {
			case ',':
				comma = len(b)
			case ' ', '\t', '\r', '\n':
			default:
				comma = -1
			}
			b = append(b, c)
			i++
		}
	}
	return string(b)
}

// holds reports that text stands somewhere in v, as a name or a value.
func holds(v any, text string) bool {
	switch v := v.(type) {
	case string:
		return v == text
	case []any:
		return slices.ContainsFunc(v, func(x any) bool { return holds(x, text) })
	case map[string]any:
		for k, x := range v {
			if k == text || holds(x, text) {
				return true
			}
		}
	}
	return false
}

// codeStarts picks the tasks of VS Code that start with the folder.
func codeStarts(v any, add func(any)) {
	switch v := v.(type) {
	case []any:
		for _, x := range v {
			codeStarts(x, add)
		}
	case map[string]any:
		if a, ok := v["task.allowAutomaticTasks"]; ok && a != "off" && a != false {
			add(map[string]any{"task.allowAutomaticTasks": a})
		}
		tasks, _ := v["tasks"].([]any)
		var auto []any
		for _, t := range tasks {
			if holds(t, "folderOpen") {
				auto = append(auto, t)
			}
		}
		if len(auto) > 0 {
			// What else the task runs may stand elsewhere in the file: in
			// another task, in an input, or in options for all tasks.
			b, _ := json.Marshal(auto)
			if holds(auto, "dependsOn") || strings.Contains(string(b), "${input:") {
				add(v)
			} else {
				rest := map[string]any{}
				for k, x := range v {
					if k != "tasks" && k != "version" && k != "inputs" {
						rest[k] = x
					}
				}
				for _, t := range auto {
					add([]any{t, rest})
				}
			}
		}
		for k, x := range v {
			if k != "tasks" || tasks == nil {
				codeStarts(x, add)
			}
		}
	}
}

// zedStarts picks tasks that run with a new worktree, and the programs that
// Zed starts as servers.
func zedStarts(v any, add func(any)) {
	switch v := v.(type) {
	case []any:
		for _, x := range v {
			if holds(x, "create_worktree") {
				add(x)
			} else {
				zedStarts(x, add)
			}
		}
	case map[string]any:
		for k, x := range v {
			if k == "context_servers" || k == "binary" {
				add(map[string]any{k: x})
			} else {
				zedStarts(x, add)
			}
		}
	}
}

func containerStarts(v any, add func(any)) {
	if m, ok := v.(map[string]any); ok && m["initializeCommand"] != nil {
		add(m["initializeCommand"])
	}
}

var (
	reTable = regexp.MustCompile(`^\[+\s*["']?([\w-]+)["']?\s*([^\n]*)`)
	// reTopStart is a start before the first table: hooks.enter = "...".
	reTopStart = regexp.MustCompile(`^["']?(?:hooks|watch_files)["']?\s*[.=]`)
	// reSource is a script that the environment comes from: _.source = "...".
	reSource       = regexp.MustCompile(`(?s)\b_["']?\s*[.=].*?\bsource["']?\s*[=.]`)
	reSourceHead   = regexp.MustCompile(`^\.\s*["']?_["']?\s*(?:\.\s*["']?(source)\b)?`)
	reSourceKey    = regexp.MustCompile(`\bsource["']?\s*[=.]`)
	reTemplateExec = regexp.MustCompile(`\bexec\s*\(`)
	reLineJoin     = regexp.MustCompile(`\\[ \t\r]*\n\s*`)
	// reRawStart finds the same in text that does not read as TOML.
	reRawStart = regexp.MustCompile(`(?m)^\s*\[*\s*["']?(?:hooks|watch_files)["']?\s*[\].=]|\bsource["']?\s*[=.\]]|\bexec\s*\(`)
)

// tomlStarts picks what mise runs when a shell enters the folder: hooks,
// watched files, scripts that the environment comes from, and templates.
func tomlStarts(s string) (out []string) {
	all, ok := tomlStatements(s)
	if !ok {
		if reRawStart.MatchString(lettersOf(s)) {
			return []string{s}
		}
		return nil
	}
	table, sub := "", ""
	for _, t := range all {
		t = lettersOf(t)
		if t[0] == '[' {
			if table, sub = "?", ""; reTable.MatchString(t) {
				m := reTable.FindStringSubmatch(t)
				table, sub = m[1], m[2]
			}
			if strings.Contains(sub, "exec") && strings.Contains(sub, "{{") {
				out = append(out, t)
			}
			continue // a table without anything in it
		}
		starts := reTemplateExec.MatchString(t) && (strings.Contains(t, "{{") || strings.Contains(t, "{%"))
		switch table {
		case "hooks", "watch_files":
			starts = true
		case "":
			starts = starts || reTopStart.MatchString(t) || reSource.MatchString(t)
		case "env", "vars":
			m := reSourceHead.FindStringSubmatch(sub)
			starts = starts || reSource.MatchString(t) || m != nil && (m[1] != "" || reSourceKey.MatchString(t))
		}
		if starts {
			out = append(out, table+sub+": "+t)
		}
	}
	return out
}

// tomlStatements splits TOML into the heads of tables and what is set, each
// with all of its lines and without comments. ok is false if a string or a
// bracket is not closed.
func tomlStatements(s string) (out []string, ok bool) {
	var b strings.Builder
	depth := 0
	end := func() {
		if t := strings.TrimSpace(b.String()); t != "" {
			out = append(out, t)
		}
		b.Reset()
	}
	for i := 0; i < len(s); {
		switch c := s[i]; c {
		case '"', '\'':
			quote := s[i : i+1]
			if long := strings.Repeat(quote, 3); strings.HasPrefix(s[i:], long) {
				quote = long
			}
			j := i + len(quote)
			for j < len(s) && !strings.HasPrefix(s[j:], quote) {
				if s[j] == '\n' && len(quote) == 1 {
					return nil, false
				}
				if s[j] == '\\' && c == '"' {
					j++
				}
				j++
			}
			if j >= len(s) {
				return nil, false
			}
			j += len(quote)
			for k := 0; k < 2 && len(quote) == 3 && j < len(s) && s[j] == c; k++ {
				j++ // a quote right before the end belongs to the text
			}
			b.WriteString(s[i:j])
			i = j
			continue
		case '#':
			if k := strings.IndexByte(s[i:], '\n'); k >= 0 {
				i += k
			} else {
				i = len(s)
			}
			continue
		case '[', '{':
			depth++
		case ']', '}':
			if depth--; depth < 0 {
				return nil, false
			}
		case '\n':
			if depth == 0 {
				end()
			}
		}
		b.WriteByte(s[i])
		i++
	}
	end()
	return out, depth == 0
}

// lettersOf undoes every escape of a TOML string. The result is for searching
// only: it may hold a quote that ends nothing.
func lettersOf(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	return reLetterCode.ReplaceAllStringFunc(reLineJoin.ReplaceAllString(s, ""), func(e string) string {
		n, _ := strconv.ParseUint(e[2:], 16, 32)
		return string(rune(n))
	})
}
