// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package manifest

import (
	"errors"
	"strconv"
	"strings"
	"unicode/utf8"
)

// A small reader for TOML. Strings, arrays, tables and dotted keys are read as
// the format says. Numbers, dates and booleans are kept as the text they are,
// because no package name or version is written as one.

var errTOML = errors.New("not TOML")

const maxDepth = 64 // of brackets inside brackets, and of the parts of a key

type toml struct {
	s string
	i int
}

// parseTOML reads a document. Tables are map[string]any, arrays []any, and
// everything else is a string.
func parseTOML(s string) (map[string]any, error) {
	t := &toml{s: strings.TrimPrefix(s, "\ufeff")}
	root := map[string]any{}
	at := root
	for {
		t.blank(true)
		if t.i >= len(t.s) {
			return root, nil
		}
		if t.s[t.i] != '[' {
			if err := t.pair(at, 0); err != nil {
				return nil, err
			}
		} else {
			t.i++
			list := t.eat('[')
			keys, err := t.key()
			if err != nil || !t.eat(']') || list && !t.eat(']') {
				return nil, errTOML
			}
			if at, err = table(root, keys, list); err != nil {
				return nil, err
			}
		}
		t.blank(false)
		if t.i < len(t.s) && t.s[t.i] != '\n' {
			return nil, errTOML
		}
	}
}

// table finds or makes the table that keys name. In a list of tables, that is
// the last one, or a new one if list is set.
func table(at map[string]any, keys []string, list bool) (map[string]any, error) {
	for n, k := range keys {
		last := n == len(keys)-1
		switch v := at[k].(type) {
		case nil:
			m := map[string]any{}
			if last && list {
				at[k] = &[]any{m}
			} else {
				at[k] = m
			}
			at = m
		case map[string]any:
			if last && list {
				return nil, errTOML
			}
			at = v
		case *[]any: // a pointer, so that a long list grows in place
			if last && list {
				*v = append(*v, map[string]any{})
			}
			m, ok := (*v)[len(*v)-1].(map[string]any)
			if !ok {
				return nil, errTOML
			}
			at = m
		default:
			return nil, errTOML
		}
	}
	return at, nil
}

func (t *toml) eat(c byte) bool {
	t.blank(false)
	if c == '[' && (t.i == 0 || t.s[t.i-1] != '[') { // [[ has no space inside
		return false
	}
	if t.i < len(t.s) && t.s[t.i] == c {
		t.i++
		return true
	}
	return false
}

// blank skips spaces and comments, and line ends too if lines is set.
func (t *toml) blank(lines bool) {
	for ; t.i < len(t.s); t.i++ {
		switch c := t.s[t.i]; {
		case c == ' ' || c == '\t' || c == '\r' || c == '\n' && lines:
		case c == '#':
			k := strings.IndexByte(t.s[t.i:], '\n')
			if k < 0 {
				t.i = len(t.s)
				return
			}
			t.i += k - 1
		default:
			return
		}
	}
}

func (t *toml) key() (keys []string, err error) {
	for {
		t.blank(false)
		if t.i >= len(t.s) || len(keys) >= maxDepth {
			return nil, errTOML
		}
		if c := t.s[t.i]; c == '"' || c == '\'' {
			k, err := t.str()
			if err != nil {
				return nil, err
			}
			keys = append(keys, k)
		} else {
			j := t.i
			for j < len(t.s) && (t.s[j] == '-' || t.s[j] == '_' || t.s[j] >= '0' && t.s[j] <= '9' || t.s[j]|0x20 >= 'a' && t.s[j]|0x20 <= 'z') {
				j++
			}
			if j == t.i {
				return nil, errTOML
			}
			keys = append(keys, t.s[t.i:j])
			t.i = j
		}
		if !t.eat('.') {
			return keys, nil
		}
	}
}

func (t *toml) pair(at map[string]any, depth int) error {
	keys, err := t.key()
	if err != nil {
		return err
	}
	if !t.eat('=') {
		return errTOML
	}
	v, err := t.value(depth)
	if err != nil {
		return err
	}
	if at, err = table(at, keys[:len(keys)-1], false); err != nil {
		return err
	}
	k := keys[len(keys)-1]
	if _, twice := at[k]; twice {
		return errTOML
	}
	at[k] = v
	return nil
}

func (t *toml) value(depth int) (any, error) {
	t.blank(false)
	if t.i >= len(t.s) || depth > maxDepth {
		return nil, errTOML
	}
	switch t.s[t.i] {
	case '"', '\'':
		return t.str()
	case '[':
		t.i++
		list := []any{}
		for {
			t.blank(true)
			if t.i < len(t.s) && t.s[t.i] == ']' {
				t.i++
				return list, nil
			}
			v, err := t.value(depth + 1)
			if err != nil {
				return nil, err
			}
			list = append(list, v)
			t.blank(true)
			if t.i < len(t.s) && t.s[t.i] == ',' {
				t.i++
			} else if t.i >= len(t.s) || t.s[t.i] != ']' {
				return nil, errTOML
			}
		}
	case '{':
		t.i++
		m := map[string]any{}
		for {
			t.blank(true) // over several lines too, as TOML 1.1 allows
			if t.i < len(t.s) && t.s[t.i] == '}' {
				t.i++
				return m, nil
			}
			if err := t.pair(m, depth+1); err != nil {
				return nil, err
			}
			t.blank(true)
			if t.i < len(t.s) && t.s[t.i] == ',' {
				t.i++
			} else if t.i >= len(t.s) || t.s[t.i] != '}' {
				return nil, errTOML
			}
		}
	}
	j := t.i
	for j < len(t.s) && !strings.ContainsRune(",]}#\n", rune(t.s[j])) {
		j++
	}
	v := strings.TrimSpace(t.s[t.i:j])
	if v == "" {
		return nil, errTOML
	}
	t.i = j
	return v, nil
}

func (t *toml) str() (string, error) {
	quote := t.s[t.i : t.i+1]
	if long := strings.Repeat(quote, 3); strings.HasPrefix(t.s[t.i:], long) {
		quote = long
	}
	t.i += len(quote)
	if len(quote) == 3 { // the first line end is no part of it
		if strings.HasPrefix(t.s[t.i:], "\r\n") {
			t.i += 2
		} else if strings.HasPrefix(t.s[t.i:], "\n") {
			t.i++
		}
	}
	var b strings.Builder
	for t.i < len(t.s) {
		if strings.HasPrefix(t.s[t.i:], quote) {
			t.i += len(quote)
			for k := 0; k < 2 && len(quote) == 3 && t.i < len(t.s) && t.s[t.i] == quote[0]; k++ {
				b.WriteByte(quote[0]) // a quote right before the end belongs to the text
				t.i++
			}
			return b.String(), nil
		}
		c := t.s[t.i]
		if c == '\n' && len(quote) == 1 {
			return "", errTOML
		}
		if c != '\\' || quote[0] == '\'' {
			b.WriteByte(c)
			t.i++
			continue
		}
		if t.i++; t.i >= len(t.s) {
			return "", errTOML
		}
		c = t.s[t.i]
		t.i++
		switch c {
		case 'b', 't', 'n', 'f', 'r', 'e', '"', '\\':
			b.WriteByte("\b\t\n\f\r\x1b\"\\"[strings.IndexByte("btnfre\"\\", c)])
		case 'x', 'u', 'U':
			n := map[byte]int{'x': 2, 'u': 4, 'U': 8}[c]
			if t.i+n > len(t.s) {
				return "", errTOML
			}
			r, err := strconv.ParseUint(t.s[t.i:t.i+n], 16, 32)
			if err != nil || r > utf8.MaxRune {
				return "", errTOML
			}
			b.WriteRune(rune(r))
			t.i += n
		default: // a line that goes on in the next
			rest := t.s[t.i-1:]
			cut := strings.TrimLeft(rest, " \t\r\n")
			if len(quote) == 1 || !strings.Contains(rest[:len(rest)-len(cut)], "\n") {
				return "", errTOML
			}
			t.i += len(rest) - len(cut) - 1
		}
	}
	return "", errTOML
}
