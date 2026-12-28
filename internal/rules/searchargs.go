// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package rules

import (
	"slices"
	"strings"
	"unicode"

	"github.com/aiaiowe/sensor/internal/shell"
)

// search is what the arguments of grep, rg, sed and the like say.
type search struct {
	files []shell.Word // the files and folders they read
	flags string       // the short options without a value
	long  []string     // the long ones
	globs []string     // which names they take, or with ! leave out
	odd   bool         // an option that is not known here
}

var (
	// searchValued are long options with a value, and searchFlags those without.
	searchValued = []string{"--exclude", "--exclude-dir", "--exclude-from", "--include", "--glob", "--iglob", "--type", "--type-not", "--max-count", "--after-context", "--before-context", "--max-depth", "--threads", "--replace", "--sort", "--sortr", "--max-columns", "--encoding", "--ignore-file", "--ignore-dir", "--label", "--context-separator", "--group-separator"}
	searchFlags  = []string{"--files-with-matches", "--files-without-match", "--count", "--quiet", "--silent", "--files", "--recursive", "--dereference-recursive", "--ignore-case", "--smart-case", "--case-sensitive", "--hidden", "--no-ignore", "--follow", "--fixed-strings", "--word-regexp", "--line-regexp", "--line-number", "--no-messages", "--text", "--null", "--null-data", "--extended-regexp", "--basic-regexp", "--perl-regexp", "--pcre2", "--invert-match", "--heading", "--no-heading", "--with-filename", "--no-filename", "--count-matches", "--unrestricted", "--multiline"}
	// searchLetters are the short options with a value.
	searchLetters = map[string]string{"sed": "l", "awk": "Fv", "grep": "ABCDmd", "rg": "ABCEMTdgjmrt", "ag": "GmpW", "ack": "ABm"}
)

// readSearch reads the arguments behind the name of a search tool.
func readSearch(name string, args []shell.Word) (s search) {
	kind := name
	for _, k := range []string{"sed", "awk", "grep"} { // gsed, egrep
		if strings.HasSuffix(name, k) {
			kind = k
		}
	}
	pattern := false
	value := func(i int, joined string, ok bool) (string, int) {
		if ok || i+1 >= len(args) {
			return joined, i
		}
		return args[i+1].Text, i + 1
	}
	for i := 0; i < len(args); i++ {
		t := args[i].Text
		o, joined, ok := strings.Cut(t, "=")
		// GNU programs take a long option by its first letters.
		is := func(names ...string) bool {
			return len(o) > 4 && slices.ContainsFunc(names, func(n string) bool { return n == o || kind != "rg" && strings.HasPrefix(n, o) })
		}
		switch {
		case t == "--":
			for _, w := range args[i+1:] {
				if w.Text != shell.XArgs && w.Text != "" {
					s.files = append(s.files, w)
				}
			}
			i = len(args)
		case t == "--files" && kind != "grep":
			pattern, s.long = true, append(s.long, t) // it lists files and takes no pattern
		case is("--regexp", "--file", "--expression") && o != "--files":
			pattern = true
			_, i = value(i, joined, ok)
		case is("--include", "--glob", "--iglob"):
			var v string
			v, i = value(i, joined, ok)
			s.globs = append(s.globs, v)
		case strings.HasPrefix(t, "--"):
			s.long = append(s.long, t)
			switch {
			case ok || slices.Contains(searchFlags, t):
			case slices.Contains(searchValued, t), t == "--context" && (kind == "grep" || kind == "rg"):
				i++
			default:
				s.odd = true
			}
		case strings.HasPrefix(t, "-") && len(t) > 1:
			for k, l := range t[1:] {
				gives := l == 'e' || l == 'f'
				pattern = pattern || gives
				if gives || strings.ContainsRune(searchLetters[kind], l) {
					var v string
					v, i = value(i, t[k+2:], k+2 < len(t))
					if l == 'g' {
						s.globs = append(s.globs, v)
					}
					break
				}
				s.flags += string(l)
				if l == 'i' && kind == "sed" {
					break // sed -i.old
				}
			}
		case t != shell.XArgs && t != "":
			s.files = append(s.files, args[i])
		}
	}
	if !pattern && len(s.files) > 0 {
		s.files = s.files[1:]
	}
	return s
}

// namesOnly reports that it prints the names of files, or a count.
func (s search) namesOnly(grep bool) bool {
	letters := "lcq"
	if grep {
		letters = "lLcq"
	}
	return !s.odd && (strings.ContainsAny(s.flags, letters) ||
		slices.ContainsFunc(s.long, func(o string) bool { return slices.Contains(searchFlags[:6], o) }))
}

// takesOnly reports that it reads files with a harmless name only.
func (s search) takesOnly(folder string) bool {
	only := false
	for _, g := range s.globs {
		if strings.HasPrefix(g, "!") {
			continue // leaves something out
		}
		if !opens(folder, g) {
			return false
		}
		only = true
	}
	return only
}

// skipValues is args without the values of the options in opts, each in the
// next word: -d x, and -sd x if -d is one of them.
func skipValues(args []shell.Word, opts []string) (out []shell.Word) {
	for i := 0; i < len(args); i++ {
		t := args[i].Text
		if t == "--" {
			return append(out, args[i+1:]...)
		}
		out = append(out, args[i])
		if slices.Contains(opts, t) {
			i++
		} else if len(t) > 1 && t[0] == '-' && t[1] != '-' {
			for k := 1; k < len(t); k++ {
				if slices.Contains(opts, "-"+t[k:k+1]) {
					if k == len(t)-1 {
						i++
					}
					break
				}
			}
		}
	}
	return out
}

// curlFiles are the files that curl sends.
func curlFiles(args []shell.Word) (out []shell.Word) {
	for i := 0; i < len(args); i++ {
		o, t := args[i].Text, ""
		glob := args[i].Glob
		joined := false
		if len(o) > 1 && o[0] == '-' && o[1] != '-' { // -sd@x
			k := strings.IndexAny(o, "AbcCdDeEFhHKmoPQrtTuUwxXyYz")
			if k < 0 {
				continue
			}
			o, t, joined = "-"+o[k:k+1], o[k+1:], k+1 < len(o)
		} else if !strings.HasPrefix(o, "--") {
			continue
		}
		file, form := o == "-T" || o == "--upload-file", slices.Contains([]string{"-F", "--form", "-d", "-H", "--header", "--data", "--data-binary", "--data-ascii", "--data-urlencode", "--json", "--url-query"}, o)
		if !file && !form && strings.HasPrefix(o, "--") {
			continue // it may take no value
		}
		if !joined {
			if i++; i >= len(args) {
				break
			}
			t, glob = args[i].Text, args[i].Glob
		}
		if file {
			out = append(out, shell.Word{Text: t, Glob: glob})
		} else if k := strings.IndexAny(t, "@<"); form && k >= 0 && reCurlFile.MatchString(t[:k+1]) {
			names := []string{t[k+1:]}
			if o == "-F" || o == "--form" { // f=@a,b;type=text/plain
				names = strings.Split(names[0], ",")
			}
			for _, n := range names {
				n, _, _ = strings.Cut(n, ";")
				out = append(out, shell.Word{Text: n})
			}
		}
	}
	return out
}

// served is the folder that python -m http.server shows: the last -d behind it.
func served(args []shell.Word) []shell.Word {
	dir := here
	at := slices.IndexFunc(args, func(w shell.Word) bool { return strings.HasSuffix(w.Text, "http.server") })
	for i := at + 1; i < len(args); i++ {
		o, d, joined := strings.Cut(args[i].Text, "=")
		if t, ok := strings.CutPrefix(args[i].Text, "-d"); ok && t != "" {
			d, joined = t, true
		} else if o != "-d" && (len(o) < 3 || !strings.HasPrefix("--directory", o)) {
			continue
		}
		if joined {
			dir = []shell.Word{{Text: d}}
		} else if i++; i < len(args) {
			dir = args[i : i+1]
		}
	}
	return dir
}

// outsideBraces cuts a list of patterns at spaces and commas, but not in {a,b}.
func outsideBraces() func(rune) bool {
	depth := 0
	return func(r rune) bool {
		switch r {
		case '{':
			depth++
		case '}':
			depth--
		}
		return unicode.IsSpace(r) || r == ',' && depth <= 0
	}
}

// globBraces writes a{b,c} out as ab and ac.
func globBraces(g string) []string {
	out := []string{g}
	for i := 0; i < len(out) && len(out) < 256; i++ {
		for {
			at := strings.LastIndexByte(out[i], '{') // the innermost of the last
			if at < 0 {
				break
			}
			end := strings.IndexByte(out[i][at:], '}')
			if end < 0 {
				break
			}
			head, tail := out[i][:at], out[i][at+end+1:]
			parts := strings.Split(out[i][at+1:at+end], ",")
			for _, p := range parts[1:] {
				out = append(out, head+p+tail)
			}
			out[i] = head + parts[0] + tail
		}
	}
	return out
}
