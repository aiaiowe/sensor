// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package rules

import (
	"encoding/base64"
	"encoding/json"
	"regexp"
	"strings"
)

// A build tool can put a source map into the code that it writes: a long
// encoded text, which only a debugger reads. A script can read it as well, in
// more ways than anybody can list. So we look into the map: if it is a real one
// and holds text that a person can read, it hides nothing, and that text is
// judged like a script.

const mapMark = "sourceMappingURL=data:"

var reSourceMap = regexp.MustCompile(`sourceMappingURL=data:application/json;(?:charset=[\w-]+;)?base64,`)

var inBase64 = byteSet("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=")

// maxMapExtra is how much of a map may be something that we cannot place, such
// as a name that is not in the sources, or a key that we do not know. In a long
// script it may be half as much as there is code: more code than hidden text
// is a limit of the whole check.
const maxMapExtra = 2000

// maxMapPerCode bounds the mappings. Real ones take up to twice the code.
const maxMapPerCode = 3

// takeMaps returns src without the maps that hide nothing, and the sources in
// them. The line breaks of src stay.
func takeMaps(src string) (rest, sources string) { return takeMapsIn(src, 0, &mapSums{}) }

const maxMapsInMaps = 2

// mapSums adds up over all maps of a script what each is allowed a little of,
// so that many small maps do not hide what one large map cannot.
type mapSums struct{ code, extra, mappings, places, width int }

func takeMapsIn(src string, deep int, sums *mapSums) (rest, sources string) {
	if !strings.Contains(src, mapMark) {
		return src, ""
	}
	var out, all strings.Builder
	places := reSourceMap.FindAllStringIndex(src, -1)
	code, last := 0, 0 // the length of what is not a map
	for _, m := range places {
		if m[1] < last {
			continue
		}
		code += solid(src[last:m[1]])
		for last = m[1]; last < len(src) && inBase64[src[last]]; last++ {
		}
	}
	sums.code += code + solid(src[last:])
	from := 0
	for _, m := range places {
		start, end := m[1], m[1]
		for end < len(src) && inBase64[src[end]] {
			end++
		}
		was := *sums
		text, ok := readMap(src[start:end], deep, sums)
		if !ok {
			*sums = was
		} else {
			out.WriteString(src[from:start])
			from = end
			all.WriteString(text)
		}
	}
	out.WriteString(src[from:])
	return out.String(), all.String()
}

// readMap decodes a source map and returns the sources in it. ok is false if
// it is not a map as build tools write it, or could hide something.
func readMap(b64 string, deep int, sums *mapSums) (sources string, ok bool) {
	b, err := base64.RawStdEncoding.DecodeString(strings.TrimRight(b64, "="))
	if err != nil {
		return "", false
	}
	var m map[string]json.RawMessage
	if json.Unmarshal(b, &m) != nil {
		return "", false
	}
	var paths, names []string
	var contents []*string
	var mappings string
	known, extra := 0, 0
	for k, v := range m {
		known += len(k) + len(v) + len(`"":,`)
		var to any
		switch k {
		case "version":
			if s := string(v); s != "3" {
				return "", false
			}
			continue
		case "sources":
			// Some tools write null for a source without a name.
			var ps []*string
			if json.Unmarshal(v, &ps) != nil {
				return "", false
			}
			for _, p := range ps {
				paths = append(paths, "")
				if p != nil {
					paths[len(paths)-1] = *p
				}
			}
			continue
		case "sourcesContent":
			to = &contents
		case "names":
			to = &names
		case "mappings":
			to = &mappings
		case "file", "sourceRoot", "debugId", "debug_id", "ignoreList", "x_google_ignoreList":
			extra += len(v)
			continue
		default: // ranges and scopes from newer tools, x_...
			extra += len(v)
			continue
		}
		if json.Unmarshal(v, to) != nil {
			return "", false
		}
	}
	// A key that is there twice shows up only in the length.
	extra += len(b) - known
	if len(contents) > len(paths) {
		return "", false
	}
	var all strings.Builder
	lines := make([][]int, len(paths)) // the length of each line of each source
	for i, c := range contents {
		if c != nil {
			lines[i] = lineLengths(*c)
			all.WriteString(*c + "\n")
		}
	}
	// A package may come with maps of its own, which are in its sources then.
	sources = all.String()
	if deep < maxMapsInMaps {
		inner := ""
		sources, inner = takeMapsIn(sources, deep+1, sums)
		sources += inner
	}
	for _, p := range paths {
		extra += len(p)
	}
	// A name comes from the sources.
	words := map[string]bool{}
	for i := 0; i < len(sources); {
		j := i
		for j < len(sources) && inName(sources[j]) {
			j++
		}
		if j > i {
			words[sources[i:j]] = true
		}
		i = j + 1
	}
	for _, n := range names {
		if !words[n] {
			extra += len(n)
		}
	}
	sums.extra += extra
	sums.mappings += len(mappings)
	if sums.extra > max(maxMapExtra, sums.code/2) || sums.mappings > maxMapPerCode*sums.code+maxMapExtra || !realMappings(mappings, lines, len(names), sums) || mostlyEncoded(sources) {
		return "", false
	}
	return sources, true
}

func inName(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '$' || c >= 0x80
}

// solid is the length of s without white space.
func solid(s string) (n int) {
	for i := range len(s) {
		if s[i] > ' ' {
			n++
		}
	}
	return n
}

func lineLengths(s string) (out []int) {
	for l := range strings.SplitSeq(s, "\n") {
		out = append(out, len(l))
	}
	return out
}

// realMappings reports that s maps places in code to places in the sources.
// lines holds the length of each line of each source, or nil if the map comes
// without the source. Another text in the same letters soon names a place that
// is not there. sums.code is how much code there is: the maps have no more
// places than that, and they are in the order of the code.
func realMappings(s string, lines [][]int, names int, sums *mapSums) bool {
	var field [5]int // column, source, line, column there, name
	alone, all, width := 0, 0, 0
	for line := range strings.SplitSeq(s, ";") {
		width += field[0]
		field[0] = 0
		if line == "" {
			continue
		}
		for seg := range strings.SplitSeq(line, ",") {
			n, i := 0, 0
			before := field[0]
			for ; i < len(seg); n++ {
				if n == len(field) {
					return false
				}
				v, shift := 0, 0
				for {
					if i == len(seg) || shift > 30 {
						return false
					}
					d := strings.IndexByte("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/", seg[i])
					i++
					if d < 0 {
						return false
					}
					v |= d & 31 << shift
					shift += 5
					if d < 32 {
						break
					}
				}
				if v&1 != 0 {
					v = -(v >> 1)
				} else {
					v >>= 1
				}
				if field[n] += v; field[n] < 0 {
					return false
				}
			}
			if field[0] < before || field[2] > maxMapPlace || field[3] > maxMapPlace {
				return false
			}
			switch {
			case seg == "":
				continue // some tools leave a comma
			case n == 1:
				alone++
			case n < 4 || field[1] >= len(lines) || !inSource(lines[field[1]], field[2], field[3]) || n == 5 && field[4] >= names:
				return false
			}
			all++
		}
	}
	width += field[0]
	sums.places += all
	sums.width += width
	return alone*2 <= all+100 && sums.places <= sums.code+100 && sums.width <= 2*sums.code+maxMapExtra
}

const maxMapPlace = 1 << 24

// inSource reports that a source has that line and column. Some tools point one
// line, or a few columns, past the end.
func inSource(lines []int, line, column int) bool {
	return lines == nil || line == len(lines) && column == 0 || line < len(lines) && column <= lines[line]+2
}
