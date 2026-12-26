// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

// Package dockerfile reads what a Dockerfile builds on and what it runs. It
// is a reader for checks, not a validator: a line it cannot make sense of is
// skipped. Where it splits lines, it follows BuildKit's parser: a difference
// there would hide an instruction.
package dockerfile

import (
	"encoding/csv"
	"encoding/json"
	"maps"
	"regexp"
	"slices"
	"strings"
	"unicode"
)

// File is what the checks need from a Dockerfile.
type File struct {
	Images []Image
	Runs   []Run
	URLs   []string // what ADD fetches
	// Cut: the rest of the file was left out, because it would take too long.
	Cut bool
}

// Image is a base image, or one that files are copied from.
type Image struct {
	// Ref is the image as written, with the values that the file gives.
	Ref string
	// Keep is the reason in a "# keep IMAGE: reason" comment above the line,
	// one entry for each line of the comment, and KeepFor the image it names.
	Keep    []string
	KeepFor string
	// Copied: files are taken from it, but nothing is built on it.
	Copied bool
}

// Run is shell text that a build or its container runs.
type Run struct {
	Text  string
	Image string // the base image of its stage, "" if unknown
	// Left are the values that it uses and that are too long to fill in.
	Left string
}

// maxText is how much of a file is read.
const maxText = 2 << 20

// maxWork bounds what is copied while a file is read, in bytes. A Dockerfile
// of 100 KB that starts 10,000 stages with 10,000 values would else keep the
// sensor busy for longer than Claude Code waits for an answer.
const maxWork = 4 << 20

var (
	reNamed = regexp.MustCompile(`(?:docker|container)file`)
	// Programs and texts about Dockerfiles, by name.
	reNotOne = regexp.MustCompile(`\.(?:` +
		`go|pyi?|ipynb|[cm]?jsx?|[cm]?tsx?|vue|svelte|rb|rs|java|kts?|scala|groovy|gradle|swift|dart|exs?|erl|hs|ml|clj|lua|pl|pm|r|jl|php|` +
		`c|h|cc|cpp|cxx|hh|hpp|m|mm|cs|fs|vb|sh|bash|zsh|fish|ps1|bat|cmd|sql|css|scss|less|vim|el|tf|hcl|nix|bzl|cue|proto|` +
		`md|mdx|markdown|rst|txt|tex|adoc|org|html?|csv|tsv|log|pdf|svg|png|` +
		`json[c5l]?|ya?ml|toml|ini|cfg|xml|lock|snap|diff|patch|orig|rej|dockerignore)$`)
	reDirect = regexp.MustCompile(`^#\s*([A-Za-z][A-Za-z0-9]*)\s*=\s*(.+?)\s*$`)
	reKeep   = regexp.MustCompile(`(?i)^#\s*keep\s+(\S+?):?\s+(\S.*)$`)
	// Any use of a value, in whatever form.
	reUse  = regexp.MustCompile(`\$(?:\{[!#]?)?([A-Za-z_]\w*)`)
	reName = regexp.MustCompile(`^\$(\{)?([A-Za-z_]\w*)`)
	reOp   = regexp.MustCompile(`^(?::?[-+?]|##?|%%?|//?)?`)
	// Texts and settings, which a RUN may name without running them.
	reText = regexp.MustCompile(`(?i)(?:\.(?:md|txt|rst|html?|json|ya?ml|toml|ini|conf|cfg|xml|css|csv|service|list|repo)|^(?:motd|issue|readme|license))$`)
	reRuns = regexp.MustCompile(`(?:sh|source|\.|eval|exec|xargs|env|sudo)\s[^;&|\n]*$`)
	// Shells take the text of a RUN as a script.
	reShells = regexp.MustCompile(`(?i)(?:sh|cmd|powershell)(?:\.exe)?$`)
	reShell  = regexp.MustCompile(`(?i)\.(?:sh|bash)$`)
)

// Named reports whether a file of this name is a Dockerfile.
func Named(path string) bool {
	path = strings.ToLower(strings.ReplaceAll(path, `\`, "/"))
	base := path[strings.LastIndexByte(path, '/')+1:]
	return reNamed.MatchString(base) && !reNotOne.MatchString(base)
}

type instruction struct {
	op, args string
	docs     []doc  // here-documents
	raw      string // args, and the here-documents as written
	keep     []string
	keepFor  string
}

type doc struct{ name, text string }

// value is what ARG or ENV sets. ENV wins, whatever comes later.
type value struct {
	text string
	env  bool
	open bool // an ARG without a value: only the build knows it
}

type values map[string]value

// stage is one build stage, with what it knows.
type stage struct {
	image  string
	vars   values
	global bool // before the first FROM
	// The last JSON forms: Docker joins ENTRYPOINT with CMD, and SHELL with
	// the text of a RUN.
	entry, cmd, shell []string
}

// Parse reads the text of a Dockerfile.
func Parse(text string) File {
	var f File
	if len(text) > maxText {
		text, f.Cut = text[:maxText], true
	}
	global := values{} // ARG before the first FROM
	stages := map[string]stage{}
	cur := stage{vars: global, global: true}
	// All values of one line are filled in with what was set before it.
	set := func(kvs []string, env bool) {
		next := values{}
		for _, a := range kvs {
			k, v, ok := strings.Cut(a, "=")
			switch {
			case cur.vars[k].env && !env:
			case ok:
				v, _ = fill(plain(v), cur.vars, true)
				if strings.Contains(v, "://") { // such as a package index
					f.URLs = append(f.URLs, v)
				}
				next[k] = value{text: v, env: env}
			case !env:
				if v, ok := global[k]; ok {
					next[k] = v
				} else {
					next[k] = value{open: true}
				}
			}
			if cur.global { // only here one by one
				maps.Copy(cur.vars, next)
				clear(next)
			}
		}
		maps.Copy(cur.vars, next)
	}
	from := func(ref string) {
		ref = plain(ref)
		if _, inner := stages[strings.ToLower(ref)]; inner || number(ref) {
			return
		}
		if ref, known := fill(ref, cur.vars, false); known {
			f.Images = append(f.Images, Image{Ref: ref, Copied: true})
		}
	}
	work := 0
	type script struct{ name, text string }
	var later []script // here-documents that COPY writes to a file
	add := func(text string) {
		front, left := given(text, cur.vars)
		work += len(front) + len(left)
		f.Runs = append(f.Runs, Run{Text: front + text, Image: cur.image, Left: left})
	}
	run := func(text string) {
		add(text)
		work += (len(text) + 16) * len(later) / 16
		keep := later[:0]
		for _, l := range later {
			if work < maxWork && strings.Contains(text, l.name) && (!reText.MatchString(l.name) || runs(text, l.name)) {
				add(l.text)
			} else {
				keep = append(keep, l)
			}
		}
		later = keep
	}
	// joined judges ENTRYPOINT and CMD as the one command that they are.
	joined := func() {
		if len(cur.entry) > 0 && len(cur.cmd) > 0 {
			run(quoted(append(slices.Clone(cur.entry), cur.cmd...)))
		}
	}
	esc := byte('\\')
	ins := instructions(text, &esc)
	if syntax := syntaxImage(text); syntax != "" { // BuildKit fetches this image and lets it do the build
		f.Images = append(f.Images, Image{Ref: syntax, Copied: true})
	}
	as := "" // the name of the stage
	for _, in := range ins {
		if work > maxWork {
			f.Cut = true
			break
		}
		switch in.op {
		case "ARG":
			set(split(in.args, esc), false)
		case "ENV":
			w := split(in.args, esc)
			if len(w) > 1 && !strings.Contains(w[0], "=") { // ENV NAME value
				w = []string{w[0] + "=" + strings.TrimSpace(strings.TrimPrefix(in.args, w[0]))}
			}
			set(w, true)
		case "FROM":
			_, rest := flags(in.args, esc)
			w := strings.FieldsFunc(rest, isSpace)
			if len(w) == 0 {
				continue
			}
			ref, known := fill(plain(w[0]), global, false)
			if as != "" {
				stages[as] = cur // as it is at its end
			}
			as = ""
			joined()
			next := stage{vars: values{}}
			if base, inner := stages[strings.ToLower(ref)]; inner {
				next.image, next.entry, next.cmd, next.shell = base.image, base.entry, base.cmd, base.shell
				for k, v := range base.vars {
					next.vars[k] = v
					work += 64 + len(k)
				}
			} else if known && ref != "scratch" {
				next.image = ref
				f.Images = append(f.Images, Image{Ref: ref, Keep: in.keep, KeepFor: in.keepFor})
			}
			if len(w) >= 3 && strings.EqualFold(w[1], "as") {
				as = strings.ToLower(plain(w[2]))
				stages[as] = next
			}
			cur = next
		case "COPY", "ADD":
			fl, rest := flags(in.args, esc)
			w := jsonList(rest)
			if w == nil {
				w = strings.FieldsFunc(rest, isSpace)
			}
			for _, a := range fl {
				if ref, ok := strings.CutPrefix(a, "--from="); ok {
					from(ref)
				}
			}
			if in.op == "ADD" {
				for _, a := range w {
					if u, _ := fill(strings.Trim(a, `"',[]`), cur.vars, false); strings.Contains(u, "://") || strings.Contains(u, "@") {
						f.URLs = append(f.URLs, u)
					}
				}
			}
			// A script written here usually runs in a later line.
			to := ""
			if len(w) > 0 {
				to = plain(w[len(w)-1])
			}
			for _, d := range in.docs {
				name := to
				if len(in.docs) > 1 || strings.HasSuffix(to, "/") || to == "." {
					name = d.name // to is a folder
				}
				first, _, _ := strings.Cut(d.text, "\n")
				if reShell.MatchString(name) || strings.HasPrefix(first, "#!") && strings.Contains(first, "sh") {
					run(d.text)
				} else if name = name[strings.LastIndexByte(name, '/')+1:]; name != "" {
					later = append(later, script{name, d.text})
				}
			}
		case "RUN":
			fl, rest := flags(in.args, esc)
			for _, a := range fl {
				if m, ok := strings.CutPrefix(a, "--mount="); ok {
					kv, _ := csv.NewReader(strings.NewReader(m)).Read()
					for _, x := range kv {
						if k, v, _ := strings.Cut(x, "="); strings.EqualFold(strings.TrimSpace(k), "from") {
							from(v)
						}
					}
				}
			}
			text, list := shellText(&in, esc, len(strings.FieldsFunc(rest, isSpace)) == len(in.docs))
			run(text)
			if list == nil && len(cur.shell) > 0 && !reShells.MatchString(cur.shell[0]) {
				run(quoted(cur.shell) + " " + text)
			}
		case "CMD", "ENTRYPOINT", "SHELL":
			text, list := shellText(&in, esc, false)
			run(text)
			switch in.op {
			case "CMD":
				cur.cmd = list
			case "ENTRYPOINT":
				cur.entry = list
			default:
				cur.shell = list
			}
		case "HEALTHCHECK":
			_, rest := flags(in.args, esc)
			if op, args := first(rest); op == "CMD" {
				in.args, in.raw = args, args
				text, _ := shellText(&in, esc, false)
				run(text)
			}
		}
	}
	joined()
	f.Cut = f.Cut || work > maxWork
	return f
}

// runs reports whether a shell text may run the file name: with a shell in
// front, as the command itself, or through a pipe.
func runs(text, name string) bool {
	for {
		i := strings.Index(text, name)
		if i < 0 {
			return false
		}
		front := text[strings.LastIndexAny(text[:i], ";&\n")+1 : i]
		if reRuns.MatchString(front) || !strings.Contains(strings.TrimSpace(front), " ") && !strings.HasSuffix(front, " ") || strings.Contains(text[i:], "|") {
			return true
		}
		text = text[i+len(name):]
	}
}

// flags splits the --flags off the front of an instruction's arguments, and
// takes the quotes and escapes out of them. It goes byte by byte, as BuildKit
// does, which takes a part of some letters for a space.
func flags(s string, esc byte) (fl []string, rest string) {
	for {
		for s != "" && unicode.IsSpace(rune(s[0])) {
			s = s[1:]
		}
		if !strings.HasPrefix(s, "--") {
			return fl, strings.TrimSpace(s)
		}
		var b strings.Builder
		var quote byte
		i := 0
		for ; i < len(s); i++ {
			c := s[i]
			if quote == 0 && unicode.IsSpace(rune(c)) {
				break
			}
			switch {
			case c == esc && i+1 < len(s):
				i++
				b.WriteByte(s[i])
			case c == esc:
			case quote == 0 && (c == '"' || c == '\''):
				quote = c
			case c == quote:
				quote = 0
			default:
				b.WriteByte(c)
			}
		}
		s = s[i:]
		if b.String() == "--" {
			return fl, strings.TrimSpace(s)
		}
		fl = append(fl, b.String())
	}
}

// isSpace holds what BuildKit splits an instruction at.
func isSpace(r rune) bool {
	return r == ' ' || r == '\t' || r == '\v' || r == '\f' || r == '\r'
}

// plain removes quotes and escapes, as Docker does in a FROM line.
func plain(s string) string { return strings.NewReplacer(`"`, "", `'`, "", `\`, "").Replace(s) }

// fill puts in the values that the file itself gives. A name that it does not
// give is left out, as Docker does, or kept with keep. known is false if one
// is left over.
func fill(s string, vars values, keep bool) (out string, known bool) {
	out, _, known = expand(s, vars, keep, false, 0)
	return out, known && !strings.Contains(out, "$") && !strings.Contains(out, "{{") && out != ""
}

// expand reads s up to its end, or up to a closing brace if inner is set, and
// returns what is behind that.
func expand(s string, vars values, keep, inner bool, depth int) (out, rest string, known bool) {
	var b strings.Builder
	known = true
	for s != "" {
		i := strings.IndexAny(s, "$}")
		if i < 0 {
			b.WriteString(s)
			break
		}
		b.WriteString(s[:i])
		s = s[i:]
		if s[0] == '}' {
			if inner {
				return b.String(), s[1:], known
			}
			b.WriteByte('}')
			s = s[1:]
			continue
		}
		g := reName.FindStringSubmatch(s)
		if g == nil || g[1] != "" && depth > 100 {
			b.WriteByte('$')
			s, known = s[1:], false
			continue
		}
		whole := s
		s = s[len(g[0]):]
		val, given := vars[g[2]]
		v := val.text
		given = given && !val.open
		if g[1] == "" { // $NAME
			if keep && !given && !val.open {
				v, known = g[0], false
			}
			b.WriteString(v)
			continue
		}
		op := reOp.FindString(s)
		s = s[len(op):]
		word, after, ok := expand(s, vars, keep, true, depth+1)
		s = after
		switch {
		case op == "+" || op == ":+":
			if !given || v == "" && op == ":+" {
				word, ok = "", true
			}
			v = word
			known = known && ok
		case !given && op == "-" || v == "" && op == ":-":
			v = word
			known = known && ok
		case v == "" && (!keep || given || val.open):
		case v == "":
			v, known = whole[:len(whole)-len(s)], false
		case op == "" || strings.HasSuffix(op, "-") || strings.HasSuffix(op, "?"):
		default:
			// Only plain text, no pattern.
			from, to, two := strings.Cut(word, "/")
			switch {
			case !ok || strings.ContainsAny(word, `*?[\\`) || op[0] == '/' && !two:
				v, known = whole[:len(whole)-len(s)], false
			case op == "#" || op == "##":
				v = strings.TrimPrefix(v, word)
			case op == "%" || op == "%%":
				v = strings.TrimSuffix(v, word)
			case op == "/":
				v = strings.Replace(v, from, to, 1)
			default:
				v = strings.ReplaceAll(v, from, to)
			}
		}
		if b.Len()+len(v) > maxGiven*4 { // values made of values grow fast
			return b.String(), "", false
		}
		b.WriteString(v)
	}
	return b.String(), "", known
}

// given sets the values that a shell text uses, in front of it. left are those
// that are too long for that.
func given(text string, vars values) (set, left string) {
	if len(vars) == 0 {
		return "", ""
	}
	var b, l strings.Builder
	seen := map[string]bool{}
	for _, g := range reUse.FindAllStringSubmatch(text, -1) {
		val, ok := vars[g[1]]
		v := val.text
		if !ok || val.open || seen[g[1]] {
			continue
		}
		seen[g[1]] = true
		if b.Len()+len(v) > maxGiven {
			l.WriteString(v)
			continue
		}
		b.WriteString(g[1] + "='" + strings.ReplaceAll(v, "'", "") + "'\n")
	}
	return b.String(), l.String()
}

const maxGiven = 32 << 10

func number(s string) bool {
	return s != "" && strings.Trim(s, "0123456789") == ""
}

// shellText is what an instruction hands to the shell, and its words if it is
// a JSON list. only: nothing but here-documents, which are then the script.
func shellText(in *instruction, esc byte, only bool) (text string, list []string) {
	if len(in.docs) > 0 && only {
		for _, d := range in.docs {
			text += d.text + "\n"
		}
		return text, nil
	}
	_, s := flags(in.raw, esc)
	if list := jsonList(s); list != nil {
		return quoted(list), list
	}
	return s, nil
}

func quoted(list []string) string {
	out := make([]string, len(list))
	for i, a := range list {
		out[i] = "'" + strings.ReplaceAll(a, "'", `'\''`) + "'"
	}
	return strings.Join(out, " ")
}

// syntaxImage is the image that BuildKit fetches to read the file with. It
// looks behind a "#!" line, and also takes "//" and JSON.
func syntaxImage(text string) string {
	text = strings.TrimPrefix(text, "\ufeff")
	if l, rest, _ := strings.Cut(text, "\n"); strings.HasPrefix(l, "#!") {
		text = rest
	}
	for _, mark := range []string{"#", "//"} {
		for l := range strings.Lines(text) {
			l, ok := strings.CutPrefix(strings.TrimSpace(l), mark)
			m := reDirect.FindStringSubmatch("#" + l)
			if !ok || m == nil || !slices.Contains([]string{"syntax", "escape", "check"}, strings.ToLower(m[1])) {
				break
			}
			if strings.EqualFold(m[1], "syntax") {
				image, _, _ := strings.Cut(m[2], " ")
				return image
			}
		}
	}
	var j map[string]any
	if strings.HasPrefix(strings.TrimSpace(text), "{") && json.Unmarshal([]byte(text), &j) == nil {
		image, _ := j["syntax"].(string)
		return image
	}
	return ""
}

// instructions splits the text the way Docker does: continued lines joined
// with nothing between, comments and empty lines among them dropped,
// here-documents set apart. esc is set to the escape character.
func instructions(text string, esc *byte) (out []instruction) {
	lines := strings.Split(strings.TrimPrefix(text, "\ufeff"), "\n")
	for i := range lines {
		lines[i] = strings.TrimRight(lines[i], "\r")
	}
	// The last line with a text, to know at once that nothing ends a
	// here-document.
	var last, lastTabs map[string]int
	var keep []string
	keepFor, top := "", true
	for i := 0; i < len(lines); i++ {
		l := strings.TrimLeftFunc(lines[i], unicode.IsSpace)
		if top {
			m := reDirect.FindStringSubmatch(l)
			switch {
			case m == nil:
				top = false
			case strings.EqualFold(m[1], "escape"):
				if m[2] == "`" || m[2] == `\` {
					*esc = m[2][0]
				}
				continue
			case strings.EqualFold(m[1], "syntax"), strings.EqualFold(m[1], "check"):
				continue
			default:
				top = false // an ordinary comment, which ends the directives
			}
		}
		if strings.HasPrefix(l, "#") {
			if m := reKeep.FindStringSubmatch(l); m != nil && (keep == nil || strings.Contains(m[1], ":")) {
				keepFor, keep = m[1], []string{strings.TrimSpace(m[2])}
			} else if t := strings.TrimSpace(strings.TrimLeft(l, "#")); keep != nil && t != "" && len(keep) < 5 {
				keep = append(keep, t)
			}
			continue
		}
		part, more := continued(l, *esc)
		if strings.TrimSpace(part) == "" && !more {
			continue
		}
		in := instruction{keep: keep, keepFor: keepFor}
		var b strings.Builder
		b.WriteString(part)
		for more && i+1 < len(lines) {
			i++
			// Comments and empty lines do not end a continued line.
			if t := strings.TrimSpace(lines[i]); t == "" || strings.HasPrefix(t, "#") {
				continue
			}
			part, more = continued(lines[i], *esc)
			b.WriteString(part)
		}
		in.op, in.args = first(b.String())
		if in.op == "ONBUILD" {
			in.op, in.args = first(in.args)
		}
		if in.op != "ARG" { // its value may stand between the reason and FROM
			keep, keepFor = nil, ""
		}
		in.raw = in.args
		if in.op == "RUN" || in.op == "COPY" || in.op == "ADD" {
			for _, h := range heredocs(b.String()) {
				if last == nil {
					last, lastTabs = map[string]int{}, map[string]int{}
					for n, l := range lines {
						last[l], lastTabs[strings.TrimLeft(l, "\t")] = n, n
					}
				}
				where := last
				if h.tabs {
					where = lastTabs
				}
				if where[h.end] <= i {
					break // nothing ends it, which Docker refuses
				}
				j := i + 1
				for lines[j] != h.end && !(h.tabs && strings.TrimLeft(lines[j], "\t") == h.end) {
					j++
				}
				in.docs = append(in.docs, doc{h.end, strings.Join(lines[i+1:j], "\n")})
				in.raw += "\n" + strings.Join(lines[i+1:j+1], "\n")
				i = j
			}
		}
		out = append(out, in)
	}
	return out
}

// continued cuts the escape character off a line that goes on in the next. Two
// of them in a row do not continue it.
func continued(l string, esc byte) (string, bool) {
	t := strings.TrimRight(l, " \t")
	n := len(t)
	if n == 0 || t[n-1] != esc || n > 1 && t[n-2] == esc {
		return l, false
	}
	return t[:n-1], true
}

func first(s string) (op, rest string) {
	s = strings.TrimSpace(s)
	if i := strings.IndexFunc(s, isSpace); i >= 0 {
		return strings.ToUpper(s[:i]), strings.TrimSpace(s[i:])
	}
	return strings.ToUpper(s), ""
}

// split cuts s into words at spaces outside quotes, and keeps the quotes.
func split(s string, esc byte) (out []string) {
	var quote byte
	at := -1
	for i := 0; i < len(s); i++ {
		c := s[i]
		if quote == 0 && isSpace(rune(c)) {
			if at >= 0 {
				out = append(out, s[at:i])
			}
			at = -1
			continue
		}
		if at < 0 {
			at = i
		}
		switch {
		case c == esc && quote != '\'':
			i++
		case quote == 0 && (c == '"' || c == '\''):
			quote = c
		case c == quote:
			quote = 0
		}
	}
	if at >= 0 {
		out = append(out, s[at:])
	}
	return out
}

func jsonList(s string) (list []string) {
	if !strings.HasPrefix(s, "[") || json.Unmarshal([]byte(s), &list) != nil {
		return nil
	}
	return list
}
