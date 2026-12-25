// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package readable

import (
	"cmp"
	"html"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

var (
	reFence = regexp.MustCompile("^(?:(`{3,})[ \t]*([^`]*)|(~{3,})[ \t]*(.*))$")
	reItem  = regexp.MustCompile(`^(?:[-*+]|[0-9]{1,9}[.)])( +|$)`)
	reBlock = regexp.MustCompile(`^</?[A-Za-z][A-Za-z0-9-]*(?:[\s/>]|$)`)
	// [text](address "title"). The address may hold one level of brackets.
	reLink  = regexp.MustCompile(`\[((?:[^\[\]\\]|\\.|\[(?:[^\[\]\\]|\\.|\[[^\[\]]*\])*\])*)\]\(\s*<?((?:[^\s()<>]|\([^\s()]*\))+)>?[^)]*\)`)
	reImage = regexp.MustCompile(`!\[([^\[\]]*)\](?:\((?:[^()]|\([^()]*\))*\)|\[[^\[\]]*\])`)
	reRef   = regexp.MustCompile(`\[([^\[\]]+)\](?:\[([^\[\]]*)\])?`)
	reDef   = regexp.MustCompile(`(?m)^ {0,3}\[([^\[\]]+)\]:[ \t]*\n?[ \t]*<?([^\s<>]+)>?.*$`)
	reSlash = regexp.MustCompile("\\\\([!-/:-@\\[-`{-~])")
	reHTML  = regexp.MustCompile(`(?is)<a\s[^>]*?\bhref\s*=\s*["']?([^"'\s>]+)[^>]*>(.*?)</a>`)
	reNote  = regexp.MustCompile(`(?s)<!--.*?(?:-->|$)`)
	reTag   = regexp.MustCompile(`</?[A-Za-z][A-Za-z0-9-]*(?:\s[^<>]*)?/?>`)
)

// sources are the languages of code blocks that a person would save or read
// and not paste into a terminal. Encoded text is ordinary there. A block in
// any other language, or in none, counts as a command.
var sources = strings.Fields(`ada apache asm assembly astro awk bibtex bicep c c# c++ cc clojure cmake conf config cpp cql cs csharp cson
	csp css csv cue cypher d dart desktop diff django docker dockerfile dot dotenv ejs elisp elixir elm env erb erlang excel f# fortran fsharp glsl go
	golang gomod gql gradle graphql groovy h haml handlebars haskell hbs hcl hjson hpp hs html html+erb http ini jade java javascript jinja jinja2 jl
	js json json5 jsonc jsonl jsonnet jsp jsx julia kotlin kt latex less lisp log lua make makefile markdown math matlab md mdx mermaid
	mysql nginx nim nix objc objective-c objectivec ocaml output pascal patch pem perl pgsql php pl plantuml plist postgresql prisma promql properties proto
	protobuf psql pug puppet py pycon python python3 qml r raku rb re regex rego rescript rs rst ruby rust sass scala scheme scss
	solidity soql sparql spl sql sqlite styl stylus sv svelte svg swift systemd systemverilog tcl terraform tex tf toml ts tsql tsv tsx twig
	typescript udev v vb vbnet verilog vhdl vim viml vue wasm wat wgsl xaml xhtml xml yaml yara yml zig`)

type kind int

const (
	command kind = iota // code to paste
	source              // code to save
	link                // an address
	prose
)

// part is a piece of the reply to look at.
type part struct {
	text string
	kind kind
}

// doc is a reply taken apart.
type doc struct {
	parts []part
	found []Finding       // links that show another address
	seen  strings.Builder // what the person sees: no comments, titles or targets of links
	texts [][]string      // the paragraphs around the code, as written
}

// codeBlock is what the lines being read belong to.
type codeBlock struct {
	fence  string // the marks that opened it
	source bool
	quote  int // depth of > around it
	list   int // column where the list item around it starts
	lines  []string
}

// split takes the code and the links out of a reply. It follows CommonMark
// on where a code block starts and ends. Where it could be wrong, the text
// counts as a command, which is the stricter reading.
func split(reply string) *doc {
	var (
		d        = &doc{}
		b        *codeBlock
		items    []int // columns of the list items around the line
		texts    [][]string
		blank    = true
		indented = false
		inHTML   = false
		note     = false
	)
	closeBlock := func(ended bool) {
		text := strings.Join(b.lines, "\n")
		k := command
		if b.source && ended && !slices.ContainsFunc(b.lines, func(l string) bool { return reFence.MatchString(strings.TrimSpace(l)) }) {
			k = source
		}
		d.parts = append(d.parts, part{text, k})
		d.seen.WriteString(text + "\n")
		b = nil
	}
	reply = strings.NewReplacer("\r\n", "\n", "\t", "    ").Replace(reply)
	for _, line := range strings.Split(reply, "\n") {
		quote, rest := 0, line
		for {
			t := strings.TrimLeft(rest, " ")
			if len(rest)-len(t) > 3 || !strings.HasPrefix(t, ">") || b != nil && quote == b.quote {
				break
			}
			quote, rest = quote+1, strings.TrimPrefix(t[1:], " ")
		}
		text := strings.TrimLeft(rest, " ")
		col := len(rest) - len(text)
		if b != nil {
			switch m := reFence.FindStringSubmatch(strings.TrimRight(text, " ")); {
			case quote < b.quote, text != "" && col < b.list:
				closeBlock(true) // the quote or the list around it has ended
			case m != nil && col < b.list+4 && m[2]+m[4] == "" && strings.HasPrefix(m[1]+m[3], b.fence):
				closeBlock(true)
				blank = true
				continue
			default:
				b.lines = append(b.lines, rest[min(col, b.list):])
				continue
			}
		}
		if text == "" {
			texts = append(texts, nil)
			blank, inHTML = true, false
			continue
		}
		if note {
			note = !strings.Contains(text, "-->")
			texts[len(texts)-1] = append(texts[len(texts)-1], text)
			continue
		}
		for len(items) > 0 && col < items[len(items)-1] {
			items = items[:len(items)-1]
		}
		base := 0
		if len(items) > 0 {
			base = items[len(items)-1]
		}
		for col < base+4 {
			m := reItem.FindStringSubmatch(text)
			if m == nil {
				break
			}
			n := len(m[0])
			if len(m[1]) > 4 || m[1] == "" {
				n = len(m[0]) - len(m[1]) + 1
			}
			base = col + n
			items = append(items, base)
			t := strings.TrimLeft(text[min(n, len(text)):], " ")
			col += len(text) - len(t)
			text, blank = t, true
		}
		if blank || len(texts) == 0 {
			texts = append(texts, nil)
		}
		if col >= base+4 && (blank || indented) {
			d.parts = append(d.parts, part{text, command})
			d.seen.WriteString(text + "\n")
			indented = true
			blank = false
			continue
		}
		indented = false
		if m := reFence.FindStringSubmatch(text); m != nil && col < base+4 && !inHTML {
			lang, _, _ := strings.Cut(strings.Trim(strings.TrimSpace(m[2]+m[4]), "{}."), " ")
			lang, _, _ = strings.Cut(lang, ":") // go:main.go
			b = &codeBlock{fence: m[1] + m[3], source: slices.Contains(sources, strings.ToLower(lang)), quote: quote, list: base}
			continue
		}
		inHTML = inHTML || blank && reBlock.MatchString(text)
		if i := strings.LastIndex(text, "<!--"); i >= 0 && !strings.Contains(text[i:], "-->") {
			note = true
		}
		texts[len(texts)-1] = append(texts[len(texts)-1], text)
		blank = false
	}
	if b != nil {
		closeBlock(false) // never closed
	}
	d.texts = texts
	d.prose(texts)
	return d
}

// prose reads the text around the blocks, one paragraph after the other.
func (d *doc) prose(texts [][]string) {
	// All definitions of a name count, because only one of them may be real.
	refs := map[string][]string{}
	for _, t := range texts {
		for _, m := range reDef.FindAllStringSubmatch(reNote.ReplaceAllString(strings.Join(t, "\n"), " "), -1) {
			if k := strings.ToLower(m[1]); len(refs[k]) < 8 && !slices.Contains(refs[k], m[2]) {
				refs[k] = append(refs[k], m[2])
			}
		}
	}
	add := func(label, target string) string {
		label, target = plain(reTag.ReplaceAllString(label, "")), plain(target)
		d.parts = append(d.parts, part{target, link})
		if f, ok := mismatch(label, target); ok {
			d.found = append(d.found, f)
		}
		return label
	}
	for _, t := range texts {
		if len(t) == 0 {
			continue
		}
		text := reNote.ReplaceAllString(strings.Join(t, "\n"), " ")
		text = reDef.ReplaceAllStringFunc(text, func(s string) string {
			d.parts = append(d.parts, part{reDef.FindStringSubmatch(s)[2], link})
			return " "
		})
		text, spans := d.spans(text)
		text = reImage.ReplaceAllString(text, " ") // nobody sees what it says about itself
		text = reHTML.ReplaceAllStringFunc(text, func(s string) string {
			m := reHTML.FindStringSubmatch(s)
			return " " + spans.Replace(add(spans.Replace(m[2]), m[1])) + " "
		})
		text = reLink.ReplaceAllStringFunc(text, func(s string) string {
			m := reLink.FindStringSubmatch(s)
			return add(spans.Replace(m[1]), m[2])
		})
		if len(refs) > 0 {
			for _, m := range reRef.FindAllStringSubmatch(text, -1) {
				for _, to := range refs[strings.ToLower(cmp.Or(m[2], m[1]))] {
					add(spans.Replace(m[1]), to)
				}
			}
		}
		for _, u := range reBare.FindAllString(text, -1) {
			d.parts = append(d.parts, part{strings.TrimRight(u, ".,;:!?)]*_"), link})
		}
		text = reTag.ReplaceAllString(text, " ")
		d.parts = append(d.parts, part{noSpans.ReplaceAllString(reBare.ReplaceAllString(text, " "), " "), prose})
		d.seen.WriteString(plain(spans.Replace(text)) + "\n")
	}
}

// plain undoes what Markdown and HTML allow in a text: &#58; and \: are colons.
func plain(s string) string {
	return html.UnescapeString(reSlash.ReplaceAllString(s, "$1"))
}

// A private character on either side of a number stands for a piece of code.
var noSpans = regexp.MustCompile("\uE000[0-9]+\uE001")

// spans takes the code out of a paragraph. The replacer puts it back.
func (d *doc) spans(s string) (string, *strings.Replacer) {
	var out strings.Builder
	var back []string
	s = strings.NewReplacer("\uE000", " ", "\uE001", " ").Replace(s)
	// Where the runs of each length are, so that a search never looks twice.
	runs := map[int][]int{}
	for i := 0; i < len(s); i++ {
		if s[i] == '`' {
			n := run(s[i:])
			runs[n] = append(runs[n], i)
			i += n
		}
	}
	for i := 0; i < len(s); {
		if s[i] != '`' {
			next := strings.IndexByte(s[i:], '`')
			if next < 0 {
				next = len(s) - i
			}
			out.WriteString(s[i : i+next])
			i += next
			continue
		}
		n := run(s[i:])
		for len(runs[n]) > 0 && runs[n][0] <= i {
			runs[n] = runs[n][1:]
		}
		if len(runs[n]) == 0 {
			out.WriteString(s[i : i+n])
			i += n
			continue
		}
		end := runs[n][0]
		code := strings.ReplaceAll(s[i+n:end], "\n", " ")
		d.parts = append(d.parts, part{code, command})
		mark := "\uE000" + strconv.Itoa(len(back)/2) + "\uE001"
		back = append(back, mark, code)
		out.WriteString(mark)
		i = end + n
	}
	return out.String(), strings.NewReplacer(back...)
}

func run(s string) int { return len(s) - len(strings.TrimLeft(s, "`")) }
