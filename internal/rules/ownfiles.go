// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package rules

import (
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

var (
	// The folder as a part of a path: not in feed.aiaiowe.uk.
	reSensorFolder = regexp.MustCompile(`(?:^|[^\w.-])\.aiaiowe(?:[^\w-]|$)`)
	// A name that gets a value on the rest of the line, or in a loop.
	reSetsName = regexp.MustCompile(`((?:[\w$]+\s*,\s*)*[\w$]+)(?:\s*:\s*[A-Za-z][\w.]*)?\s*(?:[|&?]{2}|[:+/])?=\s*([^=\n][^;\n]*)|` +
		`\bfor\s*\(?\s*(?:const\s+|let\s+|var\s+)?((?:[\w$]+\s*,\s*)*[\w$]+)\s+(?:in|of)\s+([^;\n]*)`)
	// A call that may write a file, up to its bracket. The first ones open
	// one, and the mode says for what.
	reFileCall = regexp.MustCompile(`\b(fopen|openSync|open)\s*(\()|` +
		`\b((?:os|fs|fsp|promises|shutil|File|IO|FileUtils|Deno|Bun|require\(['"](?:node:)?fs(?:/promises)?['"]\))\.(?:rename|replace|remove|unlink|rm|rmtree|symlink|link|move|mv|write|binwrite|delete|truncate|cp|copy\w*|writeFile|appendFile|writeTextFile)(?:Sync)?|(?:write|append)File(?:Sync)?|createWriteStream|file_put_contents)\s*(\()|` +
		`\.(write_text|write_bytes|touch|unlink|symlink_to|hardlink_to)\s*(\()`)
	// How a file is opened if it is only to be read. Any other second word of
	// open may mean writing, also a number or a variable.
	reReadMode = regexp.MustCompile(`^(?:['"](?:[rbtU]+|r[:|][^'"]*|<[^'"]*)['"]|(?:[\w.]*[.:])?(?:O_)?RDONLY|0|\{\s*(?:read\s*:\s*true)?\s*\})$`)
	// What fs.open of Node calls when it has opened a file to read it.
	reCallback  = regexp.MustCompile(`^(?:async\s+)?(?:\w+|\([\w\s,]*\))\s*=>|^function\b(?s:.*)\}$`)
	reKeyword   = regexp.MustCompile(`^([\w$]+)\s*=\s*([^=].*)$`)
	reAssigned  = regexp.MustCompile(`([\w$]+)\s*(?:[|&?]{2}|[:+/])?=[^=]`)
	reLongSlash = regexp.MustCompile(`/(?:\.?/)*?\./(?:\.?/)*|/{3,}`)
	reLoads     = regexp.MustCompile(`\bload\w*\s*\(`)
	reCodeName  = regexp.MustCompile(`[\w$]+`)
	rePerlOpen  = regexp.MustCompile(`\bopen\s*\(?\s*(?:my\s+)?[\w$]+\s*,\s*['"]\s*\+?>{1,2}(?::[\w()-]+)?\s*(?:['"]\s*,)?([^;\n]*)`)
	// What stands before the dot is a library and not the path.
	reFileModule = regexp.MustCompile(`(?:\b(?:fs|fsp|promises|io|codecs|os|File|IO|Deno|gzip|bz2|lzma)|require\([^()]*\))\.$`)
	// A text in code, and the names that it takes in: f"{base}/x", "$p/x".
	reCodeText  = regexp.MustCompile(`"(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*'|` + "`[^`\n]*`")
	reTakesName = regexp.MustCompile(`[{$]\s*([\w$]+)`)
	// What is left of a path here is not the path.
	reNotPath = regexp.MustCompile(`\bbasename\s*\([^()]*\)|[\w$]+\.(?:(?:name|stem|suffix)\b|stat\(\)[\w.]*)|\b(?:len|getsize|get[acm]time|exists|existsSync|stat|statSync)\s*\([^()]*\)`)
	reGoesTo  = regexp.MustCompile(`\bchdir\s*(\()`)
	reGap     = regexp.MustCompile(`[ \t]*\n\s+|[ \t]{2,}`)
	reArgv    = regexp.MustCompile(`\b(?:sys\.argv|process\.argv|ARGV|argv)\[(-?\d{1,3})\]`)
	reRemark  = regexp.MustCompile(`\s(?:#|//).*`)
	// from shutil import copy; const {rmSync} = require('fs')
	reImports   = regexp.MustCompile(`\bfrom\s+(?:shutil|os)\s+import\s+([^;\n]*)|\{([^{}]*)\}\s*(?:=\s*(?:await\s+import|require)\s*\(|from)\s*['"](?:node:)?fs(?:/promises)?['"]`)
	reBareWrite = regexp.MustCompile(`(^|[^\w.$])((?:rename|replace|remove|unlink|rm|rmtree|symlink|link|move|truncate|cp|copy\w*)(?:Sync)?)(\s*\()`)
)

// codePlace is where code runs, and what it is given.
type codePlace struct {
	inside bool     // in the sensor's folder, after a cd
	first  int      // the number of the first of args in the list of the language
	args   []string // what follows the code or the script
}

// placeOf is the place of code that c starts: inline, or as a script.
func placeOf(lang string, inline, inside bool, args []string) codePlace {
	first := 0 // ARGV of Ruby and Perl
	switch {
	case strings.HasPrefix(lang, "py"), lang == "php":
		first = 1
	case lang == "node", lang == "bun", lang == "deno":
		first = 2
		if inline {
			first = 1
		}
	}
	return codePlace{inside, first, args}
}

// writesOwnFiles reports code that writes a file in the sensor's folder,
// where a person's approvals are. The folder must be in what the call writes
// to, or in the variable that holds that: code that only reads the log or
// mentions the folder is fine.
func writesOwnFiles(s string, at codePlace) bool {
	isOwn := func(t string) bool { return reSensorFolder.MatchString(t) }
	if !at.inside && !isOwn(s) && !slices.ContainsFunc(at.args, isOwn) {
		return false
	}
	s = reGap.ReplaceAllStringFunc(s, func(g string) string {
		if strings.Contains(g, "\n") {
			return "\n"
		}
		return " "
	})
	if len(at.args) > 0 {
		s = reArgv.ReplaceAllStringFunc(s, func(m string) string {
			n, _ := strconv.Atoi(reArgv.FindStringSubmatch(m)[1])
			if n < 0 {
				n += len(at.args)
			} else {
				n -= at.first
			}
			switch {
			case n < 0 || n >= len(at.args):
				return m
			case isOwn(at.args[n]):
				return "'~/.aiaiowe/x'"
			case strings.ContainsAny(at.args[n], "/~"):
				return "'/x'"
			}
			return "'x'"
		})
	}
	s = namesFileCalls(reLongSlash.ReplaceAllString(s, "/"))
	c := codePaths{sets: map[string]bool{}, inside: at.inside}
	c.note(s)
	for i, m := range reGoesTo.FindAllStringSubmatchIndex(s, -1) {
		if c.inside {
			break
		}
		if to := s[m[3]:min(len(s), m[3]+maxCallText)]; !c.some && !strings.Contains(to, ".aiaiowe") && len(to) < maxCallText {
			continue
		}
		if args, cut := cutArgs(s[m[3]:]); i > 200 || cut && len(args) == 1 || c.own(args[0]) {
			c.inside, c.seen = true, nil
			c.note(s)
			break
		}
	}
	for _, m := range rePerlOpen.FindAllStringSubmatch(s, -1) {
		if c.own(m[1]) {
			return true
		}
	}
	for _, m := range reFileCall.FindAllStringSubmatchIndex(s, -1) {
		switch {
		case m[2] >= 0:
			args, cut := cutArgs(s[m[5]:])
			if cut && len(args) == 1 {
				return true // where the path ends is not known
			}
			if before := s[max(0, m[2]-60):m[2]]; strings.HasSuffix(before, ".") && !reFileModule.MatchString(before) { // path.open("w")
				r, long := receiver(s[:m[2]-1])
				if long && (cut || opensToWrite(args, false)) {
					return true
				}
				args = append([]string{r}, args...)
			}
			if i := slices.IndexFunc(args, func(a string) bool { return strings.HasPrefix(a, "file=") }); i > 0 {
				args[0], args[i] = args[i], args[0]
			}
			// open(*[path, mode]) says how in its first word.
			spread := strings.HasPrefix(args[0], "*") || strings.HasPrefix(args[0], "...")
			if (cut || spread || opensToWrite(args[1:], s[m[2]:m[3]] == "openSync")) && c.own(args[0]) {
				return true
			}
		case m[6] >= 0:
			args, cut := cutArgs(s[m[9]:])
			name := s[m[6]:m[7]]
			name = name[strings.LastIndexByte(name, '.')+1:]
			switch {
			case len(args) < 2:
			case strings.HasPrefix(name, "cp"), strings.HasPrefix(name, "copy"):
				args = args[1:] // reading it is fine
			case strings.HasPrefix(name, "write"), strings.HasPrefix(name, "append"), name == "binwrite", name == "file_put_contents", name == "createWriteStream":
				cut = cut && len(args) == 1
				args = args[:1] // the rest is content
			}
			if cut || slices.ContainsFunc(args, c.own) {
				return true
			}
		default:
			if r, long := receiver(s[:m[10]-1]); long || c.own(r) {
				return true
			}
		}
	}
	return false
}

// opensToWrite reads what follows the path in a call of open. openSync takes
// no callback, so there a function may well return the mode.
func opensToWrite(args []string, sync bool) bool {
	reads := func(a string) bool { return reReadMode.MatchString(a) || !sync && reCallback.MatchString(a) }
	for i, a := range args {
		if m := reKeyword.FindStringSubmatch(a); m != nil {
			if (m[1] == "mode" || m[1] == "flags") && !reads(m[2]) {
				return true
			}
		} else if (i == 0 || strings.HasPrefix(a, "*")) && a != "" && !reads(a) {
			return true
		}
	}
	return false
}

// namesFileCalls puts the library back in front of calls that were imported by
// name: rmSync(p) is fs.rmSync(p).
func namesFileCalls(s string) string {
	names := map[string]bool{}
	for _, m := range reImports.FindAllStringSubmatch(s, -1) {
		for _, n := range reCodeName.FindAllString(m[1]+" "+m[2], -1) {
			names[n] = true
		}
	}
	if len(names) == 0 {
		return s
	}
	return reBareWrite.ReplaceAllStringFunc(s, func(t string) string {
		if m := reBareWrite.FindStringSubmatch(t); names[m[2]] {
			return m[1] + "fs." + m[2] + m[3]
		}
		return t
	})
}

// codePaths follows which names in code hold a path in the sensor's folder.
type codePaths struct {
	sets   map[string]bool // each name that gets a value, and whether one is such a path
	some   bool            // one of them is
	seen   map[string]bool // what own said, while nothing changes
	inside bool            // the code runs in the folder
}

// note reads the values that names get. One such path is enough: which value
// a name holds at a call depends on functions, blocks and branches.
func (c *codePaths) note(s string) {
	for _, m := range reSetsName.FindAllStringSubmatch(s, -1) {
		name, val := m[1], m[2]
		if name == "" {
			name, val = m[3], m[4]
		}
		set := func(name, val string) {
			// A file's content is not its path: rows = load(open(...)).
			code := reCodeText.ReplaceAllString(reRemark.ReplaceAllString(val, ""), "''")
			own := !strings.Contains(code, "open(") && !strings.Contains(code, ".read") && !reLoads.MatchString(code) && c.own(val)
			name = strings.TrimSpace(name)
			if was, ok := c.sets[name]; !ok || was != (was || own) {
				c.sets[name], c.seen = own, nil
			}
			c.some = c.some || own
		}
		// The value ends at a bracket that it did not open, but the match goes
		// on, and what gets a value there is not looked at again:
		// (function(p=0){p=p||"..."
		if end := closes(val); m[1] != "" && end < len(val) {
			if rest := val[end:]; c.own(rest) {
				for _, k := range reAssigned.FindAllStringSubmatch(rest, -1) {
					c.sets[k[1]], c.some, c.seen = true, true, nil
				}
			}
		}
		names := strings.Split(name, ",")
		if vals := callArgs(val + ")"); len(names) > 1 && len(vals) == len(names) { // src, out = a, b
			for i := range names {
				set(names[i], vals[i])
			}
			continue
		}
		if m[1] != "" && !strings.ContainsAny(val[:1], "[(") {
			names = names[len(names)-1:] // f(a, mode='w')
		}
		if vals := callArgs(val + ")"); m[1] != "" && len(names) == 1 && len(val) < maxCallText { // const a = 1, p = '...'; p = q = '...'
			for _, v := range vals {
				if k := reKeyword.FindStringSubmatch(v); k != nil {
					set(k[1], k[2])
				} else {
					set(names[0], v)
				}
			}
			if k := reKeyword.FindStringSubmatch(vals[0]); k != nil {
				set(names[0], k[2])
			}
			continue
		}
		for _, n := range names {
			set(n, val)
		}
	}
}

// own reports an expression that is a path in the sensor's folder.
func (c *codePaths) own(expr string) bool {
	if own, ok := c.seen[expr]; ok {
		return own
	}
	own := c.judge(expr)
	if len(c.seen) < 1<<12 && len(expr) <= maxCallText {
		if c.seen == nil {
			c.seen = map[string]bool{}
		}
		c.seen[expr] = own
	}
	return own
}

func (c *codePaths) judge(expr string) bool {
	if !c.some && !c.inside && !strings.Contains(expr, ".aiaiowe") {
		return false
	}
	if hasAny(expr, "basename", ".name", ".stem", ".suffix", "len", "get", "exists", "stat") {
		expr = reNotPath.ReplaceAllString(expr, " ")
	}
	if strings.Contains(expr, ".aiaiowe") && reSensorFolder.MatchString(expr) {
		return true
	}
	var texts []string
	names := reCodeName.FindAllString(reCodeText.ReplaceAllStringFunc(expr, func(t string) string {
		texts = append(texts, t[1:len(t)-1])
		var b strings.Builder
		for _, m := range reTakesName.FindAllStringSubmatch(t, -1) {
			b.WriteString(" " + m[1])
		}
		return b.String() + " "
	}), -1)
	other := false // holds a name that is known to be something else
	for _, n := range names {
		own, known := c.sets[n]
		if own {
			return true
		}
		other = other || known
	}
	return c.inside && !(other && len(texts) == 0) && !slices.ContainsFunc(texts, func(t string) bool {
		return strings.ContainsAny(path.Clean(t), "/~")
	}) && !strings.ContainsAny(reCodeText.ReplaceAllString(expr, ""), "/~")
}

// maxCallText is how much of a call is read.
const maxCallText = 400

// callArgs splits what follows an opening bracket at its commas, up to the
// bracket that closes it.
func callArgs(s string) []string {
	out, _ := cutArgs(s)
	return out
}

// closes is where the bracket closes that s does not open, or its length.
func closes(s string) int {
	depth, quote := 0, byte(0)
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case quote != 0:
			if c == '\\' {
				i++
			} else if c == quote {
				quote = 0
			}
		case c == '"' || c == '\'' || c == '`':
			quote = c
		case c == '(' || c == '[' || c == '{':
			depth++
		case c == ')' || c == ']' || c == '}':
			if depth--; depth < 0 {
				return i
			}
		}
	}
	return len(s)
}

// cutArgs is callArgs, and says if the call goes on after what is read of it.
// Then the last argument is not whole.
func cutArgs(s string) (out []string, cut bool) {
	depth, from, quote := 0, 0, byte(0)
	cut = len(s) > maxCallText
	s = s[:min(len(s), maxCallText)]
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case quote != 0:
			if c == '\\' {
				i++
			} else if c == quote {
				quote = 0
			}
		case c == '"' || c == '\'' || c == '`':
			quote = c
		case c == '(' || c == '[' || c == '{':
			depth++
		case (c == ')' || c == ']' || c == '}') && depth > 0:
			depth--
		case c == ')' || c == ',' && depth == 0:
			out = append(out, strings.TrimSpace(s[from:i]))
			from = i + 1
			if c == ')' {
				return out, false
			}
		}
	}
	return append(out, strings.TrimSpace(s[from:])), cut
}

// receiver is the expression that s ends with, as far as its statement. long
// means that it starts before what is read of it.
func receiver(s string) (r string, long bool) {
	const most = 200
	t := s[max(0, len(s)-most):]
	i := strings.LastIndexAny(t, "\n;=")
	return t[i+1:], i < 0 && len(s) > most
}
