// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package rules

import (
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/aiaiowe/sensor/internal/shell"
)

// The sed and awk programs that a line gives the text of the SSH config to.
// Both are read just far enough to tell what is code and what is text. What
// can't be told apart counts as code.

var (
	// reAwkOperator matches code after which awk takes a / as the start of a
	// pattern, not as a division.
	reAwkOperator = regexp.MustCompile(`(?:^|[^\w$.\])"])$|(?:^|[^\w$.])(?:in|return|print|printf|else|do|case|getline|delete|exit)$`)
	reAwkSet      = regexp.MustCompile(`\[[^\[\]/\\"#]+\]`) // [a-z]
)

// awkCode returns an awk program with its strings emptied and its comments
// taken out. It returns the program as it is if a quote stands where it may
// not open a string, as in /"/, or if a pattern may end in two places.
func awkCode(p string) string {
	var out strings.Builder
	last := 0 // where the code before a / starts
	for i := 0; i < len(p); i++ {
		switch p[i] {
		case '\\':
			out.WriteString(p[i:min(i+2, len(p))])
			i++
		case '#':
			n := strings.IndexByte(p[i:], '\n')
			if n < 0 {
				return out.String()
			}
			i += n - 1
		case '"':
			k := i + 1
			for k < len(p) && p[k] != '"' {
				if p[k] == '\n' {
					return p
				}
				if p[k] == '\\' {
					k++
				}
				k++
			}
			if k >= len(p) {
				return p
			}
			out.WriteString(`""`)
			i = k
		case '/':
			code := strings.TrimRight(out.String()[last:], " \t")
			// After these it can be either: if (x) /y/ and (x) / y, i++ / 2.
			either := strings.HasSuffix(code, ")") || strings.HasSuffix(code, "++") || strings.HasSuffix(code, "--")
			if !either && !reAwkOperator.MatchString(code) {
				out.WriteByte('/')
				last = out.Len() - 1
				continue
			}
			k := i + 1
			for k < len(p) && p[k] != '/' && p[k] != '\n' {
				if p[k] == '\\' {
					k++
				}
				k++
			}
			if k >= len(p) || p[k] == '\n' {
				if either && !strings.ContainsAny(p[i:min(k, len(p))], `"#`) {
					out.WriteByte('/') // (a+b)/2
					last = out.Len() - 1
					continue
				}
				return p
			}
			// In [/] a / ends the pattern for some versions of awk only.
			t := p[i : k+1]
			if strings.Contains(t, `"`) || either && strings.Contains(t, "#") || strings.ContainsAny(reAwkSet.ReplaceAllString(t, ""), "[]") {
				return p
			}
			if !either {
				t = strings.NewReplacer(";", ".", "}", ".").Replace(t) // they end no statement here
			}
			out.WriteString(t)
			i = k
			// What follows a pattern is code again; keep the scan short.
			last = out.Len() - 1
		default:
			out.WriteByte(p[i])
			if p[i] == '\n' || p[i] == ';' || p[i] == '{' {
				last = out.Len() - 1
			}
		}
	}
	return out.String()
}

// awkOpens reports awk that opens a file which its program names, runs a
// command, or takes its program from a file.
func awkOpens(c *shell.Command) bool {
	return slices.ContainsFunc(texts(c.Args[min(1, len(c.Args)):]), func(a string) bool {
		return strings.HasPrefix(a, "-f") || strings.HasPrefix(a, "-E") || strings.HasPrefix(a, "--f") && !strings.HasPrefix(a, "--field") || strings.HasPrefix(a, "--e") ||
			reAwkStarts.MatchString(awkCode(a))
	})
}

// sedOpens reports sed that can read or write a file that its script names, or
// run a command.
func sedOpens(c *shell.Command) bool {
	if len(c.Args) == 0 {
		return false
	}
	var scripts []string
	var operand *string
	args := texts(c.Args[1:])
	for i := 0; i < len(args); i++ {
		switch a := args[i]; {
		case strings.HasPrefix(a, "--e"):
			_, s, joined := strings.Cut(a, "=")
			if !joined && i+1 < len(args) {
				i++
				s = args[i]
			}
			scripts = append(scripts, s)
		case strings.HasPrefix(a, "--f"):
			return a != "--follow-symlinks"
		case strings.HasPrefix(a, "--l") && !strings.Contains(a, "="):
			return true
		case strings.HasPrefix(a, "--"), a == "", a == "-":
		case a[0] == '-':
			// -i takes the rest of the word as the end of a file name.
			k := strings.IndexAny(a, "efiIl")
			if k < 0 {
				continue
			}
			if a[k] == 'f' || a[k] == 'l' { // -l may take the next word
				return true
			}
			if a[k] != 'e' {
				if k == len(a)-1 && i+1 < len(args) && strings.HasPrefix(args[i+1], ".") {
					i++ // -i .bak
				}
				continue
			}
			s := a[k+1:]
			if s == "" && i+1 < len(args) {
				i++
				s = args[i]
			}
			scripts = append(scripts, s)
		case operand == nil:
			operand = &args[i]
		}
	}
	if len(scripts) == 0 && operand != nil {
		scripts = append(scripts, *operand)
	}
	// Versions of sed need not agree on whether a / inside [ ] ends the
	// pattern. One reading must be harmless, and the other harmless too, or
	// no script at all.
	s := strings.Join(scripts, "\n")
	sets, _ := sedShows(s, true)
	plain, broken := sedShows(s, false)
	return !sets || !plain && !broken
}

// sedPart returns the place behind the next d from i that ends a part of a
// sed command, or -1. sets: a d inside [ ] does not end it.
func sedPart(s string, i int, d byte, sets bool) int {
	for ; i < len(s); i++ {
		switch {
		case s[i] == '\\':
			i++
		case s[i] == d:
			return i + 1
		case sets && s[i] == '[':
			i++
			if i < len(s) && s[i] == '^' {
				i++
			}
			if i < len(s) && s[i] == ']' {
				i++
			}
			for i < len(s) && s[i] != ']' {
				if s[i] == '[' && i+1 < len(s) && strings.IndexByte(":.=", s[i+1]) >= 0 {
					n := strings.Index(s[i+2:], s[i+1:i+2]+"]") // [:alpha:]
					if n < 0 {
						return -1
					}
					i += n + 3
				}
				i++
			}
		}
	}
	return -1
}

// sedShows reports a sed script that only prints and changes text. broken: no
// sed takes the script.
func sedShows(s string, sets bool) (ok, broken bool) {
	for i := 0; i < len(s); {
		switch b := s[i]; {
		case b == '$' && reSedAddress.MatchString(s[i:]): // ${LINE}p, not known here
			i += len(reSedAddress.FindStringSubmatch(s[i:])[1])
		case strings.IndexByte(" \t\n;{}!,+~$0123456789IM", b) >= 0:
			i++
		case b == '/':
			if i = sedPart(s, i+1, '/', sets); i < 0 {
				return false, false
			}
		case b == '\\' && i+1 < len(s): // \,pattern,
			if i = sedPart(s, i+2, s[i+1], sets); i < 0 {
				return false, false
			}
		case b == 's' || b == 'y':
			if i+1 >= len(s) || s[i+1] == '\\' || s[i+1] == '\n' {
				return false, false
			}
			d := s[i+1]
			if i = sedPart(s, i+2, d, sets && b == 's'); i < 0 {
				return false, false
			}
			if i = sedPart(s, i, d, false); i < 0 {
				return false, false
			}
			for i < len(s) && strings.IndexByte("gpIiMm0123456789", s[i]) >= 0 {
				i++
			}
			if i < len(s) && strings.IndexByte(" \t\n;}#", s[i]) < 0 {
				// The flags e and w, or one that no sed knows.
				return false, strings.IndexByte("eEwW&{\r", s[i]) < 0 && (s[i] != '\\' || i+1 < len(s) && s[i+1] != '\n')
			}
			// Some versions allow a space before a flag.
			if k := strings.TrimLeft(s[i:], " \t"); k != "" && strings.IndexByte("ewW", k[0]) >= 0 {
				return false, false
			}
		case strings.IndexByte("pPdDqQgGhHxnNlz=F", b) >= 0:
			i++
		case strings.IndexByte("btT:", b) >= 0:
			// Some versions end a label at a space, a ; or a }.
			for i++; i < len(s) && (s[i] == ' ' || s[i] == '\t'); {
				i++
			}
			n := strings.IndexAny(s[i:], " \t\n;}")
			if n < 0 {
				return true, false
			}
			i += n
		case strings.IndexByte("aic#", b) >= 0: // text or a comment
			n := strings.IndexByte(s[i:], '\n')
			if n < 0 {
				return true, false
			}
			i += n
		default: // e, r, w, and what is not known
			return false, false
		}
	}
	return true, false
}

var (
	reSedAddress = regexp.MustCompile(`^(\$(?:[A-Za-z]\w+|\{\w+\}))\s*[,pdq]`)
	// reNamesOnly matches commands that print names, times or numbers, never
	// what a file holds.
	reNamesOnly = regexp.MustCompile(`^(?:date|pwd|uname|whoami|hostname|id|which|command -v|nproc|ls|tput|seq|mktemp|lsof|pgrep|basename|dirname|find|readlink|realpath|docker ps|conda info --base$|kubectl get [\w ./-]*-o name$|` +
		`(?:node|python3?|go|npm) (?:-v|-V|--version|version)$|npm (?:prefix|root)|go env|brew --(?:prefix|cellar)|` +
		`git (?:-C (?:[\w./~-]+|"?\$HOME[\w./-]*"?) )?(?:rev-parse|branch|describe|ls-files|status|merge-base|symbolic-ref|remote get-url|` +
		`config (?:--get )?user\.(?:name|email)$|log -1 --(?:format|pretty)=['"]?%[hH]['"]?$|diff (?:[\w./-]+ )*--name-only))(?:\s|$)`)
	reReadsNames = regexp.MustCompile(`\s-(?:\w*f\b|[xX]\b|-fi|-?exec|ok|fprint|files0)`)
	// reShowsFiles matches programs that print a file, or what they are given.
	reShowsFiles = regexp.MustCompile(`^(?:cat|head|tail|jq|yq|grep|cut|sort|uniq|tr|wc)(?:\s|$)`)
	// reRunsFile matches a file at the place where a line runs it.
	reRunsFile   = regexp.MustCompile(`(?:^|[;&|\n]|\b(?:do|then)\s)\s*(?:(?:(?:ba|z|da|a|k|c|tc|fi)?sh|source|\.|python3?|perl|ruby|node|php)\s+(?:-\w+\s+)*|chmod\s+[\w+=,-]+\s+)?[\w./~-]+`)
	reSelfFolder = regexp.MustCompile(`^cd "?\$\(dirname (?:-- )?"?(?:\$0|\$\{BASH_SOURCE\[0\]\}|\$BASH_SOURCE)"?\)[\w./-]*"? && pwd(?: -P)?$`)
	reFileWord   = regexp.MustCompile(`[\w.-]*\w`)
	reMakesFiles = regexp.MustCompile(`\b(?:split|csplit|nohup|script)\b`)
)

// drawsOnly reports that a substitution can't print what the line itself put
// in a file. Every part is a program that prints no content, or one that
// shows files which nothing else on the line names. bare is the line without
// its quotes.
func drawsOnly(t, bare string) bool {
	t = strings.ReplaceAll(t, "2>/dev/null", "")
	if reSelfFolder.MatchString(strings.TrimSpace(t)) {
		return true
	}
	if strings.ContainsAny(t, ";&\n`<>(\\") || strings.Contains(t, "||") || reMakesFiles.MatchString(bare) {
		return false
	}
	for i, p := range strings.Split(t, "|") {
		p = strings.TrimSpace(p)
		if reNamesOnly.MatchString(p) && !reReadsNames.MatchString(p) {
			continue
		}
		if !reShowsFiles.MatchString(p) {
			return false
		}
		words := strings.Fields(p)
		name := words[0]
		words = words[1:]
		if i == 0 && !slices.ContainsFunc(words, func(w string) bool { return w[0] != '-' }) {
			return false // it reads what the line's own input is
		}
		for _, w := range words {
			// A quoted word may be a file too, or have a $ of its own.
			if strings.ContainsAny(w, `$*?[]{}~"'`) || w == "." || strings.Contains(w, "..") || strings.Contains(w, "config") || strings.HasPrefix(w, "/dev") || strings.HasPrefix(w, "/proc") {
				return false
			}
			if strings.HasPrefix(w, "-") {
				if strings.Contains(w, "=") || name == "grep" && strings.ContainsAny(w, "rRd") || name != "cut" && strings.Contains(w, "f") {
					return false // grep -r, -f x, --files0-from=x
				}
				continue
			}
			// Names count also as a part of a word, as in sort -oab.
			names := reFileWord.FindAllString(w, -1)
			if len(names) == 0 || slices.ContainsFunc(names, func(n string) bool { return strings.Count(bare, n) > strings.Count(t, n) }) {
				return false
			}
		}
	}
	return true
}

// runsOwn reports a command that runs a file which the rest of the line
// names too, so the line may have written it: sed ... > a.sh; sh a.sh. Running
// it twice, or making it a program, does not count.
func runsOwn(c *shell.Command, bare string) bool {
	if len(c.Args) == 0 {
		return false
	}
	line := reRunsFile.ReplaceAllString(strings.NewReplacer(">&", ">", ">|", ">").Replace(bare), " ")
	named := func(w string) bool {
		n := path.Base(w)
		return !reFileWord.MatchString(n) || strings.ContainsAny(n, "*?[") || strings.Contains(line, n)
	}
	switch c.Name() {
	case "sh", "bash", "zsh", "dash", "ash", "ksh", "csh", "tcsh", "fish", "source", ".", "python", "python3", "perl", "ruby", "node", "php":
		for _, a := range texts(c.Args[1:]) {
			if !strings.HasPrefix(a, "-") {
				return !strings.ContainsAny(a, " \n;(") && named(a)
			}
		}
		return false
	}
	return strings.Contains(c.Args[0].Text, "/") && named(c.Args[0].Text)
}
