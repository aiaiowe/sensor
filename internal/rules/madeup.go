// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package rules

import (
	"regexp"
	"slices"
	"strings"
	"sync"
)

// Tests and set-up code often make a home folder of their own:
// home = Path(tempfile.mkdtemp()); (home / ".zshrc").write_text(x). The word
// home is there, but the person's own start-up file is not touched. madeUp
// follows the folder in front of a name back to where it was set. Every place
// that sets it must be one that makes such a folder, or else it counts as the
// real one.

var (
	reRealHome = regexp.MustCompile(`expanduser|\bPath\s*\.\s*home\b|homedir|Dir\.home|\bHOME\b|USERPROFILE|LOGNAME|\bUSER\b|environ|getenv|\bENV\b|getpwuid|getuser|userInfo|["'\x60]~|\$\{?HOME`)
	reNewDir   = regexp.MustCompile(`\b(?:mkdtemp\w*|TemporaryDirectory|mktmpdir)\b`)
	reThisDir  = regexp.MustCompile(`(?:\b(?:__dirname|__file__|getcwd|__FILE__|__DIR__)|\.\s*(?:cwd|pwd))\b`)
	reDirUp    = regexp.MustCompile(`\.\s*parents?\b|\bdirname\s*\(|\.\.`)
	reText     = regexp.MustCompile(`"([^"\n]*)"|'([^'\n]*)'|\x60([^\x60\n]*)\x60`)
	reInText   = regexp.MustCompile(`\$?\{([^{}]*)\}`)
	reChoice   = regexp.MustCompile(`\b(?:or|and|if|unless|lambda|for)\b|\|\||&&|\?|=>|[%{}<>*]`)
	reIndex    = regexp.MustCompile(`\[`)
	reParents  = regexp.MustCompile(`\.\s*parents\s*\[\s*(\d)\s*\]`)
	reNamed    = regexp.MustCompile(`\b(?:prefix|suffix|dir|mode|encoding|exist_ok|parents)\s*=`)
	reWords    = regexp.MustCompile(`[$@]?[A-Za-z_][\w$]*(?:\s*\.\s*[A-Za-z_][\w$]*)*`)
	reNamesDir = regexp.MustCompile(`^(?:\.?/)?(?:\.\./)?([\w@-][\w .@-]*)(?:/|$)`)
	reJoiner   = regexp.MustCompile(`(?:join|resolve|joinpath|Path|PurePath|str|normalize|fspath|normpath|abspath)\s*$`)
	// A link in place of the folder can lead to the real one, and another
	// program can make one.
	reMayLink = regexp.MustCompile(`(?i)symlink|\bln\b|\bos\s*\.\s*(?:system|popen|exec\w*|spawn\w*)|\bsubprocess\s*\.|\bfrom\s+subprocess\b|child_process|\b(?:exec|spawn)(?:File)?(?:Sync)?\s*\(`)
	// Ways to set a name that are not followed.
	reOtherSet = regexp.MustCompile(`\b(?:globals|locals|vars|exec|eval|setattr)\s*\(|__main__|\bmodules\b|__dict__|(?m:^\s*case\b)`)
	reTestDef  = regexp.MustCompile(`\bdef\s+test\w*\s*\([^()]*\b(?:tmp_path|tmpdir)\b|@pytest\.fixture`)
)

var (
	// folderWords make or join a folder's name and bring in no folder of their
	// own, unless the code sets one of them. After a dot, folderCalls do too.
	folderWords = []string{"os", "path", "pathlib", "posixpath", "tempfile", "fs", "fsp", "File", "Dir", "process", "new", "await", "import", "Path", "PosixPath", "PurePath", "str", "String", "join", "resolve", "normalize", "fspath", "normpath", "abspath", "realpath",
		"dirname", "mkdtemp", "mkdtempSync", "TemporaryDirectory", "mktmpdir", "gettempdir", "getcwd", "__dirname", "__file__", "__FILE__", "__DIR__", "True", "False", "None"}
	folderCalls = append([]string{"promises", "meta", "dirname", "joinpath", "absolute", "parent", "parents", "name", "as_posix", "strip", "tmpdir", "cwd", "pwd"}, folderWords...)
	reModule    = regexp.MustCompile(`^(?:require\s*\(|import\b)`)
	reGoesOn    = regexp.MustCompile(`\\\n|\n\s*(&&|\|\||\?|\.|:|\+|/|and\b|or\b|if\b[^\n]*\belse\b)`)
)

// How sure it is that a folder is not the person's home.
const (
	mayBeHome = iota
	aboveOwn  // the project's folder or one above it: only a name in it is safe
	notHome
)

// codeHomes answers for one piece of code which folders are made up.
type codeHomes struct {
	src, cwd string
	python   bool
	flat     func() string   // src with each statement on one line
	own      string          // "" if the folder that the code runs in can be the home folder
	named    func() bool     // the code asks for a home folder
	links    func() bool     // it may put a link in place of a folder
	taken    map[string]bool // words of folderWords
	seen     map[string]int  // by variable, since each one costs a look at the whole code
}

func newCodeHomes(lang, src, dir, cwd string) *codeHomes {
	h := &codeHomes{python: lang == "python", src: src, cwd: cwd, own: "x", seen: map[string]int{}, taken: map[string]bool{}}
	h.flat = sync.OnceValue(func() string { return reGoesOn.ReplaceAllString(src, " $1") })
	h.named = sync.OnceValue(func() bool { return namesHome(src) })
	h.links = sync.OnceValue(func() bool { return reMayLink.MatchString(src) })
	if p, known := normal(".", dir, cwd); !known || p == "~" || p == "/" || p == "/home" || strings.Contains(src, "chdir") {
		h.own = ""
	}
	return h
}

// madeUp reports that the piece t, which starts at at in the code, stands in a
// folder that the code made or that belongs to the project.
func (h *codeHomes) madeUp(t string, at int) bool {
	expr := ""
	if strings.Contains(t, "{") { // f"{home}/.zshrc", `${home}/.zshrc`
		if strings.HasPrefix(t, "$") && !strings.HasPrefix(t, "${") { // $ENV{HOME}
			return false
		}
		expr = `"` + strings.ReplaceAll(t, `"`, " ") + `"`
	} else if expr = folderInFront(h.src[max(0, at-300):at]); expr != "" {
		expr = strings.TrimRight(expr, " \t,+/")
		if n := strings.Count(expr, "(") - strings.Count(expr, ")"); n > 0 {
			expr += strings.Repeat(")", n)
		}
	}
	return expr != "" && !strings.Contains(t, "..") && !h.links() && h.dir(expr, 0) == notHome
}

// folderInFront is the expression that a name is joined on to: home / , or
// path.join(home, "a", . It ends where another argument or statement begins.
func folderInFront(s string) string {
	s = strings.TrimRight(s, " \trbfuRBFU")
	if s == "" || !strings.ContainsRune("/+,(", rune(s[len(s)-1])) {
		return ""
	}
	depth, comma := 0, -1
	for i := len(s) - 1; i >= 0; i-- {
		switch s[i] {
		case ')', ']':
			depth++
		case '(', '[':
			if depth--; depth >= 0 {
				continue
			}
			if s[i] == '(' && reJoiner.MatchString(s[max(0, i-20):i]) {
				depth, comma = 0, -1
				continue
			}
			return s[max(i, comma)+1:]
		case ',':
			if depth == 0 && comma < 0 && i < len(s)-1 {
				comma = i
			}
		case '\n', ';', '=', '{':
			if depth == 0 {
				return s[max(i, comma)+1:]
			}
		}
	}
	return s[comma+1:]
}

// dir judges the expression of a folder. It must be understood whole: any word
// that is not known, a choice between two values or a second absolute path can
// lead to the real home folder.
func (h *codeHomes) dir(expr string, deep int) int {
	if deep > 4 || len(expr) > 400 || reRealHome.MatchString(expr) || strings.Count(expr, "(") != strings.Count(expr, ")") {
		return mayBeHome
	}
	from, named := mayBeHome, false
	least := func(at int) {
		if from == mayBeHome {
			from = at
		}
		from = min(from, at)
	}
	ups := len(reDirUp.FindAllString(expr, 8))
	for _, m := range reParents.FindAllStringSubmatch(expr, 4) {
		ups += int(m[1][0] - '0')
	}
	rest, more := expr, ""
	makes, here := false, false
	texts := reText.FindAllStringSubmatchIndex(expr, 16)
	for i, m := range texts {
		k := 2
		for m[k] < 0 {
			k += 2
		}
		t := expr[m[k]:m[k+1]]
		for _, in := range reInText.FindAllStringSubmatch(t, 8) {
			more += " " + in[1] + " "
		}
		front := strings.TrimRight(expr[:m[0]], " \t(rbfu")
		t = strings.TrimSpace(reInText.ReplaceAllString(t, ""))
		switch joined := strings.HasPrefix(expr[m[k]:m[k+1]], "{") || strings.HasPrefix(expr[m[k]:m[k+1]], "${") || strings.HasSuffix(front, "+"); {
		case strings.HasPrefix(t, "/tmp/") || strings.HasPrefix(t, "/var/tmp/"):
			if !joined && i == 0 && ups == 0 {
				makes = true
			} else {
				return mayBeHome
			}
		case strings.HasPrefix(t, "/") && !joined, strings.ContainsAny(t, "~$\\"):
			return mayBeHome
		}
		if d := reNamesDir.FindStringSubmatch(t); d != nil {
			if ups > 0 && !named && slices.Contains([]string{"home", "Users", "root"}, d[1]) {
				return mayBeHome
			}
			named = true
		}
		from := m[0]
		for from > 0 && strings.IndexByte("rbfuRBFU", expr[from-1]) >= 0 { // f"..."
			from--
		}
		if from > 0 && inName(expr[from-1]) {
			from = m[0]
		}
		rest = strings.Replace(rest, expr[from:m[1]], " ", 1)
	}
	rest = reParents.ReplaceAllString(rest, ".parent") + more
	if reChoice.MatchString(rest) || reIndex.MatchString(rest) {
		return mayBeHome
	}
	makes = makes || reNewDir.MatchString(rest)
	here = reThisDir.MatchString(rest)
	rest = reNamed.ReplaceAllString(rest, " ")
	vars := false
	for _, m := range reWords.FindAllStringIndex(rest, -1) {
		parts := strings.Split(strings.ReplaceAll(rest[m[0]:m[1]], " ", ""), ".")
		if strings.HasSuffix(strings.TrimRight(rest[:m[0]], " "), ".") { // Path(x).parent
			parts = append([]string{"os"}, parts...)
		}
		if !slices.Contains(folderWords, parts[0]) || parts[0] != "os" && h.isSet(parts[0]) {
			n := parts[0]
			if n = parts[0]; (n == "self" || n == "this" || n[0] == '@') && len(parts) > 1 {
				n, parts = n+"."+parts[1], parts[1:]
			}
			vars = true
			at := h.name(n, deep+1)
			if at == mayBeHome {
				return mayBeHome
			}
			least(at)
		}
		for _, q := range parts[1:] {
			if !slices.Contains(folderCalls, q) {
				return mayBeHome
			}
		}
	}
	switch {
	case makes:
		if ups > 0 {
			return mayBeHome
		}
		return notHome
	case here:
		if h.own == "" {
			return mayBeHome
		}
		if strings.Contains(strings.ToLower(rest), "__file__") && ups > 0 {
			ups-- // the file's own folder
		}
		from = notHome
	case !vars && len(texts) > 0:
		if h.own == "" {
			return mayBeHome
		}
		from = aboveOwn // the folder's name comes below
	}
	if ups > 1 || ups == 1 && from < notHome && vars {
		return mayBeHome
	}
	if ups == 1 {
		from = min(from, aboveOwn)
	}
	if from == aboveOwn && named { // fixtures/home in the project is its own
		return notHome
	}
	return from
}

// name looks at each place that sets the variable.
func (h *codeHomes) name(name string, deep int) int {
	at, ok := h.seen[name]
	if !ok && len(h.seen) < 16 {
		h.seen[name] = mayBeHome // a = b, b = a
		at = h.set(name, deep)
		h.seen[name] = at
	}
	return at
}

// isSet reports a word of folderWords that the code uses as a name of its own.
func (h *codeHomes) isSet(word string) bool {
	set, ok := h.taken[word]
	if !ok {
		q := regexp.QuoteMeta(word)
		for _, m := range regexp.MustCompile(`(?:^|[^\w$.@])`+q+`\s*(?:,[\w ,]*)?[)\]}]?\s*(?::\s*\w+\s*)?:?=\s*([^=\n>][^\n;]*)|\b(?:for|as|def|function|lambda)\b[^\n:{]*\b`+q+`\b`).FindAllStringSubmatch(h.flat(), 64) {
			set = set || !reModule.MatchString(m[1])
		}
		h.taken[word] = set
	}
	return set
}

// linesNaming are the lines that hold the name, which are few in most code.
func linesNaming(s, name string) string {
	var b strings.Builder
	for l := range strings.Lines(s) {
		if strings.Contains(l, name) {
			b.WriteString(l)
		}
	}
	return b.String()
}

// setsAttribute reports a.home = x and d["home"] = x, which can be the same
// variable under another name.
func (h *codeHomes) setsAttribute(src, name string) bool {
	of, last, ok := strings.Cut(name, ".")
	if !ok {
		of, last = "", name
	}
	for _, m := range regexp.MustCompile(`([\w$)\]]+)\s*\.\s*`+regexp.QuoteMeta(last)+`\s*=[^=]|["'\x60]`+regexp.QuoteMeta(last)+`["'\x60]\s*\]\s*=[^=]`).FindAllStringSubmatch(src, -1) {
		if m[1] == "" || m[1] != of {
			return true
		}
	}
	return false
}

var reCallOpens = regexp.MustCompile(`(\w+)\s*$`)

// withoutNamedArgs blanks the = of f(home, exist_ok=True) in Python, which
// sets nothing. A bracket ends with its line here.
func withoutNamedArgs(s string) string {
	var b strings.Builder
	for l := range strings.Lines(s) {
		if strings.Contains(l, "def ") || strings.Contains(l, "lambda") {
			b.WriteString(l)
			continue
		}
		out := []byte(l)
		var calls []bool
		for i := 0; i < len(l); i++ {
			switch l[i] {
			case '(', '[', '{':
				m := reCallOpens.FindStringSubmatch(l[max(0, i-40):i])
				calls = append(calls, l[i] == '(' && m != nil && !slices.Contains([]string{"if", "while", "for", "in", "and", "or", "not", "return", "with", "elif", "print"}, m[1]))
			case ')', ']', '}':
				calls = calls[:max(0, len(calls)-1)]
			case '=':
				if len(calls) > 0 && calls[len(calls)-1] && i > 0 && i+1 < len(l) && l[i+1] != '=' && !strings.ContainsRune("=!<>:", rune(l[i-1])) {
					out[i] = ' '
				}
			}
		}
		b.Write(out)
	}
	return b.String()
}

func (h *codeHomes) set(name string, deep int) int {
	src, q := linesNaming(h.flat(), name), regexp.QuoteMeta(name)
	if h.python {
		src = withoutNamedArgs(src)
	}
	n := `(?:^|[^\w$.@])` + q
	sets := regexp.MustCompile(n+`\s*(?::\s*\w+\s*)?:?=\s*([^=\n;~>][^\n;]*)|\bwith\s([^\n]*)\bas\s+`+q+`\s*:`).FindAllStringSubmatch(src, 17)
	if len(sets) == 0 && (name == "tmp_path" || name == "tmpdir") && reTestDef.MatchString(h.flat()) {
		return notHome // pytest makes it
	}
	// Any other way to set it: home += x, (a, home) = b, {x: home} = y, for
	// home in list, a parameter, import x as home, global names.
	if len(sets) == 0 || len(sets) > 16 || reOtherSet.MatchString(h.flat()) || h.setsAttribute(src, name) ||
		regexp.MustCompile(n+`\s*(?:[-+*/|&?]{1,3}|//|\*\*)=`).MatchString(src) ||
		regexp.MustCompile(`(?m)(?:^|[;(\[{:])[\w \t,*.:(\[{]*\b`+q+`\b[\w \t,*.:)\]}]*[)\]},][\w \t,*]*=[^=>]`).MatchString(src) ||
		regexp.MustCompile(`(?m)(?:^|[;:({])[\w \t,*]*,\s*`+q+`\s*=[^=>]`).MatchString(src) ||
		regexp.MustCompile(`\bfor\b[^\n:]*\b`+q+`\b[^\n:]*\s(?:in|of)\b|\b(?:def|function|lambda)\b[^\n{]*[(,\s*]`+q+`\s*[,:)=]|\b`+q+`\s*(?:,[^()\n]*)?\)?\s*=>`).MatchString(src) {
		return mayBeHome
	}
	least := notHome
	for _, s := range sets {
		expr := s[1] + s[2]
		if i := strings.Index(expr, " #"); i >= 0 {
			expr = expr[:i]
		}
		if i := strings.Index(expr, "):"); s[1] != "" && i >= 0 && strings.Count(expr, ")") > strings.Count(expr, "(") {
			expr = expr[:i] // if (home := x):
		}
		least = min(least, h.dir(strings.TrimSpace(strings.TrimRight(expr, ", \t")), deep))
	}
	return least
}
