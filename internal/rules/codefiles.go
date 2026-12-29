// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package rules

import (
	"iter"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/aiaiowe/sensor/internal/shell"
)

// What code in Python, Node, Ruby, Perl and PHP opens by itself, without a
// command: open('/etc/shadow') and open(home + '/.bashrc', 'a') do the same as
// cat and >> do in a shell. Only a name that is written out in the code counts,
// and only if it reaches a call that opens, copies or changes a file. A list
// of such names, or a text about them, does not.

// codeFile is a file that code reads or changes.
type codeFile struct {
	id, path string
	at       int
	removed  bool
}

// reKeySecret are the files of reStrongSecret, for a name that stands alone.
var reKeySecret = regexp.MustCompile(`^(?:\.\./)*/?(?:private/)?etc/(?:shadow|gshadow|master\.passwd|security/opasswd|sudoers)-?$|^id_(?:rsa|ed25519|ecdsa)(?:_sk)?$`)

// namesHome reports code that asks for the home folder. The plain words come
// first: over a large file the expression takes most of the time.
func namesHome(s string) bool {
	return hasAny(s, "home", "HOME", "expanduser") && reCodeHomeDir.MatchString(s)
}

var reCodeHomeDir = regexp.MustCompile(`expanduser|\bPath\s*\.\s*home\b|\bhomedir\b|Dir\.home|\bHOME\b|\bhome\b`)

// codeName judges a text in code as a file name. read is set for a file of
// credentials, id for one that no program changes without a question. name is
// how to show it. home says that the code asks for the home folder.
func codeName(t string, home bool, dir, cwd string) (read bool, id, name string) {
	if i := strings.IndexByte(t, '*'); i > 0 && len(t) <= 300 && t[0] == '/' { // for glob
		id, _ = systemFile(strings.ToLower(tidyPath(t[:i] + "x")))
		return false, id, t
	}
	if len(t) < 4 || len(t) > 300 || strings.ContainsAny(t, "\n\r\t*") || strings.Contains(t, "://") || !strings.ContainsAny(t, "./_") {
		return false, "", ""
	}
	t = tidyPath(t)
	full := t
	// f"{home}/.bashrc", "%s/.bashrc", `${os.homedir()}/.bashrc`
	if i := max(strings.LastIndexByte(t, '}'), strings.LastIndex(t, "%s")+1); i > 0 {
		t = strings.TrimPrefix(t[i:], "}")
		t = strings.TrimPrefix(t, "s")
	}
	if !strings.HasSuffix(t, ".pub") && (reKeySecret.MatchString(t) || !strings.Contains(t, " ") && reStrongSecret.MatchString(t) || reOpenedStore.MatchString(t)) {
		read = true
	}
	inHome := home && !strings.HasPrefix(full, "~")
	p, known := normal(t, dir, cwd)
	if id = pathRules(p); id == "" && inHome {
		p = "~/" + strings.ToLower(strings.TrimLeft(t, "/"))
		if id = pathRules(p); id != "" {
			full = "~/" + strings.TrimLeft(t, "/")
		}
	}
	if id == "" && (strings.HasSuffix(p, "/.config/systemd/user") || strings.HasSuffix(p, "/.config/autostart")) {
		id = pathRules(p + "/x") // a folder, and the file's own name comes later
	}
	if id == "" && full == t && known && (dir != "" || !ownPlace(t, cwd)) && !protectedPath(shell.Word{Text: t}, dir, cwd) {
		if id, _ = systemFile(p); reDNSFile.MatchString(p) {
			id = EndpointRedirect
		} // the others count only if the code deletes or empties them
	}
	if id == GuardTamper { // the guard's own check reads code more closely
		id = ""
	}
	return read, id, full
}

// codeFiles lists the files of credentials that code reads, and the files
// that make something run or give rights that it changes.
func codeFiles(lang, src, dir, cwd string) []codeFile {
	if len(src) > maxFlow || !hasAny(src, "etc/", ".", "id_", "/usr/", "/var/", "/bin/") {
		return nil
	}
	if lang == "python" {
		return pyFiles(src, dir, cwd)
	}
	return otherFiles(lang, src, dir, cwd)
}

const (
	maxCodeNames = 24 // names of files that are followed one by one, the others together
	mark         = '\x01'
)

// reNextPart stands between the pieces of one name: join(h, ".aws", "x"),
// Path.home() / ".aws" / "x", h + "/.aws/" + "x".
var reNextPart = regexp.MustCompile(`^\s*[,/+]\s*$`)

var (
	reJoins = regexp.MustCompile(`\b(?:join|resolve|joinpath|Path)\s*\([^\n]*$`)
	reTemp  = regexp.MustCompile(`(?i)\bt(?:e)?mp\w*[\w.()]*\s*[,/+]\s*$|mkdtemp\w*\([^\n]*\)\s*[,/+]\s*$`)
)

// codePiece judges the piece of a name that stands from start to end, with
// the piece before it, which began at first and ended at past. A folder that
// is written out in front belongs to the name. In a list, each piece is a name
// of its own.
func codePiece(src, t, before string, first, past, start int, homes *codeHomes, dir string) (read bool, id, name, whole string, chain int) {
	whole, chain = t, start
	if past >= 0 && start-past < 40 && len(before) < 300 && reNextPart.MatchString(src[past:start]) && !strings.HasPrefix(t, "~") &&
		(strings.Contains(src[past:start], "+") || !strings.HasPrefix(t, "/") && (!strings.Contains(src[past:start], ",") || reJoins.MatchString(src[max(0, first-120):first]))) {
		whole, chain = joinedName(before, src[past:start], t), first
	}
	home := homes.named() && !reTemp.MatchString(src[max(0, chain-80):chain])
	read, id, name = codeName(whole, home, dir, homes.cwd)
	if home && id != "" && homes.madeUp(whole, chain) {
		read, id, name = codeName(whole, false, dir, homes.cwd)
	}
	if id == "" && homes.named() && strings.Contains(whole, "../") { // home / "../../home/me/.zshrc"
		end := reHomeOf.ReplaceAllString(whole[strings.LastIndex(whole, "../")+3:], "")
		if id = pathRules("~/" + strings.ToLower(end)); id != "" {
			name = "~/" + end
		}
	}
	if onlyIfLost(id) && reJoinedOn.MatchString(src[max(0, chain-80):chain]) {
		id = "" // root + "/etc/x" is a file of another folder
	}
	return read, id, name, whole, chain
}

var reHomeOf = regexp.MustCompile(`^(?:(?:home|Users)/[^/]+|root)/`)

// reJoinedOn is what stands before a piece that a folder in a variable
// belongs to.
var reJoinedOn = regexp.MustCompile(`(?:[\w)\]"'\x60]\s*[+/]\s*|\b(?:join|resolve)\s*\(\s*[^'"\n]*[\w)\]]\s*,\s*)$`)

// onlyIfLost reports the rules for files that code may write, but not delete
// without a question.
func onlyIfLost(id string) bool { return id == BashDataLoss || id == HostDefenceOff }

// joinedName puts t behind the piece before it.
func joinedName(before, between, t string) string {
	if strings.Contains(between, "+") {
		return before + t
	}
	return strings.TrimSuffix(before, "/") + "/" + strings.TrimPrefix(t, "/")
}

// codeSeek is one name to follow, and where it stands.
type codeSeek struct {
	read     bool
	id, name string
	at       []int
	own      bool // in a folder that the code made
}

// addSeek keeps one entry for each name, so a long list of them hides nothing.
func addSeek(all []codeSeek, read bool, id, name string, at int, own bool) []codeSeek {
	i := slices.IndexFunc(all, func(s codeSeek) bool { return s.name == name && s.read == read && s.id == id })
	if i < 0 && len(all) >= maxCodeNames {
		i = slices.IndexFunc(all[maxCodeNames:], func(s codeSeek) bool { return s.read == read && s.id == id })
		if i >= 0 {
			i += maxCodeNames
		}
	}
	if i < 0 {
		return append(all, codeSeek{read, id, name, []int{at}, own})
	}
	all[i].at = append(all[i].at, at)
	all[i].own = all[i].own && own
	return all
}

var (
	rePyOpen     = regexp.MustCompile(`\b(?:open|FileIO)\s*\(`)
	rePyCopy     = regexp.MustCompile(`\b\w+\s*\.\s*(copy2?|copyfile|copytree|move|rename|replace|link|symlink|remove|unlink|truncate)\s*\(|\b(copy2|copyfile|copy|move)\s*\(`)
	rePyPathCall = regexp.MustCompile(`\.\s*(read_text|read_bytes|open|write_text|write_bytes|unlink|touch|symlink_to|rename|replace)\s*\(`)
	rePyPack     = regexp.MustCompile(`\.\s*(?:add|write)\s*\(`)
	rePyOnlyPuts = regexp.MustCompile(`^(?:mode\s*=\s*)?["'][bt]?[wax][bt]?["']$`)
	reWriteMode  = regexp.MustCompile(`["'][rbtU]*[wax+][rwaxbtU+]*["']`)
	rePyBareCopy = regexp.MustCompile(`\bfrom\s+shutil\s+import\b[^\n]*\b(?:copy|move)\b`)
	rePyListed   = regexp.MustCompile(`([A-Za-z_]\w*)\s*\.\s*(?:append|extend|insert|add)\s*\(`) // not the settings of a program
	rePyMark     = regexp.MustCompile(string(mark))
)

func pyFiles(src, dir, cwd string) (out []codeFile) {
	if !hasAny(src, "open", "shutil", "read_", "write_", "os.", "unlink", "rename", "remove", "rmtree", "truncate") {
		return nil
	}
	code, ok := pyCode(src)
	if !ok {
		return nil
	}
	homes := newCodeHomes("python", src, dir, cwd)
	var seeks []codeSeek
	before, first, past := "", 0, -1 // the pieces in front, and where they stand
	for i := 0; i < len(code); i++ {
		if code[i] != '"' && code[i] != '\'' {
			continue
		}
		q := code[i : i+1]
		if strings.HasPrefix(code[i:], strings.Repeat(q, 3)) {
			q = code[i : i+3]
		}
		start := i
		from := i + len(q)
		end := strings.Index(code[from:], q)
		if end < 0 {
			break
		}
		i = from + end + len(q) - 1
		if end == 0 {
			continue
		}
		t := src[from : from+end]
		at := from + end - 1 // blank, unless a value in braces ends the text
		read, id, name, whole, chain := codePiece(src, t, before, first, past, start, homes, dir)
		before, first, past = whole, chain, i+1
		if (read || id != "") && code[at] != '}' {
			seeks = addSeek(seeks, read, id, name, at, read && homes.madeUp(whole, chain))
		}
	}
	shape, left := newPyShape(code), 8<<20
	for _, s := range seeks {
		marked := []byte(code)
		for _, at := range s.at {
			marked[at] = mark
		}
		f := &pyFlow{src: src, code: string(marked), enters: rePyMark, into: rePyListed, names: map[string]bool{}, left: min(left, 2<<20), own: s.own, pyShape: shape}
		left -= f.left
		f.follow()
		left += max(0, f.left)
		if s.read {
			if at := f.opened(false); at >= 0 {
				out = append(out, codeFile{id: SecretPathAccess, path: s.name, at: at})
				continue
			}
		}
		if onlyIfLost(s.id) {
			if at := f.loses(s.name); at >= 0 {
				out = append(out, codeFile{id: s.id, path: s.name, at: at, removed: true})
			}
		} else if s.id != "" {
			if at := f.opened(true); at >= 0 {
				out = append(out, codeFile{id: s.id, path: s.name, at: at, removed: f.removes(at)})
			}
		}
	}
	return out
}

var (
	rePyLoses   = regexp.MustCompile(`\b(?:(os|shutil)\s*\.\s*)?(remove|unlink|truncate|rename|replace|move|rmtree)\s*\(`)
	rePyAlias   = regexp.MustCompile(`\b(?:os|shutil)\s+as\s+(\w+)`)
	rePyTakes   = regexp.MustCompile(`\bfrom\s+(?:os|shutil)\s+import\s+([^\n;]+)`)
	rePyAnew    = regexp.MustCompile(`["'][rbt]*w[bt+]*["']`)
	rePyClosed  = regexp.MustCompile(`^\s*\)\s*(?:\.\s*close\b|\.\s*write\s*\(\s*(?:""|'')\s*\)|as\s+\w+\s*:\s*pass\b)`)
	reEmptyText = regexp.MustCompile(`^[rbuf]?(?:""|'')$`)
)

// loses finds a call that deletes, moves or empties the file, or, for a log
// of the system, that writes it anew.
func (f *pyFlow) loses(name string) int {
	log := reSystemLog.MatchString(strings.ToLower(name))
	holds := func(s string, at int) bool {
		f.at(at)
		return f.holds(s) && !f.gone(s, at) && f.exactly(s, 0)
	}
	// import os as o; o.remove(p)
	loses := rePyLoses
	if as := rePyAlias.FindAllStringSubmatch(f.code, -1); len(as) > 0 {
		names := []string{"os", "shutil"}
		for _, m := range as {
			if !slices.Contains(names, m[1]) && len(names) < 200 {
				names = append(names, m[1])
			}
		}
		loses = regexp.MustCompile(strings.Replace(rePyLoses.String(), "os|shutil", strings.Join(names, "|"), 1))
	}
	bare := ""
	for _, m := range rePyTakes.FindAllStringSubmatch(f.code, 16) {
		bare += " " + m[1]
	}
	for _, m := range loses.FindAllStringSubmatchIndex(f.code, -1) {
		if m[2] < 0 && (attribute(f.code, m[0]) != "" || !regexp.MustCompile(`\b`+f.code[m[4]:m[5]]+`\b`).MatchString(bare)) {
			continue
		}
		if a := f.args(m[1] - 1); len(a) > 0 && holds(a[0].text, m[0]) {
			if len(a) > 1 && isCopyName(name, strings.Trim(f.written(a[1]), `"'`)) && len(loses.FindAllStringIndex(f.code, 2)) == 1 {
				continue
			}
			return m[0]
		}
	}
	for _, m := range rePyPathCall.FindAllStringSubmatchIndex(f.code, -1) {
		verb := f.code[m[2]:m[3]]
		before := f.code[max(0, m[0]-400):m[0]]
		if i := strings.LastIndexAny(before, "\n;=:,"); i >= 0 {
			before = before[i+1:]
		}
		lost := verb == "unlink"
		if strings.HasPrefix(verb, "write_") {
			a := f.args(m[1] - 1)
			lost = log || len(a) > 0 && reEmptyText.MatchString(f.written(a[0]))
		}
		if verb == "rename" || verb == "replace" {
			a := f.args(m[1] - 1)
			lost = len(a) == 1 && a[0].name == "" && !strings.HasPrefix(a[0].text, "{")
		}
		if lost && holds(before, m[0]) {
			return m[0]
		}
	}
	for _, m := range rePyOpen.FindAllStringIndex(f.code, -1) {
		a := f.args(m[1] - 1)
		if len(a) < 2 || attribute(f.code, m[0]) != "" || !rePyAnew.MatchString(f.written(a[1])) {
			continue
		}
		last := a[len(a)-1]
		if (log || rePyClosed.MatchString(f.code[min(len(f.code), last.at+len(last.text)):])) && holds(a[0].text, m[0]) {
			return m[0]
		}
	}
	return -1
}

const pyNamer = `(?:(?:os|path|pathlib|glob)\s*\.\s*)*(?:Path|PosixPath|PurePath|join|str|fspath|expanduser|abspath|realpath|normpath|absolute|glob|iglob|rglob|listdir|scandir|iterdir|walk|resolve|sorted|reversed|enumerate|list|set|tuple)`

var (
	rePyNamer  = regexp.MustCompile(`^` + pyNamer + `\s*\(`)
	rePyNamers = regexp.MustCompile(`\b` + pyNamer + `\s*\(`)
	rePyCalls  = regexp.MustCompile(`\w\s*\(`)
	rePyBraces = regexp.MustCompile(`^\w?["']\W?(\w+)\W.*["']$`)
	rePyFirst  = regexp.MustCompile(`^([A-Za-z_]\w*)\s*(?:$|[,/)\[]|\+\s*["']|\.\s*(?:path|name)\s*$)`)
)

// exactly reports that s names the file itself, or something in it, and not
// what some call made of it: a copy, a name next to it, or what it holds.
func (f *pyFlow) exactly(s string, deep int) bool {
	if f.left -= len(s); f.left < 0 || deep > 4 {
		return deep > 4
	}
	s = strings.Trim(s, " \t\r\n")
	if i := strings.IndexByte(s, mark); i >= 0 {
		front := rePyNamers.ReplaceAllString(s[:i], "(")
		if q := strings.LastIndexAny(front, `"'`); q >= 0 {
			front = front[:q] // the string itself
		}
		front = strings.NewReplacer(`"`, "", `'`, "", "+", "", ",", "", " ", "").Replace(front)
		return strings.Trim(front, "([{:rbufRBUF\t\n") == "" && !rePyCalls.MatchString(rePyNamers.ReplaceAllString(s[i:], " "))
	}
	for {
		s = strings.TrimLeft(s, " \t([")
		m := rePyNamer.FindString(s)
		if m == "" {
			break
		}
		s = s[len(m):]
	}
	if t := rePyBraces.FindStringSubmatch(s); t != nil { // f"{d}/{f}"
		if i := strings.Index(f.code, s); i >= 0 && regexp.MustCompile(`^\w?["']\{\w+\}/`).MatchString(f.src[i:]) {
			s = t[1]
		}
	}
	m := rePyFirst.FindStringSubmatchIndex(s)
	if m == nil {
		return false
	}
	if strings.HasPrefix(strings.TrimLeft(s[m[3]:], " "), "+") {
		if i := strings.Index(f.code, s); i < 0 || !regexp.MustCompile(`^\s*\+\s*["']/`).MatchString(f.src[i+m[3]:]) {
			return false // CONF + ".tmp"
		}
	}
	name, set := s[m[2]:m[3]], false
	if is, ok := f.exact[name]; ok {
		return is
	}
	if len(f.exact) > 64 {
		return true // each name costs a look at the whole code
	}
	if f.exact == nil {
		f.exact = map[string]bool{}
	}
	f.exact[name] = false // a = b, b = a
	for _, g := range regexp.MustCompile(`\b`+name+`\s*(?::\s*\w+\s*)?=([^=\n;][^\n;]*)|\bfor\s+[\w \t,()]*\b`+name+`\b[\w \t,()]*\s+in\s+([^\n:]+)`).FindAllStringSubmatch(f.code, -1) {
		set = true
		if f.exactly(g[1]+g[2], deep+1) {
			f.exact[name] = true
			return true
		}
	}
	f.exact[name] = !set // a parameter: what flows into it counts
	return !set
}

func (f *pyFlow) removes(at int) bool {
	return regexp.MustCompile(`^(?:os\s*)?\.?\s*(?:remove|unlink)\b`).MatchString(f.code[at:])
}

// opened finds a call that reads the file, or, with change, one that changes
// it, and returns where it is, or -1.
func (f *pyFlow) opened(change bool) int {
	mode := func(args []pyArg, at int) bool {
		for i, a := range args {
			if a.name == "mode" || a.name == "" && i == at {
				w := f.written(a)
				if n := rePyWord.FindString(w); n == w && n != "" { // m = 'a'; open(p, m)
					for _, m := range regexp.MustCompile(`\b`+n+`\s*=\s*([^\n;]{1,20})`).FindAllStringSubmatch(f.src, 32) {
						w += " " + m[1]
					}
				}
				return reWriteMode.MatchString(w)
			}
		}
		return false
	}
	// puts: open(p, "w") shows nothing of the file. It may still spoil the
	// person's own, so it counts as fine only in a folder that the code made.
	puts := func(args []pyArg, at int) bool {
		return f.own && slices.ContainsFunc(args, func(a pyArg) bool {
			return (a.name == "mode" || a.name == "" && len(args) > at && a.at == args[at].at) && rePyOnlyPuts.MatchString(strings.TrimSpace(f.written(a)))
		})
	}
	// holds is for the call at at.
	holds := func(s string, at int) bool {
		f.at(at)
		return f.holds(s) && !f.gone(s, at)
	}
	for _, m := range rePyOpen.FindAllStringIndex(f.code, -1) {
		if dot := attribute(f.code, m[0]); dot != "" && !regexp.MustCompile(`\b(?:io|codecs|gzip|os)\s*\.\s*$`).MatchString(f.code[max(0, m[0]-16):m[0]]) {
			continue // p.open() is below
		}
		a := f.args(m[1] - 1)
		if len(a) > 0 && holds(a[0].text, m[0]) && (!change && !puts(a, 1) || mode(a, 1) && change || change && len(a) > 1 && hasAny(a[1].text, "O_WRONLY", "O_RDWR")) {
			return m[0]
		}
	}
	for _, m := range rePyCopy.FindAllStringSubmatchIndex(f.code, -1) {
		a, verb := f.args(m[1]-1), ""
		for _, k := range []int{2, 4} {
			if m[k] >= 0 {
				verb = f.code[m[k]:m[k+1]]
			}
		}
		if len(a) == 0 || m[4] >= 0 && (verb == "copy" || verb == "move") && (attribute(f.code, m[0]) != "" || !rePyBareCopy.MatchString(f.code)) {
			continue
		}
		for i, x := range a { // copy(dst=p, src=x)
			if k := slices.Index([]string{"src", "dst"}, x.name); k >= 0 && k < len(a) && k != i {
				a[i], a[k] = a[k], a[i]
				break
			}
		}
		if m[2] >= 0 {
			o := rePyWord.FindString(f.code[m[0]:])
			if o != "shutil" && o != "os" && !regexp.MustCompile(`\bimport\s+(?:shutil|os)\s+as\s+`+o+`\b`).MatchString(f.code) {
				continue
			}
		}
		reads := slices.Contains([]string{"copy", "copy2", "copyfile", "copytree", "move", "rename", "replace", "link", "symlink"}, verb)
		if !change && reads && holds(a[0].text, m[0]) || change && (len(a) > 1 && reads && holds(a[1].text, m[0]) ||
			slices.Contains([]string{"remove", "unlink", "truncate", "move", "rename", "replace"}, verb) && holds(a[0].text, m[0])) {
			return m[0]
		}
	}
	for _, m := range rePyPathCall.FindAllStringSubmatchIndex(f.code, -1) {
		verb := f.code[m[2]:m[3]]
		before := f.code[max(0, m[0]-400):m[0]]
		if i := strings.LastIndexAny(before, "\n;=:,"); i >= 0 {
			before = before[i+1:]
		}
		args := f.args(m[1] - 1)
		// "text".replace(a, b) is no file.
		if holds(before, m[0]) && (verb != "replace" || len(args) == 1) {
			if verb == "open" && !change && !puts(args, 0) || !change && strings.HasPrefix(verb, "read") || change && verb == "open" && mode(args, 0) || change && verb != "open" && !strings.HasPrefix(verb, "read") {
				return m[0]
			}
		}
		if change && (verb == "rename" || verb == "replace") && len(args) == 1 && holds(args[0].text, m[0]) {
			return m[0]
		}
	}
	if !change && hasAny(f.code, "tarfile", "zipfile", "ZipFile") {
		for _, m := range rePyPack.FindAllStringIndex(f.code, -1) {
			if a := f.args(m[1] - 1); len(a) > 0 && holds(a[0].text, m[0]) {
				return m[0]
			}
		}
	}
	return -1
}

var (
	reCodeGives  = regexp.MustCompile(`([\w$@]+)\s*=\s*(?:[^=;\n'"\x60]|require\(['"][\w:/]+['"]\)){0,80}$`)
	reCodeReads  = regexp.MustCompile(`\b(?:readFile(?:Sync)?|createReadStream|(?:copyFile|cp)(?:Sync)?|openSync|File\.(?:read|open|foreach|readlines|binread)|IO\.(?:read|readlines|copy_stream)|FileUtils\.(?:cp|mv|copy)|file_get_contents|fopen|readfile|open)\b`)
	reCodeWrites = regexp.MustCompile(`\b(?:(appendFile(?:Sync)?|writeFile(?:Sync)?|createWriteStream|file_put_contents|File\.write|IO\.write|unlink(?:Sync)?|rmSync|rmdir(?:Sync)?|truncate(?:Sync)?|(?:fs|promises|fsp|require\s*\([^()]{1,20}\))\.rm|File\.truncate|File\.(?:delete|unlink)|FileUtils\.(?:rm|remove)\w*)|((?:copyFile|cp)(?:Sync)?|FileUtils\.(?:cp|mv|copy)|rename(?:Sync)?|symlink(?:Sync)?|copy)|(File\.open|fopen|open|openSync))\b`)
	reCodeLoses  = regexp.MustCompile(`^(?:unlink(?:Sync)?|rmSync|rmdir(?:Sync)?|truncate(?:Sync)?|\w+\.rm|require.*\.rm|File\.(?:delete|unlink|truncate)|FileUtils\.(?:rm|remove)\w*|FileUtils\.mv|rename(?:Sync)?)$`)
	reNoText     = regexp.MustCompile(`,\s*(?:""|'')\s*$`)
	reCodeAnew   = regexp.MustCompile(`^(?:writeFile|createWriteStream|file_put_contents|(?:File|IO)\.write)`)
	reCodeMode   = regexp.MustCompile(`['"](?:[wa]b?\+?|r\+|\+?>{1,2}(?::[^'"]*)?)['"]|['"]\s*\+?>{1,2}`)
)

// shortTexts gives start and end of each text in quotes: on one line, of at
// most 300 characters. By hand, since an expression took longer than all else.
func shortTexts(s string) iter.Seq[[2]int] {
	return func(yield func([2]int) bool) {
		for i := 0; i < len(s); i++ {
			q := s[i]
			if q != '\'' && q != '"' && q != '`' {
				continue
			}
			n := strings.IndexByte(s[i+1:min(len(s), i+2+300*utf8.UTFMax)], q)
			if n < 0 || strings.Contains(s[i+1:i+1+n], "\n") || n > 300 && utf8.RuneCountInString(s[i+1:i+1+n]) > 300 {
				continue
			}
			if !yield([2]int{i, i + n + 2}) {
				return
			}
			i += n + 1
		}
	}
}

func otherFiles(lang, src, dir, cwd string) (out []codeFile) {
	if !reCodeReads.MatchString(src) && !reCodeWrites.MatchString(src) {
		return nil
	}
	homes := newCodeHomes(lang, src, dir, cwd)
	src, bare := blanked(lang, src)
	type seek struct {
		read     bool
		id, name string
		from, to int
	}
	var direct []seek
	named := map[string][]seek{} // by the variable that is set to it
	before, past, first := "", -1, 0
	for m := range shortTexts(src) {
		t := src[m[0]+1 : m[1]-1]
		read, id, name, whole, chain := codePiece(src, strings.TrimLeft(t, "<>+ "), before, first, past, m[0], homes, dir)
		before, first, past = whole, chain, m[1]
		if !read && id == "" {
			continue
		}
		k := seek{read, id, name, m[0], m[1]}
		direct = append(direct, k)
		if v := reCodeGives.FindStringSubmatch(src[max(0, first-120):first]); v != nil && len(named[v[1]]) < 8 {
			named[v[1]] = append(named[v[1]], k)
		}
	}
	if len(direct) == 0 {
		return nil
	}
	// in lists the names that stand in s, which starts at from.
	in := func(from, n int) (all []seek) {
		to := min(len(src), from+n)
		i, _ := slices.BinarySearchFunc(direct, from, func(k seek, at int) int { return k.from - at })
		for ; i < len(direct) && direct[i].to <= to; i++ {
			all = append(all, direct[i])
		}
		for i := from; i < to; i++ {
			if at := i; inCodeName(bare[i]) {
				for i < to && inCodeName(bare[i]) {
					i++
				}
				all = append(all, named[bare[at:i]]...)
			}
		}
		return all
	}
	args := func(at int) (string, int) {
		for at < len(src) && src[at] == ' ' {
			at++
		}
		if at < len(src) && src[at] == '(' {
			return src[at+1 : at+1+len(inBrackets(bare[:min(len(src), at+600)], at))], at + 1
		}
		if lang != "ruby" && lang != "perl" { // copy, this line
			return "", at
		}
		s, _, _ := strings.Cut(src[at:min(len(src), at+300)], "\n")
		s, _, _ = strings.Cut(s, ";")
		return s, at
	}
	done := map[string]bool{}
	add := func(id, name string, at int, removed bool) {
		if !done[id+name] {
			done[id+name] = true
			out = append(out, codeFile{id: id, path: name, at: at, removed: removed})
		}
	}
	for _, c := range reCodeReads.FindAllStringIndex(bare, -1) {
		s, from := args(c[1])
		for _, k := range in(from, len(s)) {
			if k.read {
				add(SecretPathAccess, k.name, c[0], false)
			}
		}
	}
	for _, c := range reCodeWrites.FindAllStringSubmatchIndex(bare, -1) {
		s, from := args(c[1])
		a, all := firstOf(s), s
		verb := src[c[0]:c[1]]
		lost := reCodeLoses.MatchString(verb)
		if lost && c[4] >= 0 { // rename and mv take the first one away
			for _, k := range in(from, len(a)) {
				if onlyIfLost(k.id) {
					add(k.id, k.name, c[0], true)
				}
			}
		}
		switch {
		case c[2] >= 0: // the first word is the file
			s = a
		case c[4] >= 0: // the second is
			from += len(a)
			s = s[len(a):]
		case !reCodeMode.MatchString(s):
			continue
		}
		for _, k := range in(from, len(s)) {
			if onlyIfLost(k.id) && (!lost || c[4] >= 0) && !((reSystemLog.MatchString(strings.ToLower(k.name)) || reNoText.MatchString(all)) && reCodeAnew.MatchString(verb) && !hasAny(all, "FILE_APPEND", "'a", `"a`)) {
				continue
			}
			if k.id != "" && !done[SecretPathAccess+k.name] {
				add(k.id, k.name, c[0], lost && c[2] >= 0)
			}
		}
	}
	return out
}

func inCodeName(c byte) bool { return inName(c) || c == '@' }

// blanked takes the comments out of code, and out of bare the strings too,
// each byte in its place.
func blanked(lang, src string) (code, bare string) {
	c, b := []byte(src), []byte(src)
	hash, slash := lang == "ruby" || lang == "perl" || lang == "php", lang != "ruby" && lang != "perl"
	wipe := func(from, to int, all bool) {
		for i := from; i < to; i++ {
			if b[i] != '\n' {
				b[i] = ' '
				if all {
					c[i] = ' '
				}
			}
		}
	}
	for i := 0; i < len(src); i++ {
		rest := src[i:]
		switch {
		case src[i] == '\'' || src[i] == '"' || src[i] == '`':
			end := i + 1
			for end < len(src) && src[end] != src[i] && (src[end] != '\n' || src[i] == '`') {
				if src[end] == '\\' {
					end++
				}
				end++
			}
			if end >= len(src) || src[end] != src[i] { // no string: a quote in a pattern
				continue
			}
			// What stands in braces is code: `${home}/.bashrc`.
			for from := i + 1; from < end; {
				open := strings.Index(src[from:end], "{")
				if open < 0 {
					wipe(from, end, false)
					break
				}
				wipe(from, from+open, false)
				shut := strings.IndexByte(src[from+open:end], '}')
				if shut < 0 {
					wipe(from+open, end, false)
					break
				}
				b[from+open], b[from+open+shut] = ' ', ' '
				from += open + shut + 1
			}
			i = end
		case slash && strings.HasPrefix(rest, "/*"):
			end := strings.Index(rest, "*/")
			if end < 0 {
				return string(c), string(b)
			}
			wipe(i, i+end+2, true)
			i += end + 1
		case slash && strings.HasPrefix(rest, "//") && (i == 0 || src[i-1] != ':' && src[i-1] != '\\') || hash && src[i] == '#' && (i == 0 || src[i-1] == ' ' || src[i-1] == '\n'):
			end := strings.IndexByte(rest, '\n')
			if end < 0 {
				end = len(rest)
			}
			wipe(i, i+end, true)
			i += end
		}
	}
	return string(c), string(b)
}

// codeOpens judges the files that code in the command itself reads and writes.
func (j *judge) codeOpens() {
	code, lang := codeGiven(j.c)
	if code == "" {
		return
	}
	for _, f := range codeFiles(lang, code, j.c.Dir, j.cwd) {
		if onlyIfLost(f.id) {
			if !j.script && !j.boxed { // as for commands, not in a script file
				p, _ := normal(f.path, j.c.Dir, j.cwd)
				_, why := systemFile(p)
				j.f.addSaysFound(f.id, why, KindFile, f.path)
			}
			continue
		}
		if f.id == EndpointRedirect && reDNSFile.MatchString(strings.ToLower(f.path)) {
			if !j.script && !j.boxed {
				j.f.addSaysFound(f.id, dnsWhy(strings.ToLower(f.path)), KindFile, f.path)
			}
			continue
		}
		kind := KindFile
		if f.removed && f.id == HostPersistence {
			kind = KindRemoved
		}
		j.f.addFound(f.id, kind, f.path)
	}
}
