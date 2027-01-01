// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package rules

import (
	"net/url"
	"os"
	"os/user"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/aiaiowe/sensor/internal/shell"
)

// downloadOptions are what a plain download may be told besides its address.
// None of them sends a file, a login or a body, skips a check, or takes more
// options or addresses from somewhere else.
type downloadOptions struct {
	short, shortValue string
	// whole are short options of more than one letter.
	whole, long, longValue []string
}

var plainDownloads = map[string]downloadOptions{
	"curl": {short: "sSLfOIivN#g0146RZq", shortValue: "omwAHCrXD",
		long: []string{"--silent", "--show-error", "--location", "--fail", "--fail-with-body", "--fail-early", "--remote-name", "--remote-name-all", "--head", "--include", "--verbose", "--compressed",
			"--progress-bar", "--no-progress-meter", "--no-buffer", "--create-dirs", "--no-clobber", "--globoff", "--http1.1", "--http2", "--ipv4", "--ipv6", "--tlsv1.2", "--tlsv1.3",
			"--retry-connrefused", "--retry-all-errors", "--remote-time", "--parallel", "--disable"},
		longValue: []string{"--output", "--output-dir", "--max-time", "--connect-timeout", "--retry", "--retry-delay", "--retry-max-time", "--max-redirs", "--max-filesize", "--write-out", "--user-agent", "--header", "--range", "--continue-at", "--request", "--url", "--limit-rate", "--dump-header", "--proto"}},
	"wget": {short: "qcNvS46", shortValue: "OPTtwU", whole: []string{"-nv", "-nc", "-nd"},
		long: []string{"--quiet", "--no-verbose", "--verbose", "--show-progress", "--continue", "--timestamping", "--no-clobber", "--no-directories", "--server-response", "--spider", "--https-only",
			"--inet4-only", "--inet6-only"},
		longValue: []string{"--output-document", "--directory-prefix", "--timeout", "--connect-timeout", "--read-timeout", "--tries", "--wait", "--user-agent", "--progress", "--header", "--limit-rate"}},
}

var (
	// Headers that say what is wanted. @file would send a file, and a login or
	// a cookie is no plain download.
	rePlainHeader = regexp.MustCompile(`(?i)^(?:accept|content-type|accept-language|accept-encoding|user-agent|range|cache-control|if-none-match|if-modified-since):[^\r\n]*$`)
	// What may stand before the command: a loop, an if, or a time limit.
	rePlainFront = regexp.MustCompile(`^(?:if|then|elif|else|while|until|do|time|!|\{|command|nohup|timeout|[0-9]+(?:\.[0-9]+)?[smh]?)$`)
	// Settings in front that change only the language of a program.
	rePlainSetting = regexp.MustCompile(`^(?:LC_[A-Z]+|LANG|LANGUAGE|TZ)=[\w.@:/-]*$`)
	// Words that the shell may split, or make more than one of, also in "...".
	reWordList = regexp.MustCompile(`\$[@*]|\$\{[^}]*[@*!]`)
	// curl reads the format from @file, and %output{x} writes one.
	reFormatFile = regexp.MustCompile(`^@|%output`)
)

// plainValueMax is how long a header, a user agent or another value may be. It
// goes to the site, so it is no place for a long text.
const plainValueMax = 300

// plainDownload lists the hosts of a curl or wget that only gets pages of
// public sites, or nil. Each address and each value that is sent must be
// spelled out: what the shell puts in, such as $(cat notes), nobody has seen.
func plainDownload(c *shell.Command) (hosts []string) {
	o, ok := plainDownloads[c.Name()]
	if !ok || !slices.Contains([]string{c.Name(), "/usr/bin/" + c.Name(), "/bin/" + c.Name()}, c.Args[0].Text) ||
		slices.ContainsFunc(c.Assign, func(a string) bool { return !rePlainSetting.MatchString(a) }) || slices.ContainsFunc(c.Front, func(w shell.Word) bool { return !rePlainFront.MatchString(w.Text) }) {
		return nil
	}
	// value checks what follows an option, given as its last letter or name.
	value := func(opt string, w shell.Word, text string) bool {
		if w.Glob || len(text) > plainValueMax && opt != "--url" {
			return false
		}
		switch opt {
		case "o", "--output", "--output-dir", "O", "P", "--output-document", "--directory-prefix", "D", "--dump-header":
			// Where a file goes is for the other rules. Without quotes $x may
			// become more options.
			return asTyped(w) || strings.HasPrefix(w.Src, "~/") && !strings.ContainsAny(w.Src, "$`") || inQuotes(w, '"') && !reWordList.MatchString(w.Src)
		case "X", "--request":
			return text == "GET" || text == "HEAD"
		case "--proto":
			return text == "=https" && asTyped(w)
		case "--url":
			if !asTyped(w) || !publicPage(text) {
				return false
			}
			hosts = append(hosts, urlHosts(text)...)
		case "w", "--write-out":
			if c.Name() == "curl" && reFormatFile.MatchString(text) {
				return false
			}
		case "H", "--header":
			if !rePlainHeader.MatchString(text) {
				return false
			}
		}
		return asTyped(w)
	}
	for i := 1; i < len(c.Args); i++ {
		w := c.Args[i]
		t := w.Text
		next := func(opt string) bool {
			i++
			return i < len(c.Args) && value(opt, c.Args[i], c.Args[i].Text)
		}
		switch {
		case strings.HasPrefix(t, "--"):
			name, v, eq := strings.Cut(t, "=")
			if !eq && slices.Contains(o.long, t) || eq && c.Name() == "wget" && slices.Contains(o.longValue, name) && value(name, w, v) || !eq && slices.Contains(o.longValue, name) && next(name) {
				continue
			}
			return nil
		case slices.Contains(o.whole, t):
		case len(t) > 1 && t[0] == '-':
			if !asTyped(w) {
				return nil
			}
			for k := 1; k < len(t); k++ {
				if strings.IndexByte(o.short, t[k]) >= 0 {
					continue
				}
				if strings.IndexByte(o.shortValue, t[k]) < 0 {
					return nil
				}
				if opt := t[k : k+1]; k+1 < len(t) && !value(opt, w, t[k+1:]) || k+1 == len(t) && !next(opt) {
					return nil
				}
				break
			}
		case !asTyped(w) || !publicPage(t) || !inQuotes(w, '"') && !inQuotes(w, '\'') && (strings.ContainsAny(t, "{}[]*()") || strings.Count(t, "?") > 1):
			return nil
		default:
			hosts = append(hosts, urlHosts(t)...)
		}
	}
	return hosts
}

// besides are the programs that may stand on one line with a plain download.
// None has an option that runs a program, or runsDownload knows it. The list is
// short on purpose: the download can always have a line of its own.
var besides = append([]string{"curl", "wget", "cd", "pwd", "mkdir", "rmdir", "touch", "rm", "cp", "mv", "chmod", "ls", "stat", "file", "du", "df", "sleep", "true", "false", ":", "date", "seq", "basename", "dirname", "realpath", "readlink", "id", "whoami", "uname",
	"tee", "sed", "awk", "gawk", "mawk", "tac", "rev", "nl", "column", "comm", "diff", "cmp", "paste", "fold", "fgrep", "xxd", "od", "hexdump", "base64", "iconv", "md5sum", "sha1sum", "sha256sum", "sha512sum", "shasum",
	"gzip", "gunzip", "zcat", "tar", "unzip", "git", "python", "python3",
	"export", "declare", "typeset", "readonly", "local", "set", "unset", "read", "for", "case", "esac", "in", "done", "fi", "}", ")", "break", "continue", "exit", "return", "wait"}, onlyPrints...)

// settingNames are variables that decide which curl runs, which settings it
// reads and how it connects.
const settingNames = `(?:path|home|env|bash_env|shellopts|bashopts|curl_\w+|wgetrc|xdg_config_home|ssl\w*|ld_\w+|dyld_\w+|\w*_proxy)`

var (
	reSettingName = regexp.MustCompile(`(?i)^` + settingNames + `(?:\[.*)?(?:\+?=|$)`)
	// Set in an expansion, as in ${PATH:=x}, or under a name that can't be
	// read, as in ${!x}, {HOME}>f and BASH_CMDS[curl]=x, anywhere on the line.
	reSetsInside = regexp.MustCompile(`(?i)\$\{` + settingNames + `:?=|\$\{[!(]|\{\w+\}[<>]|\bcoproc\b|(?:^|[\s;&|({])\w+\[[^\]\s]*\]\+?=`)
	// Set or made outside quotes: PATH=x, ((HOME=1)), curl() { and function curl.
	reSetsOutside = regexp.MustCompile(`(?i)(?:^|[\s;&|("'])` + settingNames + `(?:\[[^\]]*\])?\+?=|\(\s*\)|(?:^|[\s;&|({])function\s`)
	// Bash runs the $(...) in a text that it takes for a number, and such a text
	// can come from the site: $((x)), [[ $x -eq 0 ]], ${a[x]}, ${a:x}, test -v x.
	reAsNumber = regexp.MustCompile(`\(\(|\$\[|\$\{\w+(?:\[[^@*\]]|:[^-=?+])|\[\[[^\n]*\s-(?:eq|ne|lt|le|gt|ge|v)\s|(?:\[|\btest)\s[^\n]*-v\s`)
	// A name such as .cur$x, which nobody can read before it is filled in.
	reHalfName = regexp.MustCompile(`(?:^|[\s/="'])[._]\w*["']?(?:\$[\w{(]|` + "`" + `)|\$\{?\w+\}?["']?\w*rc\b`)
	reSetsOne  = regexp.MustCompile(`^\w+\+?=`) // export A=$x sets A and nothing else
	// setters give variables a value by their name.
	setters = []string{"export", "declare", "typeset", "readonly", "local", "set", "let", "unset", "read", "mapfile", "readarray", "getopts", "vared", "for", "foreach", "select", "wait"}
	// reSettingFile is a file of settings for curl or wget, by its name alone or
	// in a longer text.
	reSettingFile   = regexp.MustCompile(`(?i)^[._]?(?:curlrc|wgetrc)$|^[._]netrc$`)
	reSettingInText = regexp.MustCompile(`(?i)[._](?:curlrc|wgetrc|netrc)|config/curlrc`)
	// putsFiles can lay such a file into the home folder without naming it.
	putsFiles    = []string{"cp", "mv", "tar", "unzip", "git"}
	reHomeItself = regexp.MustCompile(`^(?:~[\w-]*|\$HOME|\$\{HOME\}|/root|/(?:home|Users)/[^/]+)(?:/\.config)?(?:/\.?\*?)?$`)
	// gitReads leave the files of a project as they are.
	gitReads = []string{"status", "log", "show", "diff", "add", "commit", "branch", "tag", "rev-parse", "ls-files"}
	// Code on the line that runs other code, and the option in front of it.
	reRunsCode = regexp.MustCompile(`\b(?:exec\w*|eval|system|popen\w*|subprocess|spawn\w*|__import__|importlib|runpy|pickle|marshal)\b|` + "`")
	// What awk, sed and tar may be told. The others can start a program.
	reAwkRuns    = regexp.MustCompile(`\bsystem\b|\||\bgetline\b|@`)
	rePlainSed   = regexp.MustCompile(`^(?:-[nEru]+|[0-9,$]*[pdq]|(?:[0-9,$]+|/[^/]*/)?(?:s/[^/]*/[^/]*/|s\|[^|]*\|[^|]*\||s#[^#]*#[^#]*#)[gIp0-9]*|/[^/]*/[pdq])$`)
	rePlainTar   = regexp.MustCompile(`^-?[xtczjJvfkO]+$|^-C$|^--strip-components=\d+$`)
	reScriptFile = regexp.MustCompile(`^[\w./@+-]+\.\w+$`)
	// reCommandWord: a program by its name, or in a folder of the system.
	reCommandWord = regexp.MustCompile(`^(?:/(?:usr/(?:local/)?)?s?bin/)?[\w.+\[:!-]+$`)
)

// bareLine is the line with "_" in place of each quoted string that the shell
// takes as it stands, and without comments. Where that can't be told for sure,
// it is the whole line.
func bareLine(cmd string) string {
	cmd = strings.ReplaceAll(cmd, "\\\n", "")
	if strings.Contains(cmd, "<<") || strings.Contains(cmd, "${") {
		return cmd // an apostrophe in a text is no quote, and ${x:- #} no comment
	}
	var b strings.Builder
	for i := 0; i < len(cmd); i++ {
		q := cmd[i]
		if q == '\\' && i+1 < len(cmd) {
			b.WriteString(cmd[i : i+2])
			i++
			continue
		}
		if q == '#' && (i == 0 || strings.IndexByte(" \t\n;&|()", cmd[i-1]) >= 0) {
			if n := strings.IndexByte(cmd[i:], '\n'); n >= 0 {
				i += n - 1
				continue
			}
			break
		}
		if q != '\'' && q != '"' {
			b.WriteByte(q)
			continue
		}
		escapes := q == '"' || i > 0 && cmd[i-1] == '$'
		end := i + 1
		for end < len(cmd) && cmd[end] != q {
			if cmd[end] == '\\' && escapes {
				end++
			}
			end++
		}
		if end >= len(cmd) || q == '"' && strings.ContainsAny(cmd[i:end], "$`") && strings.ContainsAny(cmd[i:end], "(`") {
			return cmd // what is inside runs
		}
		b.WriteByte('_')
		i = end
	}
	return b.String()
}

// savedAs is the name under which curl -O and wget keep an address.
func savedAs(word string) string {
	word, _, _ = strings.Cut(word, "#")
	word, _, _ = strings.Cut(word, "?")
	if d, err := url.PathUnescape(word); err == nil {
		word = d
	}
	return path.Base(word)
}

// downloadsOpen reports whether a plain download may stand on this line. What
// else is on it must not change what curl does, or run what it gets.
func downloadsOpen(cmd, cwd string, cmds []shell.Command) bool {
	if bare := bareLine(cmd); reSetsInside.MatchString(cmd) || reHalfName.MatchString(cmd) || reSetsOutside.MatchString(bare) || reAsNumber.MatchString(bare) {
		return false
	}
	return !slices.ContainsFunc(cmds, func(c shell.Command) bool {
		// while IFS= read: behind a keyword, IFS= is read as a word.
		for len(c.Args) > 0 && reSetsOne.MatchString(c.Args[0].Src) {
			if reSettingName.MatchString(c.Args[0].Text) {
				return true
			}
			c.Args = c.Args[1:]
		}
		return slices.ContainsFunc(c.Assign, reSettingName.MatchString) ||
			slices.ContainsFunc(c.Redirs, func(r shell.Redir) bool { return reSettingFile.MatchString(path.Base(r.Target.Text)) }) ||
			len(c.Args) > 0 && (setsForCurl(&c, cwd) || runsDownload(&c, cmds))
	})
}

// setsForCurl reports a command that may change what the next curl does.
func setsForCurl(c *shell.Command, cwd string) bool {
	n, args := c.Name(), c.Args[1:]
	if !slices.Contains(besides, n) && !strings.HasPrefix(n, "python3.") && !c.Group() || !reCommandWord.MatchString(c.Args[0].Text) {
		return true
	}
	if plainDownload(c) != nil {
		return slices.ContainsFunc(args, func(w shell.Word) bool { return reSettingFile.MatchString(savedAs(w.Text)) })
	}
	if reSettingInText.MatchString(c.Text()) {
		return true
	}
	if c.Args[len(c.Args)-1].Text == shell.XArgs {
		return !slices.Contains(onlyPrints, n) // more words arrive when it runs
	}
	if slices.Contains(putsFiles, n) && (n != "git" || len(args) == 0 || !slices.Contains(gitReads, args[0].Text)) {
		at := func(p string) bool { return reHomeItself.MatchString(path.Clean(shell.Join(cwd, p))) }
		if c.Dir != "" && at(c.Dir) || slices.ContainsFunc(args, func(w shell.Word) bool {
			_, v, eq := strings.Cut(w.Text, "=") // --target-directory=~
			return at(shell.Join(c.Dir, w.Text)) || eq && at(shell.Join(c.Dir, v)) || strings.HasPrefix(w.Text, "-") && len(w.Text) > 2 && at(w.Text[2:])
		}) {
			return true
		}
	}
	if n == "printf" {
		return len(args) > 0 && strings.HasPrefix(args[0].Text, "-")
	}
	if !slices.Contains(setters, n) {
		return false
	}
	for _, w := range args {
		if w.Text == "in" {
			break // the values of a loop
		}
		// declare -n makes one name stand for another.
		if reSettingName.MatchString(w.Text) || !asTyped(w) && !reSetsOne.MatchString(w.Src) ||
			n != "read" && n != "set" && strings.HasPrefix(w.Text, "-") && strings.ContainsAny(w.Text, "ni") {
			return true
		}
	}
	return false
}

// runsDownload reports a program that may run what the line downloads. Python
// must have its code on the line, or in a file that nothing else there names.
func runsDownload(c *shell.Command, cmds []shell.Command) bool {
	n, args := c.Name(), c.Args[1:]
	flags := slices.DeleteFunc(slices.Clone(args), func(w shell.Word) bool { return !strings.HasPrefix(w.Text, "-") })
	odd := func(ws []shell.Word, plain *regexp.Regexp) bool {
		return slices.ContainsFunc(ws, func(w shell.Word) bool { return !plain.MatchString(w.Text) })
	}
	switch {
	case n == "tar":
		return len(args) == 0 || odd(args[:1], rePlainTar) || odd(flags, rePlainTar)
	case n == "sort":
		return slices.ContainsFunc(flags, func(w shell.Word) bool {
			return strings.HasPrefix(w.Text, "--c") || strings.HasPrefix(w.Text, "--files")
		})
	case n == "git":
		return len(args) == 0 || !slices.Contains(gitReads, args[0].Text) || slices.ContainsFunc(flags, func(w shell.Word) bool { return strings.HasPrefix(w.Text, "--ext") })
	case n == "sed":
		i := slices.IndexFunc(args, func(w shell.Word) bool { return !strings.HasPrefix(w.Text, "-") })
		return i < 0 || !asTyped(args[i]) || odd(args[:i+1], rePlainSed) || odd(flags, rePlainSed)
	case strings.HasSuffix(n, "awk"):
		i := slices.IndexFunc(args, func(w shell.Word) bool { return !strings.HasPrefix(w.Text, "-") })
		return i < 0 || !asTyped(args[i]) || reAwkRuns.MatchString(args[i].Text) || slices.ContainsFunc(flags, func(w shell.Word) bool { return !strings.HasPrefix(w.Text, "-F") || w.Text == "-F" })
	case !isInterpreter(n):
		return false
	}
	for i, w := range args {
		if w.Text == "-c" {
			return i+1 >= len(args) || !asTyped(args[i+1]) || reRunsCode.MatchString(args[i+1].Text)
		}
		if w.Text == "-m" {
			return i+1 >= len(args) || args[i+1].Text != "json.tool"
		}
		if w.Text != "-u" {
			break
		}
	}
	ran := fileRun(c)
	if !reScriptFile.MatchString(ran) || slices.ContainsFunc(c.Args, func(w shell.Word) bool { return w.Text == ran && !asTyped(w) }) {
		return true
	}
	return slices.ContainsFunc(cmds, func(o shell.Command) bool {
		unpacks := o.Name() == "tar" || o.Name() == "unzip"
		return o.At != c.At && (unpacks || slices.ContainsFunc(o.Args, func(w shell.Word) bool {
			return savedAs(w.Text) == path.Base(ran) || path.Base(w.Text) == path.Base(ran)
		}) ||
			slices.ContainsFunc(o.Redirs, func(r shell.Redir) bool { return path.Base(r.Target.Text) == path.Base(ran) }))
	})
}

// settingsForAll is downloadSettings; a test puts its own here.
var settingsForAll = downloadSettings

var downloadSettingFiles = []string{".curlrc", ".config/curlrc", ".config/.curlrc", ".wgetrc"}

// downloadSettings reports a file in the home folder, or a variable, that gives
// every curl or wget more options, such as what to send. wget also takes logins
// from .netrc without being asked.
func downloadSettings(wget bool) bool {
	if os.Getenv("CURL_HOME") != "" || os.Getenv("WGETRC") != "" {
		return true
	}
	homes := []string{os.Getenv("HOME")}
	if u, err := user.Current(); err == nil {
		homes = append(homes, u.HomeDir)
	}
	files := downloadSettingFiles
	if wget {
		files = append(slices.Clone(files), ".netrc")
	}
	known := false
	is := func(f string) bool {
		_, err := os.Lstat(f)
		return err == nil
	}
	for _, h := range homes {
		if !filepath.IsAbs(h) {
			continue
		}
		known = true
		if slices.ContainsFunc(files, func(f string) bool { return is(filepath.Join(h, f)) }) {
			return true
		}
	}
	if x := os.Getenv("XDG_CONFIG_HOME"); x != "" && (is(filepath.Join(x, "curlrc")) || is(filepath.Join(x, ".curlrc"))) {
		return true
	}
	return !known
}

// onlyPrints are commands that show or compare what they are given, and reach
// no other machine.
var onlyPrints = []string{"echo", "printf", "cat", "head", "tail", "grep", "egrep", "jq", "wc", "sort", "uniq", "cut", "tr", "test", "[", "[["}

// fetchedHosts lists the hosts that a command names only because it shows what
// a plain download got: in x=$(curl ...); echo "got $x" the echo calls nobody.
func fetchedHosts(c *shell.Command) (hosts []string) {
	if !slices.Contains(onlyPrints, c.Name()) {
		return nil
	}
	var others []string
	for _, w := range c.Args[1:] {
		if !strings.Contains(w.Text, "$(") || w.From != "" {
			others = append(others, w.Text)
			continue
		}
		subs, more := shell.Substitutions(w.Text)
		if more {
			return nil
		}
		rest := w.Text
		for _, sub := range subs {
			rest = strings.Replace(rest, "$("+sub+")", " ", 1)
			cmds, err := shell.Parse(sub)
			if err != nil {
				return nil
			}
			for i := range cmds {
				if h := plainDownload(&cmds[i]); h != nil {
					hosts = append(hosts, h...)
				} else if !slices.Contains(onlyPrints, cmds[i].Name()) || strings.Contains(cmds[i].Text(), "://") {
					return nil
				}
			}
		}
		others = append(others, rest)
	}
	if len(hosts) > 0 && len(commandHosts(c, others)) > 0 {
		return nil // it names one of its own as well
	}
	return hosts
}

// saidHosts lists the hosts in a message that is only shown, as in echo "got
// https://docs.example/a": no other program reads it.
func saidHosts(c *shell.Command, cmds []shell.Command, bare string) []string {
	if c.Name() != "echo" && c.Name() != "printf" || c.Depth > 0 || reGroupGoesOn.MatchString(bare) ||
		slices.ContainsFunc(c.Redirs, func(r shell.Redir) bool { return r.Target.Text != "2" && r.Target.Text != "/dev/stderr" }) ||
		slices.ContainsFunc(cmds, func(o shell.Command) bool { return o.Pipe == c.Pipe && o.Stage > c.Stage }) {
		return nil
	}
	return commandHosts(c, texts(c.Args[1:]))
}

// reGroupGoesOn: a loop or a (...) whose output goes to a program or a file.
var reGroupGoesOn = regexp.MustCompile(`(?:[)}]|\b(?:done|fi|esac))\s*(?:\|(?:[^|]|$)|[0-9&]*>)|<\(|>\(`)

// asTyped reports a word that the shell takes as it stands.
func asTyped(w shell.Word) bool {
	return !strings.HasPrefix(w.Src, "~") && (!strings.ContainsAny(w.Src, "$`") || inQuotes(w, '\'')) && w.From == "" && !w.Unset && len(w.Values) == 0 && len(w.May) == 0
}

// inQuotes reports a word that is one quoted string, from end to end.
func inQuotes(w shell.Word, q byte) bool {
	n := len(w.Src)
	return n > 1 && w.Src[0] == q && w.Src[n-1] == q && strings.IndexByte(w.Src[1:n-1], q) < 0
}
