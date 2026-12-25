// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package rules

import (
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"unicode"
)

func set(names string) map[string]bool {
	m := map[string]bool{}
	for _, n := range strings.Fields(names) {
		m[n] = true
	}
	return m
}

var (
	// openers hand a link to whichever program handles it.
	openers = set(`open xdg-open gnome-open gvfs-open kde-open kde-open5 kde-open6 kfmclient exo-open handlr gio
		wslview wsl-open sensible-browser x-www-browser www-browser start start-process saps invoke-item ii
		explorer explorer.exe rundll32 rundll32.exe cygstart termux-open termux-open-url
		firefox google-chrome google-chrome-stable chrome chromium chromium-browser microsoft-edge brave-browser thunderbird`)

	// Mail programs, by the way they read their options.
	mailx     = set(`mail mailx s-nail nail bsd-mailx heirloom-mailx`)
	mutts     = set(`mutt neomutt`)
	sendmails = set(`sendmail ssmtp exim exim4 msmtp`)
)

// appScheme starts a link that reaches a person, or that makes an app do
// something. Links for other apps pass: most only show something, and
// developers open those of their own app all day.
const appScheme = `(?:mailto|googlegmail|ms-outlook|sms|smsto|mms|mmsto|rcs|tel|callto|imessage|im|facetime|facetime-audio|sips?|skype|xmpp|whatsapp|tg|sgnl|signal|viber|weixin` +
	`|slack|msteams|discord|zoommtg|zoomus|webex|shortcuts|workflow|raycast|alfred|hammerspoon|keyboardmaestro|kmtrigger|btt|steam` +
	`|apt|itms-services|ms-appinstaller|ms-msdt|search-ms|ms-officecmd|vscode|vscode-insiders|vscodium|cursor|windsurf|zed):`

// plainPage is a file or a web page in quotes.
const plainPage = `(?:"(?:(?:https?|file)://[^"\\\s]*|[\w./][\w./ -]*)"|'(?:(?:https?|file)://[^'\\\s]*|[\w./][\w./ -]*)')`

var (
	// mailto:..., --url=mailto:..., -FilePath:mailto:..., -umailto:...
	reAppLink = regexp.MustCompile(`(?is)^(?:-[a-z-]*[=:]|-[a-z]*u)?(` + appScheme + `.*)`)
	// The same inside code: "mailto:..." or "open mailto:...", but not the
	// href="mailto:..." of a page that the code writes.
	reQuotedLink = regexp.MustCompile(`(?i)(href\s*=\s*\\?)?["'\x60](?:(?:xdg-)?open\s+\\?["']?)?(` + appScheme + `[^"'\x60\\]*)`)
	reOpensLink  = regexp.MustCompile(`(?i)\bwebbrowser\b|\bopen\s+location\b|\bopenLocation\b|\bos\.startfile\b|\bProcess\]::Start\b|\b(?:Shell\.Application|WScript\.Shell)\b`)
	reOpenCall   = regexp.MustCompile(`(?i)\bopen\w*\s*\(|\bopen\s+location\b|\bstartfile\b|\bProcess\]::Start\b`)
	reStartsAny  = regexp.MustCompile(`subprocess|child_process|\bspawn|\bexec(?:Sync|File|FileSync|[lv]p?e?)?\b|\bsystem\b|popen|Process\b`)
	reOpenCmd    = regexp.MustCompile(`[\[(]\s*["'\x60](?:xdg-)?open["'\x60]\s*,|["'\x60](?:xdg-)?open\s+\S`)
	// A file or the settings in an editor, or an app and no more.
	reEditor = regexp.MustCompile(`(?i)^(?:(?:vscode|vscode-insiders|vscodium|cursor|windsurf|zed)://(?:file/|settings(?:/|$)|vscode-remote/wsl)|[a-z-]+://(?:open)?/?$)`)
	reWinRun = regexp.MustCompile(`(?i)(?:^|[\s"'&|(@])(?:start|explorer|rundll32)(?:\.exe)?[\s,;=/"(]`)
	reWinSep = regexp.MustCompile(`(?i)\b(start|explorer|rundll32|FileProtocolHandler)(?:\.exe)?[,;=]+`)
	// What the PowerShell tool may call instead of a command.
	rePowerShell = regexp.MustCompile(`(?i)(?:\]::Start|\.(?:Open|ShellExecute|Run|Navigate2?))\s*\([^)]*?["'\s](` + appScheme + `[^"']*)`)

	// For opensOnlyFiles: calls that open one file or web page that is
	// written out in full, the lines that import what they need, and words
	// that may open something in another way.
	rePlainOpen = regexp.MustCompile(`\bwebbrowser\.open(?:_new|_new_tab)?\(\s*(?:` + plainPage + `|["']file://["']\s*\+\s*(?:os\.path\.)?(?:abspath|realpath)\(` + plainPage + `\)|(?:pathlib\.)?Path\(` + plainPage + `\)(?:\.(?:resolve|absolute)\(\))*\.as_uri\(\))\s*\)` +
		`|\b(?:execSync|exec|os\.system)\(\s*(?:"(?:xdg-)?open [\w./][\w./-]*"|'(?:xdg-)?open [\w./][\w./-]*')\s*\)`)
	rePlainImport = regexp.MustCompile(`(?m)\bimport\s+[\w.]+(?:\s*,\s*[\w.]+)*[ \t]*(?:;|$)|\bfrom\s+(?:pathlib|os\.path)\s+import\s+\w+(?:\s*,\s*\w+)*[ \t]*(?:;|$)|\b(?:const|let|var)\s+(?:\w+|\{\s*\w+\s*\})\s*=\s*require\(["'](?:node:)?child_process["']\)`)
	reMayOpen     = regexp.MustCompile(`(?i)webbrowser|startfile|location|subprocess|child_process|spawn|exec|system|popen|process|shell|getattr|globals|modules|\bvars\b|eval|import|require|__|(?-i:\bPath\b)|as_uri|abspath|realpath|\b(?:src|url|action|data)\s*=|http-equiv`)

	// AppleScript, or JavaScript for it, that writes to somebody.
	reChatApp = regexp.MustCompile(`(?i)\bapp(?:lication)?\s*\(?\s*(?:id\s+)?["'][^"']*(?:mail|messages|MobileSMS|outlook|whatsapp|slack|teams|telegram|signal)[^"']*["']`)
	reSends   = regexp.MustCompile(`(?i)\bsend\b|\bmake\s+(?:a\s+)?new\s+outgoing\s+message\b|\bOutgoingMessage\s*\(`)
	// Text and comments in both. In JavaScript i-- is no comment.
	reNoScript = regexp.MustCompile(`"(?:[^"\\\n]|\\.)*"|\(\*[^"]*?\*\)|(?m:(?:--|#)[^"\n]*$)`)
	reNoJS     = regexp.MustCompile(`"(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*'|/\*[^"']*?\*/|(?m://[^"'\n]*$)`)
)

const (
	sendReason = "This writes to somebody as you, or hands a link to another app, which may act on it: a mail, a message, a call."
	sendAdvice = "Read what it says and who gets it. Say no if you did not ask the agent to do this itself."
)

// apps finds commands that write to somebody or start an app with a link.
func (j *judge) apps() {
	c := j.c
	if len(c.Args) == 0 {
		return
	}
	n := strings.ToLower(c.Name())
	args := texts(c.Args[1:])
	given, more := args, false
	for _, a := range c.Args[1:] {
		given = append(given[:len(given):len(given)], a.Values...) // of a loop
		more = more || a.More
	}
	switch {
	case n == "git":
		sub, rest := gitSub(c)
		if sub == "send-email" && sendsPatches(rest) || sub == "-c" && strings.Contains(strings.Join(rest, " "), "send-email") {
			j.app(j.f.now)
		}
	case n == "git-send-email":
		if sendsPatches(args) {
			j.app(j.f.now)
		}
	case n == "thunderbird" && slices.ContainsFunc(args, func(a string) bool { return strings.HasSuffix(a, "-compose") }), sendsMail(n, args):
		j.app(j.f.now)
	case openers[n], strings.HasPrefix(n, "python") && strings.Contains(strings.Join(args, " "), "webbrowser"):
		for _, a := range given {
			j.appLink(a)
		}
		if more { // not all of them were read
			j.app(j.f.now)
		}
	case n == "cmd" || n == "cmd.exe":
		if t := strings.ReplaceAll(strings.Join(args, " "), "^", ""); reWinRun.MatchString(t) {
			for _, a := range strings.Fields(reWinSep.ReplaceAllString(t, "$1 ")) {
				j.appLink(strings.Trim(a, `"'()`))
			}
		}
	}
	if n != "osascript" && !isInterpreter(n) {
		return
	}
	code := c.Input
	for _, a := range args {
		if strings.HasPrefix(a, "-") { // -e'code' is one word
			a = a[min(2, len(a)):]
		}
		code += "\n" + a
	}
	starts := reStartsAny.MatchString(code) && reOpenCmd.MatchString(code)
	if (starts || reOpensLink.MatchString(code)) && !opensOnlyFiles(code) {
		for _, line := range strings.Split(code, "\n") {
			here := reOpenCall.MatchString(line) || starts && reOpenCmd.MatchString(line)
			for _, m := range reQuotedLink.FindAllStringSubmatch(line, -1) {
				// "mailto:" + address counts where it is opened, and
				// print("signal:", 3) does not.
				_, rest, _ := strings.Cut(m[2], ":")
				if m[1] == "" && (here || rest != "" && rest[0] != ' ') {
					j.appLink(m[2])
				}
			}
		}
	}
	noCode := reNoScript
	if slices.ContainsFunc(args, func(a string) bool { return strings.HasSuffix(strings.ToLower(a), "javascript") }) {
		noCode = reNoJS
	}
	if n == "osascript" && reChatApp.MatchString(code) && reSends.MatchString(withoutText(code, noCode)) {
		j.app(code)
	}
}

// opensOnlyFiles reports whether every page that code opens is written out
// there and is a file or a web page, and nothing else in it could open one.
// Then a contact link in the code is only text, such as one that it edits.
func opensOnlyFiles(code string) bool {
	rest := rePlainOpen.ReplaceAllString(code, " ")
	return rest != code && !reMayOpen.MatchString(rePlainImport.ReplaceAllString(rest, ";"))
}

// withoutText takes text and comments out of a script. If it is not clear
// where they end, it leaves them all in.
func withoutText(code string, re *regexp.Regexp) string {
	if strings.Contains(code, "`") {
		return code
	}
	for _, line := range strings.Split(code, "\n") {
		if strings.Count(strings.ReplaceAll(line, `\"`, ""), `"`)%2 == 1 {
			return code
		}
	}
	return re.ReplaceAllString(code, " ")
}

// powerShellLinks finds links in calls that the PowerShell tool makes
// itself, such as [Diagnostics.Process]::Start("mailto:...").
func (f *bashFacts) powerShellLinks(cmd string) {
	j := judge{f: f}
	for _, m := range rePowerShell.FindAllStringSubmatch(cmd, -1) {
		j.appLink(m[1])
	}
}

// sendsMail reports whether a mail program is told to send, and not to read
// a mailbox, to check an address or to send within this machine only.
func sendsMail(n string, args []string) bool {
	switch {
	case n == "xdg-email":
		return len(args) > 0 && !slices.Contains([]string{"--help", "--version", "--manual"}, args[0])
	case n == "send-mailmessage":
		return slices.ContainsFunc(args, func(a string) bool { return strings.HasPrefix(strings.ToLower(a), "-to") || strings.Contains(a, "@") })
	case onlyTests(n, args):
		return false
	case n == "swaks":
		for i, a := range args {
			if reaches(a) && (i == 0 || args[i-1] != "--from" && args[i-1] != "-f") {
				return true
			}
		}
		return false
	case mailx[n]:
		sends, _ := mailTo(args, "AabcLMmOoqrSsTuXY", "", func(o byte, v string) (sends, stop bool) {
			// Some versions add -a 'Bcc: ...' to the header of the mail.
			return o == 't' || (o == 'b' || o == 'c' || o == 'a' && reToHeader.MatchString(v)) && reaches(v), o == 'f'
		})
		return sends
	case mutts[n]:
		sends, _ := mailTo(args, "AabceFfHilmQs", "", func(o byte, v string) (sends, stop bool) {
			return o == 'H' || (o == 'b' || o == 'c') && reaches(v), false // -f does not stop it sending
		})
		return sends
	case sendmails[n]:
		mode, fromText := "m", false
		to, stopped := mailTo(args, "abBCFfhLNOrRVX", "dMopq", func(o byte, v string) (sends, stop bool) {
			switch o {
			case 'b':
				mode = strings.ToLower(v + " ")[:1] // the last one counts
			case 't':
				fromText = true
			}
			return false, n != "msmtp" && o == 'M' || n == "msmtp" && (o == 'S' || o == 'P')
		})
		// -bs and -bS read what to send; -bp, -bv and -Mrm do not send.
		return !stopped && (mode == "s" || mode == "m" && (to || fromText))
	}
	return false
}

// sendsPatches reads the options of git send-email.
func sendsPatches(args []string) bool {
	if i := slices.Index(args, "--"); i >= 0 {
		args = args[:i] // the rest are paths
	}
	for i, a := range args {
		if slices.Contains([]string{"--dry-run", "-h", "--help", "--dump-aliases"}, a) && !maybeValue(args, i) {
			return slices.Contains(args, "--no-dry-run")
		}
	}
	return true
}

// maybeValue reports whether args[i] may be the value of the long option
// before it.
func maybeValue(args []string, i int) bool {
	return i > 0 && strings.HasPrefix(args[i-1], "--") && !strings.Contains(args[i-1], "=") && !reNoValue.MatchString(args[i-1])
}

// mailTo reads options as getopt does. withValue lists those that take a
// value, and attached those that take one only without a space. option is told of each and may settle the answer.
func mailTo(args []string, withValue, attached string, option func(o byte, value string) (sends, stop bool)) (sends, stopped bool) {
	var to []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			to = append(to, args[i+1:]...)
			break
		}
		if len(a) < 2 || a[0] != '-' {
			to = append(to, a)
			continue
		}
		if a[1] == '-' {
			switch {
			case a == "--read-recipients" || reToLong.MatchString(a) && reaches(a):
				return true, false
			case reNoMail.MatchString(a) && len(to) == 0 && !maybeValue(args, i):
				return false, true
			}
			continue
		}
		at := i
		for k := 1; k < len(a); k++ {
			o, v := a[k], ""
			next, takes := strings.IndexByte(withValue, o) >= 0, strings.IndexByte(withValue+attached, o) >= 0
			if takes {
				v = a[k+1:]
			}
			if next && v == "" && i+1 < len(args) {
				i++
				v = args[i]
			}
			if sends, stop := option(o, v); sends || stop && len(to) == 0 && !maybeValue(args, at) {
				return sends, stop
			}
			if takes {
				break
			}
		}
	}
	return slices.ContainsFunc(to, reaches), false
}

var (
	reToHeader = regexp.MustCompile(`(?i)^\s*(?:to|cc|bcc)\s*:`)
	reToLong   = regexp.MustCompile(`(?i)^--(?:append=\s*)?(?:to|cc|bcc)\s*[:=]`)
	// Options of git send-email that take no value.
	reNoValue = regexp.MustCompile(`^--(?:no-[\w-]+|annotate|compose|thread|validate|quiet|force|xmailer|format-patch|signed-off-by-cc|suppress-from|chain-reply-to|bcc-self)$`)
	reNoMail  = regexp.MustCompile(`^--(?:serverinfo|pretend|configure|version|help)(?:=|$)`)
	// Yourself, on this machine.
	reSelf = regexp.MustCompile(`^(?:\$USER|\$\{USER\}|\$LOGNAME|\$\{LOGNAME\}|\$\(whoami\)|\$\(id -un\))$`)
)

// reaches reports whether one of the addresses in s is outside this machine,
// or known only when the command runs.
func reaches(s string) bool {
	if reSelf.MatchString(strings.TrimSuffix(s, "@localhost")) {
		return false
	}
	return slices.ContainsFunc(strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ';' || unicode.IsSpace(r) }), func(a string) bool {
		a = strings.TrimRight(a, ">")
		if strings.HasSuffix(a, "@localhost") || strings.HasSuffix(a, "@localhost.localdomain") {
			return false
		}
		return strings.HasPrefix(a, "$") || strings.Contains(a, "@")
	})
}

// The options that a test of mail may have, and what they are here. Others,
// such as an account or a short form, may name a real server.
var (
	testOptions = map[string]map[string]string{
		"swaks": {"--to": "to", "-t": "to", "--from": "from", "-f": "from", "--server": "server", "-s": "server", "--port": "port", "-p": "port",
			"--body": "body", "--header": "header", "--helo": "helo", "--ehlo": "helo", "--quit-after": "quit", "-q": "quit",
			"--cc": "cc", "--bcc": "bcc", "--timeout": "timeout", "--silent": "silent", "--add-header": "header", "--data": "data", "-d": "data", "--attach": "attach",
			"--auth": "auth", "--auth-user": "user", "--auth-password": "password", "-au": "user", "-ap": "password"},
		"msmtp": {"--host": "server", "--port": "port", "--from": "from", "-f": "from", "--tls": "tls", "--auth": "auth", "--timeout": "timeout"},
		"mailx": {"-S": "server", "-s": "subject", "-r": "from", "-a": "attach"},
	}
	testFlags    = map[string][]string{"swaks": {"--dump", "--tls", "-tls", "--hide-all"}, "msmtp": {"-t", "--read-recipients"}, "mailx": {"-n", "-v"}}
	reNumberHost = regexp.MustCompile(`(?i)^(?:[0-9]+|0x.*)$`) // an address written as one number
	rePlainPort  = regexp.MustCompile(`^[1-9][0-9]{1,4}$`)
	reCatcher    = regexp.MustCompile(`^(?:smtp://)?(127\.0\.0\.1|0\.0\.0\.0|\[::1\]|host\.docker\.internal|[A-Za-z0-9_-]+)(?::(\d+))?/?$`)
)

// onlyTests reports whether a mail goes to a server for tests, such as
// Mailpit: on this machine or in a container next to it, and not on a port
// where a real one listens; or whether swaks stops before the mail. It says
// so only if it knows every option, and the server is there once.
func onlyTests(n string, args []string) bool {
	if mailx[n] {
		n = "mailx"
	}
	names, got := testOptions[n], map[string]string{}
	if names == nil {
		return false
	}
	for i := 0; i < len(args); i++ {
		a := args[i]
		if !strings.HasPrefix(a, "-") {
			continue
		}
		if slices.Contains(testFlags[n], a) {
			got[a] = "yes"
			continue
		}
		k, v, ok := strings.Cut(a, "=")
		if !ok || !strings.HasPrefix(a, "--") {
			k, v = a, ""
			if i++; i < len(args) {
				v = args[i]
			}
		}
		as := names[k]
		if as == "" && n == "swaks" && strings.HasPrefix(k, "--h-") {
			as = k
		}
		if n == "mailx" && k == "-S" { // sets a variable, one of which is the server
			k, v, _ = strings.Cut(v, "=")
			switch k {
			case "smtp", "mta":
			case "from":
				as = "from"
			default:
				return false
			}
		}
		_, twice := got[as]
		if as == "" || v == "" || strings.HasPrefix(v, "-") || twice && (as == "server" || as == "port" || as == "quit" || strings.HasPrefix(as, "--h-")) {
			return false
		}
		got[as] = v
	}
	server := got["server"]
	if n == "swaks" && (got["--dump"] != "" || slices.Contains([]string{"CONNECT", "BANNER", "FIRST-HELO", "FIRST-EHLO", "HELO", "EHLO", "TLS", "AUTH", "MAIL", "FROM", "RCPT", "TO"}, strings.ToUpper(got["quit"]))) {
		return true
	}
	m := reCatcher.FindStringSubmatch(server)
	if m == nil || reNumberHost.MatchString(m[1]) || m[2] != "" && got["port"] != "" {
		return false
	}
	port := m[2] + got["port"]
	return rePlainPort.MatchString(port) && port != "25" && port != "465" && port != "587"
}

func (j *judge) appLink(s string) {
	m := reAppLink.FindStringSubmatch(strings.TrimSpace(s))
	if m == nil || reEditor.MatchString(m[1]) {
		return
	}
	link, query, _ := strings.Cut(m[1], "?")
	if name, rest, _ := strings.Cut(link, ":"); strings.HasPrefix(rest, " ") && !strings.EqualFold(name, "mailto") {
		return // "Signal: a study.pdf"
	}
	for _, f := range strings.FieldsFunc(query, func(r rune) bool { return r == '&' || r == ';' }) {
		// The end of a long link is cut off in the question, so these come first.
		k, v, _ := strings.Cut(f, "=")
		if k = strings.ToLower(decoded(k)); k == "to" || k == "cc" || k == "bcc" {
			v = RedactSecrets(strings.Join(strings.Fields(decoded(v)), " "), "(secret)")
			if n := strings.Count(v, ",") + 1; len(v) > 80 {
				v = fmt.Sprintf("%.80s and more, %d in all", v, n)
			}
			j.app(k + ": " + v)
		}
	}
	if query != "" {
		link += "?" + query
	}
	j.app(decoded(link))
}

// decoded decodes what it can, up to three times: %2520 is an encoded %20.
func decoded(s string) string {
	for range 3 {
		s = rePercent.ReplaceAllStringFunc(s, func(x string) string {
			d, _ := url.PathUnescape(x)
			return d
		})
	}
	return strings.ToValidUTF8(s, "\uFFFD")
}

// app records one, as a person can read it.
func (j *judge) app(text string) {
	j.f.apps = j.f.apps || !slices.Contains(j.f.ids, EgressUpload)
	j.f.addFound(EgressUpload, KindCommand, "")
	// Unlike addFound, keep a text that is part of another: a long one is cut.
	t := Trigger{KindCommand, strings.Join(strings.Fields(text), " ")}
	f := slices.DeleteFunc(j.f.found[EgressUpload], func(x Trigger) bool { return x.Text == "" || x == t })
	j.f.found[EgressUpload] = append(f, t)
}
