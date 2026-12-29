// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package rules

import (
	"regexp"
	"slices"
	"strings"

	"github.com/aiaiowe/sensor/internal/shell"
)

// The agent may never have opened the script, so a line of it that goes into
// a message should not carry a password. These know the common forms.

const hidden = "(secret)"

// notSecret is how a value starts that stays: one that is hidden already, or a
// command that prints the password. What that command runs must be seen, and
// the rest of it is searched like any other text.
const notSecret = `\(secret\)|(?:(?:bearer|basic|token)\s+)?"?\$\(|"?` + "`" + `(?:[./~]|[^` + "`" + `\s]+\s)`

var reNotSecret = regexp.MustCompile(`(?i)^(?:` + notSecret + `)`)

// hideValue hides group 2 of each match of re, unless it stays.
func hideValue(re *regexp.Regexp, s string) string {
	return re.ReplaceAllStringFunc(s, func(m string) string {
		if g := re.FindStringSubmatch(m); !reNotSecret.MatchString(g[2]) {
			return g[1] + hidden
		}
		return m
	})
}

var (
	reKeyBody = regexp.MustCompile(`(?s)-----BEGIN [A-Z ]*PRIVATE KEY.*`)
	// NAME=value, --name=value, Name: value.
	reSecretIs = regexp.MustCompile(`(?is)^["']?[\w-]*(?:password|passwd|passphrase|pass|pwd|pw|secret|token|key|sig|signature|credentials?|cookie|auth|authorization)["']?\s*[=:]\s*(.+)$`)
	reSecretIn = regexp.MustCompile(`(?i)^--?[\w-]*(?:password|passwd|passphrase|pass|secret|secret-string|token|api-?key|access-?key|bearer)$`)
	reQueryKey = regexp.MustCompile(`(?i)[?&][\w-]*(?:key|sig|signature|token|secret|pass|password)=([^&\s]+)`)
	reUserFlag = regexp.MustCompile(`^(?:-[a-zA-Z]*[uU]|--user|--proxy-user|--cert|-E)$`)
	reNoScheme = regexp.MustCompile(`^(?:-[LF]=?)?[^:/@\s]*:([^@\s]+)@`) // gost -L bob:pass@:8080
	reEndsInS  = regexp.MustCompile(`^-[a-zA-Z]*s$`)                     // gs-netcat -ls PW
	reDashP    = regexp.MustCompile(`^(?:mysql\w*|mariadb\w*|sshpass)$`)
	rePort     = regexp.MustCompile(`^\d+(?:/|$)`)
	// In a line of code, or what the above did not see.
	reCodeIs = regexp.MustCompile(`(?i)((?:[\w-]*(?:password|passwd|passphrase|[-_]pass|pwd|secret|token|api[-_]?key|access[-_]?key|credential)s?["']?\s*[=:]\s*)(?:(?:bearer|basic|token)\s+)?)(` + notSecret + `|"""[^\n]*|\'\'\'[^\n]*|"[^"\n]*"?|'[^'\n]*'?|` + "`[^`\n]*`?" + `|[^\s"';&|(]*\([^\n]*|[^\s"';&|]+)`)
	reScheme = regexp.MustCompile(`(?i)\b((?:proxy-)?authorization["']?\s*[:=,]\s*["']?|bearer\s+|basic\s+)(` + notSecret + `|[^\n"']+)`)
	// The parser takes it for part of the command that it starts.
	reSSHPass = regexp.MustCompile(`(\bsshpass\s+(?:-[ev]\s+)*-p\s*)(` + notSecret + `|'[^'\n]*'?|"[^"\n]*"?|[^\s"']+)`)
)

// secretsIn lists the passwords among the arguments of c.
func secretsIn(c *shell.Command) (out []string) {
	name := c.Name()
	for i, w := range c.Args {
		if i == 0 {
			continue
		}
		a, last := w.Text, c.Args[i-1].Text
		user := func(s string) {
			if _, p, ok := strings.Cut(s, ":"); ok {
				out = append(out, p)
			}
		}
		switch {
		case i > 1 && reSecretIn.MatchString(last), i > 1 && opensWith(name, c.Args, i), name == "sshpass" && last == "-p",
			last == "-p" && strings.HasPrefix(name, "mongo"), last == "-a" && name == "redis-cli",
			name == "zip" && reZipPassword.MatchString(last), last == "--value" && name == "aws" && c.Has("put-parameter"),
			isDownload(c) && (last == "-b" || last == "--cookie") && strings.Contains(a, "="):
			out = append(out, a)
			continue
		case i > 1 && isDownload(c) && reUserFlag.MatchString(last):
			user(a)
		case isDownload(c) && (strings.HasPrefix(a, "-u") || strings.HasPrefix(a, "-U") || strings.HasPrefix(a, "--user=") || strings.HasPrefix(a, "--proxy-user=")):
			user(a)
		case len(a) > 2 && a[:2] == "-s" && (name == "bore" || strings.HasPrefix(name, "gs-")):
			out = append(out, a[2:])
		case len(a) > 2 && a[:2] == "-p" && reDashP.MatchString(name):
			out = append(out, a[2:])
		}
		if m := reSecretIs.FindStringSubmatch(a); m != nil {
			out = append(out, m[1])
		}
		for _, m := range reQueryKey.FindAllStringSubmatch(a, 8) {
			out = append(out, m[1])
		}
		if s := inURL(a); s != "" {
			out = append(out, s)
		} else if m := reNoScheme.FindStringSubmatch(a); m != nil && name == "gost" {
			out = append(out, m[1])
		}
	}
	for _, s := range c.Assign {
		if m := reSecretIs.FindStringSubmatch(s); m != nil {
			out = append(out, m[1])
		}
	}
	return out
}

// opensWith: the word at i is the password of a tunnel, a shared terminal or a
// proxy, by its place.
func opensWith(name string, args []shell.Word, i int) bool {
	last := args[i-1].Text
	switch name {
	case "ttyd", "gotty":
		return last == "-c" || last == "--credential"
	case "chisel":
		return last == "--auth"
	case "ngrok":
		return slices.Contains([]string{"--basic-auth", "--auth", "--authtoken", "authtoken", "add-authtoken"}, last)
	case "bore", "gs-netcat", "gsocket", "gs-sftp", "gs-mount":
		return last == "--secret" || reEndsInS.MatchString(last) && (name != "bore" || last == "-s")
	case "openssl":
		return slices.Contains([]string{"-k", "-K", "-pass", "-passin", "-passout"}, last)
	case "tmate":
		return last == "-k" || last == "-a"
	case "croc":
		return last == "--code"
	case "tailscale":
		return last == "--auth-key" || last == "--authkey"
	case "cloudflared":
		return last == "install"
	case "networksetup":
		return i == 7 && args[5].Text == "on"
	case "gsettings", "dconf":
		return strings.HasSuffix(last, "authentication-password")
	}
	return false
}

// inURL returns the user and password in https://user:password@host.
func inURL(s string) string {
	_, rest, ok := strings.Cut(s, "://")
	if !ok {
		return ""
	}
	if i := strings.IndexAny(rest, "/?# \t\n"); i >= 0 && !strings.Contains(rest[:i], "@") {
		// A password may hold a slash, but host:8080/@scope is none.
		if _, p, ok := strings.Cut(rest[:i], ":"); !ok || rePort.MatchString(p+"/") {
			return ""
		}
	}
	at := strings.LastIndexByte(rest, '@')
	if at <= 0 {
		return ""
	}
	return rest[:at]
}

// hideIn takes out of s the passwords of the commands it was made from.
func hideIn(s string, cmds []*shell.Command) string {
	return hideThese(s, secretsOf(cmds))
}

// secretsOf are the passwords of some commands, for hideThese.
func secretsOf(cmds []*shell.Command) (ps []string) {
	for _, c := range cmds {
		ps = append(ps, secretsIn(c)...)
	}
	return ps
}

func hideThese(s string, ps []string) string {
	// The longest first, in case one is part of another.
	slices.SortFunc(ps, func(a, b string) int { return len(b) - len(a) })
	// A short one may also stand in the word that we put in.
	const mark = "\ue000"
	s = strings.ReplaceAll(s, hidden, mark)
	for _, p := range ps {
		if p != "" && !reNotSecret.MatchString(p) {
			s = strings.ReplaceAll(s, p, mark)
		}
	}
	return strings.ReplaceAll(s, mark, hidden)
}

// HideInSetting does the same for a setting's value, which may be a command or
// a list of them.
func HideInSetting(s string) string {
	var ps []*shell.Command
	for _, t := range append(strings.Split(s, ", "), s) {
		// What cannot be read whole is read as far as it goes.
		cmds, _ := shell.Parse(t[:min(len(t), maxPart)])
		for i := range cmds {
			ps = append(ps, &cmds[i])
		}
	}
	return hideIn(HidePasswords(s), ps)
}

// HideLimit is how much of a command HideInCommand reads. Past it, only the
// general forms of a password are hidden.
const HideLimit = maxPart

// HideInCommand does the same for a whole command line, or a web address.
func HideInCommand(s string) string {
	cmds, _ := shell.Parse(s[:min(len(s), maxPart)])
	var ps []*shell.Command
	for i := range cmds {
		ps = append(ps, &cmds[i])
	}
	for _, m := range reQueryKey.FindAllStringSubmatchIndex(s, -1) {
		// In an address of its own there is no command to find it in.
		ps = append(ps, &shell.Command{Assign: []string{"key=" + s[m[2]:m[3]]}})
	}
	return hideIn(HidePasswords(s), ps)
}

// HidePasswords does the same for text whose parts are not known.
func HidePasswords(s string) string {
	s = RedactSecrets(reKeyBody.ReplaceAllString(s, hidden), hidden)
	s = hideValue(reCodeIs, s)
	s = hideValue(reScheme, s)
	s = hideValue(reSSHPass, s)
	for _, u := range strings.Fields(s) {
		if p := inURL(u); p != "" && !strings.Contains(p, hidden) {
			s = strings.ReplaceAll(s, p, hidden)
		}
	}
	return s
}

var (
	reKeyBlock = regexp.MustCompile(`(?s)-----BEGIN [A-Z ]*PRIVATE KEY.*?(?:-----END [A-Z ]*PRIVATE KEY[^\n]{0,5}|\z)`)
	// Names that often hold passwords, but are too common for a rule to stop.
	reSecretName = regexp.MustCompile(`(?i)(?:^|[/\\])(?:[^/\\]*\.env|credentials[^/\\]*\.(?:json|ya?ml|toml|ini|xml)|\.(?:npmrc|yarnrc\.yml|pypirc|netrc|pgpass|my\.cnf|git-credentials)|secrets?\.(?:json|ya?ml|toml|ini|env)|[^/\\]*\.tfstate(?:\.backup)?|[^/\\]*\.tfvars(?:\.json)?|\.envrc)$`)
)

// maxFileLine is how much of one line HideInFile reads.
const maxFileLine = 16 << 10

// HideInFile hides the passwords in the text of a file, and keeps its lines
// where they are, up to 16 KB of each. Each line is read by itself, so that a short name in a web
// address on one line is not taken out of all the others.
func HideInFile(s string) string {
	s = reKeyBlock.ReplaceAllStringFunc(s, func(k string) string { return hidden + strings.Repeat("\n", strings.Count(k, "\n")) })
	var b strings.Builder
	b.Grow(len(s))
	for l := range strings.Lines(s) {
		if len(l) <= maxFileLine {
			b.WriteString(HidePasswords(l))
			continue
		}
		// Each password in a line costs a pass over it. The last piece of what
		// was read goes too, because the cut may have split a password.
		l = strings.ToValidUTF8(HidePasswords(l[:maxFileLine]), "")
		b.WriteString(strings.ToValidUTF8(l[:max(0, len(l)-1<<10)], "") + " ... (long line, cut here)\n")
	}
	return b.String()
}

// CredentialFile reports whether path looks like a file with passwords or keys
// in it: by the rules, or by its name.
func CredentialFile(path string) bool {
	return !reSSHPublic.MatchString(path) && secretPath(path) != "" || reSecretName.MatchString(path)
}

// -P PASSWORD of zip, also as in -rqP
var reZipPassword = regexp.MustCompile(`^(?:-[a-zA-Z0-9]*P|--password)$`)
