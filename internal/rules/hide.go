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
	reDashP    = regexp.MustCompile(`^(?:mysql\w*|mariadb\w*|sshpass)$`)
	rePort     = regexp.MustCompile(`^\d+(?:/|$)`)
	// In a line of code, or what the above did not see.
	reCodeIs = regexp.MustCompile(`(?i)((?:[\w-]*(?:password|passwd|passphrase|pwd|secret|token|api[-_]?key|access[-_]?key|credential)s?["']?\s*[=:]\s*)(?:(?:bearer|basic|token)\s+)?)(` + notSecret + `|"""[^\n]*|\'\'\'[^\n]*|"[^"\n]*"?|'[^'\n]*'?|` + "`[^`\n]*`?" + `|[^\s"';&|(]*\([^\n]*|[^\s"';&|]+)`)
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
		case i > 1 && reSecretIn.MatchString(last), name == "sshpass" && last == "-p",
			last == "-p" && strings.HasPrefix(name, "mongo"), last == "-a" && name == "redis-cli",
			last == "--value" && name == "aws" && c.Has("put-parameter"),
			isDownload(c) && (last == "-b" || last == "--cookie") && strings.Contains(a, "="):
			out = append(out, a)
			continue
		case i > 1 && isDownload(c) && reUserFlag.MatchString(last):
			user(a)
		case isDownload(c) && (strings.HasPrefix(a, "-u") || strings.HasPrefix(a, "-U") || strings.HasPrefix(a, "--user=") || strings.HasPrefix(a, "--proxy-user=")):
			user(a)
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
		}
	}
	for _, s := range c.Assign {
		if m := reSecretIs.FindStringSubmatch(s); m != nil {
			out = append(out, m[1])
		}
	}
	return out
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
	var ps []string
	for _, c := range cmds {
		ps = append(ps, secretsIn(c)...)
	}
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
