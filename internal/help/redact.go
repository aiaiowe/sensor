// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package help

import (
	"net/netip"
	"regexp"
	"strings"
	"unicode"

	"github.com/aiaiowe/sensor/internal/rules"
)

const gone = "[removed]"

const secretWord = `(?:password|passwd|passphrase|pwd|pass|secret|token|api[-_]?key|apikey|access[-_]?key|private[-_]?key|credentials?|auth)`

var (
	reValue     = `("[^"]*"|'[^']*'|[^\s"';&|]+)`
	reSecretKey = regexp.MustCompile(`(?i)([\w-]*` + secretWord + `[\w-]*["']?\s*[=:]\s*|--?[\w-]*` + secretWord + `[\w-]*\s+)(?:(?:bearer|basic|token)\s+)?` + reValue)
	reBearer    = regexp.MustCompile(`(?i)\b(bearer|basic)\s+[^\s"';&|]+`)
	reUserPass  = regexp.MustCompile(`((?:^|\s)(?:-u|--user|--proxy-user)[\s=]?)` + reValue)
	reShortPass = regexp.MustCompile(`(\b(?:mysql|mysqldump|mysqladmin|mariadb|sshpass)\b[^;&|\n]*?\s-p)([^\s;&|]+)`)
	reURLUser   = regexp.MustCompile(`(://)[^/\s"'@]+@`)
	reEmail     = regexp.MustCompile(`[\w.%+-]+@[\w-]+(?:\.[\w-]+)+`)
	reHome      = regexp.MustCompile(`(?i)(?:/home/|/Users/|[A-Z]:[\\/]+Users[\\/]+)[^/\\\s"';:&|<>()]+`)
	reLong      = regexp.MustCompile(`[A-Za-z0-9+_=-]{32,}`)
	reHostLike  = regexp.MustCompile(`\[[0-9A-Fa-f:.]+\]|(?:[0-9A-Fa-f]{0,4}:){2,}[0-9A-Fa-f.]*|[A-Za-z0-9_](?:[A-Za-z0-9_.-]*[A-Za-z0-9_])?`)
	rePEM       = regexp.MustCompile(`(?s)-----BEGIN [^-]*PRIVATE KEY-----.*?(?:-----END [^-]*PRIVATE KEY-----|$)`)
)

// InternalHost replaces the name of a host that only means something inside
// a home or company network.
const InternalHost = "internal-host"

// Local names this machine and its user, which are always taken out.
type Local struct{ User, Computer string }

// Redact takes out what a stranger to the machine should not learn from a
// command: secrets, addresses, names. It is pattern-based, so the person
// still reads the result before it is sent.
func (l Local) Redact(s string, hosts []string) string {
	s = rePEM.ReplaceAllString(s, gone)
	s = rules.RedactSecrets(s, gone)
	s = reSecretKey.ReplaceAllString(s, "${1}"+gone)
	s = reBearer.ReplaceAllString(s, "${1} "+gone)
	s = reUserPass.ReplaceAllString(s, "${1}"+gone)
	s = reShortPass.ReplaceAllString(s, "${1}"+gone)
	s = reURLUser.ReplaceAllString(s, "${1}"+gone+"@")
	s = reEmail.ReplaceAllString(s, gone)
	s = reHome.ReplaceAllString(s, "~")
	s = reHostLike.ReplaceAllStringFunc(s, func(h string) string {
		if privateAddr(h) || strings.Contains(h, ".") && Host(h) == InternalHost {
			return InternalHost
		}
		return h
	})
	for _, h := range hosts {
		if Host(h) == InternalHost {
			s = replaceWord(s, h, InternalHost)
		}
	}
	short, _, _ := strings.Cut(l.Computer, ".")
	s = replaceWord(s, l.Computer, "[computer]")
	s = replaceWord(s, short, "[computer]")
	s = replaceWord(s, l.User, "[user]")
	return reLong.ReplaceAllStringFunc(s, func(v string) string {
		if strings.ContainsFunc(v, unicode.IsDigit) && strings.ContainsFunc(v, unicode.IsLetter) {
			return gone
		}
		return v
	})
}

func replaceWord(s, word, with string) string {
	if len(word) < 2 {
		return s
	}
	re := regexp.MustCompile(`(?i)(^|[^A-Za-z0-9])` + regexp.QuoteMeta(word) + `($|[^A-Za-z0-9])`)
	// Twice, because neighbouring matches share a separator.
	for range 2 {
		s = re.ReplaceAllString(s, "${1}"+with+"${2}")
	}
	return s
}

func privateAddr(h string) bool {
	ip, err := netip.ParseAddr(strings.Trim(h, "[]"))
	if err != nil || h == "::" { // :: is far more often C++ than an address
		return false
	}
	ip = ip.Unmap()
	return ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() ||
		netip.MustParsePrefix("100.64.0.0/10").Contains(ip)
}

// Host is a destination as a report may name it. Public names stay, because
// they are usually the question.
func Host(h string) string {
	h = strings.TrimSuffix(strings.ToLower(h), ".")
	if privateAddr(h) {
		return InternalHost
	}
	if _, err := netip.ParseAddr(strings.Trim(h, "[]")); err == nil {
		return h
	}
	if !strings.ContainsAny(h, ".") {
		return InternalHost
	}
	for _, suffix := range []string{".local", ".localdomain", ".localhost", ".lan", ".internal", ".intranet", ".corp", ".home", ".private", ".home.arpa", ".ts.net"} {
		if strings.HasSuffix(h, suffix) {
			return InternalHost
		}
	}
	return h
}
