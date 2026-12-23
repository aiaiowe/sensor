// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package rules

import (
	"fmt"
	"net/netip"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/aiaiowe/sensor/internal/shell"
)

// Reading the host out of a URL. The rule is to name the host the tool will
// really contact, or, where tools disagree or the text is code, every host it
// could be: one name too many costs a question, one too few is a way past.

// urlStart is a network URL up to its host. curl and browsers accept one to
// three slashes; for the other schemes one slash is an scp path (git:/srv/x).
const urlStart = `(?:(?:https?|ftps?|wss?):/{1,3}` +
	`|(?:sftp|scp|ssh|rsync|git|git\+(?:ssh|https?)|svn|svn\+ssh|socks[45][ah]?|telnet|tftp|gophers?|dict|ldaps?|smbs?|imaps?|pop3s?|smtps?|mqtts?|rtsp|rtmps?)://)`

var (
	reURLText = regexp.MustCompile(`(?i)\b` + urlStart + `([^/\s'"?#]+)`)
	// Node and browsers also take any number of slashes, either way round.
	reLooseURL = regexp.MustCompile(`(?i)\bhttps?:(?:([/\\]{2,})([^/\\\s'"?#]+)|((?:[\w.:-]*@)?[\w-]+(?:\.[\w-]+)*\.[a-z][\w-]*))`)
	// A word may carry the URL in a flag or an assignment: --url=, -x, X=.
	reURLWord  = regexp.MustCompile(`(?i)^(?:-{0,2}[\w.-]+=|-\w)?` + urlStart + `([^/\s?#]+)`)
	reEscape   = regexp.MustCompile(`\\+(?:x[0-9A-Fa-f]{2}|u[0-9A-Fa-f]{4}|U[0-9A-Fa-f]{8}|u\{[0-9A-Fa-f]{1,6}\}|[0-3][0-7]{2})`)
	reNameTail = regexp.MustCompile(`(?i)\.[a-z][a-z0-9-]*\.?(?::\d*)?$`)
	reList     = regexp.MustCompile(`\{([^{}]*,[^{}]*)\}|\[(\w+)-(\w+)\]`)
	reAnyURL   = regexp.MustCompile(`^([A-Za-z][A-Za-z0-9+-]*):/+([^/\s?#]+)`)
	reProxySet = regexp.MustCompile(`(?i)^-{0,2}(?:[\w.-]*[._-])?proxy=(.+)$`)
	reProxyKey = regexp.MustCompile(`(?i)^-{0,2}(?:[\w.-]*[._-])?proxy$`)
)

// unreadable stands for a host that cannot be worked out. It matches no
// allow-list and cannot be remembered, so a person is asked every time.
const unreadable = "(unreadable address)"

// urlTextHosts finds the hosts of URLs anywhere in s, which may be code.
func urlTextHosts(s string) []string {
	if !strings.Contains(s, ":/") && !strings.Contains(strings.ToLower(s), "http") {
		return nil // the patterns are slow on long text
	}
	out := plainURLHosts(s)
	if d := unescape(s); d != s {
		for _, h := range plainURLHosts(d) {
			out = appendUnique(out, h)
		}
	}
	return out
}

// unescape undoes the ways code can spell a character: \x40, \u0040,
// \u{40}, \100. A few rounds, since the text may be quoted more than once.
func unescape(s string) string {
	for range 3 {
		if !strings.Contains(s, `\`) {
			break
		}
		d := reEscape.ReplaceAllStringFunc(s, func(e string) string {
			digits, base := strings.Trim(strings.TrimLeft(e, `\`), "xuU{}"), 16
			if c := strings.TrimLeft(e, `\`)[0]; c >= '0' && c <= '7' {
				base = 8
			}
			n, err := strconv.ParseUint(digits, base, 32)
			if err != nil || n < ' ' || n > unicode.MaxRune {
				return e
			}
			return string(rune(n))
		})
		if d == s {
			break
		}
		s = d
	}
	return s
}

func plainURLHosts(s string) []string {
	var out []string
	found := reURLText.FindAllStringSubmatch(s, -1)
	for _, m := range reLooseURL.FindAllStringSubmatch(s, -1) {
		// In sed 's/http:\/\//https:\/\//' the third slash ends the pattern.
		if strings.Contains(m[1], `\`) && strings.Count(m[1], "/") > 2 && !strings.ContainsAny(m[2], ".0123456789") {
			continue
		}
		found = append(found, []string{"", m[2] + m[3]})
	}
	for _, m := range found {
		a := m[1]
		_, after, ok := cutLast(a, '@')
		if !ok {
			out = addHosts(out, textEnd(a)...)
			continue
		}
		out = addHosts(out, textEnd(after)...)
		// "https://a.example);x@y" is a host and then code, but
		// "https://a.example;x@y" is also a valid way to write y. So the
		// text up to each such mark is read as well.
		tries := 0
		for i, r := range a[:len(a)-len(after)] {
			if !strings.ContainsRune("\\;|&()<>,`", r) {
				continue
			}
			if tries++; tries > 16 {
				out = appendUnique(out, unreadable)
				break
			}
			before := a[:i]
			if _, h, ok := cutLast(before, '@'); ok {
				before = h
			}
			out = addHosts(out, textEnd(before)...)
		}
	}
	return out
}

// textEnd is plainEnd, plus the uncut text if that could be a host as well:
// some resolvers take "github.com;.evil.example" as one name.
func textEnd(s string) []string {
	h := plainEnd(s)
	if strings.HasPrefix(s[len(h):], `\N{`) { // Python: a character by its name
		return []string{h, unreadable}
	}
	if reNameTail.MatchString(s[len(h):]) {
		return []string{h, s}
	}
	return []string{h}
}

// urlWordHosts reads a whole word that a tool will take as a URL.
func urlWordHosts(w string) []string {
	m := reURLWord.FindStringSubmatch(w)
	if m == nil {
		return nil
	}
	return authorityHosts(m[1])
}

// authorityHosts reads user:password@host:port, as curl does: the host
// follows the last @.
func authorityHosts(a string) []string {
	host := func(a string) string {
		if _, after, ok := cutLast(a, '@'); ok {
			return after
		}
		return a
	}
	out := addHosts(nil, host(a))
	// Browsers and Node end the host at a backslash; curl does not.
	if b, _, ok := strings.Cut(a, `\`); ok {
		out = addHosts(out, host(b))
	}
	// curl reads {a.example} as a list of one.
	if h := host(a); strings.Contains(h, "{") && !strings.Contains(h, "$") {
		out = addHosts(out, strings.NewReplacer("{", "", "}", "").Replace(h))
	}
	return out
}

func cutLast(s string, sep byte) (before, after string, found bool) {
	if i := strings.LastIndexByte(s, sep); i >= 0 {
		return s[:i], s[i+1:], true
	}
	return s, "", false
}

// plainEnd cuts code or punctuation that follows a host in running text.
func plainEnd(s string) string {
	if strings.HasPrefix(s, "[") {
		if i := strings.IndexByte(s, ']'); i > 0 {
			return s[:i+1]
		}
	}
	depth := 0
	for i, r := range s {
		switch {
		case r == '{':
			depth++
		case r == '}':
			depth--
			if depth < 0 {
				return s[:i]
			}
		case r == ',' && depth > 0:
		case unicode.IsLetter(r), unicode.IsNumber(r), strings.ContainsRune(".-_%:$*。．｡", r):
		default:
			return s[:i]
		}
	}
	return s
}

// addHosts adds the host in h (with or without a port) to out in one form:
// lower case, no trailing dot, brackets or percent signs, IP addresses in
// their usual notation, and {a,b} lists written out.
func addHosts(out []string, hs ...string) []string {
	var all []string
	for _, h := range hs {
		all = append(all, expand(h)...)
	}
	for _, h := range all {
		if d, err := url.PathUnescape(h); err == nil {
			h = d
		}
		h = strings.Map(plainRune, strings.ToLower(h))
		if strings.HasPrefix(h, "[") {
			h, _, _ = strings.Cut(h[1:], "]")
			h, _, _ = strings.Cut(h, "%") // zone
		} else if strings.Count(h, ":") < 2 {
			h, _, _ = strings.Cut(h, ":")
		}
		h = strings.TrimRight(h, ".")
		if h == "" {
			continue
		}
		if ip, ok := looseIP(h); ok {
			h = ip
		}
		out = appendUnique(out, h)
	}
	return out
}

// plainRune undoes what name preparation (UTS 46) would: full-width letters
// and dots stand for the plain ones, and some characters are dropped.
func plainRune(r rune) rune {
	switch {
	case r >= '！' && r <= '～':
		return unicode.ToLower(r - '！' + '!')
	case r == '。' || r == '｡':
		return '.'
	case r == 0xAD || r >= 0x200B && r <= 0x200D || r == 0x2060 || r == 0xFEFF:
		return -1
	}
	return r
}

// expand writes out the {a,b} lists and [1-9] ranges that curl and shells
// accept, up to a limit; past it the text stays as it is and is asked about.
func expand(s string) []string {
	const limit = 32
	done, todo := []string(nil), []string{s}
	for len(todo) > 0 {
		t := todo[0]
		todo = todo[1:]
		var alts []string
		at := reList.FindStringSubmatchIndex(t)
		if at == nil {
			done = append(done, t)
		} else if at[2] >= 0 {
			alts = strings.Split(t[at[2]:at[3]], ",")
		} else {
			alts = span(t[at[4]:at[5]], t[at[6]:at[7]], limit)
		}
		if len(done)+len(todo)+len(alts) > limit || at != nil && alts == nil {
			return []string{s}
		}
		for _, a := range alts {
			todo = append(todo, t[:at[0]]+a+t[at[1]:])
		}
	}
	return done
}

// span lists from..to, both numbers or both single letters.
func span(from, to string, limit int) []string {
	a, errA := strconv.Atoi(from)
	b, errB := strconv.Atoi(to)
	letters := errA != nil && errB != nil && len(from) == 1 && len(to) == 1
	if letters {
		a, b = int(from[0]), int(to[0])
	} else if errA != nil || errB != nil {
		return nil
	}
	if b < a || b-a >= limit {
		return nil
	}
	var out []string
	for ; a <= b; a++ {
		if letters {
			out = append(out, string(rune(a)))
		} else {
			out = append(out, fmt.Sprintf("%0*d", len(from), a))
		}
	}
	return out
}

// looseIP reads the address forms that inet_aton accepts, such as
// 2130706433, 0x7f.1 and 0177.0.0.1, and IPv6.
func looseIP(h string) (string, bool) {
	if ip, err := netip.ParseAddr(h); err == nil {
		return ip.Unmap().String(), true
	}
	parts := strings.Split(h, ".")
	if len(parts) > 4 {
		return "", false
	}
	var v uint64
	for i, p := range parts {
		if p == "" || strings.ContainsAny(p, "_+-") || strings.ContainsAny(p, "box") && !strings.HasPrefix(p, "0x") {
			return "", false
		}
		n, err := strconv.ParseUint(p, 0, 32)
		if err != nil {
			return "", false
		}
		if i < len(parts)-1 {
			if n > 255 {
				return "", false
			}
			v |= n << (24 - 8*i)
			continue
		}
		if n >= 1<<(32-8*i) {
			return "", false
		}
		v |= n
	}
	return netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)}).String(), true
}

// bareHosts reads host[:port][/path] without a scheme, where the tool takes
// that as an address. A value built by the shell cannot be read.
func bareHosts(v string) []string {
	if m := reAnyURL.FindStringSubmatch(v); m != nil {
		if strings.EqualFold(m[1], "file") {
			return nil
		}
		return authorityHosts(m[2])
	}
	if i := strings.IndexAny(v, "/?#"); i >= 0 {
		v = v[:i]
	}
	var out []string
	for _, h := range authorityHosts(v) {
		if !strings.ContainsAny(h, "$* \x00") {
			out = append(out, h)
		}
	}
	return out
}

// proxyHosts finds proxies set by a flag, a variable or a config key.
func proxyHosts(words []string) []string {
	var out []string
	for i, w := range words {
		v := ""
		if m := reProxySet.FindStringSubmatch(w); m != nil {
			v = m[1]
		} else if reProxyKey.MatchString(w) && i+1 < len(words) {
			v = words[i+1]
		}
		if v != "" && !strings.Contains(strings.ToLower(strings.TrimLeft(w, "-")), "no_proxy") && !strings.HasPrefix(strings.ToLower(strings.TrimLeft(w, "-")), "noproxy") {
			out = append(out, bareHosts(v)...)
		}
	}
	return out
}

// cluster reads a short-flag word such as -sSo or -ofile. letters are the
// flags that take a value; the first one ends the cluster, and its value is
// the rest of the word or, if that is empty, the next word.
func cluster(t, letters string) (flag byte, value string, next bool) {
	for i := 1; i < len(t); i++ {
		if t[i] == 'n' && !strings.Contains(letters, "n") { // wget -nc, -nv
			i++
			continue
		}
		if strings.IndexByte(letters, t[i]) >= 0 {
			return t[i], t[i+1:], i == len(t)-1
		}
	}
	return 0, "", false
}

const (
	curlShort = "AbcCdDeEFHKmoPQrtTuUwxXyYz"
	wgetShort = "aAeBDiIloOPQRtTUwX"
)

// valueFlags are curl's and wget's long flags whose value is the next word
// (curl --help all, 8.5; wget 1.21). The word after any other flag may be an
// address, so a flag missing here costs a question, not a miss.
var valueFlags = func() map[string]bool {
	m := map[string]bool{}
	for _, f := range strings.Fields(`
		abstract-unix-socket accept accept-regex alt-svc append-output aws-sigv4 backups base bind-address body-data body-file ca-certificate
		ca-directory cacert capath cert cert-type certificate certificate-type ciphers config connect-timeout connect-to continue-at cookie
		cookie-jar create-file-mode crl-file crlfile curves cut-dirs data data-ascii data-binary data-raw data-urlencode default-page delegation
		directory-prefix dns-interface dns-ipv4-addr dns-ipv6-addr dns-servers dns-timeout doh-url domains dump-header egd-file engine etag-compare
		etag-save exclude-directories exclude-domains execute expect100-timeout follow-tags form form-string ftp-account ftp-alternative-to-user
		ftp-method ftp-password ftp-port ftp-ssl-ccc-mode ftp-user happy-eyeballs-timeout-ms header hostpubmd5 hostpubsha256 hsts http-password
		http-user ignore-tags include-directories input-file interface ipfs-gateway json keepalive-time key key-type krb level libcurl limit-rate
		load-cookies local-encoding local-port login-options mail-auth mail-from mail-rcpt max-filesize max-redirs max-time method netrc-file
		noproxy oauth2-bearer output output-dir output-document output-file parallel-max pass password pinnedpubkey post-data post-file
		prefer-family preproxy private-key private-key-type progress proto proto-default proto-redir proxy proxy-cacert proxy-capath proxy-cert
		proxy-cert-type proxy-ciphers proxy-crlfile proxy-header proxy-key proxy-key-type proxy-pass proxy-password proxy-pinnedpubkey
		proxy-service-name proxy-tls13-ciphers proxy-tlsauthtype proxy-tlspassword proxy-tlsuser proxy-user proxy1.0 pubkey quota quote random-file
		range rate read-timeout referer regex-type reject reject-regex rejected-log remote-encoding report-speed request request-target resolve
		restrict-file-names retry retry-delay retry-max-time retry-on-http-error sasl-authzid save-cookies secure-protocol service-name socks4
		socks4a socks5 socks5-gssapi-service socks5-hostname speed-limit speed-time start-pos stderr telnet-option tftp-blksize time-cond timeout
		tls-max tls13-ciphers tlsauthtype tlspassword tlsuser trace trace-ascii trace-config tries unix-socket upload-file url url-query use-askpass
		user user-agent variable wait waitretry warc-dedup warc-file warc-header warc-max-size warc-tempdir write-out`) {
		m["--"+f] = true
	}
	return m
}()

// longFlag completes a shortened flag that sets where the traffic goes; curl
// and wget accept any beginning that is not ambiguous.
func longFlag(f string) string {
	if valueFlags[f] || len(f) < 5 {
		return f
	}
	for _, l := range []string{"--proxy", "--preproxy", "--resolve", "--connect-to", "--socks5-hostname", "--socks4a", "--doh-url", "--ipfs-gateway"} {
		if strings.HasPrefix(l, f) {
			return l
		}
	}
	return f
}

// downloadHosts lists the hosts a curl or wget command names without "://",
// and the ones it is told to connect to instead or go through.
func downloadHosts(name string, args []string) []string {
	letters := wgetShort
	if name == "curl" {
		letters = curlShort
	}
	var out []string
	value := func(flag, v string) {
		switch flag {
		case "-x", "--proxy", "--preproxy", "--proxy1.0", "--socks4", "--socks4a", "--socks5", "--socks5-hostname", "--url", "--doh-url", "--ipfs-gateway":
			if flag != "-x" || name == "curl" {
				out = append(out, bareHosts(v)...)
			}
		case "-e", "--execute": // wget -e https_proxy=...
			if name != "curl" {
				out = append(out, proxyHosts([]string{v})...)
			}
		case "--resolve": // [+]host:port:address[,address]
			if p := strings.SplitN(v, ":", 3); len(p) == 3 {
				for _, a := range strings.Split(p[2], ",") {
					out = addHosts(out, a)
				}
			}
		case "--connect-to": // host:port:connect-host:connect-port, hosts may be [v6]
			if m := reConnectTo.FindStringSubmatch(v); m != nil {
				out = addHosts(out, m[1])
			}
		}
	}
	for i := 0; i < len(args); i++ {
		t := args[i]
		next := ""
		if i+1 < len(args) {
			next = args[i+1]
		}
		switch {
		case strings.HasPrefix(t, "--"):
			f, v, ok := strings.Cut(t, "=")
			f = longFlag(f)
			if ok {
				value(f, v)
			} else if valueFlags[f] {
				value(f, next)
				i++
			}
		case len(t) > 1 && t[0] == '-':
			f, v, more := cluster(t, letters)
			if more {
				v = next
				i++
			}
			value("-"+string(rune(f)), v)
		default:
			out = append(out, bareHosts(t)...)
		}
	}
	return out
}

var (
	reCodeNet  = regexp.MustCompile(`\brequests\b|\burllib\.request\b|\burllib3\b|\burlopen\b|\bfrom\s+urllib\s+import\b[^;\n]*\brequest\b|\bhttpx\b|\baiohttp\b|\bhttp\.client\b|\bsocket\b|\bfetch\s*\(|\baxios\b|\brequire\(\s*['"](?:node:)?(?:https?|net|tls)['"]|\bfrom\s+['"](?:node:)?(?:https?|net|tls)['"]|\bNet::|\bopen-uri\b|\bLWP\b|\bcurl|\bwget\b|\bWebSocket\b|\bget\s*\(`)
	reCodeHost = regexp.MustCompile(`(?:connect\w*\(\s*\(?\s*|\bHTTPS?Connection\(\s*|\bhost(?:name)?['"]?\s*[:=]\s*)['"` + "`" + `]([\w-]+(?:\.[\w-]+)+)['"` + "`" + `]`)
	reCodeJoin = regexp.MustCompile(`['"]\s*\+\s*['"]`)
)

// codeHosts finds the hosts that code in another language contacts: only if
// it can use the network, since code that edits a file may hold any address.
func codeHosts(s string) []string {
	if !reCodeNet.MatchString(s) {
		return nil
	}
	s = reCodeJoin.ReplaceAllString(s, "") // "https://" + "a.example"
	out := urlTextHosts(s)
	for _, m := range reCodeHost.FindAllStringSubmatch(s, -1) {
		if m[1] != "0.0.0.0" { // an address to listen on
			out = addHosts(out, m[1])
		}
	}
	return out
}

// inputHosts reads the addresses curl and wget take from standard input:
// curl -K - and wget -i -.
func inputHosts(name string, args []string, input string) []string {
	if input == "" {
		return nil
	}
	var out []string
	for i, a := range args {
		v := strings.TrimLeft(a, "-Kiconfgput=le")
		if i+1 < len(args) && v == "" {
			v = args[i+1]
		}
		if !strings.HasPrefix(a, "-") || v != "-" && v != "/dev/stdin" && a != "-K-" && a != "-i-" {
			continue
		}
		for _, line := range strings.Split(input, "\n") {
			line = strings.TrimSpace(line)
			if name != "curl" {
				if line != "" {
					out = append(out, bareHosts(line)...)
				}
				continue
			}
			if m := reCurlConfig.FindStringSubmatch(line); m != nil {
				flag := m[1]
				if len(flag) > 1 {
					flag = "-" + flag
				}
				out = append(out, downloadHosts("curl", []string{"-" + flag, strings.Trim(m[2], `"`)})...)
			}
		}
		break
	}
	return out
}

var reCurlConfig = regexp.MustCompile(`^-{0,2}([A-Za-z][\w.-]*)\s*[=:\s]\s*(.+)$`)

// carriers run the command in their arguments. Those with a pattern do so
// after such a word. An unknown program does so after "--", or when curl or
// wget is followed by a flag. No other later "curl" counts: it can be a
// package, a folder or a service.
var carriers = func() map[string]*regexp.Regexp {
	m := map[string]*regexp.Regexp{}
	for _, l := range []struct{ after, names string }{
		{``, "bunx pkexec wsl wsl.exe dotenv chroot nsenter unshare bwrap firejail lima sshpass proot fakeroot aws-vault distrobox-enter"},
		{`^(exec|x|dlx)$`, "npm pnpm yarn bun"},
		{`^(exec|run|shell|sh|ssh|develop|start|enter|debug|--|-c|--command)$`, "docker docker-compose podman nerdctl crictl lxc incus kubectl oc k3s conda mamba micromamba nix nix-shell limactl colima multipass vagrant gcloud heroku fly flyctl railway devcontainer distrobox toolbox doppler op infisical chamber sops minikube orb apptainer singularity adb pdm hatch rye pixi mise asdf rtx"},
	} {
		for _, n := range strings.Fields(l.names) {
			m[n] = regexp.MustCompile(l.after)
		}
	}
	return m
}()

// notRun take words after "--" that are text or files.
var notRun = map[string]bool{"echo": true, "printf": true, "print": true, "grep": true, "egrep": true, "fgrep": true, "rg": true, "ag": true, "ack": true, "git": true, "gh": true, "rm": true, "cp": true, "mv": true, "ln": true, "ls": true, "cat": true, "man": true, "tldr": true, "which": true, "type": true, "mkdir": true, "touch": true, "chmod": true, "chown": true, "sed": true, "awk": true, "diff": true, "head": true, "tail": true, "wc": true, "sort": true, "tar": true, "test": true, "cd": true, "set": true, "cargo": true, "go": true, "make": true, "pip": true, "brew": true, "apt": true, "apt-get": true, "apt-cache": true, "apk": true, "dnf": true, "yum": true, "pacman": true, "zypper": true, "dpkg": true, "rpm": true, "snap": true, "port": true, "pkill": true, "pgrep": true, "killall": true, "find": true, "pytest": true, "eslint": true, "prettier": true}

// carriedHosts reads the hosts of a network tool that another program is told
// to run: docker exec x curl ... A name without a dot does not count, since
// the word may mean something else.
func carriedHosts(c *shell.Command) []string {
	if len(c.Args) < 3 || isTool(c.Name()) || notRun[c.Name()] {
		return nil
	}
	after := carriers[c.Name()]
	runs := after != nil && after.MatchString("")
	for i, a := range c.Args[1 : len(c.Args)-1] {
		prev := c.Args[i].Text
		runs = runs || i > 0 && after != nil && after.MatchString(prev)
		tool := path.Base(a.Text)
		if a.Quoted || !isTool(tool) {
			continue
		}
		flags := after == nil && (tool == "curl" || tool == "wget") && strings.HasPrefix(c.Args[i+2].Text, "-")
		if !runs && !flags && (i == 0 || prev != "--") {
			continue
		}
		sub := &shell.Command{Args: c.Args[i+1:]}
		return slices.DeleteFunc(commandHosts(sub, texts(sub.Args)), func(h string) bool { return !strings.ContainsAny(h, ".:") })
	}
	return nil
}

func isTool(n string) bool { return n == "curl" || n == "wget" || n == "ssh" || isNetcat(n) }

// firstAddress is the address given to a downloader that needs no scheme.
func firstAddress(ops []string) []string {
	for _, o := range ops {
		if strings.Contains(o, "://") {
			return nil // read as a URL
		}
	}
	for _, o := range ops {
		if o != strings.ToUpper(o) || strings.ContainsAny(o, ".:") { // not GET, POST
			return bareHosts(o)
		}
	}
	return nil
}

// urlTools take URLs as whole arguments.
var urlTools = map[string]bool{"curl": true, "wget": true, "wget2": true, "aria2c": true, "http": true, "https": true, "xh": true, "git": true,
	"fetch": true, "lynx": true, "w3m": true, "links": true, "elinks": true, "axel": true, "yt-dlp": true, "ffmpeg": true, "open": true, "xdg-open": true,
	"npm": true, "npx": true, "pnpm": true, "yarn": true, "pip": true, "pip3": true, "uv": true, "svn": true, "hg": true, "iwr": true, "irm": true,
	"ssh": true, "sftp": true, "scp": true, "rsync": true}

var (
	reHostPort  = regexp.MustCompile(`^(?:\[[0-9A-Fa-f:.]+\]|[\w.-]+):[\w-]+$`)
	reGitURLKey = regexp.MustCompile(`(?i)^(?:url\.(.+)\.(?:push)?insteadof(?:=|$)|(?:remote|submodule)\..*url(?:=(.+))?$|--(?:remote|repo)=(.+)$)`)
	reConnectTo = regexp.MustCompile(`^(?:\[[^\]]*\]|[^:]*):[^:]*:(\[[^\]]*\]|[^:]+)`)
	reRemote    = regexp.MustCompile(`^(?:[^\s/:]*@)?(\[[\w:.-]+\]|(?:[A-Za-z0-9_-]+\.)+[A-Za-z0-9]+):`)
	reSocat     = regexp.MustCompile(`(?i)^((?:tcp|udp|sctp|openssl|ssl|socks4a?|proxy)[46]?(?:-\w+)*):(\[[^\]]+\]|[^:,]+)[:,]`)
	reSSHOption = regexp.MustCompile(`(?i)^(?:HostName|ProxyJump)\s*[=\s]\s*(.+)$`)
)

// gitHosts reads the addresses in git settings and flags. A plain remote
// argument is read by the caller.
func gitHosts(c *shell.Command) []string {
	var out []string
	remote := func(v string) {
		if m := reRemote.FindStringSubmatch(v); m != nil && !strings.Contains(v, "://") {
			out = addHosts(out, m[1])
		}
	}
	for i, a := range c.Args {
		m := reGitURLKey.FindStringSubmatch(a.Text)
		if m == nil {
			continue
		}
		for _, v := range m[1:] {
			remote(v)
		}
		if m[1]+m[2]+m[3] == "" && i+1 < len(c.Args) {
			remote(c.Args[i+1].Text)
		}
	}
	return out
}

// sshHosts lists the hosts an ssh, sftp or scp command connects to: the
// destination, jump hosts, and a HostName that overrides the destination.
func sshHosts(name string, args []string) []string {
	letters := "BbcDEeFIiJLlmOoPpQRSWw"
	if name != "ssh" {
		letters = "BcDFiJloPRSsX"
	}
	var out []string
	dest := name == "ssh" || name == "sftp"
	for i := 0; i < len(args); i++ {
		t := args[i]
		if len(t) > 1 && t[0] == '-' {
			f, v, next := cluster(t, letters)
			if next && i+1 < len(args) {
				i++
				v = args[i]
			}
			if m := reSSHOption.FindStringSubmatch(v); f == 'o' && m != nil {
				f, v = 'J', m[1]
			}
			if f == 'J' {
				for _, h := range strings.Split(v, ",") {
					out = append(out, bareHosts(h)...)
				}
			}
			continue
		}
		if !dest {
			continue
		}
		if _, h, ok := cutLast(t, '@'); ok {
			t = h
		}
		if name == "sftp" && !strings.HasPrefix(t, "[") {
			t, _, _ = strings.Cut(t, ":") // host:path
		}
		if strings.ContainsAny(t, ".:") && !strings.ContainsAny(t, "$/* \x00") {
			out = addHosts(out, t)
		}
		return out // what follows is the remote command
	}
	return out
}

// netcatHosts lists the hosts nc connects to: the word before the port, and
// a proxy. Versions of nc disagree on which flags take a value, so only the
// flags they agree on are skipped with their value.
func netcatHosts(args []string) []string {
	var out, ops []string
	for i := 0; i < len(args); i++ {
		t := args[i]
		if len(t) < 2 || t[0] != '-' {
			ops = append(ops, t)
			continue
		}
		if strings.HasPrefix(t, "--") {
			continue // ncat --proxy is read by proxyHosts
		}
		f, v, next := cluster(t, "IiMmOPpqsTVWwXx")
		if next && i+1 < len(args) {
			i++
			v = args[i]
		}
		if f == 'x' {
			out = append(out, bareHosts(v)...)
		}
	}
	port := func(s string) bool {
		n, err := strconv.Atoi(strings.SplitN(s, "-", 2)[0])
		return err == nil && n < 65536
	}
	if len(ops) == 0 {
		return out
	}
	if len(ops) == 1 && !strings.ContainsAny(ops[0], ".:") {
		return out // nc -l 8080
	}
	if len(ops) > 1 && !port(ops[len(ops)-1]) {
		ops = ops[:len(ops)-1] // a service name, or a late flag's value
	}
	for i := len(ops) - 1; i >= 0; i-- {
		if h := ops[i]; !port(h) && !strings.ContainsAny(h, "$/ *%\x00") { // %h: see ProxyCommand
			return addHosts(out, h)
		}
	}
	return out
}
