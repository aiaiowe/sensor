// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package rules

import (
	"bytes"
	"encoding/base64"
	"hash/crc32"
	"math"
	"path"
	"regexp"
	"strings"
)

// Keys and passwords in the text of a file (docs/push-secrets.md). The rule for
// tool input refuses at each match of a pattern. Files of real projects hold
// many matches that are none: examples, test keys, scanners like this one. So
// here a match is also judged by how it looks.

// fileSecret is one find. value is only compared, and never shown or kept.
type fileSecret struct {
	kind  string // for the person
	value string
	line  int
	sure  bool
}

// secretStarts are how the formats of reSecretValue start. Looking for these
// first is about a hundred times faster than the pattern.
var secretStarts = []string{"AKIA", "ASIA", "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_", "sk-ant-", "sk-proj-", "sk_live_", "rk_live_", "xoxb-", "xoxa-", "xoxp-", "xoxr-", "xoxs-", "glpat-", "npm_", "pypi-AgEI", "hf_", "dckr_pat_", "SG.", "AIza"}

const (
	keyMark    = "PRIVATE KEY-----"
	pgpKeyMark = "-----BEGIN PGP PRIVATE KEY BLOCK-----"
	puttyMark  = "PuTTY-User-Key-File-"
	maxSecret  = 512
	maxKeyText = 16 << 10
	maxFinds   = 5000 // in one file: one more says that there may be others
)

var (
	reSecretAt = regexp.MustCompile(`^(?:` + reSecretValue.String() + `)`)
	// reAWSSecret: the key itself has no form of its own, but its name is always
	// one of these.
	reAWSSecret = regexp.MustCompile(`^(?:aws_secret_access_key|AWS_SECRET_ACCESS_KEY|[sS]ecretAccessKey|aws_secret_key|AWS_SECRET_KEY)["']?\s*(?:[:=]|=>)\s*["']?([A-Za-z0-9/+]{40})(?:[^A-Za-z0-9/+=]|$)`)
	awsSecrets  = []string{"aws_secret_access_key", "AWS_SECRET_ACCESS_KEY", "ecretAccessKey", "aws_secret_key", "AWS_SECRET_KEY"}
	reStandIn   = regexp.MustCompile(`(?i)example|xxxx|\*\*\*|\.\.\.|0123456|1234567|abcdefg|your|redacted|placeholder|changeme|change_me|insert|replace`)
	reTestWord  = regexp.MustCompile(`(?i)test|fake|dummy|sample|mock|demo`)
	reTestPath  = regexp.MustCompile(`(?i)(?:^|/)(?:[\w.-]*[_.-])?(?:vendor|node_modules|third_party|demos?|tests?|testdata|testing|spec|specs|__tests__|__mocks__|mocks?|fixtures?|examples?|samples?|e2e|cassettes?|snapshots?)(?:[_.-][\w.-]*)?(?:/|$)|(?i)[_.](?:test|spec)\.\w+$|(?:^|/)test_\w+\.py$|(?:Test|Tests|Spec)\.\w+$`)

	reTestFolder  = regexp.MustCompile(`[a-z0-9]tests?/`)
	rePlainEnv    = regexp.MustCompile(`(?i)(?:^|/)(?:\.env(?:\.[\w-]+)*|[\w.-]+\.env|\.envrc)$`)
	reEnvExample  = regexp.MustCompile(`(?i)(?:^|[._-])(?:example|sample|template|dist|defaults?|schema|tmpl|tpl)(?:[._-]|$)`)
	reEnvLine     = regexp.MustCompile(`^\s*(?:export\s+)?([A-Za-z_][\w.-]*)\s*=\s*(.*?)\s*$`)
	reEnvSecret   = regexp.MustCompile(`(?i)(?:secret|token|passw(?:or)?d|passwd|pwd|pass|api_?key|private_?key|access_?key|credentials?|_key|_key_base|dsn)(?:_?\d+)?$`)
	reEnvPublic   = regexp.MustCompile(`(?i)^(?:NEXT_PUBLIC|VITE|REACT_APP|EXPO_PUBLIC|PUBLIC|NUXT_PUBLIC|GATSBY|VUE_APP)_|public|bypass$|publishable|_ID$|(?:^|_)(?:SITE|ANON|CACHE|SORT|PRIMARY|FOREIGN|PARTITION|POSTHOG)_?KEY$`)
	reDSN         = regexp.MustCompile(`(?i)dsn(?:_?\d+)?$`)
	reURLPassword = regexp.MustCompile(`(?i)(?:://|^)[^/\s:@]*:[^/@\s][^@\s]*@|\bpassword=[^\s$]{4,}`)
	reNotValue    = regexp.MustCompile(`(?i)^(?:$|\$(?:[a-z_({]|$)|<|__\w+__$|todo|dummy|change.(?:me|this|it)|not.needed|\{\{|%|ENC\[|secret$|password$|passwd$|postgres$|root$|admin$|user$|none$|null$|true$|false$|localhost|https?://[^:@]*$|/|~/|\.\.?/|[\w./-]+\.(?:pem|key|crt|p12|json)$|encrypted:|op://|vault:|ref\+|arn:aws:|localstack$|minioadmin$)`)
	reNpmLogin    = regexp.MustCompile(`(?m)^[^#;\n]*:?_(?:authToken|password|auth)\s*=\s*["']?([^\s"'$][^\s"']{7,})`)
	reLoginLine   = regexp.MustCompile(`(?m)\bpassword\s+(\S{4,})`)
	reURLLogin    = regexp.MustCompile(`(?m)^https?://[^/\s:@]*:([^@\s]{4,})@`)
	rePgPass      = regexp.MustCompile(`(?m)^[^#\n:]*:[^\n:]*:[^\n:]*:[^\n:]*:(\S{4,})$`)
	reKeyStore    = regexp.MustCompile(`(?i)\.(?:p12|pfx|jks|keystore|kdbx|keychain-db|bks)$`)
)

// secretsInFile lists the keys and passwords in a file. name is its path in the
// project, or "" for a text that is no file.
func secretsInFile(name string, b []byte) (out []fileSecret) {
	if bytes.HasPrefix(b, []byte("\x00GITCRYPT\x00")) || bytes.HasPrefix(b, []byte("$ANSIBLE_VAULT;")) {
		return nil // encrypted
	}
	test := isTestPath(name)
	line, lineAt := 1, 0
	had := map[string]bool{}
	add := func(kind, value string, at int, sure bool) {
		if had[value] || len(out) > maxFinds {
			return
		}
		had[value] = true
		if at < lineAt {
			line, lineAt = 1, 0
		}
		line += bytes.Count(b[lineAt:at], []byte("\n"))
		lineAt = at
		out = append(out, fileSecret{kind, value, line, sure && !test})
	}
	each := func(mark string, f func(at int)) {
		for from := 0; ; {
			i := bytes.Index(b[from:], []byte(mark))
			if i < 0 {
				return
			}
			f(from + i)
			from += i + len(mark)
		}
	}
	for _, s := range secretStarts {
		each(s, func(at int) {
			if at > 0 && isNameByte(b[at-1]) && !escapedBefore(b, at) {
				return
			}
			v := string(reSecretAt.Find(b[at:min(len(b), at+maxSecret)]))
			if v == "" || at+len(v) < len(b) && isNameByte(b[at+len(v)]) && len(v) <= 40 {
				return
			}
			real, sure := looksReal(s, v)
			if !real || s == "AIza" && isWebKey(name, b[max(0, at-512):min(len(b), at+512)]) {
				return
			}
			if s == "AKIA" || s == "ASIA" { // half of a login; the other half is what counts
				near := b[max(0, at-1024):min(len(b), at+1024)]
				sure = sure && hasAWSSecret(near)
			}
			add(secretKind(v).Text, v, at, sure)
		})
	}
	for _, s := range awsSecrets {
		each(s, func(at int) {
			if at > 0 && s == "ecretAccessKey" {
				at--
			}
			if m := reAWSSecret.FindSubmatch(b[at:min(len(b), at+200)]); m != nil {
				v := string(m[1])
				if randomness(v) >= 4 && !reStandIn.MatchString(v) {
					add("AWS secret key", v, at, !reTestWord.MatchString(v))
				}
			}
		})
	}
	each(keyMark, func(at int) {
		if from := bytes.LastIndex(b[max(0, at-30):at], []byte("-----BEGIN ")); from >= 0 {
			body := b[at+len(keyMark) : min(len(b), at+len(keyMark)+maxKeyText)]
			if v, sure := privateKey(body); v != "" {
				add("private key", v, at, sure && !bytes.Contains(b[max(0, at-30):at], []byte("ENCRYPTED")))
			}
		}
	})
	each(pgpKeyMark, func(at int) {
		body := b[at+len(pgpKeyMark) : min(len(b), at+len(pgpKeyMark)+maxKeyText)]
		if v := keyText(body); len(v) > 200 {
			add("PGP private key", v, at, false)
		}
	})
	if bytes.HasPrefix(b, []byte(puttyMark)) {
		if i := bytes.Index(b, []byte("Private-Lines:")); i > 0 {
			add("PuTTY private key", string(b[i:min(len(b), i+maxSecret)]), i, false)
		}
	}
	if name == "" {
		return out
	}
	byName(path.Base(name), name, b, add)
	return out
}

// isWebKey: Firebase puts such a key into every web page and app, and it opens
// nothing by itself. https://firebase.google.com/docs/projects/api-keys
func isWebKey(name string, near []byte) bool {
	base := path.Base(name)
	return base == "google-services.json" || base == "GoogleService-Info.plist" || bytes.Contains(near, []byte("authDomain"))
}

// isTestPath says that a file most likely belongs to tests or examples, whose
// keys are often made for them. An agent chooses its paths, so this only turns
// a refusal into a question.
func isTestPath(p string) bool {
	return reTestPath.MatchString(p) || reTestFolder.MatchString(p) && !strings.Contains(p, "latest/")
}

// byName looks at files that are made to hold passwords.
func byName(base, name string, b []byte, add func(kind, value string, at int, sure bool)) {
	first := func(kind string, re *regexp.Regexp) {
		for _, m := range re.FindAllSubmatchIndex(b, -1) {
			if v := string(b[m[2]:m[3]]); !reStandIn.MatchString(v) && !reNotValue.MatchString(v) {
				add(kind, v, m[2], false)
			}
		}
	}
	switch {
	case rePlainEnv.MatchString(name) && !reEnvExample.MatchString(base):
		at := 0
		for l := range bytes.Lines(b) {
			if m := reEnvLine.FindSubmatch(l); m != nil {
				k, v := string(m[1]), strings.TrimSpace(string(m[2]))
				if len(v) > 0 && (v[0] == '"' || v[0] == '\'') {
					v, _, _ = strings.Cut(v[1:], v[:1])
				} else {
					v, _, _ = strings.Cut(v, " #")
				}
				if reEnvSecret.MatchString(k) && !reEnvPublic.MatchString(k) && len(v) >= 8 && (!reDSN.MatchString(k) || reURLPassword.MatchString(v)) && !reNotValue.MatchString(v) && !reStandIn.MatchString(v) {
					add("value of "+k, v, at, false)
				}
			}
			at += len(l)
		}
	case base == ".npmrc" || base == ".yarnrc":
		first("npm login", reNpmLogin)
	case base == ".netrc" || base == "_netrc":
		first("password", reLoginLine)
	case base == ".git-credentials":
		first("password", reURLLogin)
	case base == ".pgpass":
		first("password", rePgPass)
	case reKeyStore.MatchString(base) && base != "debug.keystore" && len(b) > 64:
		add("key store", string(b[:min(len(b), maxSecret)]), 0, false)
	}
}

func isNameByte(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '_'
}

// escapedBefore: in "\nghp_..." the n belongs to the line break. The same for
// %3Dghp_ in a web address.
func escapedBefore(b []byte, at int) bool {
	return at >= 2 && b[at-2] == '\\' && strings.IndexByte("nrt", b[at-1]) >= 0 || at >= 3 && b[at-3] == '%'
}

// looksReal judges a match by its characters. A real key is random.
func looksReal(start, v string) (real, sure bool) {
	body := v[len(start):]
	if reStandIn.MatchString(body) || randomness(body) < 2.5 {
		return false, false
	}
	digit, upper, lower := strings.ContainsAny(body, "0123456789"), strings.ToLower(body) != body, strings.ToUpper(body) != body
	if !digit && (!upper || !lower) {
		return false, false // words
	}
	sure = digit && randomness(body) >= 3 && !reTestWord.MatchString(body)
	switch start {
	case "AIza": // meant to be public in web pages and apps
		sure = false
	case "ghp_", "gho_", "ghu_", "ghr_", "npm_":
		sure = sure && checksumFits(body)
	case "ghs_", "github_pat_", "sk-ant-", "sk-proj-", "glpat-", "hf_", "dckr_pat_", "sk_live_", "rk_live_", "pypi-AgEI", "SG.":
		sure = sure && upper && lower
	}
	return true, sure
}

// checksumFits: the last six characters of these tokens are a CRC-32 of those
// before, in base 62.
// https://github.blog/engineering/behind-githubs-new-authentication-token-formats/
func checksumFits(body string) bool {
	const digits = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	if len(body) != 36 {
		return false
	}
	n := crc32.ChecksumIEEE([]byte(body[:30]))
	var c [6]byte
	for i := 5; i >= 0; i-- {
		c[i] = digits[n%62]
		n /= 62
	}
	return string(c[:]) == body[30:]
}

// randomness is the entropy of the characters, in bits for each.
func randomness(s string) (h float64) {
	var n [256]int
	for i := range len(s) {
		n[s[i]]++
	}
	for _, k := range n {
		if k > 0 {
			p := float64(k) / float64(len(s))
			h -= p * math.Log2(p)
		}
	}
	return h
}

var reAWSValue = regexp.MustCompile(`(?:^|[^A-Za-z0-9/+=])([A-Za-z0-9/+]{40})(?:[^A-Za-z0-9/+=]|$)`)

func hasAWSSecret(near []byte) bool {
	for _, m := range reAWSValue.FindAllSubmatch(near, 20) {
		v := string(m[1])
		if randomness(v) >= 4.2 && strings.ToLower(v) != v && strings.ToUpper(v) != v && !reStandIn.MatchString(v) {
			return true
		}
	}
	return false
}

// keyText is the base64 at the start of b, up to the first thing that belongs
// to no key. It may stand in code, as a text in quotes with \n in it.
func keyText(b []byte) string {
	var out strings.Builder
	for i := 0; i < len(b); {
		c := b[i]
		switch {
		case c == '\\' && i+1 < len(b) && (b[i+1] == 'n' || b[i+1] == 'r' || b[i+1] == 't' || b[i+1] == '\\' || b[i+1] == '\n'):
			i += 2
			if b[i-1] == '\\' && i < len(b) && (b[i] == 'n' || b[i] == 'r') { // \\n
				i++
			}
			continue
		case strings.IndexByte(" \t\r\n\"'`,|#*>.", c) >= 0:
			if c == '.' && bytes.HasPrefix(b[i:], []byte("..")) {
				return out.String() // left out by hand
			}
			i++
			continue
		}
		j := i
		for j < len(b) && (isWordByte(b[j]) && b[j] != '_' || b[j] == '+' || b[j] == '/' || b[j] == '=') {
			j++
		}
		run := b[i:j]
		rest := b[j:]
		if n := bytes.IndexByte(rest, '\n'); n >= 0 && out.Len() == 0 && (string(run) == "Proc" || string(run) == "DEK" || string(run) == "Version" || string(run) == "Comment") {
			i = j + n
			continue
		}
		if string(run) == "+" { // "..." + "..."
			i = j
			continue
		}
		// The lines of a key are long. Only its last one, or the checksum of
		// PGP, is short.
		if len(run) < 16 {
			if out.Len() > 0 && (bytes.HasPrefix(bytes.TrimLeft(rest, "\\nr \t\r\n\"'`,|#*>+"), []byte("-----END")) || len(run) > 0 && run[len(run)-1] == '=') {
				out.Write(run)
			}
			return out.String()
		}
		out.Write(run)
		i = j
	}
	return out.String()
}

// privateKey reads the text of a key. sure says that it is a whole one that
// needs no password.
func privateKey(b []byte) (v string, sure bool) {
	head := b[:min(len(b), 200)]
	locked := bytes.Contains(head, []byte("ENCRYPTED")) || bytes.Contains(head, []byte("DEK-Info"))
	v = keyText(b)
	if len(v) < 60 || randomness(v) < 3.5 || reStandIn.MatchString(v[:60]) {
		return "", false
	}
	d, err := base64.StdEncoding.DecodeString(v)
	if err != nil {
		if d, err = base64.RawStdEncoding.DecodeString(strings.TrimRight(v, "=")); err != nil {
			return v, false
		}
	}
	if locked || len(d) < 32 {
		return v, false
	}
	if rest, ok := bytes.CutPrefix(d, []byte("openssh-key-v1\x00\x00\x00\x00\x04none")); ok {
		return v, len(rest) > 32
	}
	// DER: one sequence that is as long as the rest.
	switch {
	case d[0] != 0x30:
		return v, false
	case d[1] < 0x80:
		return v, int(d[1])+2 <= len(d)
	case d[1] == 0x81:
		return v, int(d[2])+3 <= len(d)
	case d[1] == 0x82:
		return v, int(d[2])<<8+int(d[3])+4 <= len(d)
	}
	return v, false
}
