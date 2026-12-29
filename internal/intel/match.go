// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package intel

import (
	"crypto/sha256"
	"encoding/hex"
	"net"
	"regexp"
	"strings"
	"time"
)

// Hit is one indicator that matched. Value is local only: it is never
// copied into egress.
type Hit struct {
	IndicatorID string
	Type        string
	Action      string
	Severity    int
}

// Set is an immutable, in-memory index of one verified feed.
type Set struct {
	Serial    uint64
	Tier      string
	salt      string
	hosts     map[string]*Indicator // plain host or hashed "dest:host:" key
	ips       map[string]*Indicator // hashed "dest:ip:" key
	cidrs     []cidrIndicator
	packages  map[string][]*Indicator // "eco:name" or hashed key; extensions too, under their marketplace
	Unmatched int                     // indicators of types this version does not match
	Active    int
	system    map[string][]systemEntry // by package name
	fixed     map[string][]string      // "ubuntu:26.10 anacron": repaired versions
	oldImages map[string]bool          // "ubuntu:20.04"
	newImages map[string][]string
}

type cidrIndicator struct {
	net *net.IPNet
	in  *Indicator
}

// NewSet indexes a validated feed. Revoked and expired indicators are left out.
func NewSet(f *Feed, now time.Time) *Set {
	s := &Set{Serial: f.Serial, Tier: f.Tier, salt: f.Salt, hosts: map[string]*Indicator{},
		ips: map[string]*Indicator{}, packages: map[string][]*Indicator{},
		system: map[string][]systemEntry{}, fixed: map[string][]string{}, oldImages: map[string]bool{}, newImages: map[string][]string{}}
	for i := range f.Indicators {
		in := &f.Indicators[i]
		if in.Revoked || (!in.Expires.IsZero() && !now.Before(in.Expires)) {
			continue
		}
		hashed := in.MatchForm == "hashed"
		switch {
		case in.Type == TypeDest && hashed:
			// A hashed dest may be a host or an IP: index under both.
			s.hosts[in.Match.SHA256] = in
			s.ips[in.Match.SHA256] = in
		case in.Type == TypeDest && in.Match.Host != "":
			s.hosts[in.Match.Host] = in
		case in.Type == TypeDest:
			_, n, _ := net.ParseCIDR(in.Match.IPCIDR)
			s.cidrs = append(s.cidrs, cidrIndicator{n, in})
		case in.Type == TypeExtension && in.Match.Ecosystem != StoreVSCode && in.Match.Ecosystem != StoreOpenVSX:
			s.Unmatched++
			continue
		case (in.Type == TypePackage || in.Type == TypeExtension) && hashed:
			s.packages[in.Match.SHA256] = append(s.packages[in.Match.SHA256], in)
		case in.Type == TypePackage || in.Type == TypeExtension:
			k := in.Match.Ecosystem + ":" + in.Match.Name
			s.packages[k] = append(s.packages[k], in)
		case in.Type == TypeSystemPackage || in.Type == TypeSystemPackageFixed || in.Type == TypeBaseImageOld || in.Type == TypeBaseImageCurrent:
			if !s.addSystem(in) {
				s.Unmatched++
				continue
			}
		default:
			s.Unmatched++
			continue
		}
		s.Active++
	}
	return s
}

// MatchHost checks a destination host or IP, including parent domains:
// an indicator for evil.example matches a.b.evil.example.
func (s *Set) MatchHost(host string) []Hit {
	if s == nil {
		return nil
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	var out []Hit
	if ip := net.ParseIP(strings.Trim(host, "[]")); ip != nil {
		for _, c := range s.cidrs {
			if c.net.Contains(ip) {
				out = append(out, hitOf(c.in))
			}
		}
		if s.salt != "" {
			if in := s.ips[HashValue(s.salt, "dest:ip:"+ip.String())]; in != nil {
				out = append(out, hitOf(in))
			}
		}
		return out
	}
	for h := host; strings.Contains(h, "."); h = h[strings.IndexByte(h, '.')+1:] {
		if in := s.hosts[h]; in != nil {
			out = append(out, hitOf(in))
		}
		if s.salt != "" {
			if in := s.hosts[HashValue(s.salt, "dest:host:"+h)]; in != nil {
				out = append(out, hitOf(in))
			}
		}
	}
	return out
}

// MatchPackage checks one package or extension an install command would fetch.
func (s *Set) MatchPackage(p Package) []Hit {
	hits, _ := s.MatchVersions(p, func(bad string) bool {
		// No version pinned in the command means the newest is fetched,
		// which may be a bad one: match.
		return p.Version == "" || p.Version == bad
	})
	return hits
}

// MatchVersions checks a package whose version is known only as far as allows
// tells: whether it could be the bad one. It also returns the bad versions that
// it could be. An indicator without versions means all of them.
func (s *Set) MatchVersions(p Package, allows func(bad string) bool) (out []Hit, bad []string) {
	if s == nil {
		return nil, nil
	}
	k := p.Ecosystem + ":" + p.Name
	cands := s.packages[k]
	if s.salt != "" {
		typ := TypePackage
		if p.Ecosystem == StoreVSCode || p.Ecosystem == StoreOpenVSX {
			typ = TypeExtension
		}
		cands = append(cands[:len(cands):len(cands)], s.packages[HashValue(s.salt, typ+":"+k)]...)
	}
	for _, in := range cands {
		if in.Match.Ecosystem != p.Ecosystem {
			continue
		}
		match := len(in.Match.Versions) == 0
		for _, v := range in.Match.Versions {
			if allows(v) {
				match, bad = true, append(bad, v)
			}
		}
		if match {
			out = append(out, hitOf(in))
		}
	}
	return out, bad
}

func hitOf(in *Indicator) Hit {
	return Hit{IndicatorID: in.ID, Type: in.Type, Action: in.Action, Severity: in.Severity}
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

func sha256Hex(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// Package is one package named in an install command, or one editor
// extension, whose Ecosystem is then its marketplace.
type Package struct {
	Ecosystem, Name, Version string
}

var rePEP503 = regexp.MustCompile(`[-_.]+`)

// NormalizePackage returns the canonical name used in indicators.
func NormalizePackage(eco, name string) string {
	switch eco {
	case "pypi":
		return rePEP503.ReplaceAllString(strings.ToLower(name), "-")
	case "npm", "cargo", "rubygems":
		return strings.ToLower(name)
	}
	return name // go module paths are case-sensitive
}

// installers maps a command prefix to its ecosystem. Longer prefixes first.
var installers = []struct {
	words []string
	eco   string
}{
	{[]string{"python", "-m", "pip", "install"}, "pypi"},
	{[]string{"python3", "-m", "pip", "install"}, "pypi"},
	{[]string{"uv", "pip", "install"}, "pypi"},
	{[]string{"pip", "install"}, "pypi"},
	{[]string{"pip3", "install"}, "pypi"},
	{[]string{"pipx", "install"}, "pypi"},
	{[]string{"uv", "add"}, "pypi"},
	{[]string{"poetry", "add"}, "pypi"},
	{[]string{"npm", "install"}, "npm"},
	{[]string{"npm", "i"}, "npm"},
	{[]string{"npm", "add"}, "npm"},
	{[]string{"npx"}, "npm"},
	{[]string{"yarn", "add"}, "npm"},
	{[]string{"pnpm", "add"}, "npm"},
	{[]string{"pnpm", "install"}, "npm"},
	{[]string{"bun", "add"}, "npm"},
	{[]string{"go", "get"}, "go"},
	{[]string{"go", "install"}, "go"},
	{[]string{"cargo", "add"}, "cargo"},
	{[]string{"cargo", "install"}, "cargo"},
	{[]string{"gem", "install"}, "rubygems"},
}

// Flags whose next word is a value, not a package, per ecosystem. Boolean
// flags differ too: -f is find-links to pip but force to npm.
var valueFlags = map[string]map[string]bool{
	"pypi": set("-r", "--requirement", "-c", "--constraint", "-e", "--editable", "-i", "--index-url",
		"--extra-index-url", "-f", "--find-links", "-t", "--target", "--prefix", "--python", "--group", "--source"),
	"npm":      set("--registry", "--prefix", "--tag", "-w", "--workspace"),
	"go":       set("-modfile"),
	"cargo":    set("--version", "--vers", "--git", "--path", "--registry", "--root", "--branch", "--tag", "--rev", "--features", "-F"),
	"rubygems": set("-v", "--version", "-s", "--source", "-i", "--install-dir"),
}

func set(words ...string) map[string]bool {
	m := make(map[string]bool, len(words))
	for _, w := range words {
		m[w] = true
	}
	return m
}

var reShellSplit = regexp.MustCompile(`&&|\|\||[;|&\n()]`)

// joinLines undoes shell line continuations, so that an install command
// written over several lines is read as one.
func joinLines(cmd string) string {
	return strings.NewReplacer("\\\r\n", " ", "\\\n", " ").Replace(cmd)
}

// PackagesInCommand finds packages named in install commands inside a shell
// command line. It is a tripwire like the rest of the rules: an obfuscated
// command will get past it.
func PackagesInCommand(cmd string) []Package {
	var out []Package
	for _, part := range reShellSplit.Split(joinLines(cmd), -1) {
		words := strings.Fields(part)
		for len(words) > 0 && (words[0] == "sudo" || strings.Contains(words[0], "=")) {
			words = words[1:] // sudo, VAR=value prefixes
		}
		for _, ins := range installers {
			if len(words) < len(ins.words) || !prefix(words, ins.words) {
				continue
			}
			out = append(out, parseArgs(ins.eco, words[len(ins.words):])...)
			break
		}
	}
	return out
}

func prefix(words, p []string) bool {
	for i, w := range p {
		if words[i] != w {
			return false
		}
	}
	return true
}

func parseArgs(eco string, args []string) []Package {
	var out []Package
	for i := 0; i < len(args); i++ {
		a := strings.Trim(args[i], `"'`)
		if strings.HasPrefix(a, "-") {
			if valueFlags[eco][a] {
				i++
			}
			continue
		}
		if p, ok := parsePackage(eco, a); ok {
			out = append(out, p)
		}
	}
	return out
}

var rePipSpec = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]*\])?\s*(?:(==|===)\s*([A-Za-z0-9.+!_-]+)|[<>=!~].*)?$`)

func parsePackage(eco, a string) (Package, bool) {
	if a == "" || strings.Contains(a, "://") || strings.HasPrefix(a, ".") || strings.HasPrefix(a, "/") || strings.HasPrefix(a, "~") {
		return Package{}, false // local paths and URLs are not registry packages
	}
	var name, ver string
	switch eco {
	case "pypi":
		m := rePipSpec.FindStringSubmatch(a)
		if m == nil {
			return Package{}, false
		}
		name, ver = m[1], m[4]
	case "npm":
		// name, name@ver, @scope/name, @scope/name@ver
		at := strings.LastIndexByte(a, '@')
		if at > 0 {
			name, ver = a[:at], a[at+1:]
		} else {
			name = a
		}
		if strings.HasPrefix(name, "@") != strings.Contains(name, "/") || strings.Count(name, "/") > 1 {
			return Package{}, false // git or path specs
		}
		if ver == "latest" {
			ver = ""
		}
	case "go":
		name, ver, _ = strings.Cut(a, "@")
		if ver == "latest" {
			ver = ""
		}
		if !strings.Contains(name, ".") {
			return Package{}, false // std or local packages
		}
	case "cargo", "rubygems":
		name, ver, _ = strings.Cut(a, "@")
	}
	if name == "" {
		return Package{}, false
	}
	return Package{Ecosystem: eco, Name: NormalizePackage(eco, name), Version: ver}, true
}
