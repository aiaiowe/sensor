// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package intel

import (
	"path"
	"regexp"
	"slices"
	"strings"
)

// Entries about Linux system packages and base images. A sensor that does not
// know a type skips it, but refuses a whole feed over a field that it does not
// know. So what is bad and what is good are entries of their own, with no
// field that older sensors lack.
const (
	// TypeSystemPackage lists backdoored versions of a distribution's
	// package. Ecosystem is "ubuntu:26.10", or a code name for the release.
	TypeSystemPackage = "system_package"
	// TypeSystemPackageFixed lists the versions that repaired it there.
	TypeSystemPackageFixed = "system_package_fixed"
	// TypeBaseImageOld lists releases of a container image that get no more
	// fixes. Ecosystem is "docker".
	TypeBaseImageOld = "base_image_old"
	// TypeBaseImageCurrent lists releases of it to use instead, best first.
	TypeBaseImageCurrent = "base_image_current"
)

// Distro is a Linux distribution release: ID "ubuntu", Names "26.10" and
// "stonking". The zero value is unknown.
type Distro struct {
	ID    string
	Names []string
}

// Host stands for the distribution of this machine, which the caller looks up
// only if it matters.
var Host = Distro{ID: "host"}

// HasSystem reports whether the feed lists any version of a system package.
func (s *Set) HasSystem(name string) bool { return s != nil && len(s.system[name]) > 0 }

// SystemPackage is one package of an install command.
type SystemPackage struct {
	Family  string // deb, rpm or apk
	Name    string
	Version string // may be a pattern for apt, such as 2.3-*
	Distro  Distro
	// Refreshed: the package list was fetched before, by the same command,
	// so the newest version is what gets installed.
	Refreshed bool
	// Named: the command installs nothing unless it names a version.
	Named bool
}

var families = map[string]string{
	"debian": "deb", "ubuntu": "deb", "kali": "deb", "raspbian": "deb", "devuan": "deb", "linuxmint": "deb", "pop": "deb",
	"alpine": "apk", "wolfi": "apk", "chainguard": "apk",
	"fedora": "rpm", "rhel": "rpm", "centos": "rpm", "rocky": "rpm", "almalinux": "rpm", "ol": "rpm", "amzn": "rpm",
	"opensuse": "rpm", "opensuse-tumbleweed": "rpm", "opensuse-leap": "rpm", "sles": "rpm",
}

type manager struct {
	family string
	verbs  []string
	// some are verbs that install a package only if it is named in a certain
	// way, such as "upgrade name=version".
	some  []string
	fetch []string // verbs that refresh the package list
	fresh bool     // refreshes it without being told
	flags map[string]bool
}

var (
	aptGet = manager{family: "deb", verbs: []string{"install", "reinstall", "satisfy"}, fetch: []string{"update"},
		some:  []string{"upgrade", "dist-upgrade", "full-upgrade", "safe-upgrade", "remove", "purge", "autoremove", "autopurge", "build-dep"},
		flags: set("-o", "--option", "-c", "--config-file", "-t", "--target-release", "--default-release", "-a", "--host-architecture", "--with-source")}
	dnf = manager{family: "rpm", fresh: true,
		verbs: []string{"install", "in", "reinstall", "downgrade", "localinstall", "install-n", "install-na", "install-nevra", "swap", "do"},
		some:  []string{"upgrade", "up", "update", "upgrade-minimal", "update-minimal", "distro-sync", "distribution-synchronization", "upgrade-to", "update-to"},
		flags: set("-c", "--config", "--repo", "--repoid", "--enablerepo", "--disablerepo", "--enable-repo", "--disable-repo", "--from-repo", "--setopt", "-x", "--exclude",
			"--installroot", "--releasever", "--forcearch", "--comment", "--advisory", "--advisories", "-d", "--debuglevel", "-e", "--errorlevel")}
	managers = map[string]manager{
		"apt": aptGet, "apt-get": aptGet, "aptitude": aptGet,
		"apk": {family: "apk", verbs: []string{"add"}, some: []string{"upgrade"}, fetch: []string{"update"},
			flags: set("-t", "--virtual", "-X", "--repository", "-p", "--root", "--arch", "--keys-dir", "--repositories-file", "--cache-dir", "--cache-max-age", "--wait", "--progress-fd", "--timeout")},
		"dnf": dnf, "dnf5": dnf, "yum": dnf, "microdnf": dnf,
		"zypper": {family: "rpm", fresh: true, verbs: []string{"install", "in"}, some: []string{"update", "up", "dist-upgrade", "dup"},
			flags: set("-c", "--config", "-r", "--repo", "--from", "-t", "--type", "--root", "--installroot", "--reposd-dir", "--cache-dir", "--releasever", "-p", "--plus-repo")},
	}
	// looks are verbs that change nothing, whatever follows.
	looks = set("search", "se", "show", "info", "if", "list", "ls", "policy", "madison", "depends", "rdepends", "why", "why-not", "changelog", "download",
		"source", "repoquery", "provides", "whatprovides", "what-provides", "wp", "check-update", "fetch", "help")
)

var (
	// tries only say what would happen.
	tries  = set("--simulate", "--dry-run", "--just-print", "--recon", "--no-act", "--print-uris", "--assumeno")
	reTry  = regexp.MustCompile(`^-[yqVfmu]*s[yqVfmu]*$`)
	reNot  = regexp.MustCompile(`(?i)=(?:0|no|false|off|without|disable)$|^--no-(?:simulate|dry-run|just-print|recon)$`)
	reFull = regexp.MustCompile(`^-[yqVfm]*U[yqVfm]*$`) // apt's --update
)

// SystemScan finds system packages in the commands that run in one place, in
// order.
type SystemScan struct {
	Distro Distro // where they run, as far as known
	// Refreshed: the package list has been fetched.
	Refreshed bool
}

// Manages reports whether a command of this name installs system packages.
func Manages(name string) bool { _, ok := managers[path.Base(name)]; return ok }

// Command reads one command, word by word, and returns what it installs.
func (s *SystemScan) Command(words []string) []SystemPackage {
	if len(words) == 0 {
		return nil
	}
	m, ok := managers[path.Base(words[0])]
	if !ok {
		return nil
	}
	return s.read(m, words[1:])
}

// RunDistro is the distribution of the image in a "docker run": the first word
// that is neither an option nor the value of one.
func RunDistro(words []string) Distro {
	for i, w := range words {
		if i > 0 && w == "run" { // which may also be the value of an option
			if d := runDistro(words[i+1:]); d.ID != "" {
				return d
			}
		}
	}
	return Distro{}
}

func runDistro(words []string) Distro {
	for i := 0; i < len(words); i++ {
		w := words[i]
		switch {
		case !strings.HasPrefix(w, "-"):
			return ImageDistro(w)
		case strings.HasPrefix(w, "--"):
			if !strings.Contains(w, "=") && !runSwitches[w] {
				i++
			}
		default: // -it, or -p80:80, or -itv and then its value
			if rest := strings.TrimLeft(w[1:], "itdPq"); len(rest) == 1 {
				i++
			}
		}
	}
	return Distro{}
}

// runSwitches are the options of "docker run" that take no value.
var runSwitches = set("--", "--detach", "--disable-content-trust", "--init", "--interactive", "--no-healthcheck", "--oom-kill-disable", "--privileged",
	"--publish-all", "--quiet", "--read-only", "--rm", "--sig-proxy", "--tty", "--use-api-socket", "--replace", "--rmi", "--no-hosts", "--no-hostname", "--env-host", "--unsetenv-all", "--read-only-tmpfs", "--tls-verify")

func (s *SystemScan) read(m manager, args []string) (out []SystemPackage) {
	p := SystemPackage{Family: m.family, Distro: s.Distro, Refreshed: s.Refreshed || m.fresh}
	var words []string
	value := map[int]bool{}    // words that may be the value of an option
	named, try := false, false // named: only packages with a version can change what is there
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case !strings.HasPrefix(a, "-"):
			if a != "" {
				value[len(words)] = i > 0 && strings.HasPrefix(args[i-1], "-") && !strings.Contains(args[i-1], "=")
				words = append(words, a)
			}
		case tries[a] || a == "-s" && m.family == "apk" || m.family == "deb" && reTry.MatchString(a):
			try = true
		case m.family == "deb" && a == "--only-upgrade":
			named = true
		case m.family == "apk" && (a == "--no-cache" || a == "-U" || a == "--update-cache" || a == "--update"),
			m.family == "deb" && (a == "--update" || reFull.MatchString(a)):
			p.Refreshed = true
		case m.flags[a]:
			i++
		}
	}
	verb := -1
	for i, a := range words {
		acts := slices.Contains(m.verbs, a) || slices.Contains(m.some, a)
		if acts || verb < 0 && (looks[a] || slices.Contains(m.fetch, a)) {
			if verb = i; acts || !value[i] {
				break
			}
		}
	}
	if verb < 0 || looks[words[verb]] {
		return nil
	}
	does := words[verb]
	if slices.Contains(m.fetch, does) {
		s.Refreshed = true
		return nil
	}
	some := slices.Contains(m.some, does)
	removes := strings.Contains(does, "remove") || strings.Contains(does, "purge")
	add := func(name, version string) {
		if name != "" && reSystemName.MatchString(name) {
			q := p
			q.Name, q.Version, q.Named = name, version, named || some && !removes
			out = append(out, q)
		}
	}
	for i, a := range words {
		if i == verb || strings.ContainsAny(a, "/$") && !strings.Contains(a, "=") && m.family != "deb" {
			continue // a path or a variable
		}
		switch m.family {
		case "deb":
			if does == "satisfy" {
				for _, g := range reRelation.FindAllStringSubmatch(a, -1) {
					v := g[3]
					if g[2] != "=" {
						v = ""
					}
					add(g[1], v)
				}
				continue
			}
			if n, _, ok := strings.Cut(a, "/"); ok { // name/release
				if n == "" || strings.HasPrefix(n, ".") || strings.HasSuffix(a, ".deb") {
					continue
				}
				a = n
			}
			name, version, _ := strings.Cut(a, "=")
			name, _, _ = strings.Cut(name, ":") // an architecture
			plus := strings.TrimSuffix(name, "+")
			if strings.HasSuffix(a, "-") || removes && plus == name {
				continue
			}
			if !removes {
				add(name, version)
			}
			if plus != name { // asks for name, unless there is a package called that
				add(plus, version)
			}
		case "apk":
			name, version := splitApk(a)
			name, _, _ = strings.Cut(name, "@") // name@repository
			add(name, version)
		case "rpm":
			if g := reRelation2.FindStringSubmatch(a); g != nil {
				if strings.Trim(g[2], "=") != "" {
					g[3] = ""
				}
				add(reRpmArch.ReplaceAllString(g[1], ""), g[3])
				continue
			}
			a = reRpmArch.ReplaceAllString(reEpoch.ReplaceAllString(a, ""), "")
			add(a, "")
			// Where the name ends and the version starts is a guess.
			for k := range a {
				if a[k] == '-' && reVersion.MatchString(a[k+1:]) {
					add(a[:k], a[k+1:])
				}
			}
		}
	}
	if try && !slices.ContainsFunc(args, reNot.MatchString) {
		return nil
	}
	return out
}

var (
	reSystemName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.+_-]*$`)
	reApkSpec    = regexp.MustCompile(`^([^=<>~]+)(==?|~=?|=~)([^<>=~]+)$`)
	reRpmArch    = regexp.MustCompile(`\.(?:x86_64|x86_64_v\d|aarch64|noarch|i[3-6]86|s390x|ppc64le|armv7hl|riscv64|src)$`)
	reVersion    = regexp.MustCompile(`^(?:\d+:)?\d[^-]*(?:-[^-]+)?$`)
	// reRelation is one part of what "apt satisfy" takes, reRelation2 of
	// what zypper and dnf take.
	reRelation  = regexp.MustCompile(`([A-Za-z0-9][A-Za-z0-9.+-]*)(?::[a-z0-9]+)?\s*(?:\(\s*([<>=]+)\s*([^)\s]+)\s*\))?`)
	reRelation2 = regexp.MustCompile(`^([^=<>\s]+)\s*([=<>]+)\s*(\S+)$`)
	reEpoch     = regexp.MustCompile(`^\d+:`)
	reRebuild   = regexp.MustCompile(`\+b\d+$`)
	reEcoValue  = regexp.MustCompile(`^[a-z0-9][a-z0-9.:_-]*$`)
)

func splitApk(a string) (name, version string) {
	if m := reApkSpec.FindStringSubmatch(a); m != nil {
		if m[2] == "=" || m[2] == "==" {
			return m[1], m[3]
		}
		return m[1], m[3] + "*" // about this version
	}
	if i := strings.IndexAny(a, "<>=~@"); i >= 0 {
		a = a[:i]
	}
	return a, ""
}

// plainVersion drops what does not change the source: an epoch and Debian's
// mark for a rebuild.
func plainVersion(v string) string {
	return reRebuild.ReplaceAllString(reEpoch.ReplaceAllString(v, ""), "")
}

// ImageDistro is the distribution that an image reference names, or unknown.
func ImageDistro(ref string) Distro {
	name, tag := SplitImage(ref)
	id := map[string]string{"kalilinux/kali-rolling": "kali", "kalilinux/kali-last-release": "kali", "rockylinux": "rocky", "rockylinux/rockylinux": "rocky",
		"amazonlinux": "amzn", "oraclelinux": "ol", "opensuse/tumbleweed": "opensuse-tumbleweed", "opensuse/leap": "opensuse-leap", "devuan/devuan": "devuan"}[name]
	if id == "" && families[name] != "" {
		id = name
	}
	if id == "" {
		return Distro{}
	}
	d := Distro{ID: id}
	first, _, _ := strings.Cut(tag, "-") // bookworm-slim, stonking-20261201
	if id == "kali" {
		first = "kali-rolling"
	}
	if first != "" {
		d.Names = releaseNames(first)
	}
	return d
}

// releaseNames adds "3.23" to "3.23.8".
func releaseNames(v string) []string {
	out := []string{v}
	if p := strings.Split(v, "."); len(p) > 2 {
		out = append(out, strings.Join(p[:2], "."))
	}
	return out
}

// OSRelease reads the text of an os-release file.
func OSRelease(text string) Distro {
	kv := map[string]string{}
	for _, l := range strings.Split(text, "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(l), "="); ok {
			kv[k] = strings.ToLower(strings.Trim(v, `"'`))
		}
	}
	d := Distro{ID: kv["ID"]}
	if v := kv["VERSION_ID"]; v != "" {
		d.Names = releaseNames(v)
	}
	if v := kv["VERSION_CODENAME"]; v != "" {
		d.Names = append(d.Names, v)
	}
	return d
}

// SplitImage returns the name of an image without the parts that stand for
// Docker Hub's own images, and its tag. Another registry stays in the name.
func SplitImage(ref string) (name, tag string) {
	name, _, _ = strings.Cut(strings.ToLower(ref), "@")
	if i := strings.LastIndexByte(name, ':'); i > strings.LastIndexByte(name, '/') {
		name, tag = name[:i], name[i+1:]
	}
	for _, p := range []string{"docker.io/", "index.docker.io/", "registry-1.docker.io/", "registry.hub.docker.com/", "mirror.gcr.io/", "public.ecr.aws/docker/"} {
		name = strings.TrimPrefix(name, p)
	}
	return strings.TrimPrefix(name, "library/"), tag
}

type systemEntry struct {
	in     *Indicator
	id     string // the distribution
	family string
	name   string // of the release
}

func (s *Set) addSystem(in *Indicator) bool {
	if in.MatchForm != "plain" {
		return false
	}
	m := in.Match
	switch in.Type {
	case TypeSystemPackage, TypeSystemPackageFixed:
		id, release, _ := strings.Cut(m.Ecosystem, ":")
		if families[id] == "" {
			return false // a distribution that this version does not know
		}
		if in.Type == TypeSystemPackageFixed {
			s.fixed[m.Ecosystem+" "+m.Name] = append(s.fixed[m.Ecosystem+" "+m.Name], m.Versions...)
			return true
		}
		s.system[m.Name] = append(s.system[m.Name], systemEntry{in, id, families[id], release})
	case TypeBaseImageOld:
		if m.Ecosystem != "docker" {
			return false
		}
		for _, v := range m.Versions {
			s.oldImages[m.Name+":"+v] = true
		}
	case TypeBaseImageCurrent:
		if m.Ecosystem != "docker" {
			return false
		}
		s.newImages[m.Name] = m.Versions
	}
	return true
}

func validSystem(in *Indicator) string {
	m := in.Match
	if in.MatchForm != "plain" {
		return "" // kept and counted, like a type of a later version
	}
	if !reEcoValue.MatchString(m.Ecosystem) || m.Name == "" || len(m.Versions) == 0 {
		return "needs an ecosystem, a name and versions"
	}
	return ""
}

// SystemMatch is what the feed says about one package.
type SystemMatch struct {
	Hits  []Hit
	Fixed string // a version that repairs it, if there is one
	// Stale: a repair is out, but the command does not fetch the package
	// list first, so it may install the bad version.
	Stale bool
}

// MatchSystem checks one system package. Only exact versions count: a repaired
// version can sort inside the range of the bad ones.
func (s *Set) MatchSystem(p SystemPackage) (out SystemMatch) {
	if s == nil {
		return out
	}
	for _, e := range s.system[p.Name] {
		if e.family != p.Family {
			continue
		}
		here := e.id == p.Distro.ID && slices.Contains(p.Distro.Names, e.name)
		fixed := s.fixed[e.in.Match.Ecosystem+" "+p.Name]
		want := plainVersion(p.Version)
		pattern := strings.ContainsAny(want, "*?[")
		names := func(v string) bool {
			if pattern {
				ok, _ := path.Match(want, plainVersion(v))
				return ok
			}
			v = plainVersion(v)
			if p.Family == "rpm" && !strings.Contains(want, "-") { // no release given
				v, _, _ = strings.Cut(v, "-")
			}
			return want == v
		}
		if want == "" && p.Named || want != "" && !slices.ContainsFunc(e.in.Match.Versions, names) {
			continue
		}
		bad := false
		switch {
		case want != "" && !pattern:
			bad = true // named: on any distribution
		case !here:
			continue
		case len(fixed) == 0 || want != "" && !slices.ContainsFunc(fixed, names):
			bad = true // the newest one that fits is bad
		case !p.Refreshed:
			out.Stale = true
		}
		if len(fixed) > 0 && (out.Fixed == "" || here) {
			out.Fixed = fixed[0]
		}
		if bad {
			h := hitOf(e.in)
			if h.Action == "deny" {
				h.Action = "ask" // a wrong entry must not lock anyone out of a repair
			}
			if !slices.ContainsFunc(out.Hits, func(o Hit) bool { return o.IndicatorID == h.IndicatorID }) {
				out.Hits = append(out.Hits, h)
			}
		}
	}
	if len(out.Hits) > 0 {
		out.Stale = false
	}
	return out
}

// OldImage reports whether an image is a release that gets no more fixes:
// which one, such as "ubuntu:20.04", and which to use instead. release is ""
// if it is not.
func (s *Set) OldImage(ref string) (release, use string) {
	if s == nil || len(s.oldImages) == 0 {
		return "", ""
	}
	name, tag := SplitImage(ref)
	tag, _, _ = strings.Cut(tag, "-")
	for v := strings.TrimPrefix(tag, "v"); v != ""; v = v[:max(strings.LastIndexByte(v, '.'), 0)] { // 3.21.3 is a 3.21
		if s.oldImages[name+":"+v] {
			if n := s.newImages[name]; len(n) > 0 {
				use = name + ":" + n[0]
			}
			return name + ":" + v, use
		}
	}
	return "", ""
}
