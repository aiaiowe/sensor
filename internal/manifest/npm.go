// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package manifest

import (
	"encoding/json"
	"net/url"
	"regexp"
	"strings"
)

// npmDeps are the objects of package.json that list packages, wherever they
// stand: also under "pnpm" or "workspaces".
var npmDeps = map[string]bool{"dependencies": true, "devDependencies": true, "optionalDependencies": true, "peerDependencies": true,
	"overrides": true, "resolutions": true, "catalog": true}

func (c *Contents) packageJSON(text string) bool {
	var doc map[string]any
	if json.Unmarshal([]byte(text), &doc) != nil {
		return false
	}
	if p := str(doc, "packageManager"); p != "" { // corepack fetches it
		name, v, _ := strings.Cut(p, "@")
		v, _, _ = strings.Cut(v, "+")
		c.add(name, Spec{exact, v})
	}
	c.npmObject(doc, 0)
	return true
}

func (c *Contents) npmObject(m map[string]any, depth int) {
	for k, v := range m {
		x, ok := v.(map[string]any)
		switch {
		case !ok || depth > maxDepth:
		case npmDeps[k]:
			c.npmList(x, depth)
		case k == "catalogs":
			for _, y := range x {
				if y, ok := y.(map[string]any); ok {
					c.npmList(y, depth)
				}
			}
		default:
			c.npmObject(x, depth+1)
		}
	}
}

// npmList reads names and the versions beside them. An override can hold
// overrides for what a package brings along.
func (c *Contents) npmList(m map[string]any, depth int) {
	for k, v := range m {
		if k == "." { // read with the name above it
			continue
		}
		switch v := v.(type) {
		case string:
			c.npm(npmKey(k), v)
		case map[string]any:
			if s, ok := v["."].(string); ok {
				c.npm(npmKey(k), s)
			}
			if depth < maxDepth {
				c.npmList(v, depth+1)
			}
		}
	}
}

// npmKey is the package that the key of an override names: the last one in
// a>b@1, a/b, **/@s/b or b@^1.
func npmKey(k string) string {
	k = k[strings.LastIndexByte(k, '>')+1:]
	if i := strings.LastIndexByte(k, '@'); i > 0 && k[i-1] != '/' {
		k = k[:i]
	}
	p := strings.Split(k, "/")
	if n := len(p); n > 1 && strings.HasPrefix(p[n-2], "@") {
		return p[n-2] + "/" + p[n-1]
	}
	return p[len(p)-1]
}

var (
	reShorthand  = regexp.MustCompile(`^[\w.-]+/[\w.-]+(?:#.*)?$`)
	reNPMVersion = regexp.MustCompile(`^(?:[\^~<>=v\s]*\d|\*|[xX]$)`)
	forges       = map[string]string{"github:": "https://github.com", "gitlab:": "https://gitlab.com", "bitbucket:": "https://bitbucket.org", "gist:": "https://gist.github.com"}
)

// npm reads what npm, yarn, pnpm and bun allow beside a name.
func (c *Contents) npm(name, spec string) {
	spec = strings.TrimSpace(spec)
	if s, ok := strings.CutPrefix(spec, "patch:"); ok { // patch:name@npm%3A1.2.3#file
		s, _, _ = strings.Cut(s, "#")
		if u, err := url.PathUnescape(s); err == nil {
			s = u
		}
		if i := strings.IndexByte(s[min(1, len(s)):], '@'); i >= 0 {
			c.npm(s[:i+1], s[i+2:])
		}
		return
	}
	if len(spec) > 4 && strings.EqualFold(spec[:4], "npm:") {
		s := spec[4:]
		if spec = s; !reNPMVersion.MatchString(s) { // another package under this name
			name, spec = s, ""
			if i := strings.LastIndexByte(s, '@'); i > 0 {
				name, spec = s[:i], s[i+1:]
			}
		}
	}
	for p, u := range forges {
		if strings.HasPrefix(spec, p) {
			c.url(u)
			return
		}
	}
	switch {
	case strings.Contains(spec, "://") || reSCP.MatchString(spec):
		c.tarball(spec)
	case reShorthand.MatchString(spec) && spec[0] != '.':
		c.url("https://github.com")
	case strings.HasPrefix(spec, "$"), strings.HasPrefix(spec, "."), strings.HasPrefix(spec, "/"), strings.HasPrefix(spec, "~/"),
		strings.Contains(spec, ":"): // file:, link:, portal:, workspace:, catalog:, jsr:
	default:
		c.add(name, Spec{npm, spec})
	}
}

func (c *Contents) npmLock(text string) bool {
	// Read by exact names, as npm does: Go takes "Link" for "link" otherwise.
	var doc map[string]any
	if json.Unmarshal([]byte(text), &doc) != nil {
		return false
	}
	pkgs, _ := doc["packages"].(map[string]any)
	c.Full = len(pkgs) > 0
	places := map[string]int{}
	for p, v := range pkgs {
		x, _ := v.(map[string]any)
		for _, k := range []string{"dependencies", "optionalDependencies", "peerDependencies", "devDependencies"} {
			if wants, _ := x[k].(map[string]any); p != "" {
				w := Contents{seen: map[any]bool{}, eco: c.eco}
				w.npmList(wants, maxDepth)
				c.Wants = append(c.Wants, w.Deps...)
			}
		}
		i := strings.LastIndex(p, "node_modules/")
		if i < 0 || x["link"] == true {
			continue // a folder of the project
		}
		name := cmpOr(str(x, "name"), p[i+len("node_modules/"):])
		if places[name]++; places[name] == 2 {
			if c.Twice == nil {
				c.Twice = map[string]bool{}
			}
			c.Twice[name] = true
		}
		c.locked(name, x)
	}
	old, _ := doc["dependencies"].(map[string]any)
	return c.npmLockOld(old, 0)
}

// npmLockOld reads the tree that lockfiles held up to version 2.
func (c *Contents) npmLockOld(m map[string]any, depth int) bool {
	if depth > maxDepth {
		return false
	}
	for name, v := range m {
		x, _ := v.(map[string]any)
		c.locked(name, x)
		if below, _ := x["dependencies"].(map[string]any); !c.npmLockOld(below, depth+1) {
			return false
		}
	}
	return true
}

func (c *Contents) locked(name string, x map[string]any) {
	c.tarball(str(x, "resolved"))
	if v := str(x, "version"); v != "" {
		c.npm(name, v)
	}
}

// yarnLock reads both forms of yarn.lock.
func (c *Contents) yarnLock(text string) {
	name, skip := "", false
	c.oddEscapes(text)
	for l := range strings.Lines(text) {
		l = strings.TrimRight(l, " \r\n")
		if l == "" || l[0] == '#' {
			continue
		}
		if l[0] != ' ' {
			if strings.HasSuffix(l, "}") { // an entry in one line
				c.odd(l)
			}
			first, _, _ := strings.Cut(strings.TrimPrefix(l, "? "), ",")
			first = strings.Trim(first, `"': `)
			name, skip = "", false
			if i := strings.IndexByte(first[min(1, len(first)):], '@'); i >= 0 {
				spec := first[i+2:]
				name = first[:i+1]
				skip = strings.HasPrefix(spec, "workspace:") || strings.HasPrefix(spec, "link:") || strings.HasPrefix(spec, "portal:") || strings.HasPrefix(spec, "file:")
				if s, ok := strings.CutPrefix(spec, "npm:"); ok && !reNPMVersion.MatchString(s) {
					name = s
					if j := strings.LastIndexByte(s, '@'); j > 0 {
						name = s[:j]
					}
				}
			}
			continue
		}
		k, v, _ := strings.Cut(strings.TrimLeft(l, " "), " ")
		if len(l)-len(strings.TrimLeft(l, " ")) != 2 {
			continue // the dependencies of this package
		}
		v = strings.Trim(v, `"' `)
		switch strings.Trim(k, `"':`) {
		case "version":
			if !skip && name != "" {
				c.add(name, Spec{exact, v})
			}
		case "resolved":
			c.tarball(v)
		case "resolution":
			if i := strings.IndexByte(v[min(1, len(v)):], '@'); i >= 0 && !skip {
				c.npm(v[:i+1], v[i+2:])
			}
		}
	}
}

var (
	reToken   = regexp.MustCompile(`(?:^|[\s'"/(])((?:@[\w.~-]+/)?[\w.~-]+)@(?:npm:)?(\d[\w.+-]*)`)
	reFullURL = regexp.MustCompile(`(?:[a-z]+\+)?(?:https?|ssh|git)://[^\s"'<>,}]+`)
	// reDeprecated is a message to people in the lockfile of pnpm.
	reDeprecated = regexp.MustCompile(`(?m)^ +deprecated: [^|>\n][^\n]*`)
	reTokenOld   = regexp.MustCompile(`(?m)^\s+/((?:@[\w.~-]+/)?[\w.~-]+)/(\d[\w.+-]*)`)
	reYAMLPair   = regexp.MustCompile(`["']?((?:@[\w.~-]+/)?[\w.~*/@>^-]+)(?:["']\s*:\s*|\s*:\s+)["']?([^"'\s,{}#][^"',}#\n]*)`)
	reJSONPair   = regexp.MustCompile(`\\?["']((?:@[\w.~-]+/)?[\w.~-]+)\\?["']\s*:\s*\\?["']([^"'\\\n]*)\\?["']`)
	reSetPair    = regexp.MustCompile(`(?:[dD]ependencies|overrides|resolutions)(?:\.|\[)\\?["']?((?:@[\w.~-]+/)?[\w~-]+(?:\.js)?)\\?["']?\]?\s*\|?=\s*\\?["']?([^"'\\\s]*)`)
)

// tokens finds every name@version in a lockfile of pnpm or bun.
func (c *Contents) tokens(text string) {
	text = reDeprecated.ReplaceAllString(text, "")
	c.oddEscapes(text)
	for _, re := range []*regexp.Regexp{reToken, reTokenOld} {
		for _, m := range re.FindAllStringSubmatch(text, -1) {
			c.add(m[1], Spec{exact, m[2]})
		}
	}
	for _, u := range reFullURL.FindAllString(text, -1) {
		c.tarball(u)
	}
}

func (c *Contents) pnpmWorkspace(text string) {
	c.oddEscapes(text)
	in, flow := false, strings.HasPrefix(strings.TrimSpace(text), "{") // all of it in one pair of braces
	for l := range strings.Lines(text) {
		if t := strings.TrimSpace(l); t == "" || t[0] == '#' {
			continue
		}
		if l[0] != ' ' && l[0] != '\t' {
			k, rest, _ := strings.Cut(l, ":")
			k = strings.Trim(k, `"' `)
			in, l = flow || k == "catalog" || k == "catalogs" || k == "overrides", cmpIf(flow, l, rest)
		}
		if in || flow {
			for _, m := range reYAMLPair.FindAllStringSubmatch(l, -1) {
				c.npm(npmKey(m[1]), m[2])
			}
		}
	}
}

func cmpIf(yes bool, a, b string) string {
	if yes {
		return a
	}
	return b
}

func (c *Contents) looseNPM(text string) {
	for _, m := range reJSONPair.FindAllStringSubmatch(text, -1) {
		if !fields[m[1]] && (reNPMVersion.MatchString(m[2]) || m[2] == "latest" || strings.HasPrefix(m[2], "npm:")) {
			c.npm(m[1], m[2])
		}
	}
	for _, m := range reSetPair.FindAllStringSubmatch(text, -1) {
		c.npm(m[1], m[2])
	}
	for _, m := range reToken.FindAllStringSubmatch(text, -1) {
		c.add(m[1], Spec{exact, m[2]})
	}
	for _, m := range reTarball.FindAllString(text, -1) {
		c.tarball(m)
	}
}

func (c *Contents) pipfileLock(text string) bool {
	var doc map[string]map[string]any
	if json.Unmarshal([]byte(text), &doc) != nil {
		return false
	}
	for k, m := range doc {
		if k == "_meta" {
			c.addresses(m["sources"])
			continue
		}
		for name, x := range m {
			c.table(name, x, pep440)
		}
	}
	return true
}
