// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package rules

import (
	"cmp"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/aiaiowe/sensor/internal/shell"
)

// Short options that take a value, which may follow without a space.
const (
	curlValues = "AbcCdDeEFHKmoPQrtTuUwxXyYz"
	wgetValues = "aABDeiIloOPQRtTUwX"
	httpValues = "aAops" // HTTPie
	ariaValues = "dijklMmosTtUx"
	bsdValues  = "BioNSTw" // fetch
)

// downloads lists the files that curl, wget and their like are told to write.
func downloads(c *shell.Command) (out []shell.Word) {
	wget := c.Name() == "wget"
	values, aria, pie := curlValues, c.Name() == "aria2c", false
	switch c.Name() {
	case "wget":
		values = wgetValues
	case "http", "https":
		values, pie = httpValues, true
	case "aria2c":
		values = ariaValues
	case "fetch":
		values = bsdValues
	}
	var names, extra, urls []string // -o, logs and the like
	dir, cut := "", 0
	last := aria || c.Name() == "fetch" // the name comes from the address
	forced, flat, host, none := false, false, true, false
	// A long option, which may be cut short.
	long := func(t, name string, least int) (v string, eq, ok bool) {
		t, v, eq = strings.Cut(t, "=")
		return v, eq, len(t) >= least && strings.HasPrefix(name, t)
	}
	for i := 1; i < len(c.Args); i++ {
		t := c.Args[i].Text
		next := func() string {
			if i+1 < len(c.Args) {
				i++
				return c.Args[i].Text
			}
			return ""
		}
		is := func(name string, least int) (string, bool) {
			v, eq, ok := long(t, name, least)
			if ok && !eq {
				v = next()
			}
			return v, ok
		}
		if k, v, ok := strings.Cut(t, ":"); strings.EqualFold(k, "-outfile") { // PowerShell
			if !ok {
				v = next()
			}
			names = append(names, v)
			continue
		}
		if strings.HasPrefix(t, "--") {
			if wget {
				if v, ok := is("--output-document", 10); ok {
					names = append(names, v)
				} else if v, ok := is("--directory-prefix", 5); ok {
					dir = v
				} else if v, ok := is("--output-file", 10); ok {
					extra = append(extra, v)
				} else if v, ok := is("--append-output", 5); ok {
					extra = append(extra, v)
				} else if v, ok := is("--save-cookies", 8); ok {
					extra = append(extra, v)
				} else if v, ok := is("--cut-dirs", 5); ok {
					cut, _ = strconv.Atoi(v)
				} else if v, ok := is("--execute", 5); ok {
					wgetSetting(v, &names, &dir)
				} else if _, _, ok := long(t, "--force-directories", 5); ok {
					forced = true
				} else if _, _, ok := long(t, "--spider", 4); ok {
					none = true
				} else if _, _, ok := long(t, "--recursive", 6); ok || strings.HasPrefix("--mirror", t) && len(t) > 3 || t == "--page-requisites" {
					forced = forced || !flat
				} else if t == "--no-host-directories" {
					host = false
				} else if t == "--no-directories" {
					flat = true
				}
				continue
			}
			switch name, _, _ := strings.Cut(t, "="); name {
			case "--output-dir", "--dir":
				dir, _ = is(name, len(name))
			case "--download":
				last = last || pie
			case "--output", "--out":
				v, _ := is(name, len(name))
				names = append(names, v)
			case "--dump-header", "--cookie-jar", "--stderr", "--trace", "--trace-ascii", "--etag-save", "--libcurl", "--alt-svc", "--hsts":
				v, _ := is(name, len(name))
				extra = append(extra, v)
			case "--remote-name", "--remote-name-all":
				last = true
			case "--url":
				v, _ := is(name, len(name))
				urls = append(urls, v)
			}
			continue
		}
		if len(t) < 2 || t[0] != '-' {
			urls = append(urls, t)
			continue
		}
		for k := 1; k < len(t); k++ { // -sSLo x, -ox
			b := t[k]
			if wget && b == 'n' { // -nH, -nv
				if k++; k < len(t) {
					host, flat = host && t[k] != 'H', flat || t[k] == 'd'
				}
				continue
			}
			if !strings.ContainsRune(values, rune(b)) {
				last = last || !wget && b == 'O'
				forced = forced || wget && (b == 'x' || b == 'r' || b == 'm' || b == 'p')
				last = last || pie && b == 'd'
				continue
			}
			v := t[k+1:]
			if v == "" {
				v = next()
			}
			switch {
			case b == 'O' && wget, b == 'o' && !wget:
				names = append(names, v)
			case b == 'P' && wget, b == 'd' && aria:
				dir = v
			case wget && (b == 'o' || b == 'a'), values == curlValues && (b == 'c' || b == 'D'):
				extra = append(extra, v)
			case wget && b == 'e':
				wgetSetting(v, &names, &dir)
			}
			break
		}
	}
	if none {
		names, urls = nil, nil
	}
	put := func(f, shown string) {
		if f != "" && f != "-" && len(f) <= maxName && !slices.ContainsFunc(out, func(w shell.Word) bool { return w.Text == f }) {
			out = append(out, shell.Word{Text: f, Shown: shown})
		}
	}
	in := func(f string) string { // curl -o below --output-dir
		if wget || dir == "" || f == "-" || strings.HasPrefix(f, "/") {
			return f
		}
		return path.Join(dir, f)
	}
	for _, f := range extra {
		put(f, "")
	}
	for _, f := range names {
		if !strings.Contains(f, "#") || wget {
			put(in(f), "")
			continue
		}
		for _, u := range urls {
			// A part before the @ is of the login, and nobody needs to see it.
			site := u
			if _, r, ok := strings.Cut(u, "://"); ok {
				site = r
			}
			site, _, _ = strings.Cut(site, "/")
			secret := len(reURLSet.FindAllString(site[:strings.LastIndexByte(site, '@')+1], -1))
			for _, x := range expandURL(u) {
				name := func(from int) string {
					return in(reURLPart.ReplaceAllStringFunc(f, func(m string) string {
						if n, _ := strconv.Atoi(m[1:]); n > from && n < len(x) {
							return x[n]
						}
						return m
					}))
				}
				if secret == 0 {
					put(name(0), "")
				} else {
					put(name(0), name(secret))
				}
			}
		}
	}
	if (wget || values != curlValues) && len(names) > 0 || !wget && !last {
		return out
	}
	for _, u := range urls {
		scheme, rest, ok := strings.Cut(u, "://")
		if !ok {
			rest = scheme
		}
		site, _, slash := strings.Cut(rest, "/")
		if !slash || !ok && !strings.ContainsAny(site, ".:") && site != "localhost" {
			continue
		}
		all := [][]string{{u}}
		if !wget {
			all = expandURL(u)
		}
		for _, x := range all {
			_, p, ok := strings.Cut(x[0], "://")
			if !ok {
				p = x[0]
			}
			p, _, _ = strings.Cut(p, "#")
			p, _, _ = strings.Cut(p, "?")
			if strings.HasSuffix(p, "/") {
				continue
			}
			// Without the login, which may hold %40 for an @.
			from, more, _ := strings.Cut(p, "/")
			p = from[strings.LastIndexByte(from, '@')+1:] + "/" + more
			if d, err := url.PathUnescape(p); err == nil && wget { // curl keeps %73
				p = d
			}
			name := path.Base(p)
			if forced && !flat {
				parts := strings.Split(p, "/")
				dirs := parts[1 : len(parts)-1]
				dirs = dirs[min(max(cut, 0), len(dirs)):]
				if host {
					dirs = append([]string{parts[0]}, dirs...)
				}
				name = path.Join(append(slices.Clone(dirs), name)...)
			}
			put(path.Join(dir, name), "")
		}
	}
	return out
}

// wgetSetting reads a line of .wgetrc given with -e.
func wgetSetting(s string, names *[]string, dir *string) {
	k, v, _ := strings.Cut(s, "=")
	v = strings.TrimSpace(v)
	switch strings.NewReplacer("_", "", "-", "", " ", "").Replace(strings.ToLower(k)) {
	case "outputdocument":
		*names = append(*names, v)
	case "dirprefix":
		*dir = v
	}
}

var (
	reURLPart = regexp.MustCompile(`#\d+`)
	reURLSet  = regexp.MustCompile(`\{([^{}]*)\}|\[([^\[\]]*)\]`)
)

// maxURLs bounds how many addresses one pattern of curl stands for here.
const maxURLs = 64

// maxName is the longest path that a system takes.
const maxName = 4096

// expandURL writes out what curl makes of a{b,c}d. In each result the address
// comes first, and then what each part became.
func expandURL(u string) [][]string {
	out := [][]string{{u}}
	for {
		at := reURLSet.FindStringSubmatchIndex(out[0][0])
		if at == nil || len(out) > maxURLs {
			return out
		}
		var next [][]string
		for _, x := range out {
			m := reURLSet.FindStringSubmatchIndex(x[0])
			if m == nil {
				return out
			}
			var set []string
			if m[2] >= 0 {
				set = strings.Split(x[0][m[2]:m[3]], ",")
			} else {
				from, to, _ := strings.Cut(x[0][m[4]:m[5]], "-")
				to, _, _ = strings.Cut(to, ":")
				if len(from) == 1 && len(to) == 1 && from <= to {
					for b := from[0]; b <= to[0] && len(set) < maxURLs; b++ {
						set = append(set, string(rune(b)))
					}
				} else {
					set = []string{from}
				}
			}
			for _, v := range set {
				y := append(slices.Clone(x), v)
				y[0] = x[0][:m[0]] + v + x[0][m[1]:]
				next = append(next, y)
			}
		}
		out = next
	}
}

// gitMove is git mv as the mv that it does, or nil.
func gitMove(c *shell.Command) *shell.Command {
	if c.Name() != "git" {
		return nil
	}
	dir := ""
	for i := 1; i < len(c.Args); i++ {
		switch t := c.Args[i].Text; {
		case t == "-C" && i+1 < len(c.Args):
			i++
			dir = shell.Join(dir, c.Args[i].Text)
		case t == "-c":
			i++
		case t == "--git-dir" || t == "--work-tree" || t == "--namespace" || t == "--exec-path":
			i++
		case strings.HasPrefix(t, "-"):
		case t == "mv":
			d := *c
			d.Args = slices.Clone(c.Args[i:])
			d.Dir = cmp.Or(shell.Join(c.Dir, dir), c.Dir)
			return &d
		default:
			return nil
		}
	}
	return nil
}
