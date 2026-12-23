// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package intel

import (
	"regexp"
	"strings"
)

// Marketplaces an extension indicator names, in its ecosystem field. They
// are separate name spaces: an impostor on Open VSX can carry the exact id
// of an honest extension on the VS Code Marketplace, so an indicator for one
// never matches an install from the other.
const (
	StoreVSCode  = "vscode"  // Microsoft's VS Code Marketplace
	StoreOpenVSX = "openvsx" // Open VSX, and the editors that install from it
)

var reExtension = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]*\.[a-z0-9][a-z0-9._-]*$`)

// editors maps an editor's command name to the marketplace it installs from.
var editors = map[string]string{
	"code":                  StoreVSCode,
	"code-insiders":         StoreVSCode,
	"com.visualstudio.code": StoreVSCode, // flatpak run
	"codium":                StoreOpenVSX,
	"codium-insiders":       StoreOpenVSX,
	"vscodium":              StoreOpenVSX,
	"com.vscodium.codium":   StoreOpenVSX,
	"cursor":                StoreOpenVSX,
	"windsurf":              StoreOpenVSX,
	"antigravity":           StoreOpenVSX,
	"kiro":                  StoreOpenVSX,
	"trae":                  StoreOpenVSX,
	"positron":              StoreOpenVSX,
	"code-server":           StoreOpenVSX,
	"openvscode-server":     StoreOpenVSX,
	"ovsx":                  StoreOpenVSX, // Open VSX's own client: ovsx get
	"cursor.app":            StoreOpenVSX,
	"windsurf.app":          StoreOpenVSX,
	"vscodium.app":          StoreOpenVSX,
	"antigravity.app":       StoreOpenVSX,
	"kiro.app":              StoreOpenVSX,
	"trae.app":              StoreOpenVSX,
	"positron.app":          StoreOpenVSX,
}

// editorStore returns the marketplace behind a command word, or "". An
// editor may be named by path, and a fork's bundle can ship a command that
// is just called code, so the path is read from its start: the first part
// that names an editor decides.
func editorStore(word string) string {
	word = strings.ToLower(strings.ReplaceAll(word, `\`, "/"))
	for _, part := range strings.Split(word, "/") {
		part = strings.TrimSuffix(strings.TrimSuffix(part, ".cmd"), ".exe")
		if s := editors[part]; s != "" {
			return s
		}
	}
	return ""
}

// ExtensionsInCommand finds the editor extensions that a shell command line
// installs by id, as packages whose ecosystem is the marketplace. A local
// .vsix file has no marketplace id and is not reported.
func ExtensionsInCommand(cmd string) []Package {
	var out []Package
	for _, part := range reShellSplit.Split(joinLines(cmd), -1) {
		words := strings.Fields(part)
		store := ""
		for i := 0; i < len(words); i++ {
			w := strings.Trim(words[i], `"'`)
			if store == "" {
				store = editorStore(w)
				// ovsx get ID [-v VERSION]
				if store != "" && strings.HasSuffix(strings.ToLower(w), "ovsx") {
					if i+1 < len(words) && words[i+1] == "get" {
						out = append(out, ovsxGet(words[i+2:])...)
					}
					break
				}
				continue
			}
			id, inline := strings.CutPrefix(w, "--install-extension=")
			if !inline {
				if w != "--install-extension" || i+1 == len(words) {
					continue
				}
				i++
				id = words[i]
			}
			if p, ok := parseExtension(store, id); ok {
				out = append(out, p)
			}
		}
	}
	return out
}

func ovsxGet(args []string) []Package {
	var id, ver string
	for i := 0; i < len(args); i++ {
		a := strings.Trim(args[i], `"'`)
		next := ""
		if i+1 < len(args) {
			next = strings.Trim(args[i+1], `"'`)
		}
		switch {
		case a == "-v" || a == "--versionRange":
			ver, i = next, i+1
		case a == "-o" || a == "--output" || a == "-t" || a == "--target" || a == "-r" || a == "--registryUrl" || a == "-p" || a == "--pat":
			i++
		case strings.HasPrefix(a, "-") || id != "":
		default:
			id = a
		}
	}
	p, ok := parseExtension(StoreOpenVSX, id)
	if !ok {
		return nil
	}
	if ver != "" && ver[0] >= '0' && ver[0] <= '9' && !strings.ContainsAny(ver, " x*|") {
		p.Version = ver
	}
	return []Package{p}
}

// parseExtension reads publisher.name or publisher.name@version.
func parseExtension(store, a string) (Package, bool) {
	name, ver, _ := strings.Cut(strings.ToLower(strings.Trim(a, `"'`)), "@")
	// name-1.0.vsix is a file; publisher.vsix could be an id, and is on a list.
	if (strings.HasSuffix(name, ".vsix") && strings.Count(name, ".") > 1) || !reExtension.MatchString(name) {
		return Package{}, false
	}
	if ver == "prerelease" || ver == "latest" {
		ver = ""
	}
	return Package{Ecosystem: store, Name: name, Version: ver}, true
}
