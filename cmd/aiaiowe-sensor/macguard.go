// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"path/filepath"
	"strings"
)

// macGuarded reports the folders that macOS lets a program open only after
// asking the person. The sensor runs in the background, so that question
// would come out of nowhere, and it would hold up the decision. It leaves
// scripts there alone and says so in local evidence. hook-eval does not need
// this: it runs inside the session, with the terminal's own access.
func macGuarded(home string) func(string) bool {
	var dirs []string
	if home != "" {
		for _, d := range []string{"Desktop", "Documents", "Downloads", "Library/Mobile Documents", "Library/CloudStorage", "Library/Containers", "Library/Group Containers"} {
			dirs = append(dirs, strings.ToLower(filepath.Join(home, d)))
		}
	}
	dirs = append(dirs, "/volumes")
	return func(p string) bool {
		p = strings.ToLower(p)
		for _, d := range dirs {
			if p == d || strings.HasPrefix(p, d+"/") {
				return true
			}
		}
		return false
	}
}
