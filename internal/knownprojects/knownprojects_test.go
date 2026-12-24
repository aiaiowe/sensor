// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package knownprojects

import (
	"os"
	"path/filepath"
	"testing"
)

func TestStore(t *testing.T) {
	p := filepath.Join(t.TempDir(), "known_projects.json")
	a, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := Open(p) // the command, beside the running sensor
	if added, err := b.Add(SourceCommand, Entry{Dir: "/p", SHA256: "1", Names: []string{"PATH"}}); err != nil || len(added) != 1 {
		t.Fatal(added, err)
	}
	if !a.Known("/p", "1") || a.Known("/p", "2") || a.Known("/q", "1") {
		t.Error("only the exact settings of that folder count")
	}
	if added, err := a.Add(SourcePrompt, Entry{Dir: "/p", SHA256: "1"}, Entry{Dir: "/p", SHA256: "2"}); err != nil || len(added) != 1 {
		t.Error(added, err)
	}
	if !a.Known("/p", "1") || !a.Known("/p", "2") {
		t.Error("two branches of a project may have different settings")
	}
	if fi, _ := os.Stat(p); fi.Mode().Perm() != 0o600 {
		t.Error(fi.Mode())
	}
	if gone, err := b.Forget("/p", "/x"); err != nil || len(gone) != 1 || a.Known("/p", "1") {
		t.Error(gone, err)
	}
}

// A damaged list counts as empty, and the next answer can still be kept.
func TestDamaged(t *testing.T) {
	p := filepath.Join(t.TempDir(), "known_projects.json")
	if err := os.WriteFile(p, []byte("{oops"), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := Open(p)
	if err == nil || s == nil || s.Known("/p", "1") {
		t.Fatal(s, err)
	}
	if _, err := s.Add(SourcePrompt, Entry{Dir: "/p", SHA256: "1"}); err != nil || !s.Known("/p", "1") {
		t.Error("no way back from a damaged list:", err)
	}
	if b, _ := os.ReadFile(p + ".damaged"); string(b) != "{oops" {
		t.Error("the damaged list was not kept")
	}
}
