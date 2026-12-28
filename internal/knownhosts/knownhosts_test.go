// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package knownhosts

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func open(t *testing.T) (*Store, *time.Time) {
	t.Helper()
	s, err := Open(filepath.Join(t.TempDir(), "known_hosts.json"), 0)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 22, 9, 0, 0, 0, time.UTC)
	s.Now = func() time.Time { return now }
	return s, &now
}

func TestRememberAndForget(t *testing.T) {
	s, _ := open(t)
	if s.Known("docs.example") {
		t.Fatal("known before approval")
	}
	if added, err := s.Add(SourcePrompt, "Docs.Example.", "203.0.113.9"); err != nil || len(added) != 2 {
		t.Fatal(added, err)
	}
	if added, _ := s.Add(SourcePrompt, "docs.example"); len(added) != 0 {
		t.Error("approved twice")
	}
	for h, want := range map[string]bool{"docs.example": true, "DOCS.example": true, "203.0.113.9": true,
		"x.docs.example": false, "docs.example.evil.example": false, "example": false} {
		if s.Known(h) != want {
			t.Errorf("Known(%q) != %v", h, want)
		}
	}
	// A second store on the same file stands in for the hosts command.
	other, err := Open(s.Path, 0)
	if err != nil {
		t.Fatal(err)
	}
	other.Now = s.Now
	if !other.Known("docs.example") {
		t.Error("not saved")
	}
	if gone, err := other.Forget("docs.example", "never.example"); err != nil || len(gone) != 1 {
		t.Fatal(gone, err)
	}
	if s.Known("docs.example") {
		t.Error("the running sensor did not notice the change")
	}
	if fi, _ := os.Stat(s.Path); fi.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", fi.Mode())
	}
}

func TestUnusedHostLapses(t *testing.T) {
	s, now := open(t)
	s.Add(SourcePrompt, "used.example", "idle.example")
	for range 4 {
		*now = now.Add(30 * 24 * time.Hour)
		if !s.Known("used.example") {
			t.Fatal("a host in use lapsed")
		}
	}
	if s.Known("idle.example") {
		t.Error("an idle host did not lapse")
	}
	if added, _ := s.Add(SourcePrompt, "idle.example"); len(added) != 1 || !s.Known("idle.example") {
		t.Error("a lapsed host cannot be approved again")
	}
}

func TestDamagedFileAsksAgain(t *testing.T) {
	s, _ := open(t)
	s.Add(SourcePrompt, "docs.example")
	os.WriteFile(s.Path, []byte("{damaged"), 0o600)
	if s.Known("docs.example") {
		t.Error("known from a damaged file")
	}
	if _, err := s.Add(SourcePrompt, "new.example"); err == nil {
		t.Error("overwrote a damaged file")
	}
	bad, err := Open(s.Path, 0)
	if err == nil || bad == nil || bad.Known("docs.example") {
		t.Error("Open must report the damage and return a store that knows nothing")
	}
}

func TestNormal(t *testing.T) {
	for in, want := range map[string]string{"A.Example": "a.example", "[2001:DB8::1]": "2001:db8::1", "::ffff:203.0.113.9": "203.0.113.9", "build": "build",
		"*.example": "", "": "", "a b": "", "a\x1b[2J.example": "", "pаypal.example": "", "xn--pypal-4ve.example": "", "a.xn--p1ai": "", "-x.example": "", "a..b": "", "$h.example": ""} {
		if got, ok := Normal(in); got != want || ok != (want != "") {
			t.Errorf("Normal(%q) = %q, %v", in, got, ok)
		}
	}
}

func TestName(t *testing.T) {
	for in, want := range map[string]string{"A.Example": "a.example", "GitHub.com/Acme": "github.com/acme", "git.example/*": "git.example/*", "git.example/~me": "git.example/~me",
		"*/acme": "", "*.example/acme": "", "github.com/": "", "github.com/..": "", "github.com/a/b": "", "github.com/a b": "", "github.com/a*": "", "github.com/аcme": "", "/acme": "", "github.com/-x": "", "github.com/$X": ""} {
		if got, ok := Name(in); ok != (want != "") || ok && got != want {
			t.Errorf("Name(%q) = %q, %v", in, got, ok)
		}
	}
}
