// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReport(t *testing.T) {
	calls := []call{{"attacks", "/", "one"}, {"attacks", "/", "two"}, {"ordinary", "/", "three"}, {"ordinary", "/", "four"}}
	var b strings.Builder
	changed := report(&b, "abc", calls, []answer{{"deny", "ask", "deny"}, {"deny", "deny", "deny"}, {"allow", "ask", "allow"}, {"ask", "allow", "allow"}})
	got := b.String()
	for _, want := range []string{
		"2 calls: 1 weaker, 0 stricter, 0 noise", "2 calls: 0 weaker, 1 stricter, 1 noise",
		`deny -> ask  attacks: "one"`, `allow -> ask  ordinary: "three"`, `ask, then allow  ordinary: "four"`,
	} {
		if !strings.Contains(got, want) {
			t.Errorf("no %q in:\n%s", want, got)
		}
	}
	if !changed || strings.Contains(got, `"two"`) {
		t.Errorf("changed %v:\n%s", changed, got)
	}
	// Noise alone is no change.
	if report(&b, "abc", calls[:1], []answer{{"ask", "allow", "allow"}}) {
		t.Error("noise was reported as a change")
	}
}

func TestDecision(t *testing.T) {
	for in, want := range map[string]string{"": "allow", "\n": "allow", `{"hookSpecificOutput":{"permissionDecision":"deny"}}`: "deny"} {
		if got, err := decision([]byte(in)); err != nil || got != want {
			t.Errorf("%q: %q, %v", in, got, err)
		}
	}
	for _, in := range []string{"oops", "{}"} {
		if got, err := decision([]byte(in)); err == nil {
			t.Errorf("%q was read as %q", in, got)
		}
	}
}

// The tool reads the audit lists from source, so a renamed list must fail.
func TestAuditLists(t *testing.T) {
	calls, err := auditCalls("../..", "../..")
	if err != nil {
		t.Fatal(err)
	}
	n := map[string]int{}
	for _, c := range calls {
		n[c.kind]++
	}
	if n["attacks"] < 250 || n["ordinary"] < 118 {
		t.Errorf("only %v", n)
	}
	if _, err := auditLists("x.go", []byte("package x\nvar attacks = []string{`a`}\n")); err == nil {
		t.Error("a missing list went unnoticed")
	}
}

func TestScriptCalls(t *testing.T) {
	if _, err := scriptCalls("/tmp", 1); err == nil {
		t.Error("a temporary folder was accepted")
	}
	d := t.TempDir()
	for name, text := range map[string]string{"it's.sh": "ls", "run": "#!/bin/sh\nls", "notes": "hello", "package.json": "{}"} {
		if err := os.WriteFile(filepath.Join(d, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for name, want := range map[string]string{"it's.sh": `bash '` + d + `/it'\''s.sh'`, "run": "sh '" + d + "/run'", "notes": "", "package.json": "npm install && npm test && npm run build"} {
		if got := scriptCommand(filepath.Join(d, name)); got != want {
			t.Errorf("%s: %q, want %q", name, got, want)
		}
	}
}
