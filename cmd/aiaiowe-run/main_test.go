//go:build unix

// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSplitArgs(t *testing.T) {
	for _, tc := range []struct {
		argv  []string
		agent string
		nargs int
		ok    bool
	}{
		{[]string{"/usr/local/bin/claude", "-p", "hi"}, "claude", 2, true},
		{[]string{"aiaiowe-run", "claude", "--resume"}, "claude", 1, true},
		{[]string{"/usr/local/libexec/aiaiowe/aiaiowe-run", "claude"}, "claude", 0, true},
		{[]string{"aiaiowe-run"}, "", 0, false},
		{[]string{"aiaiowe-run", "--help"}, "", 0, false},
		{[]string{"aiaiowe-run", "/tmp/evil"}, "", 0, false},
		{nil, "", 0, false},
	} {
		agent, args, err := splitArgs(tc.argv)
		if (err == nil) != tc.ok || agent != tc.agent || len(args) != tc.nargs {
			t.Errorf("splitArgs(%q) = %q, %q, %v", tc.argv, agent, args, err)
		}
	}
}

// A symlink named claude that points at the launcher must be skipped, or the
// launcher would start itself forever.
func TestResolveSkipsSelf(t *testing.T) {
	root := t.TempDir()
	launcher := filepath.Join(root, "libexec", self)
	first, second := filepath.Join(root, "first"), filepath.Join(root, "second")
	for _, d := range []string{filepath.Dir(launcher), first, second} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	writeExe(t, launcher)
	if err := os.Symlink(launcher, filepath.Join(first, "claude")); err != nil {
		t.Fatal(err)
	}
	real := filepath.Join(second, "claude")
	writeExe(t, real)
	exe, _ := filepath.EvalSymlinks(launcher)

	got, err := resolve("claude", "relative/dir"+string(os.PathListSeparator)+first+string(os.PathListSeparator)+second, exe)
	if err != nil || got != real {
		t.Fatalf("resolve = %q, %v; want %q", got, err, real)
	}
	if _, err := resolve("claude", first, exe); err == nil {
		t.Fatal("resolve found only the launcher and did not fail")
	}
}

func TestRunExitStatus(t *testing.T) {
	sh, err := resolve("sh", "/bin:/usr/bin", "")
	if err != nil {
		t.Skip("no sh")
	}
	if got := run(sh, "sh", []string{"-c", "exit 3"}); got != 3 {
		t.Errorf("exit code = %d, want 3", got)
	}
	if got := run(sh, "sh", []string{"-c", `[ "$AIAIOWE_RUN" = "$PPID" ]`}); got != 0 {
		t.Errorf("AIAIOWE_RUN is not the launcher's PID (exit %d)", got)
	}
	if got := run(sh, "sh", []string{"-c", "kill -TERM $$"}); got != 128+15 {
		t.Errorf("signalled exit = %d, want 143", got)
	}
}

func writeExe(t *testing.T, path string) {
	t.Helper()
	if err := os.WriteFile(path, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
}
