// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

// Package release holds the installer and the release-signing script. Its
// test keeps the release keys in step with the trusted root keys.
package release

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
)

func keyLines(t *testing.T, path string) []string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, l := range strings.Split(string(b), "\n") {
		if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "#") {
			out = append(out, l)
		}
	}
	return out
}

// Release signers are exactly the root keys of trust/allowed_signers, with
// the git namespace swapped for the release namespace.
func TestReleaseSignersMatchRootKeys(t *testing.T) {
	var want []string
	for _, l := range keyLines(t, "../trust/allowed_signers") {
		if strings.HasPrefix(l, "aiaiowe-root-") {
			want = append(want, strings.Replace(l, `namespaces="git"`, `namespaces="aiaiowe-release"`, 1))
		}
	}
	got := keyLines(t, "release_signers")
	if len(want) == 0 || strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("release/release_signers out of step with trust/allowed_signers:\ngot  %q\nwant %q", got, want)
	}
}

// install.sh embeds the same keys, and nothing else, between its SIGNERS markers.
func TestInstallerEmbedsReleaseSigners(t *testing.T) {
	b, err := os.ReadFile("install.sh")
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	i := strings.Index(s, "<<'SIGNERS'\n")
	j := strings.Index(s, "\nSIGNERS\n")
	if i < 0 || j < i {
		t.Fatal("install.sh: SIGNERS heredoc not found")
	}
	embedded := strings.TrimSpace(s[i+len("<<'SIGNERS'\n") : j])
	if want := strings.Join(keyLines(t, "release_signers"), "\n"); embedded != want {
		t.Fatalf("install.sh keys differ from release_signers:\n%s\nwant\n%s", embedded, want)
	}
}

// The person's own sh must be able to read every script to its end: a shell
// reads a script as it runs it, so a line that it can't read stops an install
// half-way. On macOS sh is bash 3.2, where a case inside $(...) is such a line.
func TestScriptsReadable(t *testing.T) {
	scripts, err := filepath.Glob("*.sh")
	if err != nil || len(scripts) < 5 {
		t.Fatalf("%v %v", scripts, err)
	}
	reCase := regexp.MustCompile(`\$\(\s*case\s`)
	for _, s := range scripts {
		b, err := os.ReadFile(s)
		if err != nil {
			t.Fatal(err)
		}
		if loc := reCase.FindIndex(b); loc != nil {
			t.Errorf("%s:%d: a case inside $(...), which bash 3.2 can't read", s, 1+strings.Count(string(b[:loc[0]]), "\n"))
		}
		if runtime.GOOS == "windows" {
			continue
		}
		if out, err := exec.Command("/bin/sh", "-n", s).CombinedOutput(); err != nil {
			t.Errorf("%s: sh can't read it: %v\n%s", s, err, out)
		}
	}
}

// Everything that install.sh and uninstall.sh do is inside { }, so that sh
// finds a line that it can't read before it has changed anything.
func TestInstallerReadFirst(t *testing.T) {
	for _, s := range []string{"install.sh", "uninstall.sh"} {
		b, err := os.ReadFile(s)
		if err != nil {
			t.Fatal(err)
		}
		var code []string
		for _, l := range strings.Split(string(b), "\n") {
			if l != "" && !strings.HasPrefix(l, "#") {
				code = append(code, l)
			}
		}
		if code[0] != "set -eu" || !strings.HasPrefix(code[1], "{ ") || code[len(code)-1] != "}" {
			t.Errorf("%s: starts with %q, %q and ends with %q", s, code[0], code[1], code[len(code)-1])
		}
	}
}
