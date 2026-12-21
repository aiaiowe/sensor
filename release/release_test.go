// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

// Package release holds the installer and the release-signing script. Its
// test keeps the release keys in step with the trusted root keys.
package release

import (
	"os"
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
