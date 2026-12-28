// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package rules

import (
	"fmt"
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// TestAddressesAsGit compares the addresses with those that git itself gives,
// for made-up settings. git only reads them: nothing is sent.
func TestAddressesAsGit(t *testing.T) {
	git, err := exec.LookPath("git")
	if err != nil {
		t.Skip("no git")
	}
	_, home := ownerEngine(t)
	r := rand.New(rand.NewSource(1))
	pick := func(xs ...string) string { return xs[r.Intn(len(xs))] }
	urls := []string{"https://github.com/me/a", "git@github.com:me/a.git", "gh:me/a", "gh:evil/b", "https://x.example/b/c", "ssh://git@github.com/me/a", "\"https://github.com/me/a\" ; note", "git@github.com:me/\\\na", "work:me/a # x"}
	bases := []string{"https://github.com/", "git@github.com:", "https://evil.example/", "ssh://git@github.com/evil/"}
	starts := []string{"gh:", "https://github.com/", "https://github.com/me", "git@github.com:", "work:", "\"https://\""}
	same := 0
	for i := range 150 {
		var b strings.Builder
		b.WriteString("[core]\n\trepositoryformatversion = 0\n\tbare = false\n")
		for _, n := range []string{"origin", "up.stream", "Two"} {
			fmt.Fprintf(&b, "[remote \"%s\"]%s", n, pick("\n", " ", "\t; x\n"))
			for range 1 + r.Intn(2) {
				fmt.Fprintf(&b, "\t%s%s%s\n", pick("url", "URL", "Url"), pick("=", " = "), pick(urls...))
			}
			if r.Intn(3) == 0 {
				fmt.Fprintf(&b, "pushurl = %s\n", pick(urls...))
			}
		}
		if r.Intn(2) == 0 { // a key without a value ends at the line
			fmt.Fprintf(&b, "[fetch]\n\tprune\n[remote \"origin\"]\n\tprune\n\turl = %s\n", pick(urls...))
		}
		for range r.Intn(4) {
			fmt.Fprintf(&b, "[%s \"%s\"]\n %s = %s\n", pick("url", "URL"), pick(bases...), pick("insteadOf", "pushInsteadOf", "insteadof"), pick(starts...))
		}
		dir := gitRepoAt(t, filepath.Join(home, fmt.Sprint(i)), b.String())
		if err := os.MkdirAll(filepath.Join(dir, ".git", "refs"), 0o755); err != nil {
			t.Fatal(err)
		}
		repo := readGit(dir, "", nil)
		if !repo.found || repo.broken {
			t.Fatalf("not read: %+v\n%s", repo, b.String())
		}
		for _, n := range repo.remotes() {
			c := exec.Command(git, "remote", "get-url", "--push", "--all", n)
			c.Dir, c.Env = dir, []string{"HOME=" + home, "GIT_CONFIG_NOSYSTEM=1", "PATH=" + os.Getenv("PATH")}
			out, err := c.CombinedOutput()
			if err != nil {
				t.Fatalf("%v: %s\n%s", err, out, b.String())
			}
			if got, want := repo.addresses(n, false), slices.Compact(slices.Sorted(strings.SplitSeq(strings.TrimSpace(string(out)), "\n"))); !slices.Equal(slices.Sorted(slices.Values(got)), want) {
				t.Errorf("%s: %q, git says %q\n%s", n, got, want, b.String())
			}
			same++
		}
	}
	if same < 400 {
		t.Errorf("only %d compared", same)
	}
}

func FuzzGitConfig(f *testing.F) {
	for _, s := range []string{ownRemote, "[a \"b\\\"c\"] x = \"y\\\n z\" # c", "[a.b]\nx", "\ufeff[a]\r\nx=1\r\n", "[", "[a \""} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		ps, _ := parseGitConfig(s)
		for _, p := range ps {
			ownerOf(p.value)
			shownAddress(p.value)
		}
	})
}
