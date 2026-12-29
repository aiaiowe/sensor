// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package gitread

import (
	"bytes"
	"crypto/sha1"
	"crypto/sha256"
	"errors"
	"fmt"
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

// git runs the real one, to compare with. No test may reach another machine.
func git(t testing.TB, dir string, args ...string) string {
	t.Helper()
	home := t.TempDir() // without the lists of whoever runs the test
	c := exec.Command("git", args...)
	c.Dir = dir
	c.Env = append(slices.DeleteFunc(os.Environ(), func(v string) bool { return strings.HasPrefix(v, "GIT_") }), "HOME="+home, "XDG_CONFIG_HOME="+home, "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null", "GIT_ALLOW_PROTOCOL=file", "GIT_AUTHOR_NAME=a", "GIT_AUTHOR_EMAIL=a@example.org", "GIT_COMMITTER_NAME=a", "GIT_COMMITTER_EMAIL=a@example.org")
	b, err := c.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, b)
	}
	return strings.TrimSpace(string(b))
}

func write(t testing.TB, p, s string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
		t.Fatal(err)
	}
}

func open(t testing.TB, dir string, sha256 bool) *Repo {
	t.Helper()
	d := filepath.Join(dir, ".git")
	r, err := Open(d, d, sha256, false, time.Now().Add(time.Minute), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(r.Close)
	return r
}

func needGit(t testing.TB) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("no git here")
	}
}

// TestSameAsGit makes a history with merges and compares all that is read with
// what git says: loose, packed with deltas, and with SHA-256.
func TestSameAsGit(t *testing.T) {
	needGit(t)
	for _, format := range []string{"sha1", "sha256"} {
		dir := t.TempDir()
		git(t, dir, "init", "-q", "-b", "main", "--object-format="+format)
		rnd := rand.New(rand.NewSource(1))
		big := make([]string, 400)
		for i := range big {
			big[i] = fmt.Sprintf("line %d %x", i, rnd.Uint64())
		}
		for i := range 24 {
			big[rnd.Intn(len(big))] = fmt.Sprintf("changed %x", rnd.Uint64())
			write(t, filepath.Join(dir, "big.txt"), strings.Join(big, "\n"))
			write(t, filepath.Join(dir, "d", fmt.Sprint(i%5), "f.txt"), fmt.Sprint(i))
			git(t, dir, "add", "-A")
			git(t, dir, "commit", "-qm", fmt.Sprint("c", i))
			if i%6 == 3 {
				git(t, dir, "checkout", "-qb", fmt.Sprint("side", i))
			}
			if i%6 == 5 {
				git(t, dir, "checkout", "-q", "main")
				write(t, filepath.Join(dir, "only-main"), fmt.Sprint(i))
				git(t, dir, "add", "-A")
				git(t, dir, "commit", "-qm", "main")
				git(t, dir, "merge", "-q", "-m", "merge", fmt.Sprint("side", i-2))
			}
		}
		git(t, dir, "tag", "-a", "v1", "-m", "tag text", "HEAD~2")
		for _, packed := range []bool{false, true} {
			if packed {
				git(t, dir, "gc", "-q", "--aggressive", "--prune=now")
			}
			r := open(t, dir, format == "sha256")
			for _, l := range strings.Split(git(t, dir, "cat-file", "--batch-all-objects", "--batch-check"), "\n") {
				f := strings.Fields(l)
				id, _ := r.ParseID(f[0])
				kind, data, err := r.Object(id)
				if err != nil || kind != f[1] || fmt.Sprint(len(data)) != f[2] {
					t.Fatalf("%s: %s %d %v", l, kind, len(data), err)
				}
				h := sha1.New()
				if format == "sha256" {
					h = sha256.New()
				}
				fmt.Fprintf(h, "%s %d\x00%s", kind, len(data), data)
				if fmt.Sprintf("%x", h.Sum(nil)) != f[0] {
					t.Fatalf("%s: other content", l)
				}
			}
			for _, name := range []string{"HEAD", "main", "side3", "v1", "refs/heads/side9", "HEAD~3", "HEAD^", "main^2", "main^2~1", "HEAD^{commit}", "heads/main", git(t, dir, "rev-parse", "--short=7", "HEAD~4")} {
				id, ok, err := r.Resolve(name)
				if want := git(t, dir, "rev-parse", name); !ok || err != nil || id.String() != want {
					t.Errorf("%s: %s %v %v, want %s", name, id, ok, err, want)
				}
			}
			if _, ok, _ := r.Resolve("nothing"); ok {
				t.Error("found a branch that is not there")
			}
			for _, c := range [][2]string{{"main", "side3"}, {"main", "side9"}, {"side9", "main"}, {"main", "main~5"}, {"HEAD", "HEAD"}} {
				tip, _, _ := r.Resolve(c[0])
				had, _, _ := r.Resolve(c[1])
				cs, err := r.Outgoing([]OID{tip}, []OID{had})
				var got []string
				for _, x := range cs {
					got = append(got, x.ID.String())
				}
				want := strings.Fields(git(t, dir, "rev-list", c[0], "^"+c[1]))
				slices.Sort(got)
				slices.Sort(want)
				if err != nil || !slices.Equal(got, want) {
					t.Errorf("%v: %v %v, want %v", c, got, err, want)
				}
			}
			// The files of a commit, against its parent.
			c, _, _ := r.Resolve("side9")
			x, err := r.Commit(c)
			if err != nil {
				t.Fatal(err)
			}
			p, _ := r.Commit(x.Parents[0])
			var got []string
			if err := r.Changes(x.Tree, []OID{p.Tree}, func(c Change) error { got = append(got, c.Path); return nil }); err != nil {
				t.Fatal(err)
			}
			if want := git(t, dir, "diff-tree", "-r", "--name-only", "--no-commit-id", "side9"); strings.Join(got, "\n") != want {
				t.Errorf("changes %v, want %s", got, want)
			}
		}
	}
}

// TestSameFilesAsGitAdd compares the files that would be added with git's.
func TestSameFilesAsGitAdd(t *testing.T) {
	needGit(t)
	for _, version := range []string{"2", "4"} {
		dir := t.TempDir()
		git(t, dir, "init", "-q", "-b", "main")
		for n, s := range map[string]string{
			"a.txt": "a", "src/b.go": "b", "src/long/name/c.go": "c", "src/long/name/d.go": "d", "kept.log": "x",
			".gitignore": "*.log\n!keep.log\n/build/\nnode_modules\n*.tmp \nsecret[0-9].txt\ndocs/**/draft.md\n\\#odd\nfoo/*.bin\n.env*\n!.env.example\n",
		} {
			write(t, filepath.Join(dir, n), s)
		}
		git(t, dir, "add", "-A")
		git(t, dir, "add", "-f", "kept.log")
		git(t, dir, "commit", "-qm", "first")
		git(t, dir, "update-index", "--index-version", version)
		for _, n := range []string{"src/b.go", "kept.log", "new.txt", "x.log", "sub/keep.log", "build/out", "sub/build/out", "web/node_modules/m/i.js", "a.tmp", "secret1.txt", "secretx.txt",
			"docs/a/b/draft.md", "docs/draft.md", "draft.md", "#odd", "foo/x.bin", "foo/y/x.bin", ".env", ".env.local", ".env.example", "sub/.env", "in/.gitignore", "in/z.dat", "in/k.txt", "in/deep/z.dat"} {
			s := "new content"
			if n == "in/.gitignore" {
				s = "z.dat\n!deep/z.dat\n"
			}
			write(t, filepath.Join(dir, n), s)
		}
		os.Remove(filepath.Join(dir, "src/long/name/d.go"))
		git(t, filepath.Join(dir), "init", "-q", "other")
		write(t, filepath.Join(dir, "other", "f"), "x")
		r := open(t, dir, false)
		index, err := r.Index()
		if err != nil || len(index) != 6 {
			t.Fatal(len(index), err)
		}
		list := func(only []string, untracked, force bool) string {
			var got []string
			if err := r.WorkFiles(dir, index, only, untracked, force, Rules{}, func(f WorkFile) error { got = append(got, f.Path); return nil }); err != nil {
				t.Fatal(err)
			}
			slices.Sort(got)
			return strings.Join(got, "\n")
		}
		want := func(args ...string) string {
			out := git(t, dir, append([]string{"-c", "core.quotepath=off", "ls-files", "--full-name"}, args...)...)
			var ls []string
			for _, l := range strings.Split(out, "\n") {
				if _, err := os.Lstat(filepath.Join(dir, l)); err == nil && !strings.HasPrefix(l, "other/") {
					ls = append(ls, l)
				}
			}
			slices.Sort(ls)
			return strings.Join(slices.Compact(ls), "\n")
		}
		if got, w := list(nil, true, false), want("-m", "-o", "--exclude-standard"); got != w {
			t.Errorf("all:\n%s\nwant\n%s", got, w)
		}
		if got, w := list(nil, false, false), want("-m"); got != w {
			t.Errorf("changed:\n%s\nwant\n%s", got, w)
		}
		if got, w := list([]string{"in", "a.txt", "new.txt"}, true, false), want("-m", "-o", "--exclude-standard", "in", "a.txt", "new.txt"); got != w {
			t.Errorf("some:\n%s\nwant\n%s", got, w)
		}
		if got := list([]string{"web"}, true, true); got != "web/node_modules/m/i.js" {
			t.Errorf("forced: %s", got)
		}
		if got := list([]string{".env"}, true, false); got != ".env" {
			t.Errorf("named: %s", got)
		}
	}
}

func TestLimitsAreErrors(t *testing.T) {
	needGit(t)
	dir := t.TempDir()
	git(t, dir, "init", "-q", "-b", "main")
	write(t, filepath.Join(dir, "a"), "a")
	git(t, dir, "add", "-A")
	git(t, dir, "commit", "-qm", "x")
	d := filepath.Join(dir, ".git")
	r, err := Open(d, d, false, false, time.Now(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := r.Head(); !errors.Is(err, ErrTime) {
		t.Errorf("late: %v", err)
	}
	r = open(t, dir, false)
	head, _, _ := r.Head()
	h := head.String()
	p := filepath.Join(d, "objects", h[:2], h[2:])
	os.Chmod(p, 0o600)
	b, _ := os.ReadFile(p)
	os.WriteFile(p, b[:len(b)/2], 0o600)
	if _, err := r.Commit(head); !errors.Is(err, ErrBroken) {
		t.Errorf("half an object: %v", err)
	}
	os.Remove(p)
	if _, err := open(t, dir, false).Commit(head); !errors.Is(err, ErrMissing) {
		t.Errorf("no object: %v", err)
	}
	os.Mkdir(filepath.Join(d, "reftable"), 0o755)
	if _, err := open(t, dir, false).Refs(); !errors.Is(err, ErrBroken) {
		t.Errorf("reftable: %v", err)
	}
}

func FuzzApply(f *testing.F) {
	f.Add([]byte("hello world"), []byte{11, 5, 0x90, 5})
	f.Fuzz(func(t *testing.T, base, d []byte) {
		if out, ok := apply(base, d); ok && len(out) > maxObject {
			t.Fatal("too long")
		}
	})
}

// reByVersion is a pattern that git 2.52 reads in another way than the ones before.
var reByVersion = regexp.MustCompile(`[^/\n!]\*\*`)

// TestSamePatternsAsGit makes lists of ignored files from pieces that mean
// something in them, and asks git what they hide.
func TestSamePatternsAsGit(t *testing.T) {
	needGit(t)
	dir := t.TempDir()
	git(t, dir, "init", "-q", "-b", "main")
	names := []string{"key.pem", "wey.pem", "k1.pem", "kd.pem", "a/key.pem", "a/b/key.pem", "a/w", "ab", "a]b", "a-b", "a\\b", "A/Key.pem", "K.pem", "k\u00e9y", "x y", "x ", "[a]", "a/b/c/d", "b/a", "z!", "#h", "^x"}
	for _, n := range names {
		if err := os.MkdirAll(filepath.Join(dir, filepath.Dir(n)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, n), []byte("x"), 0o644); err != nil {
			t.Skip("this disk does not take such names")
		}
	}
	lines := []string{`[\w]ey.pem`, `k[\d].pem`, `[\k]ey.pem`, `[[:alpha:]]ey.pem`, `[[:nope:]]ey.pem`, `k[[:digit:]].pem`, `[!k]ey.pem`, `[^k]ey.pem`, `[]a]*`, `a[]-]b`, `a[\]]b`, `a[!]]b`, `[a-`, `[`, `[]`, `k?y`, `k??y`, `x\ `, `x `, `x\\ `, `a\`, `**`, `**/`, `a/**`, `a/**/key.pem`, `a**/key.pem`, `**/b/*`, `/*/key.pem`, `*/key.pem`, `a/*`, `/a`, `a/`, `a//`, `\#h`, `#h`, `\[a\]`, `[[]a]`, `[K]ey.pem`, `[J-L]ey.pem`, `KEY.PEM`, `[[:upper:]]ey.pem`, `*.p[e]m`, `*`, "key.pem\r", "key.pem\r\r", "key.pem\t", `^x`, `[a-c][!x]`, `a[+--]b`, `a[\+-\-]b`, `(ab)`, `a|b`, `.*`, `k.pem`, `a+`}
	pieces := []string{"*", "**", "**/", "/", "?", "a", "b", "k", "ey", ".pem", "[", "]", "!", "^", "-", `\`, "[a-k]", "[[:alnum:]]", "[^/]", "K", " ", "c"}
	rnd := rand.New(rand.NewSource(1))
	for range 80 {
		l := ""
		for range 1 + rnd.Intn(6) {
			l += pieces[rnd.Intn(len(pieces))]
		}
		lines = append(lines, l, "*\n!*/\n!"+l)
	}
	for i, l := range lines {
		for _, fold := range []bool{false, true} {
			if fold && i%2 == 1 && i > 60 {
				continue
			}
			write(t, filepath.Join(dir, ".git", "info", "exclude"), l+"\n")
			var got []string
			err := open(t, dir, false).WorkFiles(dir, nil, nil, true, false, Rules{NoCase: fold}, func(f WorkFile) error { got = append(got, f.Path); return nil })
			if err != nil {
				t.Fatalf("%q: %v", l, err)
			}
			slices.Sort(got)
			want := strings.Split(strings.TrimSuffix(git(t, dir, "-c", fmt.Sprintf("core.ignorecase=%v", fold), "ls-files", "-z", "-o", "--exclude-standard"), "\x00"), "\x00")
			slices.Sort(want)
			same := strings.Join(got, "\n") == strings.Join(want, "\n")
			if reByVersion.MatchString(l) { // then nothing that this git takes may be missing
				same = !slices.ContainsFunc(want, func(n string) bool { return n != "" && !slices.Contains(got, n) })
			}
			if !same {
				t.Errorf("%q, without case %v:\n%q\nwant\n%q", l, fold, got, want)
			}
		}
	}
	p, _ := newPattern(strings.Repeat("*a", 40)+"b", "", false)
	at := time.Now()
	if p.match(strings.Repeat("a", 5000), false) != tooLong && time.Since(at) > time.Second {
		t.Error("a slow pattern has no end")
	}
}

// TestVersionsOfGitDiffer: a file is left out only if each version of git
// leaves it out.
func TestVersionsOfGitDiffer(t *testing.T) {
	needGit(t)
	dir := t.TempDir()
	git(t, dir, "init", "-q", "-b", "main")
	write(t, filepath.Join(dir, "a", "b", "key.pem"), "x")
	for l, want := range map[string]int{"a**/key.pem": 1, "a/**/key.pem": 0, "a/b**/key.pem": 0, "a/b/k**": 0, "*\n!*/\n!a**/key.pem": 1, "*\n!*/\n!b**/key.pem": 0} {
		write(t, filepath.Join(dir, ".git", "info", "exclude"), l+"\n")
		n := 0
		if err := open(t, dir, false).WorkFiles(dir, nil, nil, true, false, Rules{}, func(WorkFile) error { n++; return nil }); err != nil || n != want {
			t.Errorf("%q: %d files, want %d (%v)", l, n, want, err)
		}
	}
	write(t, filepath.Join(dir, ".git", "info", "exclude"), "")
	write(t, filepath.Join(dir, ".gitattributes"), "a**/key.pem filter=lfs\n")
	if err := open(t, dir, false).WorkFiles(dir, nil, nil, true, false, Rules{}, func(w WorkFile) error {
		if strings.HasSuffix(w.Path, "key.pem") && !w.Unclear {
			t.Errorf("attributes: %+v", w)
		}
		return nil
	}); err != nil {
		t.Error(err)
	}
}

func FuzzPattern(f *testing.F) {
	f.Add("[!a-", "x")
	f.Add("a[[:alpha:]]/**", "a/b")
	f.Add("[]", "x")
	f.Fuzz(func(t *testing.T, l, name string) {
		if p, ok := newPattern(l, "", false); ok {
			p.match(name, false)
		}
	})
}

func FuzzIndex(f *testing.F) {
	f.Add(append([]byte("DIRC\x00\x00\x00\x02\x00\x00\x00\x01"), bytes.Repeat([]byte{0}, 100)...))
	f.Fuzz(func(t *testing.T, b []byte) {
		d := t.TempDir()
		os.Mkdir(filepath.Join(d, "objects"), 0o755)
		os.WriteFile(filepath.Join(d, "index"), b, 0o600)
		if r, err := Open(d, d, false, false, time.Now().Add(time.Second), nil); err == nil {
			r.Index()
		}
	})
}
