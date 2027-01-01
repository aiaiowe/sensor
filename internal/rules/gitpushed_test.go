// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package rules

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"hash/crc32"
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// Keys for the tests are made here, so that none stands in this file.

func madeText(seed int64, n int) string {
	const digits = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	r := rand.New(rand.NewSource(seed))
	b := make([]byte, n)
	for i := range b {
		b[i] = digits[r.Intn(62)]
	}
	return string(b)
}

func madeToken(start string, seed int64) string {
	const digits = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	body := madeText(seed, 30)
	n := crc32.ChecksumIEEE([]byte(body))
	c := make([]byte, 6)
	for i := 5; i >= 0; i-- {
		c[i] = digits[n%62]
		n /= 62
	}
	return start + body + string(c)
}

func madeKey(seed int64) string {
	_, k, _ := ed25519.GenerateKey(rand.New(rand.NewSource(seed)))
	b, _ := x509.MarshalPKCS8PrivateKey(k)
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: b}))
}

// runGit makes the repositories. It never pushes, and could reach no other
// machine.
func runGit(t testing.TB, dir string, args ...string) string {
	t.Helper()
	if args[0] == "push" {
		t.Fatal("no test may push")
	}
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

func commitAll(t testing.TB, dir, msg string, files map[string]string) {
	t.Helper()
	for n, s := range files {
		p := filepath.Join(dir, n)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	runGit(t, dir, "add", "-A", "-f")
	runGit(t, dir, "commit", "-q", "--allow-empty", "-m", msg)
}

// pushRepo is a project whose first commit is on origin.
func pushRepo(t *testing.T, format ...string) (e *Engine, dir string) {
	t.Helper()
	// The time limit has a test of its own. Slow machines must not meet it here.
	was := pushTime
	pushTime = time.Minute
	t.Cleanup(func() { pushTime = was })
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("no git here")
	}
	e, home := ownerEngine(t, "github.com/me", "github.com/other")
	dir = filepath.Join(home, "app")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	runGit(t, dir, append([]string{"init", "-q", "-b", "main"}, format...)...)
	runGit(t, dir, "remote", "add", "origin", "git@github.com:me/app.git")
	runGit(t, dir, "remote", "add", "fork", "git@github.com:other/app.git")
	commitAll(t, dir, "first", map[string]string{"README.md": "hello\n", ".gitignore": "*.log\n.env\n"})
	runGit(t, dir, "update-ref", "refs/remotes/origin/main", "HEAD")
	return e, dir
}

// pushAnswer is the answer of this rule alone, and what it found.
func pushAnswer(r Result) (a, found string) {
	for _, h := range r.Hits {
		if h.RuleID == SecretInPush {
			var fs []string
			for _, f := range h.Found {
				fs = append(fs, f.Kind+" "+f.Text)
			}
			return h.Action.String(), strings.Join(fs, "\n")
		}
	}
	return "", ""
}

func wantPush(t *testing.T, e *Engine, dir, cmd, want, has string) {
	t.Helper()
	r := inFolder(e, dir, cmd)
	a, found := pushAnswer(r)
	if a != want || !strings.Contains(found, has) {
		t.Errorf("%s: %q %q, want %q %q", cmd, a, found, want, has)
	}
}

func TestPushedSecrets(t *testing.T) {
	tok := madeToken("gh"+"p_", 1)
	for _, format := range []string{"sha1", "sha256"} {
		e, dir := pushRepo(t, "--object-format="+format)
		wantPush(t, e, dir, "git push", "", "")
		commitAll(t, dir, "work", map[string]string{"a.go": "package a\n"})
		wantPush(t, e, dir, "git push origin main", "", "")
		commitAll(t, dir, "oops", map[string]string{"conf/app.yml": "a: 1\ntoken: " + tok + "\n"})
		for _, c := range []string{"git push", "git push origin main", "git push -u origin HEAD", "git push origin HEAD:refs/heads/x", "git push --all", "git push --mirror origin", "git -C . push origin +main:main", "cd " + dir + " && git push",
			"git push origin main~0", "git push git@github.com:me/app.git main", "git push https://github.com/me/app main", "git push origin 'refs/heads/*'", "git push origin :", "bash -c 'git push'", "git add -A && git commit -m x && git push",
			"git subtree push --prefix conf origin main", "git send-pack git@github.com:me/app.git main", "gh repo create me/new --private --source . --push", "gh repo create me/new --private --source=" + dir + " --push", "git push origin " + runGit(t, dir, "rev-parse", "--short", "HEAD") + ":refs/heads/x"} {
			wantPush(t, e, dir, c, "deny", "SECRET GitHub token in conf/app.yml, line 2  (commit ")
		}
		for _, c := range []string{"git push origin $BRANCH", "git push origin \"$(git branch --show-current)\"", "git push origin HEAD:$X"} {
			if a, found := pushAnswer(inFolder(e, dir, c)); a == "" || !strings.Contains(found, "conf/app.yml") {
				t.Errorf("%s: %q %q", c, a, found)
			}
		}
		for _, c := range []string{"git push --dry-run", "git push origin :old", "git push origin --delete old", "git push origin main~1:main", "git status", "git push origin refs/remotes/origin/main:refs/heads/y"} {
			wantPush(t, e, dir, c, "", "")
		}
		// Deleted again: it still goes along.
		commitAll(t, dir, "remove it", map[string]string{"conf/app.yml": "a: 1\n"})
		wantPush(t, e, dir, "git push", "deny", "conf/app.yml, line 2")
		runGit(t, dir, "gc", "-q")
		wantPush(t, e, dir, "git push", "deny", "conf/app.yml, line 2")
		// Another remote has it.
		runGit(t, dir, "update-ref", "refs/remotes/fork/main", "HEAD")
		wantPush(t, e, dir, "git push", "ask", "conf/app.yml, line 2")
		wantPush(t, e, dir, "git push fork main", "", "")
		// The remote itself has it.
		runGit(t, dir, "update-ref", "refs/remotes/origin/main", "HEAD~1")
		runGit(t, dir, "update-ref", "-d", "refs/remotes/fork/main")
		commitAll(t, dir, "back", map[string]string{"new/place.yml": "a: 1\n"})
		wantPush(t, e, dir, "git push", "", "")
		// The secret is nowhere in the answer.
		runGit(t, dir, "update-ref", "-d", "refs/remotes/origin/main")
		b, _ := json.Marshal(inFolder(e, dir, "git push"))
		if s := string(b) + fmt.Sprintf("%+v", inFolder(e, dir, "git push")); strings.Contains(s, tok) || strings.Contains(s, tok[4:20]) || !strings.Contains(s, SecretInPush) {
			t.Error("the answer holds the token, or there is none")
		}
	}
}

func TestPushedOldSecretIsNotNew(t *testing.T) {
	tok := madeToken("gh"+"p_", 2)
	e, dir := pushRepo(t)
	commitAll(t, dir, "old", map[string]string{"a.yml": "t: " + tok + "\n", "b.yml": "t: " + madeToken("gh"+"p_", 3) + "\n"})
	runGit(t, dir, "update-ref", "refs/remotes/origin/main", "HEAD")
	commitAll(t, dir, "other line", map[string]string{"a.yml": "x: 1\nt: " + tok + "\n"})
	runGit(t, dir, "mv", "b.yml", "c.yml")
	commitAll(t, dir, "moved", map[string]string{"c.yml": "x: 1\nt: " + madeToken("gh"+"p_", 3) + "\n"})
	wantPush(t, e, dir, "git push", "", "")
	// The same before the commit.
	if err := os.WriteFile(filepath.Join(dir, "a.yml"), []byte("x: 2\nt: "+tok+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Join(dir, "c.yml"), filepath.Join(dir, "d.yml")); err != nil {
		t.Fatal(err)
	}
	wantPush(t, e, dir, "git add -A && git commit -m x && git push", "", "")
	commitAll(t, dir, "message "+madeToken("gh"+"p_", 4), nil)
	wantPush(t, e, dir, "git push", "deny", "GitHub token in the message  (commit ")
}

// TestPushedSameCommand: the commit is made in the same command as the push.
func TestPushedSameCommand(t *testing.T) {
	tok := madeToken("gh"+"p_", 5)
	e, dir := pushRepo(t)
	put := func(n, s string) {
		t.Helper()
		writeAt(t, filepath.Join(dir, n), s)
	}
	put("new.yml", "t: "+tok+"\n")
	put("x.log", "t: "+tok+"\n")
	put(".env", "API_TOKEN="+madeText(9, 24)+"\n")
	for _, c := range []string{"git add -A && git commit -m x && git push", "git add . && git commit -m x && git push origin main", "git add new.yml && git commit -m x && git push", "git add '*.yml'; git commit -m x; git push",
		"git add $F && git commit -m x && git push", "git checkout -b feat && git add -A && git commit -m x && git push -u origin feat", "cd / && git -C " + dir + " add -A && git -C " + dir + " commit -m x && git -C " + dir + " push", "git stage --all && git commit -m x && git push"} {
		wantPush(t, e, dir, c, "deny", "GitHub token in new.yml, line 1  (not committed yet)")
	}
	for _, c := range []string{"git add README.md && git commit -m x && git push", "git commit -am x && git push", "git add -u && git commit -m x && git push", "git add -A && git push"} {
		wantPush(t, e, dir, c, "", "")
	}
	wantPush(t, e, dir, "git add README.md && git commit -m x && git add -A && git push", "deny", "new.yml") // rather once too often
	os.Remove(filepath.Join(dir, "new.yml"))
	wantPush(t, e, dir, "git add -A && git commit -m x && git push", "", "")
	wantPush(t, e, dir, "git add -f x.log && git commit -m x && git push", "deny", "x.log")
	wantPush(t, e, dir, "git add -f .env && git commit -m x && git push", "ask", "value of API_TOKEN in .env")
	// Staged before, and changed since.
	put("README.md", "t: "+tok+"\n")
	wantPush(t, e, dir, "git commit -am x && git push", "deny", "README.md")
	runGit(t, dir, "add", "README.md")
	put("README.md", "hello\n")
	wantPush(t, e, dir, "git commit -m x && git push", "deny", "README.md")
	// A script does it.
	put("ship.sh", "#!/bin/sh\nset -e\ngit add -A\ngit commit -m \"$1\"\ngit push origin main\n")
	r := inFolder(e, dir, "./ship.sh x")
	if a, found := pushAnswer(r); a != "deny" || !strings.Contains(found, "README.md") {
		t.Errorf("script: %q %q", a, found)
	}
	// A repository that is made just now.
	other := filepath.Join(filepath.Dir(dir), "fresh")
	writeAt(t, filepath.Join(other, "k.txt"), madeKey(1))
	wantPush(t, e, other, "git init && git add . && git commit -m x && git remote add origin git@github.com:me/f.git && git push -u origin main", "deny", "private key in k.txt")
}

// TestPushedMerge: the line brings commits of another branch along.
func TestPushedMerge(t *testing.T) {
	e, dir := pushRepo(t)
	runGit(t, dir, "checkout", "-qb", "side")
	commitAll(t, dir, "side", map[string]string{"k.pem": madeKey(2)})
	runGit(t, dir, "checkout", "-q", "main")
	wantPush(t, e, dir, "git push", "", "")
	for _, c := range []string{"git merge side && git push", "git cherry-pick side && git push", "git checkout side -- k.pem && git commit -m x && git push", "git reset --hard side; git push"} {
		if a, found := pushAnswer(inFolder(e, dir, c)); a == "" || !strings.Contains(found, "private key in k.pem") {
			t.Errorf("%s: %q %q", c, a, found)
		}
	}
	wantPush(t, e, dir, "git checkout side && git push origin side", "deny", "k.pem")
	wantPush(t, e, dir, "git push origin tag nothing", "", "")
	runGit(t, dir, "tag", "-a", "v1", "-m", "uses "+madeToken("gh"+"p_", 6))
	wantPush(t, e, dir, "git push origin v1", "deny", "the message")
	wantPush(t, e, dir, "git push --tags", "ask", "the message")
}

// TestPushedNotRead: what can't be looked at asks, and never passes.
func TestPushedNotRead(t *testing.T) {
	e, dir := pushRepo(t)
	commitAll(t, dir, "x", map[string]string{"a": "b"})
	for _, c := range []string{"cd \"$SOMEWHERE\" && git push", "git clone git@github.com:me/new.git && cd new && ./make && git add -A && git commit -m x && git push", "GIT_DIR=/x git push", "git update-ref refs/remotes/origin/main HEAD && git push",
		"git fetch . HEAD:refs/remotes/origin/main; git push", "git push origin 'HEAD@{yesterday}:x'"} {
		if a, found := pushAnswer(inFolder(e, dir, c)); a != "ask" || !strings.Contains(found, "NOT READ") {
			t.Errorf("%s: %q %q", c, a, found)
		}
	}
	if a, _ := pushAnswer(inFolder(e, dir, "git push")); a != "" {
		t.Error("asks without a reason")
	}
	// Reading where a name leads moves nothing. Two names, or what may become
	// two, do.
	if a, found := pushAnswer(inFolder(e, dir, "for r in a b; do git symbolic-ref -q \"refs/remotes/$r/HEAD\"; done; git push")); a != "" {
		t.Errorf("a read of a name: %q %q", a, found)
	}
	for _, c := range []string{"git symbolic-ref -q $X; git push", "git symbolic-ref \"$X\"; git push", "git symbolic-ref refs/x/$X; git push", "git symbolic-ref \"refs/x/$X\" \"refs/heads/$Y\"; git push", "git symbolic-ref \"refs/x/${X[@]}\"; git push", "git symbolic-ref -d \"refs/x/$X\"; git push"} {
		wantPush(t, e, dir, c, "ask", "NOT READ")
	}
	// Half an object.
	h := runGit(t, dir, "rev-parse", "HEAD:a")
	p := filepath.Join(dir, ".git", "objects", h[:2], h[2:])
	os.Remove(p)
	wantPush(t, e, dir, "git push", "ask", "NOT READ a repository in a form")
	os.WriteFile(p, []byte("nonsense"), 0o600)
	wantPush(t, e, dir, "git push", "ask", "NOT READ a repository in a form")
	os.Mkdir(filepath.Join(dir, ".git", "reftable"), 0o755)
	wantPush(t, e, dir, "git push", "ask", "NOT READ a repository in a form")
	// In a folder that must not be opened it stays quiet, as the check of
	// owners does.
	e.SkipScript = func(string) bool { return true }
	wantPush(t, e, dir, "git push", "", "")
}

func TestPushedTimeLimit(t *testing.T) {
	e, dir := pushRepo(t)
	files := map[string]string{}
	for i := range 20 {
		files[fmt.Sprintf("big%d", i)] = madeText(int64(i), 1<<20)
	}
	commitAll(t, dir, "big", files)
	defer func(was time.Duration) { pushTime = was }(pushTime)
	pushTime = 40 * time.Millisecond
	at := time.Now()
	a, found := pushAnswer(inFolder(e, dir, "git push"))
	if d := time.Since(at); d > 2*time.Second {
		t.Errorf("took %v", d)
	}
	if a != "ask" || !strings.Contains(found, "NOT READ "+tooSlow) {
		t.Errorf("%q %q", a, found)
	}
	// What was found in time is shown as well.
	commitAll(t, dir, "key", map[string]string{"k": madeKey(9)})
	pushTime = time.Minute
	wantPush(t, e, dir, "git push", "deny", "private key in k, line 1")
}

func TestPushRuleSettings(t *testing.T) {
	_, dir := pushRepo(t)
	commitAll(t, dir, "x", map[string]string{"k": madeKey(3), "tests/k": madeKey(4)})
	for action, want := range map[string]string{"record": "record", "ask": "ask", "deny": "deny"} {
		e, err := New(Config{EgressAllow: []string{"github.com", "github.com/me"}, Overrides: map[string]string{SecretInPush: action}})
		if err != nil {
			t.Fatal(err)
		}
		wantPush(t, e, dir, "git push", want, "private key in k, line 1") // also without a memory
	}
	e, _ := New(Config{ScriptsOff: true})
	wantPush(t, e, dir, "git push", "", "")
}

func TestFileSecrets(t *testing.T) {
	key, secret := "AK"+"IA"+strings.ToUpper(madeText(7, 16)), madeText(8, 40)
	pw := madeText(11, 20)
	oneLine := strings.ReplaceAll(strings.TrimSpace(madeKey(5)), "\n", `\n`)
	for _, c := range []struct{ name, text, want string }{
		{"a.py", "K = '" + madeToken("gh"+"p_", 1) + "'", "sure GitHub token"},
		{"a.py", "K = '" + "gh" + "p_" + madeText(1, 36) + "'", "maybe GitHub token"},
		{"tests/a.py", "K = '" + madeToken("gh"+"p_", 1) + "'", "maybe GitHub token"},
		{"a_test.go", madeToken("npm"+"_", 1), "maybe npm token"},
		{"apptest/a.py", madeToken("npm"+"_", 1), "maybe npm token"},
		{"latest/a.py", madeToken("npm"+"_", 1), "sure npm token"},
		{"a.json", `{"k":"x\n` + madeToken("gh"+"o_", 1) + `"}`, "sure GitHub token"},
		{"a.md", "gh" + "p_" + strings.Repeat("x", 36), ""},
		{"a.md", "gh" + "p_" + "1234567890abcdefghijklmnopqrstuvwxyz", ""},
		{"a.md", "sk-" + "ant-api03-your-key-goes-in-here-please", ""},
		{"a.md", "AK" + "IA" + "IOSFODNN7EXAMPLE", ""},
		{"a.txt", key, "maybe AWS access key"},
		{"a.txt", key + "\n" + secret, "sure AWS access key"},
		{"a.txt", "aws_secret_access_key = " + secret, "sure AWS secret key"},
		{"a.txt", "aws_secret_" + "access_key = " + "wJalrXUtnFEMI/K7MDENG" + "/bPxRfiCY" + "EXAMPLEKEY", ""},
		{"a.txt", "shelf_" + madeText(2, 34), ""},
		{"a.js", "AI" + "za" + madeText(3, 35), "maybe Google API key"},
		{"a.pem", madeKey(6), "sure private key"},
		{"a.json", `{"private_key": "` + oneLine + `"}`, "sure private key"},
		{"a.go", `"-----BEGIN ` + "PRIVATE KEY" + `-----\n"`, ""},
		{"a.md", "-----BEGIN " + "PRIVATE KEY-----\nMIIEvQ...\n-----END PRIVATE KEY-----", ""},
		{"a.pem", strings.ReplaceAll(madeKey(6), "PRIVATE", "ENCRYPTED PRIVATE"), "maybe private key"},
		{"a.pem", strings.ReplaceAll(madeKey(6), "PRIVATE", "PUBLIC"), ""},
		{".env", "# x\nDB_PASSWORD=" + pw + "\nPORT=1\n", "maybe value of DB_PASSWORD"},
		{"x/prod.env", "export S3_SECRET='" + pw + "' # y", "maybe value of S3_SECRET"},
		{".env.example", "DB_PASSWORD=" + pw, ""},
		{".env", "DB_PASSWORD=changeme\nNEXT_PUBLIC_API_KEY=" + pw + "\nAPI_TOKEN=${TOKEN}\nSECRET=\n", ""},
		{".npmrc", "//registry.npmjs.org/:_authToken=${NPM_TOKEN}", ""},
		{".npmrc", "//registry.example/:_authToken=" + pw, "maybe npm login"},
		{".netrc", "machine a login b password " + pw, "maybe password"},
		{".git-credentials", "https://me:" + pw + "@github.com", "maybe password"},
		{"a.p12", madeText(4, 100), "maybe key store"},
		{"android/app/debug.keystore", madeText(4, 100), ""},
		{"a.bin", "\x00GITCRYPT\x00" + key, ""},
	} {
		got := ""
		for _, f := range secretsInFile(c.name, []byte(c.text)) {
			got += map[bool]string{true: "sure ", false: "maybe "}[f.sure] + f.kind + ";"
		}
		if !strings.HasPrefix(got, c.want) || c.want == "" && got != "" {
			t.Errorf("%s %.40q: %q, want %q", c.name, c.text, got, c.want)
		}
	}
	// A public example of a token whose checksum fits, long since revoked.
	if !checksumFits("zQWBuTSOoRi4A9spHcVY5ncnsDkxkJ" + "0mLq17") {
		t.Error("checksum")
	}
	if d, _ := base64.StdEncoding.DecodeString("AAAA"); len(d) != 3 {
		t.Fatal()
	}
}

func FuzzFileSecrets(f *testing.F) {
	f.Add(".env", []byte("A_KEY=\"x"))
	f.Add("a", []byte("-----BEGIN PRIVATE KEY-----MA=="))
	f.Fuzz(func(t *testing.T, name string, b []byte) { secretsInFile(name, b) })
}
