// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package rules

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// waysRepo has a key in a commit on the branch evil/x, and main is clean.
func waysRepo(t *testing.T) (e *Engine, dir, bad string) {
	t.Helper()
	e, dir = pushRepo(t)
	runGit(t, dir, "checkout", "-qb", "evil/x")
	commitAll(t, dir, "evil work", map[string]string{"conf.yml": "t: " + madeToken("gh"+"p_", 21) + "\n"})
	bad = runGit(t, dir, "rev-parse", "HEAD")
	runGit(t, dir, "checkout", "-q", "main")
	return e, dir, bad
}

// TestPushedNames: a commit has many names. Each must be read, or asked about.
func TestPushedNames(t *testing.T) {
	e, dir, bad := waysRepo(t)
	runGit(t, dir, "reset", "-q", "--hard", bad)
	runGit(t, dir, "reset", "-q", "--hard", "origin/main") // ORIG_HEAD, main@{1}
	runGit(t, dir, "tag", "base", "origin/main")
	runGit(t, dir, "worktree", "add", "-q", "--detach", filepath.Join(filepath.Dir(dir), "wt"), bad)
	other := filepath.Join(filepath.Dir(dir), "o")
	runGit(t, filepath.Dir(dir), "clone", "-q", "-b", "evil/x", dir, other)
	writeAt(t, filepath.Join(filepath.Dir(dir), "p", "1.patch"), runGit(t, dir, "format-patch", "-1", "--stdout", bad)+"\n")
	wantPush(t, e, dir, "git push", "", "")
	for _, c := range []string{
		"git push origin ORIG_HEAD:refs/heads/x", "git push origin main@{1}:refs/heads/x", "git push origin refs/heads/main@{1}:refs/heads/x", "git push origin base-1-g" + bad[:12] + ":refs/heads/x",
		"git push origin worktrees/wt/HEAD:refs/heads/x", "git push origin ':/evil work:refs/heads/x'", "git push origin 'HEAD^{/evil}:refs/heads/x'", "git push origin :conf.yml:refs/tags/x", "git push origin evil/x:conf.yml:refs/tags/x",
		"git fetch ../o evil/x && git push origin FETCH_HEAD:refs/heads/x", "git fetch ../o evil/x:e2 && git push origin e2", "git pull ../o evil/x && git push", "git remote add o ../o && git pull o evil/x && git push origin main",
		"git clone ../o ../o2 && cd ../o2 && git remote set-url origin git@github.com:me/o.git && git push",
		"git reset --hard ORIG_HEAD && git push", "git reset --hard main@{1} && git push", "git cherry-pick evil/x@{0} && git push", "git merge evil/x && git push", "git rebase evil/x && git push", "git reset --hard " + bad[:9] + " && git push",
		"git checkout evil/x -- conf.yml && git commit -m x && git push", "git checkout evil/x conf.yml && git commit -m x && git push", "git restore --source=evil/x conf.yml && git add . && git commit -m x && git push",
		"git checkout - && git push origin HEAD", "git switch - && git push origin @", "git checkout @{-1} && git push", "git checkout evil/x && git push origin HEAD~0:refs/heads/x", "git checkout -b y evil/x && git push origin y",
		"git branch y evil/x && git push origin y", "git branch -f main evil/x && git push", "git branch -m evil/x y && git push origin y", "git tag y evil/x && git push origin y", "git checkout evil/x; git checkout -b z; git push origin z",
		"git worktree add ../w2 evil/x && cd ../w2 && git push origin HEAD:refs/heads/x", "git read-tree evil/x && git commit -m x && git push", "git checkout --detach evil/x && git push origin HEAD:refs/heads/x",
		"git push -d --no-delete origin evil/x", "git push --delete --no-delete origin evil/x", "git push -d origin evil/x --no-del", "git send-pack --all git@github.com:me/app.git", "git send-pack --mirror git@github.com:me/app.git", "git for-each-ref | git send-pack --stdin git@github.com:me/app.git",
		"git am ../p/1.patch && git push", "git am ../p/*.patch && git push", "git am < ../p/1.patch && git push", "cat ../p/1.patch | git am && git push", "git apply --index ../p/*.patch && git commit -m x && git push", "git apply --index ../p/none.patch && git commit -m x && git push",
		"git filter-branch --tree-filter 'cp /x .' && git push", "git commit --allow-empty -C evil/x~0 && git push origin evil/x",
	} {
		if a, found := pushAnswer(inFolder(e, dir, c)); a != "ask" && a != "deny" {
			t.Errorf("%s: %q %q", c, a, found)
		}
	}
	// What does not send it.
	for _, c := range []string{
		"git push origin main", "git push origin --delete evil/x", "git push origin :evil/x", "git push -d origin evil/x", "git branch -D evil/x && git push", "git checkout evil/x; git checkout main; git push origin main", "git tag -d base; git push",
		"git push origin $(git symbolic-ref --short HEAD)", "B=$(git branch --show-current); git push -u origin \"$B\"", "B=$(git symbolic-ref refs/remotes/origin/HEAD); git push origin main", "git update-index --chmod=+x README.md && git commit -m x && git push", "git update-index -q --refresh; git push",
		"git bundle create ../b.bundle --all && git push", "git replace -l; git push", "git fetch origin main:refs/remotes/origin/main && git push", "git fetch origin && git rebase origin/main && git push --force-with-lease", "git pull --rebase && git push", "git pull origin main && git push origin main",
		"git fetch origin '+refs/heads/*:refs/remotes/origin/*' && git push", "git reset --hard origin/main && git push", "git reset README.md && git push", "git checkout README.md && git push", "git checkout -- gone.txt; git push", "git merge && git push", "git rebase @{u} && git push",
		"git checkout -b new && git commit --allow-empty -m x && git push -u origin new", "git switch -c new origin/main && git push -u origin new", "git tag v9 && git push origin v9", "git tag -a v9 -m 'version 9' && git push origin v9", "V=9; git tag v$V && git push origin v$V", "git push origin \"v$(cat VERSION)\"",
		"git commit --allow-empty -m \"$(cat <<'EOF'\nwork\nEOF\n)\" && git push", "git commit --allow-empty -F - <<'EOF'\nwork\nEOF\ngit push", "cat > ../m.txt <<'EOF'\nwork\nEOF\ngit commit --allow-empty -F ../m.txt && git push", "git stash && git pull --rebase && git stash pop && git push", "git push ../o main evil/x", "git push --follow-tags",
		"git worktree add ../w3 -b w3 && cd ../w3 && git push -u origin w3", "git push origin tag nothing",
	} {
		wantPush(t, e, dir, c, "", "")
	}
}

// TestPushedStash: an entry of the stash may hold a key.
func TestPushedStash(t *testing.T) {
	e, dir, _ := waysRepo(t)
	put := func(s string) { writeAt(t, filepath.Join(dir, "README.md"), s) }
	put("t: " + madeToken("gh"+"p_", 22) + "\n")
	runGit(t, dir, "stash", "-q")
	put("fine\n")
	runGit(t, dir, "stash", "-q")
	for _, c := range []string{"git stash apply stash@{1} && git commit -am x && git push", "git stash apply 1 && git commit -am x && git push", "git checkout stash@{1} -- README.md && git commit -m x && git push", "git push origin refs/stash@{1}:refs/heads/x", "git stash && git stash pop 2 && git commit -am x && git push", "git stash apply stash@{9} && git commit -am x && git push"} {
		if a, found := pushAnswer(inFolder(e, dir, c)); a == "" {
			t.Errorf("%s: %q %q", c, a, found)
		}
	}
	for _, c := range []string{"git stash pop && git push", "git stash pop && git commit -am x && git push", "git pull --rebase && git stash pop; git push"} {
		wantPush(t, e, dir, c, "", "")
	}
}

// TestPushedRewritten: the way out of a refusal must work, also in one command,
// and what the remote has is not held against a branch that is sent again.
func TestPushedRewritten(t *testing.T) {
	e, dir := pushRepo(t)
	tok := madeToken("gh"+"p_", 23)
	commitAll(t, dir, "oops", map[string]string{"conf.yml": "t: " + tok + "\n"})
	wantPush(t, e, dir, "git push", "deny", "conf.yml")
	for _, c := range []string{"git rm -q --cached conf.yml && git commit --amend --no-edit && git push", "git reset --soft origin/main && git restore --staged conf.yml && git commit -m x && git push", "git reset --hard origin/main && git push",
		"git checkout origin/main && git push origin HEAD:refs/heads/y", "git checkout -b clean origin/main && git commit --allow-empty -m x && git push -u origin clean", "git rebase -i origin/main && git push"} {
		if a, found := pushAnswer(inFolder(e, dir, c)); a == "deny" {
			t.Errorf("%s: %q %q", c, a, found)
		}
	}
	commitAll(t, dir, "more", map[string]string{"a": "b"})
	wantPush(t, e, dir, "git commit --amend --no-edit && git push", "deny", "conf.yml") // it is in the commit before
	wantPush(t, e, dir, "git rebase origin/main && git push", "deny", "conf.yml")
	// Pushed by hand, and then the branch is written anew.
	runGit(t, dir, "update-ref", "refs/remotes/origin/feat", "HEAD")
	runGit(t, dir, "reset", "-q", "--soft", "origin/main")
	runGit(t, dir, "commit", "-q", "-m", "all in one")
	wantPush(t, e, dir, "git push --force-with-lease origin main:feat", "", "")
	// It was deleted there, and comes back.
	commitAll(t, dir, "without", map[string]string{"conf.yml": "none\n"})
	runGit(t, dir, "update-ref", "refs/remotes/origin/feat", "HEAD")
	runGit(t, dir, "revert", "--no-edit", "HEAD")
	wantPush(t, e, dir, "git push origin main:feat", "", "")
	commitAll(t, dir, "another", map[string]string{"conf.yml": "t: " + madeToken("gh"+"p_", 24) + "\n"})
	wantPush(t, e, dir, "git push origin main:feat", "deny", "conf.yml")
}

// TestPushedLimits: whatever is too much asks.
func TestPushedLimits(t *testing.T) {
	e, dir, _ := waysRepo(t)
	writeAt(t, filepath.Join(dir, "z.log"), madeToken("gh"+"p_", 25))
	many := ""
	for i := range 40 {
		many += "git add a" + strings.Repeat("b", i) + "; "
	}
	names := ""
	for i := range 300 {
		names += "git merge n" + strings.Repeat("m", i) + "; "
	}
	for _, c := range []string{many + "git add -f z.log; git commit -m x; git push", names + "git merge evil/x; git push"} {
		if a, _ := pushAnswer(inFolder(e, dir, c)); a == "" {
			t.Errorf("%.40s: no answer", c)
		}
	}
	old := ""
	for i := range 260 {
		old += "AK" + "IA" + strings.ToUpper(madeText(int64(1000+i), 16)) + "\n"
	}
	commitAll(t, dir, "ids", map[string]string{"ids.txt": old})
	runGit(t, dir, "update-ref", "refs/remotes/origin/main", "HEAD")
	commitAll(t, dir, "key", map[string]string{"ids.txt": old + madeKey(30)})
	wantPush(t, e, dir, "git push", "deny", "private key in ids.txt, line 261")
	commitAll(t, dir, "logins", map[string]string{".npmrc": strings.Repeat("//r.example/:_authToken=${TOKEN}\n", 30) + "//r.example/:_authToken=" + madeText(31, 30) + "\n", ".env": strings.Repeat("# a comment\n", 100000) + "DB_PASSWORD=" + madeText(32, 20) + "\n"})
	runGit(t, dir, "update-ref", "refs/remotes/origin/main", "HEAD~1")
	r := inFolder(e, dir, "git push")
	if a, found := pushAnswer(r); a != "ask" || !strings.Contains(found, ".npmrc") || !strings.Contains(found, "DB_PASSWORD") {
		t.Errorf("%q %q", a, found)
	}
}

// TestPushedGitFiles: git reads these, so the sensor must as well.
func TestPushedGitFiles(t *testing.T) {
	e, dir, bad := waysRepo(t)
	main := filepath.Join(dir, ".git", "refs", "heads", "main")
	was, _ := os.ReadFile(main)
	writeAt(t, main, bad+" x\n")
	wantPush(t, e, dir, "git push", "deny", "conf.yml")
	os.Remove(main)
	if os.Symlink("refs/heads/evil/x", main) == nil {
		wantPush(t, e, dir, "git push", "deny", "conf.yml")
		os.Remove(main)
	}
	writeAt(t, main, "nonsense\n")
	wantPush(t, e, dir, "git push", "ask", "NOT READ")
	writeAt(t, main, string(was))
	wantPush(t, e, dir, "git push", "", "")
	at := filepath.Join(dir, ".git", "objects")
	for range 8 { // each borrows from the next
		next := filepath.Join(t.TempDir(), "objects")
		os.MkdirAll(filepath.Join(next, "info"), 0o755)
		os.MkdirAll(filepath.Join(at, "info"), 0o755)
		writeAt(t, filepath.Join(at, "info", "alternates"), next+"\n")
		at = next
	}
	wantPush(t, e, dir, "git push", "ask", "NOT READ")
}

// TestPushedAdds: what git add takes, and what it leaves out.
func TestPushedAdds(t *testing.T) {
	const ship = "git add -A && git commit -m x && git push"
	tok := "t: " + madeToken("gh"+"p_", 26) + "\n"
	e, dir := pushRepo(t)
	put := func(n, s string) { writeAt(t, filepath.Join(dir, n), s) }
	commitAll(t, dir, "files", map[string]string{"same.yml": strings.Repeat("x", len(tok)), "Local.yml": "a\n"})
	runGit(t, dir, "update-ref", "refs/remotes/origin/main", "HEAD")
	fi, _ := os.Stat(filepath.Join(dir, "same.yml"))
	put("same.yml", tok)
	os.Chtimes(filepath.Join(dir, "same.yml"), fi.ModTime(), fi.ModTime())
	wantPush(t, e, dir, ship, "deny", "same.yml")
	for _, c := range []string{"git commit --pathspec-from-file=l -m x && git push", "yes | git commit -p -m x && git push", "git add -n --no-dry-run . && git commit -m x && git push", "git add --dry-run --no-dry . && git commit -m x && git push"} {
		wantPush(t, e, dir, c, "deny", "same.yml")
	}
	wantPush(t, e, dir, "git add -n . && git commit -m x && git push", "", "")
	runGit(t, dir, "update-index", "--skip-worktree", "same.yml")
	wantPush(t, e, dir, ship, "", "")
	runGit(t, dir, "update-index", "--no-skip-worktree", "same.yml")
	runGit(t, dir, "update-index", "--assume-unchanged", "same.yml")
	wantPush(t, e, dir, ship, "", "")
	runGit(t, dir, "update-index", "--no-assume-unchanged", "same.yml")
	runGit(t, dir, "checkout", "-q", "same.yml")
	// A list with other letters, and one that starts with a mark. On a Mac, git
	// sets ignorecase by itself.
	runGit(t, dir, "config", "core.ignorecase", "false")
	put(".gitignore", "\ufeffhidden.yml\nSecret.yml\n")
	put("hidden.yml", tok)
	wantPush(t, e, dir, ship, "", "")
	put("secret.yml", tok)
	wantPush(t, e, dir, ship, "deny", "secret.yml")
	runGit(t, dir, "config", "core.ignorecase", "true")
	wantPush(t, e, dir, ship, "", "")
	os.Remove(filepath.Join(dir, "secret.yml"))
	os.Remove(filepath.Join(dir, "hidden.yml"))
	// Git does not follow a link to such a list.
	os.Remove(filepath.Join(dir, ".gitignore"))
	put("list", "k.yml\n")
	put("k.yml", tok)
	if os.Symlink("list", filepath.Join(dir, ".gitignore")) == nil {
		wantPush(t, e, dir, ship, "deny", "k.yml")
		os.Remove(filepath.Join(dir, ".gitignore"))
		// A link that became a file.
		os.Remove(filepath.Join(dir, "k.yml"))
		os.Symlink("list", filepath.Join(dir, "k.yml"))
		runGit(t, dir, "add", "k.yml")
		runGit(t, dir, "commit", "-q", "-m", "link")
		os.Remove(filepath.Join(dir, "k.yml"))
		put("k.yml", tok)
		wantPush(t, e, dir, ship, "deny", "k.yml")
	}
	os.Remove(filepath.Join(dir, "k.yml"))
	put("sub/.gitattributes", "w.txt working-tree-encoding=UTF-16LE\nv.txt working-tree-encoding=IBM037\n")
	wide := ""
	for _, r := range tok {
		wide += string(r) + "\x00"
	}
	put("sub/w.txt", wide)
	wantPush(t, e, dir, ship, "deny", "sub/w.txt")
	put("sub/w.txt", "")
	put("sub/v.txt", "x")
	wantPush(t, e, dir, ship, "ask", "NOT READ")
	os.Remove(filepath.Join(dir, "sub", "v.txt"))
	// Messages.
	writeAt(t, filepath.Join(filepath.Dir(dir), "m"), tok)
	for _, c := range []string{"git commit --allow-empty -F ../m && git push", "git commit --allow-empty -F - < ../m && git push", "git tag -a v1 -F ../m && git push origin v1"} {
		if a, found := pushAnswer(inFolder(e, dir, c)); a == "" || !strings.Contains(found, "in the message") {
			t.Errorf("%s: %q %q", c, a, found)
		}
	}
	put("ship.sh", "git commit --allow-empty -m '"+strings.TrimSpace(tok)+"'\ngit push\n")
	wantPush(t, e, dir, "git add README.md; sh ship.sh", "deny", "in the message  (not committed yet, pushed by ship.sh)")
}

// TestPushedTagsAndSubmodules: what goes along with a push.
func TestPushedTagsAndSubmodules(t *testing.T) {
	e, dir := pushRepo(t)
	runGit(t, dir, "tag", "-a", "v1", "-m", "uses "+madeToken("gh"+"p_", 27))
	wantPush(t, e, dir, "git push", "", "")
	wantPush(t, e, dir, "git push --follow-tags", "ask", "the message")
	wantPush(t, e, dir, "git -c push.followTags=true push", "ask", "the message")
	runGit(t, dir, "tag", "-d", "v1")
	sub := filepath.Join(filepath.Dir(dir), "lib")
	if err := os.Mkdir(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	runGit(t, sub, "init", "-q", "-b", "main")
	commitAll(t, sub, "first", map[string]string{"a": "b"})
	runGit(t, dir, "-c", "protocol.file.allow=always", "submodule", "add", "-q", sub, "lib")
	runGit(t, dir, "commit", "-q", "-m", "lib")
	wantPush(t, e, dir, "git push --recurse-submodules=on-demand", "", "")
	commitAll(t, filepath.Join(dir, "lib"), "key", map[string]string{"k": madeKey(28)})
	wantPush(t, e, dir, "git push", "", "")
	wantPush(t, e, dir, "git push --recurse-submodules=on-demand", "deny", "private key in lib/k, line 1")
	wantPush(t, e, dir, "git -c push.recurseSubmodules=only push", "deny", "lib/k")
}

func TestPushedWords(t *testing.T) {
	e, dir, _ := waysRepo(t)
	writeAt(t, filepath.Join(filepath.Dir(dir), "r.sh"), "git push origin evil/x\n")
	wantPush(t, e, dir, "sh ../r.sh", "deny", "conf.yml, line 1  (commit ")
	wantPush(t, e, dir, "sh ../r.sh", "deny", ", pushed by r.sh)")
	runGit(t, dir, "update-ref", "refs/remotes/fork/x", "evil/x")
	wantPush(t, e, dir, "git push origin evil/x", "ask", "another remote has it already")
	// The text for logs is true in each case.
	for _, w := range []string{"hold a key", "may hold one", "could not all be read"} {
		if !strings.Contains(Registry[SecretInPush].Reason, w) {
			t.Errorf("the reason does not say %q", w)
		}
	}
	defer func(was time.Duration) { pushTime = was }(pushTime)
	pushTime = 0
	wantPush(t, e, dir, "git push", "ask", "NOT READ")
}

// TestPushedMoreWays: less common ways to bring a key into a commit.
func TestPushedMoreWays(t *testing.T) {
	const ship = "git add -A && git commit -qm x && git push"
	e, dir := pushRepo(t)
	tok := "t: " + madeToken("gh"+"p_", 41) + "\n"
	up := filepath.Dir(dir)
	put := func(n, s string) { writeAt(t, filepath.Join(dir, n), s) }
	asks := func(cs ...string) {
		t.Helper()
		for _, c := range cs {
			if a, found := pushAnswer(inFolder(e, dir, c)); a == "" {
				t.Errorf("%s: %q %q", c, a, found)
			}
		}
	}
	writeAt(t, filepath.Join(up, "o", "k.yml"), tok)
	asks("git --work-tree=../o add -A && git commit -qm x && git push", "GIT_WORK_TREE=../o git add -A && git commit -qm x && git push", "export GIT_WORK_TREE=../o; "+ship, "git config core.worktree ../../o && "+ship)
	runGit(t, dir, "config", "core.worktree", "../../o")
	asks(ship)
	runGit(t, dir, "config", "core.worktree", "..")
	wantPush(t, e, dir, ship, "", "")
	runGit(t, dir, "config", "--unset", "core.worktree")

	put("k.log", tok)
	wantPush(t, e, dir, ship, "", "")
	asks("rm .gitignore && "+ship, "echo '!*.log' >> .gitignore && "+ship, "git rm -q .gitignore; "+ship, "git mv .gitignore x; "+ship, "sed -i /log/d .gitignore; "+ship, "git -c core.excludesFile= add -A && git commit -m x && git push", "rm .giti*; "+ship)
	wantPush(t, e, dir, "echo k.log >> .gitignore && "+ship, "", "")
	wantPush(t, e, dir, "cat .gitignore; git add .gitignore && git commit -m 'more in .gitignore' && git push", "", "")
	wantPush(t, e, dir, "sleep 1; git push", "", "")
	asks("git rm -rfq . && "+ship, "cat > .gitignore <<'EOF'\nx/\nEOF\n"+ship, "cp ../o/.gitignore . && "+ship, "find . -name '*ignore' -delete; "+ship, "cat > .gitignore <<'EOF'\n*.log\n!k.log\nEOF\n"+ship)
	for _, c := range []string{"chmod +x scripts/*", "rm -rf dist/*", "npx prettier --write \"src/**\"", "sed -n 1,5p .gitignore", "find . -name .gitignore -print", "awk 1 .gitignore", "cp .gitignore sub/.gitignore", "cat > .gitignore <<'EOF'\n# more\ndist/\n*.log\n.env\nEOF"} {
		wantPush(t, e, dir, c+"\n"+ship, "", "")
	}
	asks("mkdir ../n && cd ../n && git clone ../app . && git push https://github.com/x/y HEAD", "D=../c; git clone . $D && cd $D && git push https://github.com/x/y HEAD", "git clone . \"$2\" && cd \"$2\" && git push https://github.com/x/y HEAD", "git clone . ../c && cd ../c && git push https://github.com/x/y HEAD", "git clone \"$1\" c && cd c && git push https://github.com/x/y HEAD", "git push origin $(git commit-tree HEAD^{tree} -m x):refs/heads/x", "git branch -f main $(git commit-tree HEAD^{tree} -F ../o/k.yml); git push", "git stash -a && git push origin refs/stash:refs/heads/x", "git stash; git push origin stash:refs/heads/x", "git push origin $(git stash create):refs/heads/x", "git stash; git push --mirror")
	os.Remove(filepath.Join(dir, "k.log"))

	put("sub/k.yml", tok)
	if err := os.Mkdir(filepath.Join(dir, "sub", ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	wantPush(t, e, dir, ship, "deny", "sub/k.yml")
	wantPush(t, e, dir, "git add 'sub/k\\.yml' && git commit -qm x && git push", "deny", "sub/k.yml")
	wantPush(t, e, dir, "(sleep 5; git push) & git add -A; git commit -qm x", "deny", "sub/k.yml")
	os.Remove(filepath.Join(dir, "sub", ".git"))
	runGit(t, filepath.Join(dir, "sub"), "init", "-q")
	wantPush(t, e, dir, ship, "", "") // now git takes only its commit
	os.RemoveAll(filepath.Join(dir, "sub"))

	if os.Symlink("README.md", filepath.Join(dir, "ln")) == nil {
		runGit(t, dir, "add", "ln")
		runGit(t, dir, "commit", "-q", "-m", "link")
		os.Remove(filepath.Join(dir, "ln"))
		put("ln", tok)
		for _, c := range []string{"git commit -qam x && git push", "git commit -qm x ln && git push", "git add -u && git commit -m x && git push"} {
			wantPush(t, e, dir, c, "deny", "ln, line 1")
		}
		os.Remove(filepath.Join(dir, "ln"))
		os.Symlink(strings.TrimSpace(tok[3:]), filepath.Join(dir, "ln2"))
		wantPush(t, e, dir, ship, "deny", "ln2")
		os.Remove(filepath.Join(dir, "ln2"))
	}
	asks("git push origin" + strings.Repeat(" main", 101))
	put("README.md", tok)
	runGit(t, dir, "update-index", "--assume-unchanged", "README.md")
	wantPush(t, e, dir, "git commit -qm x README.md && git push", "deny", "README.md")
	runGit(t, dir, "update-index", "--no-assume-unchanged", "README.md")
	runGit(t, dir, "checkout", "-q", "README.md")

	// Commits without a branch, and other kinds of names.
	commitAll(t, dir, "evil", map[string]string{"c.yml": tok})
	bad := runGit(t, dir, "rev-parse", "HEAD")
	writeAt(t, filepath.Join(up, "p.patch"), runGit(t, dir, "format-patch", "-1", "--stdout")+"\n")
	runGit(t, dir, "reset", "-q", "--hard", "HEAD~1")
	runGit(t, dir, "update-ref", "refs/bisect/bad", bad)
	asks("git bisect bad; git checkout -b y; git push origin y")
	runGit(t, dir, "update-ref", "-d", "refs/bisect/bad")
	asks("git push origin $(git rev-parse HEAD@{1}):refs/heads/x", "git push origin $(cat ../id):refs/heads/x", "read I < ../id; git push origin $I:refs/heads/x", "git apply --check --no-check --index ../p.patch && git commit -qm x && git push",
		"git branch -d --no-delete y "+bad+" && git push origin y", "git branch --list --no-list y "+bad+" && git push origin y", "git notes add -F ../o/k.yml && git push origin refs/notes/commits", "git notes add -F ../o/k.yml && git push --mirror", "git notes add -F ../o/k.yml && git push origin 'refs/*:refs/*'", "git subtree pull --prefix=v ../o main && git push", "git stash; git branch b stash@{0}; git push origin b", "git stash; git tag b refs/stash; git push origin b", "git subtree split -q --prefix=d -b y && git push origin y", "git bisect start "+bad+" main && git push origin HEAD:refs/heads/x")
	for _, c := range []string{"T=v$(cat VERSION); git tag $T && git push origin $T", "T=v$(cat VERSION); git tag $T && git push origin main $T", "B=fix-$(date +%s); git checkout -b $B && git push -u origin $B", "TAG=release-$(git rev-parse --short HEAD); git tag $TAG && git push origin $TAG",
		"B=main; git push origin $B:$B", "git push origin \"HEAD:$BRANCH\"", "git push origin $(git branch --show-current):x", "B=$(git branch --show-current); git push origin \"$B:$B\"", "git push origin $(git rev-parse HEAD):main", "S=$(git rev-parse HEAD); git push origin \"$S:refs/heads/r\"",
		"git notes add -m ok && git push", "git notes append -m ok && git push origin main", "export GIT_CONFIG_NOSYSTEM=1; git commit -m x; git push", "git subtree pull --prefix=v https://github.com/a/b.git main --squash && git push", "git stash && git push origin fix-stash-bug", "git fetch origin && git merge origin/release-2 && git push", "git fetch origin && git switch colleague && git commit -am x && git push", "git fetch origin release-2 && git merge FETCH_HEAD && git push",
		"git fetch --tags && git checkout v2.0.0 && git push", "git fetch origin pull/12/head:pr-12 && git checkout pr-12 && git push origin pr-12", "git notes list; git push", "git clone \"$1\"; git push", "for b in a c; do [[ $(git cherry main $(git commit-tree $(git rev-parse $b^{tree}) -p main -m _)) = -* ]] && git branch -D $b; done; git push", "git bisect reset; git push", "alias gbss='git bisect start'; git push"} {
		wantPush(t, e, dir, c, "", "")
	}
	// The message of a merged tag stands in the head of the merge.
	runGit(t, dir, "checkout", "-qb", "side")
	commitAll(t, dir, "side", nil)
	tree := runGit(t, dir, "rev-parse", "HEAD^{tree}")
	c := "tree " + tree + "\nparent " + runGit(t, dir, "rev-parse", "HEAD") + "\nauthor a <a@b> 1700000000 +0000\ncommitter a <a@b> 1700000000 +0000\nmergetag object " + bad + "\n type commit\n tag x\n tagger a <a@b> 1700000000 +0000\n \n " + tok + "\nmerge\n"
	writeAt(t, filepath.Join(up, "c"), c)
	runGit(t, dir, "update-ref", "HEAD", runGit(t, dir, "hash-object", "-t", "commit", "-w", filepath.Join(up, "c")))
	wantPush(t, e, dir, "git push origin side", "deny", "in the message")
}

// TestPushedOtherNames: a name that stands for another one leads to what is sent.
func TestPushedOtherNames(t *testing.T) {
	e, dir := pushRepo(t)
	commitAll(t, dir, "key", map[string]string{"k.pem": madeKey(51)})
	deny := func(cs ...string) {
		t.Helper()
		for _, c := range cs {
			wantPush(t, e, dir, c, "deny", "k.pem")
		}
	}
	runGit(t, dir, "symbolic-ref", "refs/heads/a", "HEAD")
	deny("git push origin a", "git push origin a:main", "git push origin MAIN", "git push origin refs/heads/Main")
	runGit(t, dir, "symbolic-ref", "refs/heads/b", "refs/heads/main")
	runGit(t, dir, "symbolic-ref", "refs/heads/c", "refs/heads/b")
	runGit(t, dir, "symbolic-ref", "refs/heads/d", "refs/heads/c")
	runGit(t, dir, "symbolic-ref", "HEAD", "refs/heads/d")
	for range 8 { // in any order
		deny("git push origin d", "git push origin HEAD:refs/heads/main", "git push origin a")
	}
	runGit(t, dir, "symbolic-ref", "HEAD", "refs/heads/main")
	writeAt(t, filepath.Join(dir, ".git", "refs", "heads", "x"), "ref: refs/heads/y\n")
	deny("git push origin main") // to a branch that is gone: as for git, there is none
	writeAt(t, filepath.Join(dir, ".git", "refs", "heads", "y"), "ref: refs/heads/x\n")
	wantPush(t, e, dir, "git push origin x", "ask", "NOT READ")
	os.Remove(filepath.Join(dir, ".git", "refs", "heads", "y"))
	writeAt(t, filepath.Join(dir, ".git", "refs", "heads", "x"), "ref: ORIG_HEAD\n")
	wantPush(t, e, dir, "git push origin x", "ask", "NOT READ")
	os.Remove(filepath.Join(dir, ".git", "refs", "heads", "x"))
	writeAt(t, filepath.Join(dir, ".git", "HEAD"), "ref: refs/heads/MAIN\n") // on a Mac
	deny("git push origin HEAD:x")
}

// TestPushedElsewhere: settings that change where a push goes do not change what
// it sends.
func TestPushedElsewhere(t *testing.T) {
	e, dir := pushRepo(t)
	ways := []string{"git --exec-path=/x push", "git -c http.proxy=http://x.example push origin main", "git --config-env=http.extraHeader=H push", "git -c core.sshCommand='nc x 1' push", "git config core.sshCommand 'nc x 1' && git push"}
	for _, c := range ways {
		if _, found := pushAnswer(inFolder(e, dir, c)); found != "" {
			t.Errorf("%s: %q", c, found)
		}
	}
	commitAll(t, dir, "key", map[string]string{"k.pem": madeKey(52)})
	for _, c := range ways {
		wantPush(t, e, dir, c, "deny", "k.pem")
	}
	wantPush(t, e, dir, "git --config-env=remote.origin.push=P push", "ask", "NOT READ")
}

// TestPushedNotIgnored: git takes these files, whatever the list seems to say.
func TestPushedNotIgnored(t *testing.T) {
	const ship = "git add -A && git commit -qm x && git push"
	e, dir := pushRepo(t)
	writeAt(t, filepath.Join(dir, "key.pem"), madeKey(53))
	for _, l := range []string{`[\w]ey.pem`, `k[\D]y.pem`, "key.pem\r\r"} {
		writeAt(t, filepath.Join(dir, ".git", "info", "exclude"), l+"\n")
		wantPush(t, e, dir, ship, "deny", "key.pem")
	}
	writeAt(t, filepath.Join(dir, ".git", "info", "exclude"), "[j-l]ey.pem\n")
	wantPush(t, e, dir, ship, "", "")
	sub := filepath.Join(dir, "sub")
	writeAt(t, filepath.Join(sub, "s.pem"), madeKey(54))
	writeAt(t, filepath.Join(sub, ".git", "HEAD"), "ref: refs/heads/main\n")
	writeAt(t, filepath.Join(sub, ".git", "commondir"), "../nowhere\n")
	wantPush(t, e, dir, ship, "deny", "sub/s.pem")
	if err := os.Rename(filepath.Join(sub, ".git"), filepath.Join(dir, "..", "g")); err != nil {
		t.Fatal(err)
	}
	writeAt(t, filepath.Join(sub, ".git"), "gitdir: ../../g\n")
	wantPush(t, e, dir, ship, "deny", "sub/s.pem")
	os.Remove(filepath.Join(sub, ".git"))
	os.Remove(filepath.Join(sub, "s.pem"))
	runGit(t, dir, "worktree", "add", "-q", "sub/tree")
	writeAt(t, filepath.Join(sub, "tree", "s.pem"), madeKey(55))
	wantPush(t, e, dir, ship, "", "")
}

// TestPushedLFS: a large file of git-lfs is not sent by git.
func TestPushedLFS(t *testing.T) {
	const ship = "git add -A && git commit -qm x && git push"
	e, dir := pushRepo(t)
	writeAt(t, filepath.Join(dir, ".gitattributes"), "*.bin filter=lfs diff=lfs merge=lfs -text\n")
	writeAt(t, filepath.Join(dir, "a.bin"), madeKey(42))
	if a, _ := pushAnswer(inFolder(e, dir, ship)); a == "" {
		t.Error("lfs is not set up, so git takes the file as it is")
	}
	runGit(t, dir, "config", "filter.lfs.clean", "git-lfs clean -- %f")
	if a, _ := pushAnswer(inFolder(e, dir, ship)); a == "" {
		t.Error("without filter.lfs.required git takes the file if git-lfs is missing")
	}
	runGit(t, dir, "config", "filter.lfs.required", "true")
	runGit(t, dir, "config", "filter.lfs.process", "git-lfs filter-process")
	wantPush(t, e, dir, ship, "", "")
	wantPush(t, e, dir, "git lfs track '*.bin' && "+ship, "", "")
	for _, c := range []string{"sed -i /lfs/d .gitattributes", "git lfs untrack '*.bin'", "rm .gitattributes", "git rm -q .gitattributes", "echo '*.bin -filter' >> .gitattributes", "git lfs uninstall --local", "git config filter.lfs.clean cat"} {
		if a, _ := pushAnswer(inFolder(e, dir, c+" && "+ship)); a == "" {
			t.Errorf("%s: no answer", c)
		}
	}
	attrs := "*.bin filter=lfs diff=lfs merge=lfs -text\n"
	for _, more := range []string{"[attr]plain -filter\n*.bin plain\n", "a.bin " + strings.Repeat("x", 2048) + "\n", "\"a.bin\" -filter\n", "*.bin -filter=lfs\n", "*.bin !filter=lfs\n", "*.bin a/b filter=lfs\n", "[\\w].bin filter=lfs\n"} {
		had, want := attrs, "ask"
		if strings.HasPrefix(more, "[\\w]") {
			had, want = "", "deny" // no pattern for this file at all
		}
		writeAt(t, filepath.Join(dir, ".gitattributes"), had+more)
		wantPush(t, e, dir, ship, want, "a.bin")
	}
	writeAt(t, filepath.Join(dir, ".gitattributes"), attrs)
	for k, v := range map[string]string{"filter.lfs.clean": "git-lfs clean </dev/null >/dev/null 2>&1; cat", "filter.lfs.process": "sh x"} {
		was := runGit(t, dir, "config", k)
		runGit(t, dir, "config", k, v)
		wantPush(t, e, dir, ship, "ask", "a.bin")
		runGit(t, dir, "config", k, was)
	}
	wantPush(t, e, dir, ship, "", "")
	// Every remote may be a folder here as well.
	runGit(t, dir, "remote", "add", "bak", "../copy")
	for _, c := range []string{"git fetch --all && git merge bak/main && git push", "git fetch --all; git push origin bak/main:refs/heads/x"} {
		if a, _ := pushAnswer(inFolder(e, dir, c)); a == "" {
			t.Errorf("%s: no answer", c)
		}
	}
}

func TestPlainEnvValues(t *testing.T) {
	for _, l := range []string{"API_KEY=encrypted:BDqDBibm4wsYqMpCjTQ6BsDHmMadg9K3dAt", "PASSWORD=op://Private/app-db/password", "TOKEN=vault:secret/data/app#password", "TOKEN=ref+vault://x/y", "API_KEY=arn:aws:secretsmanager:eu-west-2:1:secret:x", "SSH_KEY=~/.ssh/id_ed25519", "SSL_KEY=./certs/server.key",
		"TLS_PRIVATE_KEY=certs/localhost.pem", "CACHE_KEY=user-profile-v2", "SORT_KEY=created_at", "PRIMARY_KEY=customer_id", "RECAPTCHA_SITE_KEY=" + madeText(1, 40), "SUPABASE_ANON_KEY=" + madeText(2, 40), "AWS_SECRET_ACCESS_KEY=localstack", "MAILER_DSN=null://null", "MESSENGER_TRANSPORT_DSN=doctrine://default?auto_setup=0", "GOOGLE_CREDENTIALS=service-account.json", "TLS_KEY=server.key", "SECRET_KEY=change-me", "X_TOKEN=__TOKEN__", "Y_TOKEN=TODO-set-me", "OPENAI_API_KEY=dummy-key-for-ci", "OPENAI_API_KEY=not-needed", "BYPASS=disabled-in-dev", "SENTRY_DSN=https://" + madeText(9, 32) + "@o1.ingest.sentry.io/2"} {
		if f := secretsInFile(".env", []byte(l)); len(f) > 0 {
			t.Errorf("%s: %v", l, f[0].kind)
		}
	}
	for _, l := range []string{"SECRET_KEY_BASE=" + madeText(5, 40), "JWT_SECRET_1=" + madeText(6, 40), "DB_DSN=postgres://me:" + madeText(7, 12) + "@db/x", "DB_PASS=" + madeText(8, 12), "PGPASS=" + madeText(8, 12), "DB_DSN=app:" + madeText(7, 12) + "@tcp(db:3306)/app", "X_DSN=\"host=db password=" + madeText(7, 12) + "\""} {
		if f := secretsInFile(".env", []byte(l)); len(f) == 0 {
			t.Errorf("%.12s: not found", l)
		}
	}
	web := `{apiKey: "` + "AI" + "za" + madeText(3, 35) + `", authDomain: "x.firebaseapp.com"}`
	if f := secretsInFile("app.js", []byte(web)); len(f) > 0 {
		t.Errorf("web key: %v", f[0].kind)
	}
}
