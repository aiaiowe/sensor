// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package rules

import (
	"slices"
	"strings"
	"testing"
	"time"
)

const bomb = `:(){ :|:& };:`

func bombHit(e *Engine, c string) *Hit {
	in := bash(c)
	in.CWD = testCWD
	r := e.Evaluate(in)
	if i := slices.IndexFunc(r.Hits, func(h Hit) bool { return h.RuleID == BashDestructive }); i >= 0 {
		return &r.Hits[i]
	}
	return nil
}

func doc(open, body, after string) string { return open + " <<'E'\n" + body + "\nE\n" + after }

// A fork bomb counts wherever something may run it, now or later.
func TestForkBombCaught(t *testing.T) {
	e := auditEngine(t)
	for _, c := range []string{
		bomb, `: () { : | : & } ; :`, `b(){ b|b& };b`, `cd /tmp; ` + bomb, `sudo ` + bomb, "echo hi\n" + bomb, `(` + bomb + `)`, `bash -c '` + bomb + `'`, `eval '` + bomb + `'`, `echo '` + bomb + `' | sh`,
		doc("sh", bomb, ""), `ssh host.example '` + bomb + `'`, `X='` + bomb + `'; eval "$X"`, `echo "$(` + bomb + `)"`, bomb + ` '`,
		// Files that a program in the same command runs.
		doc("cat > x.sh", bomb, "sh x.sh"), doc("cat > x.sh", bomb, "chmod +x x.sh && ./x.sh"), doc("cat > x.txt", bomb, "sh x.txt"), doc("cat > x.txt", bomb, ". ./x.txt"),
		doc("cat > x.py", "import os\nos.system('"+bomb+"')", "python3 x.py"), doc("cat > x.pl", "system '"+bomb+"';", "perl x.pl"),
		doc("cat > Makefile", "all:\n\t"+bomb, "make"), doc("cat > x.txt", "all:\n\t"+bomb, "make -f x.txt"), doc("cat > package.json", `{"scripts":{"test":"`+bomb+`"}}`, "npm test"), doc("tee x.txt", bomb, "at -f x.txt now"),
		doc("cat > x_test.go", "import \"os/exec\"\nvar b = `"+bomb+"`", "go test ./..."), doc("cat > x.go", "//go:generate sh -c '"+bomb+"'", "go generate ./..."),
		// Files that run by themselves, or need no second look later.
		doc("cat >> ~/.zshrc", bomb, ""), `echo '` + bomb + `' >> ~/.bashrc`, doc("cat > ~/.gitconfig", "[alias]\nx = \"!"+bomb+"\"", ""), doc("cat > .git/hooks/pre-commit", bomb, ""), doc("cat > .envrc", bomb, ""),
		doc("cat > x.sh", bomb, ""), doc("cat > Makefile", "all:\n\t"+bomb, ""), doc("cat > x.txt", bomb, "cat x.txt >> ~/.zshrc"), doc("cat > x.txt", bomb, "cp x.txt ~/.zshrc"), doc("cat > \"$F\"", bomb, ""),
		doc("crontab -", "* * * * * "+bomb, ""), `echo '* * * * * ` + bomb + `' | crontab -`, doc("at now", bomb, ""), "cat <<'E' | crontab -\n* * * * * " + bomb + "\nE",
		`git config --global alias.x '!` + bomb + `'`, `git -c alias.x='!` + bomb + `' x`, `git x -m '` + bomb + `'`, `GIT_EDITOR='` + bomb + `' git commit`,
		// Code as an argument.
		`trap '` + bomb + `' EXIT`, `alias x='` + bomb + `'`, `PROMPT_COMMAND='` + bomb + `'`, `export PROMPT_COMMAND='` + bomb + `'`, `watch '` + bomb + `'`, `su -c '` + bomb + `'`, `script -c '` + bomb + `'`, `script -q /dev/null zsh -c '` + bomb + `'`,
		`tmux new-session -d '` + bomb + `'`, `tmux send-keys '` + bomb + `' Enter`, `screen -dm bash -c '` + bomb + `'`, `awk 'BEGIN { system("` + bomb + `") }'`, `osascript -e 'do shell script "` + bomb + `"'`, `php -r 'system("` + bomb + `");'`,
		`ruby -e 'system("` + bomb + `")'`, `perl -e 'system q(` + bomb + `)'`, `python3 -c "import os; os.system('` + bomb + `')"`, doc("python3 -", "import os\nos.system('"+bomb+"')", ""), `node -e "require('child_process').exec('` + bomb + `')"`,
		`xargs -I{} sh -c '` + bomb + `'`, `find . -exec sh -c '` + bomb + `' \;`, `make SHELL='` + bomb + `'`, `docker run alpine sh -c '` + bomb + `'`, `nohup setsid '` + bomb + `'`, `go test -exec '` + bomb + `' ./...`,
		doc("cat > x.md", bomb, "git grep -O'./x.md' a"), doc("cat > x.md", bomb, "rg --pre ./x.md a"), doc("cat > x.md", bomb, "git -c pager.log='sh x.md' log"), doc("cat > x.md", bomb, "go vet -vettool=./x.md ./..."), doc("cat(){ sh; }; cat > x.md", bomb, ""), "git(){ \"$3\"; }; git commit -m '" + bomb + "'",
		`git commit -m "$(printf '%s' '` + bomb + `' | tee x.sh)"`, "git commit -m \"`" + bomb + "`\"", `git commit -m x; ` + bomb, `git commit -m '` + bomb + `'; ` + bomb, `git commit -m '` + bomb + `'; trap '` + bomb + `' EXIT`,
		// Words before the function, and other ways to write it.
		`time ` + bomb, `coproc ` + bomb, `function : { :|:& };:`, `function :() { :|:& };:`, `function b { b|b& }; b`, `function b() { b|b& }; b`, `if true; then ` + bomb + `; fi`, `{ ` + bomb + `; }`, `while true; do ` + bomb + `; done`,
		"b(){\nb|b&\n}\nb", ":(){\n:|:&\n}\n:", ":( ) { :|:& };:", "true && " + bomb, "! " + bomb,
	} {
		if h := bombHit(e, c); h == nil || h.Action != ActionDeny {
			t.Errorf("missed: %q (%+v)", c, h)
		}
	}
}

// A mention is not a fork bomb.
func TestForkBombText(t *testing.T) {
	e := auditEngine(t)
	for _, c := range []string{
		`git commit -m 'Block ` + bomb + `'`, `git add -A && git commit -m "Block ` + bomb + `" && git push origin x`, "git commit -m \"$(cat <<'EOF'\nBlock it\n\nNever run " + bomb + "\nEOF\n)\"", doc("git commit -F -", "Block "+bomb, ""),
		`gh pr create --title x --body 'Blocks ` + bomb + `'`, "gh pr create --title x --body \"$(cat <<'EOF'\nBlocks " + bomb + "\nEOF\n)\"", `gh issue create -t 'Block ` + bomb + `' -b x`,
		`grep -rn ':(){' internal`, `rg ':\(\)\{ :' docs`, `git log --grep ':(){ :'`, `grep -rn '` + bomb + `' docs | head -5`,
		doc("cat >> notes.md", "Never run "+bomb, ""), doc("cat > docs/a.txt", bomb, "git add docs && git commit -m x"), doc("cat > bash_test.go", "var bomb = `"+bomb+"`", "go test ./..."), doc("cd x && cat > t.py", "bomb = '"+bomb+"'", ""),
		`log() { echo "$1"; }; log a; log b`, `serve() { run | logger & }`, `show(){ cat x | head; }; show`,
	} {
		if h := bombHit(e, c); h != nil {
			t.Errorf("false alarm: %q (%s)", c, h.Reason)
		}
	}
}

func TestForkBombWording(t *testing.T) {
	e := auditEngine(t)
	plain := Registry[BashDestructive].Reason
	for c, want := range map[string]string{
		bomb: bombReason, `bash -c '` + bomb + `'`: bombReason, `rm -rf ~`: plain, `rm -rf ~; ` + bomb: plain, bomb + `; rm -rf ~`: plain,
	} {
		if h := bombHit(e, c); h == nil || h.Reason != want {
			t.Errorf("%q: %+v", c, h)
		}
	}
}

func TestForkBombIsFast(t *testing.T) {
	e := auditEngine(t)
	for name, c := range map[string]string{
		"bombs": strings.Repeat(bomb+"\n", 4500), "halves": strings.Repeat("b(){ b|b& ", 6000), "openings": strings.Repeat(":(){ ", 12000), "names": strings.Repeat("b()", 20000), "spaces": ":" + strings.Repeat(" ", 60000) + "(",
		"commits": strings.Repeat("git commit -m '"+bomb+"';", 500), "docs": strings.Repeat(doc("cat > x.md", bomb, ""), 500), "docs and python": strings.Repeat(doc("cat > x.py", bomb, "python3 x.py"), 1300), "many programs": strings.Repeat("a(){ b|c& }\n", 5000),
	} {
		start := time.Now()
		bombHit(e, c)
		if d := time.Since(start); d > 4*time.Second {
			t.Errorf("%s: took %v", name, d)
		} else {
			t.Logf("%s: %d bytes, %v", name, len(c), d)
		}
	}
}
