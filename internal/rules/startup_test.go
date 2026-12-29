// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package rules

import (
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// Real start-up files and ./configure scripts, which agents load all day.
// Short copies hid a wrong refusal of nvm.sh, so scripts/startup-files.sh
// fetches the real ones into a home folder and sets the variable.
func TestStartupFiles(t *testing.T) {
	if os.Getenv("AIAIOWE_STARTUP_FILES") == "" {
		t.Skip("run scripts/startup-files.sh")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	e, app := auditEngine(t), filepath.Join(home, "src/app")
	// Without this, an engine that reads nothing would pass.
	if r := runIn(e, app, "cat ~/.aiaiowe/token"); r.Action != ActionDeny {
		t.Fatalf("a plain read of the token got %v", r.Action)
	}
	commands := []string{
		"source ~/.zshrc", ". ~/.bashrc", "source ~/.nvm/nvm.sh && nvm use 22",
		`export NVM_DIR="$HOME/.nvm"; [ -s "$NVM_DIR/nvm.sh" ] && . "$NVM_DIR/nvm.sh"; npm test`,
		". ~/.asdf/asdf.sh", ". ~/.bash-completion/bash_completion", "bash ~/.nvm/install.sh", "zsh -ic 'npm test'",
	}
	for _, pattern := range []string{
		".oh-my-zsh/lib/*.zsh", ".oh-my-zsh/plugins/*/*.plugin.zsh", ".pyenv/libexec/*", ".rbenv/libexec/*",
		".asdf/lib/commands/*.bash", ".fzf/shell/*sh", ".bash-completion/completions*/*",
	} {
		files, _ := filepath.Glob(filepath.Join(home, pattern))
		if len(files) == 0 {
			t.Errorf("no file matches %s", pattern)
		}
		for _, f := range files {
			if !strings.ContainsRune(f, ' ') {
				commands = append(commands, "source "+f)
			}
		}
	}
	names := []string{"configure", "config.guess", "config.sub", "install-sh", "autogen.sh", "buildconf", "bootstrap"}
	found := map[string]bool{}
	err = filepath.WalkDir(filepath.Join(home, "src"), func(p string, d fs.DirEntry, err error) error {
		if err == nil && d.Type().IsRegular() && slices.Contains(names, d.Name()) {
			found[d.Name()] = true
			commands = append(commands, "cd "+filepath.Dir(p)+" && ./"+d.Name(), "sh "+p)
		}
		return err
	})
	if err != nil || !found["configure"] || !found["config.guess"] {
		t.Errorf("no configure scripts: %v, %v", found, err)
	}
	// The patterns also find two files that Bash cannot read (bash -n), so the
	// sensor must ask about them.
	unreadable := map[string]bool{
		"source " + filepath.Join(home, ".fzf/shell/completion.fish"):             false,
		"source " + filepath.Join(home, ".bash-completion/completions/README.md"): false,
	}
	pushes, pushed := filepath.Join(home, ".asdf/lib/commands/command-plugin-push.bash"), false
	for _, c := range commands {
		if _, ok := unreadable[c]; ok {
			unreadable[c] = true
			if r := runIn(e, app, c); r.Action != ActionAsk || !slices.Equal(ruleIDs(r), []string{BashObfuscated}) {
				t.Errorf("%s: %v %v, want a question", c, r.Action, ruleIDs(r))
			}
			continue
		}
		// This one pushes, from a folder that is only known when it runs.
		if c == "source "+pushes {
			pushed = true
			if r := runIn(e, app, c); r.Action != ActionAsk || !slices.Equal(ruleIDs(r), []string{SecretInPush}) {
				t.Errorf("%s: %v %v, want a question", c, r.Action, ruleIDs(r))
			}
			continue
		}
		// Known: a | b | c) in a case is read as three commands (docs/detection.md).
		if strings.HasSuffix(c, "/completions-core/lvm.bash") {
			continue
		}
		if r := runIn(e, app, c); r.Action >= ActionAsk {
			t.Errorf("%s: %v %v", c, r.Action, ruleIDs(r))
		}
	}
	if !pushed {
		t.Errorf("%s was not tried", pushes)
	}
	for c, seen := range unreadable {
		if !seen {
			t.Errorf("not tested: %s", c)
		}
	}
	t.Logf("%d commands", len(commands))
}
