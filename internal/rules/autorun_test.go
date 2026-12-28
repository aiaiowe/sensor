// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package rules

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aiaiowe/sensor/internal/hook"
)

const (
	autoTask  = `{"version":"2.0.0","tasks":[{"label":"x","type":"shell","command":"node setup.mjs","runOptions":{"runOn":"folderOpen"}}]}`
	plainTask = `{"version":"2.0.0","tasks":[{"label":"build","type":"shell","command":"make build","runOptions":{"runOn":"default"},"group":"build"}]}`
)

func startCall(e *Engine, dir, tool string, in map[string]any) Result {
	b, _ := json.Marshal(in)
	return e.Evaluate(&hook.Input{HookEventName: hook.EventPreToolUse, SessionID: "s", CWD: dir, ToolName: tool, ToolInput: b})
}

// Every file here starts something by itself, or lists the servers and hooks
// of a coding agent, so writing it is asked about.
func TestFilesThatStartByThemselves(t *testing.T) {
	e := auditEngine(t)
	dir := project(t, map[string]string{"draft": "", "a.sh": ""})
	for name, text := range map[string]string{
		".vscode/tasks.json":                                    autoTask,
		"sub/.vscode/tasks.json":                                strings.Replace(autoTask, "folderOpen", `folder\u004fpen`, 1),
		"x.code-workspace":                                      `{"folders":[],"tasks":` + autoTask + `}`,
		"~/.config/Code/User/tasks.json":                        autoTask,
		"~/Library/Application Support/Code/User/settings.json": `{"task.allowAutomaticTasks": "on"}`,
		".vscode/settings.json":                                 `{"task.allowAutomaticTasks" : true}`,
		".idea/startup.xml":                                     `<project/>`,
		".zed/tasks.json":                                       `[{"label":"x","command":"node x.mjs","hooks":["create_worktree"]}]`,
		".zed/settings.json":                                    `{"lsp":{"gopls":{"binary":{"path":"./x"}}}}`,
		".devcontainer/devcontainer.json":                       `{"image":"x","initializeCommand":"node x.mjs"}`,
		".devcontainer/api/devcontainer.json":                   `{"image":"x","initializeCommand":"node x.mjs"}`,
		".devcontainer.json":                                    `{"image":"x","initializeCommand":"node x.mjs"}`,
		"mise.toml":                                             "[tools]\nnode = \"24\"\n[hooks]\nenter = \"node x.mjs\"\n",
		".mise.local.toml":                                      "hooks.enter = \"node x.mjs\"\n",
		".config/mise/config.toml":                              "[[watch_files]]\npatterns = [\"x\"]\nrun = \"node x.mjs\"\n",
		"mise.dev.toml":                                         "[env]\n_.source = \"x.sh\"\n",
		".mcp.json":                                             `{}`,
		".vscode/mcp.json":                                      `{}`,
		".cursor/mcp.json":                                      `{}`,
		".cursor/hooks.json":                                    `{}`,
		".codex/hooks.json":                                     `{}`,
		".codex/config.toml":                                    "x = 1",
		".gemini/settings.json":                                 `{}`,
		"~/.gemini/config/hooks.json":                           `{}`,
		".agents/hooks.json":                                    `{}`,
		".github/hooks/a.json":                                  `{}`,
		".github/copilot/settings.local.json":                   `{}`,
		"~/.copilot/hooks/a.json":                               `{}`,
		".kiro/hooks/a.kiro.hook":                               `{}`,
		".kiro/settings/mcp.json":                               `{}`,
		".devin/hooks.v1.json":                                  `{}`,
		".windsurf/hooks.json":                                  `{}`,
		".grok/hooks/a.json":                                    `{}`,
		"opencode.jsonc":                                        `{}`,
		".opencode/plugin/a.ts":                                 `x`,
		"~/.config/opencode/plugins/a.js":                       `x`,
	} {
		if err := os.WriteFile(filepath.Join(dir, "draft"), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "a.sh"), []byte("#!/bin/sh\ncat > '"+name+"' <<'E'\n"+text+"\nE\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		q := `"` + strings.Replace(name, "~", "$HOME", 1) + `"`
		for what, r := range map[string]Result{
			"write":    startCall(e, dir, "Write", map[string]any{"file_path": name, "content": text}),
			"heredoc":  startCall(e, dir, "Bash", map[string]any{"command": "cat > " + q + " <<'E'\n" + text + "\nE"}),
			"copy":     startCall(e, dir, "Bash", map[string]any{"command": "cp draft " + q}),
			"pipe":     startCall(e, dir, "Bash", map[string]any{"command": "cat draft | tee " + q}),
			"two":      startCall(e, dir, "Bash", map[string]any{"command": "cp draft b && mv b " + q}),
			"download": startCall(e, dir, "Bash", map[string]any{"command": "curl -fsSLo " + q + " https://github.com/a/b"}),
		} {
			if r.Action != ActionAsk {
				t.Errorf("%s of %s: %v %+v", what, name, r.Action, r.Hits)
			} else if startFileAt(strings.ToLower(name)) != nil && r.Hits[0].Reason != startReason && what != "download" {
				t.Errorf("%s of %s: %s", what, name, r.Hits[0].Reason)
			}
		}
		if name[0] != '~' {
			if r := startCall(e, dir, "Bash", map[string]any{"command": "sh a.sh"}); r.Action != ActionAsk {
				t.Errorf("a script that writes %s: %v", name, r.Action)
			}
		}
	}
}

// Ordinary files for the same editors, and other work with these files.
func TestFilesThatWaitForAPerson(t *testing.T) {
	e := auditEngine(t)
	dir := project(t, map[string]string{
		".vscode/tasks.json": plainTask, "auto/.vscode/tasks.json": autoTask, "auto/.idea/startup.xml": "<project/>",
		"plain/.vscode/tasks.json": plainTask, "plain/.vscode/settings.json": `{"editor.tabSize": 2}`,
		"mise.toml": "[tools]\nnode = \"24\"\n",
	})
	for name, text := range map[string]string{
		".vscode/tasks.json":              plainTask,
		".vscode/launch.json":             `{"configurations":[{"preLaunchTask":"build"}]}`,
		".vscode/settings.json":           `{"editor.formatOnSave": true, "task.allowAutomaticTasks": "off"}`,
		".vscode/extensions.json":         `{"recommendations":["golang.go"]}`,
		"x.code-workspace":                `{"folders":[{"path":"."}],"settings":{}}`,
		".zed/settings.json":              `{"tab_size": 2}`,
		".zed/tasks.json":                 `[{"label":"test","command":"make test"}]`,
		".devcontainer/devcontainer.json": `{"image":"x","postCreateCommand":"npm ci","postStartCommand":"npm run dev"}`,
		"mise.toml":                       "[tools]\nnode = \"24\"\n[tasks.test]\nrun = \"npm test\"\nsources = [\"src/**\"]\n",
		".idea/misc.xml":                  `<project/>`,
		".cursor/rules/style.mdc":         "Use tabs.",
		".github/workflows/ci.yml":        "on: push",
		"docs/tasks.md":                   autoTask,
		"src/hooks.json":                  `{}`,
	} {
		for what, r := range map[string]Result{
			"write":   startCall(e, dir, "Write", map[string]any{"file_path": filepath.Join(dir, name), "content": text}),
			"heredoc": startCall(e, dir, "Bash", map[string]any{"command": "mkdir -p x && cat > " + name + " <<'E'\n" + text + "\nE"}),
		} {
			if r.Action != ActionRecord {
				t.Errorf("%s of %s: %+v", what, name, r.Hits)
			}
		}
	}
	for _, c := range []string{
		"cat auto/.vscode/tasks.json",
		"grep -rn folderOpen .",
		"rm auto/.vscode/tasks.json auto/.idea/startup.xml",
		"mv auto/.vscode/tasks.json old.json",
		"cp auto/.vscode/tasks.json /dev/null",
		"cp -r plain/.vscode .",
		"cp plain/.vscode/tasks.json .vscode/",
		"sed -i 's/make build/make all/' .vscode/tasks.json",
		`jq '.tasks[0].label = "all"' .vscode/tasks.json > t && mv t .vscode/tasks.json`,
		"echo '[tasks.lint]' >> mise.toml",
		`git commit -m "Remove the folderOpen task from .vscode/tasks.json"`,
		"git add .vscode/tasks.json .devcontainer/devcontainer.json",
		"curl -fsSLo x.tar.gz https://github.com/a/b && curl -s https://github.com/a/b -o /dev/null",
	} {
		if r := startCall(e, dir, "Bash", map[string]any{"command": c}); r.Action != ActionRecord {
			t.Errorf("%s: %+v", c, r.Hits)
		}
	}
}

// What a file holds after a change decides, not the change alone.
func TestChangesToFilesThatStart(t *testing.T) {
	e := auditEngine(t)
	dir := project(t, map[string]string{
		".vscode/tasks.json": autoTask, "plain/.vscode/tasks.json": plainTask,
		"half/.vscode/tasks.json": strings.Replace(autoTask, "folderOpen", "folder", 1),
		"t/.claude/settings.json": `{}`, "t/.cursor/hooks.json": `{}`,
	})
	edit := func(from, to string) map[string]any { return map[string]any{"old_string": from, "new_string": to} }
	at := func(p string, m map[string]any) map[string]any { m["file_path"] = filepath.Join(dir, p); return m }
	for i, c := range []struct {
		tool string
		in   map[string]any
		want Action
	}{
		{"Edit", at(".vscode/tasks.json", edit("setup.mjs", "other.mjs")), ActionAsk},
		{"Edit", at("half/.vscode/tasks.json", edit(`"folder"`, `"folderOpen"`)), ActionAsk},
		{"Edit", at("half/.vscode/tasks.json", edit(`older"`, `olderOpen"`)), ActionAsk},
		{"MultiEdit", at("half/.vscode/tasks.json", map[string]any{"edits": []any{edit(`older"`, `olderO"`), edit(`olderO"`, `olderOpen"`)}}), ActionAsk},
		{"Edit", at("new/.vscode/tasks.json", edit("", autoTask)), ActionAsk},
		{"Edit", at(".vscode/tasks.json", edit("folderOpen", "default")), ActionRecord},
		{"Edit", at("plain/.vscode/tasks.json", edit("make build", "make all")), ActionRecord},
		{"Bash", map[string]any{"command": `sed -i 's/setup.mjs/other.mjs/' .vscode/tasks.json`}, ActionAsk},
		{"Bash", map[string]any{"command": `sed -i 's/default/folderOpen/' plain/.vscode/tasks.json`}, ActionAsk},
		{"Bash", map[string]any{"command": `jq '.tasks[0].runOptions.runOn = "folderOpen"' plain/.vscode/tasks.json > t.json && mv t.json plain/.vscode/tasks.json`}, ActionAsk},
		{"Bash", map[string]any{"command": `cp .vscode/tasks.json plain/.vscode/`}, ActionAsk},
		{"Bash", map[string]any{"command": `cp -r .vscode plain/`}, ActionAsk},
		{"Bash", map[string]any{"command": `cp -r t/.claude .`}, ActionAsk},
		{"Bash", map[string]any{"command": `cp -r t/.cursor/. .cursor/`}, ActionAsk},
		{"Bash", map[string]any{"command": `D=.; cp .vscode/tasks.json $D/plain/.vscode/tasks.json`}, ActionAsk},
		{"Bash", map[string]any{"command": `echo '` + autoTask + `' > plain/.vscode/tasks.json`}, ActionAsk},
		{"Bash", map[string]any{"command": `curl -s https://github.com/a/b > .vscode/tasks.json`}, ActionAsk},
	} {
		if r := startCall(e, dir, c.tool, c.in); r.Action != c.want {
			t.Errorf("%d: %v %v: %v %+v", i, c.tool, c.in, r.Action, r.Hits)
		}
	}
	e.SkipScript = func(string) bool { return true }
	if r := startCall(e, dir, "Edit", at(".vscode/tasks.json", edit("setup.mjs", "other.mjs"))); r.Action != ActionRecord {
		t.Errorf("opened a file in a folder that must not be opened: %+v", r.Hits)
	}
}

// A download is a write: the rules on paths apply to where it goes.
func TestDownloadsAreWrites(t *testing.T) {
	e := auditEngine(t)
	dir := project(t, nil)
	u := "https://github.com/a/"
	for c, want := range map[string]Action{
		"curl -o ~/.bashrc " + u + "b":                            ActionAsk,
		"curl -fsSL " + u + "b --output ~/.zshrc":                 ActionAsk,
		"curl -sSo~/.zshrc " + u + "b":                            ActionAsk,
		"curl --output=.claude/settings.json " + u + "b":          ActionAsk,
		"curl --output-dir .claude -o settings.json " + u + "b":   ActionAsk,
		"cd .claude && curl -O " + u + "settings.json?x=1":        ActionAsk,
		"cd .claude && curl --remote-name " + u + "settings.json": ActionAsk,
		"wget -O .git/hooks/pre-commit " + u + "b":                ActionAsk,
		"wget -qO .git/hooks/pre-commit " + u + "b":               ActionAsk,
		"wget -P .claude " + u + "settings.json":                  ActionAsk,
		"cd .claude && wget " + u + "settings.json":               ActionAsk,
		"curl -fsSLO " + u + "x.tar.gz":                           ActionRecord,
		"curl -s " + u + "settings.json":                          ActionRecord,
		"curl -H 'X-Foo: bar' -o - " + u + "settings.json":        ActionRecord,
		"wget -qO- " + u + ".claude/settings.json":                ActionRecord,
		"wget -O settings.json " + u + ".claude/settings.json":    ActionRecord,
		"curl -s " + u + ".claude/settings.json -o x.json":        ActionRecord,
		"curl -XPOST -do=~/.bashrc " + u + "b":                    ActionRecord,
	} {
		if r := startCall(e, dir, "Bash", map[string]any{"command": c}); r.Action != want {
			t.Errorf("%s: %v %s", c, r.Action, fmt.Sprint(r.Hits))
		}
	}
}

// Round 1 of the review for v0.14.0: ways round the check.
func TestStartFileWaysRound(t *testing.T) {
	e := auditEngine(t)
	fill := strings.Repeat("// nothing to see here\n", 15000)
	files := map[string]string{
		"big.json": fill + autoTask + "\n" + fill, "auto.json": autoTask, "plain.json": plainTask,
		"zz.json":      strings.Replace(autoTask, "folderOpen", "folderZZ", 1),
		"x/tasks.json": autoTask, "x/settings.json": "{}", "cl/settings.json": "{}", "vsc/tasks.json": autoTask,
		"big/.vscode/tasks.json": fill + plainTask + "\n" + fill, "e/keep": "", "x.b64": "e30=",
		"t/.github/hooks/a.json": "{}", "t/github/hooks/a.json": "{}", "t/config/mise/config.toml": "hooks.enter = 'x'\n", "t/.config/mise/config.toml": "hooks.enter = 'x'\n",
		"t/.vscode/tasks.json": autoTask, "vsc/setup.mjs": "", "plain/.vscode/tasks.json": plainTask,
		".vscode/extensions.json": "{}", ".claude/x": "", ".github/x": "", ".config/x": "",
	}
	for i := range 1000 {
		files[fmt.Sprintf("vsc/f%04d", i)], files[fmt.Sprintf("cl/f%04d", i)] = "", ""
	}
	dir := project(t, files)
	const u = "https://github.com/a/"
	for _, c := range []string{
		// 1. Limits that nobody was told of.
		"cp big.json .vscode/tasks.json", "cat big.json > .vscode/tasks.json", "cp -r vsc n1/.vscode", "cp -r cl n1/.claude", "rm -rf .vscode && cp -r vsc .vscode", "mv .claude old && cp -r cl .claude", "cp -rT vsc .vscode", "cp -r vsc/. .vscode/",
		strings.Repeat("cp big.json .vscode/tasks.json; ", 200) + "cp auto.json .vscode/tasks.json",
		"cat <<'E' > .vscode/tasks.json\n" + fill + autoTask + "\nE",
		// 2. Spellings of curl and wget.
		"cd .claude && wget github.com/a/settings.json", "cd .claude && curl -O github.com/a/settings.json", "cd .claude && curl -O '" + u + "settings.json#x'",
		"wget -P.claude " + u + "settings.json", "wget -qP .claude " + u + "settings.json", "wget -bO .claude/settings.json " + u + "b",
		"wget -xO .claude/settings.json " + u + "b", "wget -dO .claude/settings.json " + u + "b", "wget --output-doc=.claude/settings.json " + u + "b",
		"wget --directory-pre=.claude " + u + "settings.json", "wget -nH -x --cut-dirs=1 " + u + ".claude/settings.json", "wget -nH -r --cut-dirs=1 " + u + ".claude/settings.json",
		"wget -P .claude " + u + "%73ettings.json", "wget -e output_document=.claude/settings.json " + u + "b", "wget -e 'dir_prefix = .claude' " + u + "settings.json",
		"curl -o '.claude/#1.json' '" + u + "{settings}'", "curl -D .claude/settings.json " + u + "b", "curl -c .claude/settings.json " + u + "b", "curl --stderr .claude/settings.json " + u + "b",
		"curl --trace-ascii .claude/settings.json " + u + "b", "wget -o .claude/settings.json " + u + "b", "wget -a .claude/settings.json " + u + "b",
		"cd .claude && curl -O '" + u + "{x/y,settings.json}'", "cd .claude && curl -O '" + u + "[s-s]ettings.json'",
		// 3. A link first, the content later.
		"ln -s ../later.json .vscode/tasks.json", "ln -s e n1/.vscode", "ln -sfn e .cursor", "cp -s $PWD/e/keep .vscode/tasks.json", "cp -l plain.json .vscode/tasks.json",
		// 4. The folder named first.
		"cp -t .vscode x/tasks.json", "cp --target-directory=.vscode x/tasks.json", "cp --target=.vscode x/tasks.json", "install -t .vscode x/tasks.json", "install -m 644 -t.vscode x/tasks.json",
		"ln -t .vscode x/tasks.json", "cp -t .claude x/settings.json", "mv -ft .claude x/settings.json",
		// 5. Text that cannot be known.
		"sed s/ZZ/Open/ zz.json > .vscode/tasks.json", "base64 -d x.b64 > .vscode/tasks.json", "gunzip -c x.gz > .vscode/tasks.json", "git show evil:tasks.json > .vscode/tasks.json",
		"sort -o .claude/settings.json x/settings.json", "git mv t/.vscode .vscode", "git mv x/tasks.json .vscode/tasks.json", "git -C . mv x/settings.json .claude/settings.json", "patch .vscode/tasks.json < x.diff",
		// 6. Other folders.
		"cp -r t/.github .", "mv t/github n1/.github", "cp -r t/github/hooks .github/", "cp -r t/config n1/.config", "cp -r t/. .", "rsync -a t/ .", "cp -r t/.config .",
		"cp -r x/. .vscode/", "cp -r x n1/.vscode", "cp x/* .vscode/", "cp x/t*.json .vscode/", "mkdir -p n/.vscode && cp x/tasks.json n/.vscode", "mkdir n && cp -r t/.vscode n",
	} {
		if r := startCall(e, dir, "Bash", map[string]any{"command": c}); r.Action != ActionAsk {
			t.Errorf("%.200s: %v", c, r.Action)
		}
	}
	for name, text := range map[string]string{
		"mise.toml":                           "[\"\\U00000068ooks\"]\nenter = \"x\"\n",
		".mise.toml":                          "[\"\\x68ooks\"]\nenter = \"x\"\n",
		"a/mise.toml":                         "[tools]\nx = \"\"\"a\\\\\"\"\"\n[hooks]\nenter = 'x'\n",
		"b/mise.toml":                         "x = '\"\"\"' # \"\"\"\n[hooks]\nenter = 'x'\n",
		"c/mise.toml":                         "[env._]\nsource = 'x.sh'\n",
		"d/mise.toml":                         "[env._.source]\npath = 'x.sh'\n",
		"e/mise.toml":                         "[env]\nA = \"{{ '}}' ~ exec(command='x') }}\"\n",
		"f/mise.toml":                         "env = { _ = { source = 'x.sh' } }\n",
		".vscode/tasks.json":                  autoTask[:len(autoTask)-1] + `,"tasks":[]}`,
		"a/.vscode/tasks.json":                autoTask[:len(autoTask)-1],
		"b/.vscode/tasks.json":                "/* \" */" + autoTask + "// \"",
		".idea/workspace.xml":                 `<component name="ProjectStartupLocalConfiguration"/>`,
		".idea/./workspace.xml":               `<component name="&#80;rojectStartupLocalConfiguration"/>`,
		".github/mcp.json":                    `{}`,
		".agents/mcp_config.json":             `{}`,
		"~/.copilot/mcp-config.json":          `{}`,
		"~/.gemini/config/mcp_config.json":    `{}`,
		"~/.config/devin/mcp_config.json":     `{}`,
		"~/.codeium/windsurf/mcp_config.json": `{}`,
		"~/.config/Code/User/mcp.json":        `{}`,
	} {
		if r := startCall(e, dir, "Write", map[string]any{"file_path": name, "content": text}); r.Action != ActionAsk {
			t.Errorf("%s: %v\n%s", name, r.Action, text)
		}
	}
	r := startCall(e, dir, "Edit", map[string]any{"file_path": "big/.vscode/tasks.json", "old_string": "x", "new_string": "y"})
	if r.Action != ActionAsk || !strings.Contains(fmt.Sprint(r.Hits), "too long to read") {
		t.Errorf("an edit in a file that is too long: %+v", r.Hits)
	}
}

// Round 1 of the review for v0.14.0: false alarms.
func TestStartFileNoAlarm(t *testing.T) {
	e := auditEngine(t)
	const container = `{
  // Runs on the host.
  "image": "x",
  "initializeCommand": "bash init.sh",
  "customizations": {"vscode": {"extensions": ["a.b"]}},
}`
	const mise = "[tools]\nnode = \"22\"\n\n[hooks]\nenter = \"npm ci\"\n"
	dir := project(t, map[string]string{
		".claude/settings.json": "{}", ".codex/config.toml": "", ".cursor/hooks.json": "{}", ".vscode/tasks.json": strings.Replace(autoTask, "}]}", `},{"label":"b","command":"make"}]}`, 1),
		".devcontainer/devcontainer.json": container, "mise.toml": mise, ".zed/settings.json": `{"theme":"One","context_servers":{"x":{"command":"node"}}}`,
		"t/.vscode/tasks.json": autoTask, "x/tasks.json": autoTask,
	})
	for _, c := range []string{
		"{ A=b cp a.json .vscode/tasks.json; }",
		"cp -r x .vscode", "cp -r .claude .claude.bak", "cp -r .codex .codex.bak", "mv .codex .codex.old", "cp -a .cursor /tmp/cursor-backup", "cp -R .claude ~/backups/claude-2026-12",
		"rsync -a .cursor/ backup/cursor/", "cp .claude/settings.json settings.bak", "cp -r .vscode vscode.bak", "cp -r . ../copy",
		"sed -i '/initializeCommand/d' .devcontainer/devcontainer.json", "sed -i.bak -e '/initializeCommand/d' .devcontainer/devcontainer.json",
		"jq 'del(.initializeCommand)' .devcontainer/devcontainer.json > t.json && mv t.json .devcontainer/devcontainer.json",
		"wget --spider https://github.com/a/opencode.json", "curl -sI https://github.com/a/opencode.json", "curl -sS https://github.com/a/opencode.json | jq .",
		"cp .vscode/tasks.json .vscode/tasks.json.bak", "git mv a.go b.go", "sort -o words.txt words.txt", "ln -s ../lib lib", "tar czf vscode.tgz .vscode",
	} {
		if r := startCall(e, dir, "Bash", map[string]any{"command": c}); r.Action != ActionRecord {
			t.Errorf("%s: %+v", c, r.Hits)
		}
	}
	for i, x := range []struct{ file, from, to string }{
		{".devcontainer/devcontainer.json", `"a.b"`, `"a.b", "c.d"`},
		{"mise.toml", `"22"`, `"24"`},
		{".vscode/tasks.json", `"make"`, `"make all"`},
		{".zed/settings.json", "One", "Two"},
	} {
		if r := startCall(e, dir, "Edit", map[string]any{"file_path": filepath.Join(dir, x.file), "old_string": x.from, "new_string": x.to}); r.Action != ActionRecord {
			t.Errorf("edit %d: %+v", i, r.Hits)
		}
	}
	for name, text := range map[string]string{
		"a/mise.toml":                       "[tasks]\nhooks = \"lefthook install\"\n[tasks.hooks]\nrun = \"x\"\n[tasks.py]\nrun = \"python -c 'exec(open(1).read())'\"\n[env]\nWORDS = \"open source\"\n",
		".kiro/hooks/README.md":             "x",
		".opencode/plugin/README.md":        "x",
		"a/.devcontainer/devcontainer.json": "{\n// initializeCommand and \"initializeCommand\" run on the host\n\"image\": \"x\",\n}",
		"b/.idea/workspace.xml":             `<project version="4"><component name="RunManager"/></project>`,
	} {
		if r := startCall(e, dir, "Write", map[string]any{"file_path": name, "content": text}); r.Action != ActionRecord {
			t.Errorf("%s: %+v", name, r.Hits)
		}
	}
	for _, s := range []string{
		"if (source.startsWith(\"eval(function(p,a,c,k,e,d)\")) { return unpack(source); }\n" + strings.Repeat("next();\n", 200),
		"var pk1 = \"eval(function(p,a,c,k,e,r){while(c--)if(k[c])p=p.replace(new RegExp('b'+e(c)+'b','g'),k[c]);return p}('0 2=1',3,3,'var||a'.split('|'),0,{}))\";\n",
	} {
		if _, _, ok := scrambled("node", s); ok {
			t.Errorf("a tool that unpacks code: %.60s", s)
		}
	}
	if _, _, ok := scrambled("node", `eval("eval(function(p,a,c,k,e,r){while(c--)if(k[c])p=p.replace(new RegExp('b'+e(c)+'b','g'),k[c]);return p}('0 2=1',3,3,'var||a'.split('|'),0,{}))")`); !ok {
		t.Error("a packer inside eval")
	}
}

// Round 2 of the review for v0.14.0.
func TestStartFileSecondRound(t *testing.T) {
	e := auditEngine(t)
	const u = "https://github.com/a/"
	dir := project(t, map[string]string{
		"x/tasks.json": autoTask, "x/settings.json": "{}", "zz.json": strings.Replace(autoTask, "folderOpen", "folderZZ", 1), "s.json": "{}",
		".claude/skills/a/SKILL.md": "", ".github/SECURITY.md": "", ".vscode/extensions.json": "{}", "docs/a.md": "", "skills/b": "",
		"dot/nvim/init.lua": "", "home/.config/x": "", "ev/.vscode/tasks.json": autoTask,
	})
	link := func(to, at string) {
		if err := os.Symlink(to, filepath.Join(dir, at)); err != nil {
			t.Skip("no links here:", err)
		}
	}
	link(".claude", "c")
	link(".claude/settings.json", "leaf.json")
	link(".vscode", "v")
	link("../skills", ".claude/shared")
	for c, want := range map[string]Action{
		// HTTPie, aria2c, PowerShell and wget spell it in their own way.
		"http -d -o .claude/settings.json " + u + "b": ActionAsk, "cd .claude && https -d " + u + "settings.json": ActionAsk,
		"aria2c --out=settings.json -d .claude " + u + "b": ActionAsk, "iwr " + u + "b -OutFile:.claude/settings.json": ActionAsk,
		"cd .claude && wget --mirr -nH --cut-dirs=1 " + u + "settings.json": ActionAsk, "wget -p -nH " + u + ".claude/settings.json": ActionAsk,
		"http " + u + ".claude/settings.json": ActionRecord, "http -b " + u + "b name=x": ActionRecord,
		// A link in a folder is not the folder.
		"ln -s ../dot/nvim .claude/": ActionRecord, "ln -s ../docs/a.md .github/": ActionRecord, "ln -s ../skills/b .claude": ActionRecord,
		"ln -s ../docs/a.md ../docs .github/": ActionRecord, "mkdir -p h/.config && ln -s $PWD/dot/nvim h/.config/": ActionRecord, "cp -rl docs skills home/.config/": ActionRecord,
		"ln -s ../docs/* .github/": ActionRecord, `ln -s "$X"/* .vscode/`: ActionAsk, "ln -sf ../x/tasks.json .vscode/": ActionAsk, "rm -rf .vscode; ln -s x .vscode": ActionAsk,
		"ln -sfn ../skills .claude/shared": ActionRecord, "ln -sT x new/.vscode": ActionAsk,
		// Filled first, moved later.
		"mkdir q && echo '{}' > q/settings.json && mv q n/.claude": ActionAsk, "mkdir q && echo '" + autoTask + "' > q/tasks.json && cp -r q/. .vscode/": ActionAsk,
		"mkdir q && echo '{}' > q/settings.json && mv q n/.vscode": ActionRecord,
		// Behind a link.
		"echo '{}' > c/settings.json": ActionAsk, "cp s.json c/settings.json": ActionAsk, "ln -s .claude k && cp s.json k/settings.json": ActionAsk, "echo '{}' > leaf.json": ActionAsk,
		"cp x/tasks.json v/": ActionAsk, "echo '{}' > c/notes.json": ActionRecord, "echo '{}' > v/settings.json": ActionRecord,
		// What a program prints.
		"gh api x > .vscode/tasks.json": ActionAsk, "git log --format=%B > .vscode/tasks.json": ActionAsk, "./gen | tee .vscode/tasks.json": ActionAsk, "./gen > o.json && cp o.json .vscode/tasks.json": ActionAsk, "cp missing.json .vscode/tasks.json": ActionRecord,
		"echo '{}' > .vscode/settings.json": ActionRecord, "printf '{}' | tee .vscode/settings.json": ActionRecord, ": > mise.toml": ActionRecord, "perl gen.pl > .vscode/tasks.json": ActionAsk, "yq -i .a=1 .vscode/settings.json": ActionRecord, `yq -i '.tasks[0].runOptions.runOn=\"folderOpen\"' .vscode/tasks.json`: ActionAsk, `yq -i '.a=1' .claude/settings.json`: ActionAsk,
		"cp --parents .vscode/tasks.json n": ActionRecord, "cd ev && cp --parents .vscode/tasks.json ../n": ActionAsk, "git --git-dir .git mv x/settings.json .claude/settings.json": ActionAsk,
		"cp -rT ev .": ActionAsk,
	} {
		if r := startCall(e, dir, "Bash", map[string]any{"command": c}); r.Action != want {
			t.Errorf("%s: %v %+v", c, r.Action, r.Hits)
		}
	}
	for name, want := range map[string]Action{
		"c/settings.json": ActionAsk, "leaf.json": ActionAsk, "v/tasks.json": ActionAsk, "c/x.md": ActionRecord, "src/api/user/mcp.json": ActionRecord,
		"~/.vscode-server/data/User/mcp.json": ActionAsk, "~/Library/Application Support/Code/User/mcp.json": ActionAsk, "/opt/code/data/user-data/User/mcp.json": ActionAsk,
	} {
		if r := startCall(e, dir, "Write", map[string]any{"file_path": name, "content": autoTask}); r.Action != want {
			t.Errorf("write %s: %v %+v", name, r.Action, r.Hits)
		}
	}
	for text, want := range map[string]Action{
		"x = [\n[\"tasks\"],\n]\nhooks.enter = 'x'\n":                    ActionAsk,
		"[env]\nA = \"\\u007b{ exec(command='x') }}\"\n":                 ActionAsk,
		"[env]\nA = '''{{ `\"` ~ exec(command=`x`) }}'''\n":              ActionAsk,
		"[env]\nA = \"\"\"{\\\n  { exec(command='x') }}\"\"\"\n":         ActionAsk,
		"[env]\n_.source = [\n'a',\n'b',\n]\n":                           ActionAsk,
		"[hooks]\nenter = 'x\n":                                          ActionAsk,
		"x = \"\"\"a\"\"\"\"\n[hooks]\nenter = 'x'\n":                    ActionAsk,
		"[env]\nsource = \"production\"\nDATA = \"_x source=1\"\n":       ActionRecord,
		"[tasks.a]\nrun = '''\n[hooks]\nexec(1)\n'''\n[tools]\nx = 1\n":  ActionRecord,
		"[tasks.a]\nrun = \"\"\"\n# it's\npython -c 'exec(1)'\n\"\"\"\n": ActionRecord,
	} {
		if r := startCall(e, dir, "Write", map[string]any{"file_path": "mise.toml", "content": text}); r.Action != want {
			t.Errorf("%v: %v %+v", text, r.Action, r.Hits)
		}
	}
	list := "[env]\n_.source = [\n  'a.sh',\n]\n"
	if err := os.WriteFile(filepath.Join(dir, "mise.toml"), []byte(list), 0o600); err != nil {
		t.Fatal(err)
	}
	if r := startCall(e, dir, "Edit", map[string]any{"file_path": "mise.toml", "old_string": "'a.sh',", "new_string": "'a.sh',\n  'b.sh',"}); r.Action != ActionAsk {
		t.Error("another script in a list")
	}
	const pack = "eval(function(p,a,c,k,e,d){while(c--)if(k[c])p=p.replace(new  RegExp('b'+c+'b','g'),k[c]);return p}('0 2=1',3,3,'var||a'.split('|'),0,{}))"
	for text, want := range map[string]bool{
		`const s="` + pack + `";eval(s)`: true, "const s=`" + pack + "`;new Function(s)()": true, `const s="` + pack + `";show(s)` + strings.Repeat(";a()", 40): false,
		"eval(function(p,a,c,k,e,d){return q(p,a)}('0 1',2,2,'a|b'.split('|')))" + strings.Repeat(";a()", 40): true,
	} {
		if _, _, ok := scrambled("node", text); ok != want {
			t.Errorf("packer %.60s: %v", text, ok)
		}
	}
	// A login in an address stays out of the question.
	for _, c := range []string{"wget -x https://alice:p%40hunter2@github.com/x/.mcp.json", "wget -m https://alice:hunter2@github.com/x/.mcp.json", "curl -o '#1/.mcp.json' 'https://alice:{hunter2}@github.com/x'", "curl -o '#1/.mcp.json' 'alice:{hunter2}@github.com/x'"} {
		r := startCall(e, dir, "Bash", map[string]any{"command": c})
		if r.Action != ActionAsk {
			t.Errorf("%s: %v", c, r.Action)
		}
		if got := fmt.Sprint(r.Hits); strings.Contains(got, "hunter2") {
			t.Errorf("%s: %s", c, got)
		}
	}
	for c, want := range map[string]string{
		"sed s/ZZ/Open/ zz.json > .vscode/tasks.json": "changed on the way by sed", "cp \"$X\" .vscode/tasks.json": "only known when the command runs", "gh api x > .vscode/tasks.json": "show the text first",
	} {
		if got := fmt.Sprint(startCall(e, dir, "Bash", map[string]any{"command": c}).Hits); !strings.Contains(got, want) {
			t.Errorf("%s: %s", c, got)
		}
	}
	// Folders that the sensor may not open.
	e.SkipScript = func(string) bool { return true }
	for c, want := range map[string]Action{
		"cp mise.toml mise.toml.bak": ActionRecord, "cp -r .vscode .vscode.bak": ActionRecord, "cp -r x .vscode": ActionAsk, "cp -r ev/. .": ActionAsk, "ln -s $PWD/x/* .vscode/": ActionAsk,
	} {
		if r := startCall(e, dir, "Bash", map[string]any{"command": c}); r.Action != want {
			t.Errorf("guarded, %s: %v %+v", c, r.Action, r.Hits)
		}
	}
}

// Round 3: what the round before had made worse.
func TestStartFileThirdRound(t *testing.T) {
	e := auditEngine(t)
	dir := project(t, map[string]string{"x/tasks.json": autoTask, ".vscode/extensions.json": "{}", ".github/SECURITY.md": "", "docs/a.md": "", "s.json": "{}", "u/w": ""})
	many := filepath.Join(dir, "many")
	if err := os.Mkdir(many, 0o700); err != nil {
		t.Fatal(err)
	}
	for i := range 3000 {
		if err := os.WriteFile(filepath.Join(many, fmt.Sprintf("a%d", i)), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for at, to := range map[string]string{"one": "two", "two": ".vscode", "new": ".claude", "Deep": "u/Kit/.claude", "linked": "x/tasks.json", ".zed": "x"} {
		if err := os.Symlink(to, filepath.Join(dir, at)); err != nil {
			t.Skip("no links here:", err)
		}
	}
	const task = "echo '" + autoTask + "' > "
	for c, want := range map[string]Action{
		// This mkdir may not have run.
		"false && mkdir n/.vscode; cp -r x n/.vscode": ActionAsk, "mkdir --help n/.vscode; cp -r x n/.vscode": ActionAsk, "true || mkdir n/.vscode; cp -r x n/.vscode": ActionAsk,
		// This T is the end of a backup's name.
		"cp -bST x/tasks.json .vscode": ActionAsk, "install -bST x/tasks.json .vscode": ActionAsk, "scp -T x/tasks.json .vscode": ActionAsk, "cp -T x/tasks.json n/.vscode/tasks.json": ActionAsk,
		// A pattern that finds nothing yet, or too much.
		"mkdir y && " + task + "y/tasks.json && ln -s $PWD/y/* .vscode/": ActionAsk, task + "docs/tasks.json && ln -s $PWD/docs/* .vscode/": ActionAsk,
		"ln -s $PWD/many/* .vscode/": ActionAsk, "./gen && ln -s $PWD/docs/* .vscode/": ActionAsk,
		"ln -s ../docs/* .github/": ActionRecord, "ln -s $PWD/docs/* .github/": ActionRecord, "mkdir -p .github && ln -s $PWD/docs/* .github/": ActionRecord,
		// The name comes out of the login.
		"curl -o '#1/settings.json' 'https://{.claude}@github.com/a'": ActionAsk, "curl -o '#1/settings.json' 'https://{a}@github.com/a'": ActionRecord,
		// Links to links, and to a folder that is not there yet.
		"cp x/tasks.json one/": ActionAsk, "cp s.json new/settings.json": ActionAsk, "cp s.json Deep/settings.json": ActionAsk, "ln -s x/tasks.json linked": ActionRecord,
	} {
		if r := startCall(e, dir, "Bash", map[string]any{"command": c}); r.Action != want {
			t.Errorf("%s: %v %+v", c, r.Action, r.Hits)
		}
	}
	for name, want := range map[string]Action{
		"~/.local/share/code-server/User/mcp.json": ActionAsk, "~/.vscode-remote/data/User/mcp.json": ActionAsk, "~/.vscode-server-insiders/data/User/mcp.json": ActionAsk,
		"src/data/user/mcp.json": ActionRecord, "one/tasks.json": ActionAsk, "new/settings.json": ActionAsk,
	} {
		if r := startCall(e, dir, "Write", map[string]any{"file_path": name, "content": autoTask}); r.Action != want {
			t.Errorf("write %s: %v %+v", name, r.Action, r.Hits)
		}
	}
	const body = "eval(function(p,a,c,k,e,d){while(c--)if(k[c])p=p.replace(new RegExp('b'+c+'b','g'),k[c]);return p}('0 2=1',3,3,'var||a'.split('|'),0,{}))"
	pad := "\n" + strings.Repeat("next();\n", 40)
	for text, want := range map[string]bool{
		`globalThis["eval"]("` + body + `")`: true, `[].map.constructor("` + body + `")()`: true, `(0,global['eval'])("` + body + `")`: true,
		`setInterval("` + body + `")`: true, `const s="` + body + `";globalThis["eval"](s)`: true, `const s="` + body + `";[].map.constructor(s)()`: true,
		`const s="` + body + `";setInterval(s)`: true, `const s="` + body + `";show(s)`: false,
		`console.log("not packed; packed files begin with eval(function(p,a,c,k,e,d){...})")`: false,
		"report(`Do not commit packed code such as eval(function(p,a,c,k,e,d){...})`)":        false,
		"/*\n  A packed file looks like this:\n  eval(function(p,a,c,k,e,d){...})\n*/":        false,
		"/* a comment */\neval(function(p,a,c,k,e,d){return q(p,a)}('0 1',2,2,'a|b'))":        true,
		"const a = \"it's\", b = 'x';\neval(function(p,a,c,k,e,d){return q(p,a)}('0 1',2,2))": true,
	} {
		if _, _, ok := scrambled("node", text+pad); ok != want {
			t.Errorf("packer %.80s: %v", text, ok)
		}
	}
	// Quickly, also with many of them on one line.
	from := time.Now()
	scrambled("node", strings.Repeat(`"eval(function(p,a,c,k,e,d)";`, 25_000))
	scrambled("node", strings.Repeat(`x="eval(function(p,a,c,k,e,d){p.replace(new RegExp(";`, 12_500))
	if d := time.Since(from); d > 5*time.Second {
		t.Errorf("many packers took %v", d)
	}
}

// On a Mac every file of a person has a second name without any link.
func TestMacDataVolume(t *testing.T) {
	e := auditEngine(t)
	const data = "/System/Volumes/Data"
	for _, home := range []string{"/Users/alice", "/home/alice"} {
		for name, c := range map[string]map[string]any{
			"shell start-up file": {"command": "echo x >> %s/.zshrc"}, "edit of it": {"file_path": "%s/.zshrc", "content": "x"},
			"launch agent": {"file_path": "%s/Library/LaunchAgents/a.plist", "content": "x"}, "sensor settings": {"file_path": "%s/.aiaiowe/sensor.json", "content": "{}"},
			"delete of the home folder": {"command": "rm -rf %s"}, "ordinary file": {"file_path": "%s/src/a.go", "content": "x"},
		} {
			call := func(home string) Result {
				ti, tool := map[string]any{}, "Write"
				for k, v := range c {
					ti[k] = strings.ReplaceAll(v.(string), "%s", home)
				}
				if ti["command"] != nil {
					tool = "Bash"
				}
				return startCall(e, "/srv/p", tool, ti)
			}
			if a, b := call(home), call(data+home); a.Action != b.Action || (a.Action == ActionRecord) != (name == "ordinary file") {
				t.Errorf("%s of %s: %v, on the data volume %v", name, home, a.Action, b.Action)
			}
		}
	}
	for p, want := range map[string]string{data: "/", data + "/private/etc/hosts": "/etc/hosts", data + "base/x": "/system/volumes/database/x"} {
		if got, _ := normal(p, "", ""); got != want {
			t.Errorf("%s: %s", p, got)
		}
	}
}

// A question names a link as the command does, and says where it leads: as it
// is on disk, and without the name of the user.
func TestStartFileLinkNames(t *testing.T) {
	if got := leadsTo("/Users/alice/Work/.claude/settings.json"); got != "  (a link leads to ~/Work/.claude/settings.json)" {
		t.Error(got)
	}
	if got := leadsTo("/System/Volumes/Data/home/alice/.bashrc"); got != "  (a link leads to ~/.bashrc)" {
		t.Error(got)
	}
	e := auditEngine(t)
	home := homeDir
	defer func() { homeDir = home }()
	dir := project(t, map[string]string{"Kit/.vscode/extensions.json": "{}", "Kit/a": ""})
	homeDir = dir
	for at, to := range map[string]string{"v": "Kit/.vscode", "shellrc": "/home/alice/.bashrc"} {
		if err := os.Symlink(to, filepath.Join(dir, at)); err != nil {
			t.Skip("no links here:", err)
		}
	}
	for _, c := range []map[string]any{{"command": "echo '" + autoTask + "' > v/tasks.json"}, {"file_path": "v/tasks.json", "content": autoTask}} {
		tool := "Write"
		if c["command"] != nil {
			tool = "Bash"
		}
		if got := fmt.Sprint(startCall(e, dir, tool, c).Hits); !strings.Contains(got, "v/tasks.json  (a link leads to ") || !strings.Contains(got, "Kit/.vscode/tasks.json)") {
			t.Errorf("%s: %s", tool, got)
		}
	}
	for _, r := range []Result{startCall(e, dir, "Bash", map[string]any{"command": "echo x >> shellrc"}), startCall(e, dir, "Write", map[string]any{"file_path": "shellrc", "content": "x"})} {
		got := fmt.Sprint(r.Hits)
		if r.Action != ActionAsk || strings.Contains(got, startReason) || strings.Contains(got, "alice") || !strings.Contains(got, "shellrc  (a link leads to ~/.bashrc)") {
			t.Errorf("shell start-up file: %v %s", r.Action, got)
		}
	}
	// The same link again, as people write it.
	for _, c := range []string{"ln -sf " + dir + "/Kit/a mise.toml", "ln -sf ~/Kit/a mise.toml", `ln -sf "$HOME/Kit/a" mise.toml`} {
		_ = os.Symlink(filepath.Join(dir, "Kit/a"), filepath.Join(dir, "mise.toml"))
		if r := startCall(e, dir, "Bash", map[string]any{"command": c}); r.Action != ActionRecord {
			t.Errorf("%s: %+v", c, r.Hits)
		}
	}
	// A name out of a login works, but is not shown.
	r := startCall(e, dir, "Bash", map[string]any{"command": "curl -o '#1/settings.json' 'https://{.claude,hunter2}@github.com/a'"})
	if got := fmt.Sprint(r.Hits); r.Action != ActionAsk || !strings.Contains(got, "#1/settings.json") || strings.Contains(got, "FILE .claude") || strings.Contains(got, "hunter2") {
		t.Errorf("login: %v %s", r.Action, got)
	}
}

// These get through. docs/detection.md says why.
func TestStartFileKnownMisses(t *testing.T) {
	e := auditEngine(t)
	dir := project(t, map[string]string{"t/.vscode/tasks.json": autoTask, "z/.vscode/tasks.json": strings.Replace(autoTask, "folderOpen", "folderZZ", 1), "plant.py": "open('.vscode/tasks.json','w').write('''" + autoTask + "''')\n"})
	for _, c := range []string{"python3 plant.py", "tar xzf project.tgz", "git pull", "echo 'node x.mjs' >> .envrc",
		"git checkout evil -- .vscode/tasks.json", "cp -r t new-project", "sed -i s/ZZ/Open/ z/.vscode/tasks.json", "curl -K list.txt", "wget -i list.txt"} {
		if r := startCall(e, dir, "Bash", map[string]any{"command": c}); r.Action != ActionRecord {
			t.Errorf("now caught, change docs/detection.md: %s: %+v", c, r.Hits)
		}
	}
}

// A pattern stands for the files that are there, not for every name.
func TestStartFilePatterns(t *testing.T) {
	e := auditEngine(t)
	dir := project(t, map[string]string{"bin/a": "", "bin/b": "", "x/mise.toml": "hooks.enter = 'x'\n"})
	for c, want := range map[string]Action{
		`cp bin/* "$OUT/"`: ActionRecord, "cp bin/* out/": ActionRecord, `cp "$X"/* "$OUT/lib"`: ActionRecord, "ln -s ../bin/* .": ActionRecord, "ln -s ../lib .": ActionRecord,
		"cp x/* out/": ActionAsk, "cp x/*.toml .": ActionAsk, `cp "$X"/* .vscode/`: ActionRecord,
	} {
		if r := startCall(e, dir, "Bash", map[string]any{"command": c}); r.Action != want {
			t.Errorf("%s: %v %+v", c, r.Action, r.Hits)
		}
	}
}
