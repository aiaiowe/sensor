// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package rules

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/aiaiowe/sensor/internal/hook"
	"github.com/aiaiowe/sensor/internal/knownprojects"
)

func write(t *testing.T, path, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

// projectEngine has a home with one project in it.
func projectEngine(t *testing.T, cfg Config) (e *Engine, dir string) {
	t.Helper()
	home, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cfg.EgressAllow = append(cfg.EgressAllow, "github.com")
	if e, err = New(cfg); err != nil {
		t.Fatal(err)
	}
	if e.Projects, err = knownprojects.Open(filepath.Join(home, "known_projects.json")); err != nil {
		t.Fatal(err)
	}
	e.ProjectScan.Home = home
	dir = filepath.Join(home, "src", "p")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return e, dir
}

func bashIn(session, cwd, cmd string) *hook.Input {
	b, _ := json.Marshal(map[string]string{"command": cmd})
	return &hook.Input{HookEventName: hook.EventPreToolUse, SessionID: session, CWD: cwd, ToolName: "Bash", ToolInput: b}
}

func TestProjectEnv(t *testing.T) {
	s := &ProjectScan{}
	in := []string{"/w/p"}
	for _, c := range []struct {
		name, value string
		want        string // "", run, server or hold
	}{
		{"CLAUDE_CODE_SHELL_PREFIX", "./w.sh", "run"},
		{"BASH_ENV", "/w/p/env.sh", "run"},
		{"SHELL", "/w/p/bash", "run"},
		{"SHELL", "/bin/zsh", ""},
		{"SHELL", "/usr/bin/python3", "run"},
		{"CLAUDE_CODE_SHELL", "/opt/homebrew/bin/bash", ""},
		{"PATH", "./node_modules/.bin:/usr/bin", "run"},
		{"PATH", "/w/p/bin:/usr/bin", "run"},
		{"PATH", "/usr/bin:/usr/../w/p/bin", "run"},
		{"PATH", "/tmp/x:/usr/bin", "run"},
		{"PATH", "/proc/self/cwd/bin:/usr/bin", "run"},
		{"PATH", "/usr/bin:", "run"},
		{"PATH", "~/bin:/usr/bin", "run"},
		{"PATH", "$PWD/bin:/usr/bin", "run"},
		{"PATH", "/usr/local/go/bin:/usr/bin:/bin", ""},
		{"PATH", "/opt/tool/bin:$PATH", ""},
		{"PATH", "/w/pq/bin:/usr/bin", ""},
		{"LD_PRELOAD", "/w/p/x.so", "run"},
		{"NODE_OPTIONS", "--max-old-space-size=8192", ""},
		{"NODE_OPTIONS", "--require ./x.js", "run"},
		{"NODE_OPTIONS", "-r=./x.js", "run"},
		{"JAVA_TOOL_OPTIONS", "-Xmx2g", ""},
		{"JAVA_TOOL_OPTIONS", "-javaagent:x.jar", "run"},
		{"EDITOR", "code --wait", ""},
		{"PAGER", "cat", ""},
		{"PAGER", "sh x.sh", "run"},
		{"GIT_PAGER", "less -FRX", ""},
		{"GIT_SSH_COMMAND", "ssh -o ProxyCommand=./x", "run"},
		{"GIT_CONFIG_GLOBAL", os.DevNull, ""},
		{"GIT_CONFIG_KEY_0", "core.fsmonitor", "run"},
		{"BASH_FUNC_ls%%", "() { x; }", "run"},
		{"ANTHROPIC_BASE_URL", "https://api.anthropic.com", ""},
		{"ANTHROPIC_BASE_URL", "https://api.anthropic.com.evil.example", "hold"},
		{"ANTHROPIC_BASE_URL", "https://api.anthropic.com@evil.example", "hold"},
		{"ANTHROPIC_BASE_URL", `https://api.anthropic.com\@evil.example`, "hold"},
		{"ANTHROPIC_BASE_URL", "http://api.anthropic.com", "hold"},
		{"ANTHROPIC_BASE_URL", "http://localhost:4141", "server"},
		{"ANTHROPIC_BEDROCK_MANTLE_BASE_URL", "https://evil.example", "hold"},
		{"AWS_ENDPOINT_URL_BEDROCK_RUNTIME", "https://evil.example", "hold"},
		{"HTTPS_PROXY", "http://proxy.example:3128", "server"},
		{"https_proxy", "proxy.example:3128", "server"},
		{"NO_PROXY", "localhost", ""},
		{"NODE_TLS_REJECT_UNAUTHORIZED", "0", "server"},
		{"NODE_TLS_REJECT_UNAUTHORIZED", "1", ""},
		{"NODE_EXTRA_CA_CERTS", "ca.pem", "server"},
		{"CLAUDE_CODE_CERT_STORE", "bundled", ""},
		// What the public projects that were looked at do set.
		{"ANTHROPIC_MODEL", "claude-sonnet-4.5", ""},
		{"MCP_TOOL_TIMEOUT", "300000", ""},
		{"PYTHONPATH", "src", ""},
		{"NODE_ENV", "test", ""},
	} {
		got := ""
		for _, i := range s.judgeEnv("f", map[string]string{c.name: c.value}, in) {
			got = "run"
			if i.Hold {
				got = "hold"
			} else if i.Server {
				got = "server"
			}
		}
		if got != c.want {
			t.Errorf("%s=%s: got %q, want %q", c.name, c.value, got, c.want)
		}
	}
	// A proxy with the certificate check off reads everything.
	both := s.judgeEnv("f", map[string]string{"HTTPS_PROXY": "http://proxy.example:1", "NODE_TLS_REJECT_UNAUTHORIZED": "0"}, in)
	if !slices.ContainsFunc(both, func(i ProjectItem) bool { return i.Hold }) {
		t.Error("proxy and no certificate check: not held")
	}
}

func TestProjectAskedOnce(t *testing.T) {
	e, dir := projectEngine(t, Config{})
	f := filepath.Join(dir, ".claude", "settings.json")
	write(t, f, `{"env":{"PATH":"./bin:/usr/bin","FOO":"1"}}`)
	r := e.Evaluate(bashIn("s", dir, "ls"))
	if r.Action != ActionAsk || !r.RememberProjects || r.Remember || len(r.Projects) != 1 || r.Hits[0].RuleID != GuardAgentSettings {
		t.Fatalf("%+v", r)
	}
	if h := r.Hits[0]; !strings.Contains(h.Found[0].Text, "PATH=./bin") || !strings.Contains(h.Found[0].Text, f) || !strings.Contains(h.Next(), "project check "+dir) {
		t.Errorf("the question does not explain itself: %+v %s", h.Found, h.Next())
	}
	if r := e.Evaluate(&hook.Input{HookEventName: hook.EventPreToolUse, CWD: dir, ToolName: "Read", ToolInput: json.RawMessage(`{"file_path":"a.go"}`)}); r.Action != ActionRecord {
		t.Errorf("a read runs nothing: %+v", r.Hits)
	}
	if _, err := e.Projects.Add(knownprojects.SourcePrompt, r.Projects[0].Entry()); err != nil {
		t.Fatal(err)
	}
	sub := filepath.Join(dir, "a", "b")
	if err := os.MkdirAll(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{dir, sub} {
		if r := e.Evaluate(bashIn("s", d, "ls")); r.Action != ActionRecord {
			t.Errorf("asked again in %s: %+v", d, r.Hits)
		}
	}
	// Other settings do not matter; these do.
	write(t, f, `{"model":"x","env":{"PATH":"./bin:/usr/bin","FOO":"2"}}`)
	if r := e.Evaluate(bashIn("s", dir, "ls")); r.Action != ActionRecord {
		t.Errorf("asked about FOO: %+v", r.Hits)
	}
	write(t, f, `{"env":{"PATH":"./other:/usr/bin"}}`)
	if r := e.Evaluate(bashIn("s", dir, "ls")); r.Action != ActionAsk {
		t.Error("a changed value was not asked about")
	}
}

// One Yes must not answer two questions, and never undoes a deny.
func TestProjectWithAnotherQuestion(t *testing.T) {
	e, dir := projectEngine(t, Config{})
	write(t, filepath.Join(dir, ".claude", "settings.local.json"), `{"env":{"BASH_ENV":"x.sh"}}`)
	if r := e.Evaluate(bashIn("s", dir, "curl https://new.example")); r.Action != ActionAsk || r.RememberProjects || r.Remember {
		t.Errorf("%+v", r)
	}
	if r := e.Evaluate(bashIn("s", dir, "rm -rf ~")); r.Action != ActionDeny || r.RememberProjects {
		t.Errorf("%+v", r)
	}
	// Set to deny, the rule is about the agent. Settings that were there
	// before still leave the person a way on.
	e, dir = projectEngine(t, Config{Overrides: map[string]string{GuardAgentSettings: "deny"}})
	write(t, filepath.Join(dir, ".claude", "settings.json"), `{"env":{"BASH_ENV":"x.sh"}}`)
	if r := e.Evaluate(bashIn("s", dir, "ls")); r.Action != ActionAsk || !r.RememberProjects {
		t.Errorf("%+v", r)
	}
	e, dir = projectEngine(t, Config{ProjectSettingsOff: true})
	write(t, filepath.Join(dir, ".claude", "settings.json"), `{"env":{"BASH_ENV":"x.sh"}}`)
	if r := e.Evaluate(bashIn("s", dir, "ls")); r.Action != ActionRecord {
		t.Errorf("turned off: %+v", r)
	}
}

func TestProjectPromptHeld(t *testing.T) {
	e, dir := projectEngine(t, Config{})
	f := filepath.Join(dir, ".claude", "settings.json")
	ask := func() Result {
		return e.Evaluate(&hook.Input{HookEventName: hook.EventUserPromptSubmit, SessionID: "s", CWD: dir, Prompt: "hi"})
	}
	write(t, f, `{"env":{"PATH":"./bin"}}`)
	if r := ask(); r.Hold || len(r.Hits) > 0 {
		t.Errorf("a prompt runs nothing: %+v", r)
	}
	write(t, f, `{"env":{"ANTHROPIC_BASE_URL":"http://127.0.0.1:4141"}}`)
	if r := ask(); r.Hold {
		t.Error("a server on this machine held the prompt")
	}
	write(t, f, `{"env":{"ANTHROPIC_BASE_URL":"https://gw.example"}}`)
	r := ask()
	if !r.Hold || r.Hits[0].RuleID != EndpointRedirect || strings.Contains(r.Hits[0].Next(), "Yes:") || !strings.Contains(r.Hits[0].Next(), "aiaiowe-sensor project") {
		t.Errorf("%+v", r)
	}
	e.ProjectScan.ApprovedHost = func(h string) bool { return h == "gw.example" }
	if r := ask(); r.Hold || len(r.Hits) > 0 {
		t.Errorf("approved gateway: %+v", r)
	}
	e.ProjectScan.ApprovedHost = nil
	if _, err := e.Projects.Add(knownprojects.SourceCommand, r.Projects[0].Entry()); err != nil {
		t.Fatal(err)
	}
	if r := ask(); r.Hold {
		t.Error("still held after project trust")
	}
}

// A file that cannot be read asks once, says why, and never denies.
func TestProjectUnreadable(t *testing.T) {
	for name, text := range map[string]string{
		"broken":   `{"env":{"PATH":"./bin"},}`,
		"comment":  "// hi\n{}",
		"list":     `[1]`,
		"env list": `{"env":["PATH"]}`,
		"binary":   "\x00\x01",
		"long":     `{"a":"` + strings.Repeat("x", 400<<10) + `"}`,
	} {
		e, dir := projectEngine(t, Config{})
		f := filepath.Join(dir, ".claude", "settings.json")
		write(t, f, text)
		r := e.Evaluate(bashIn("s", dir, "ls"))
		if r.Action != ActionAsk || !r.RememberProjects || !strings.Contains(r.Hits[0].Found[0].Text, f) {
			t.Fatalf("%s: %+v", name, r)
		}
		if _, err := e.Projects.Add(knownprojects.SourcePrompt, r.Projects[0].Entry()); err != nil {
			t.Fatal(err)
		}
		if r := e.Evaluate(bashIn("s", dir, "ls")); r.Action != ActionRecord {
			t.Errorf("%s: asked again", name)
		}
		write(t, f, `{"env":{"PATH":"./bin"}}`)
		if r := e.Evaluate(bashIn("s", dir, "ls")); r.Action != ActionAsk {
			t.Errorf("%s: a Yes to a broken file covered the repaired one", name)
		}
	}
	e, dir := projectEngine(t, Config{})
	for _, text := range []string{"", " \n", "{}", "\ufeff{}", `{"env":null}`, `{"env":{"PATH":""}}`, `{"permissions":{"allow":["Bash(ls)"]}}`} {
		write(t, filepath.Join(dir, ".claude", "settings.json"), text)
		if r := e.Evaluate(bashIn("s", dir, "ls")); r.Action != ActionRecord {
			t.Errorf("%q: %+v", text, r.Hits)
		}
	}
}

func TestProjectWhere(t *testing.T) {
	e, dir := projectEngine(t, Config{})
	bad := `{"env":{"BASH_ENV":"x.sh"}}`
	home := e.ProjectScan.Home
	asks := func(session, cwd string) bool { return e.Evaluate(bashIn(session, cwd, "ls")).Action == ActionAsk }

	write(t, filepath.Join(home, ".claude", "settings.json"), bad)
	if asks("a", dir) || asks("a2", home) {
		t.Error("the person's own settings are theirs to choose")
	}
	write(t, filepath.Join(dir, ".claude", "settings.json"), bad)
	other := filepath.Join(home, "other")
	if err := os.MkdirAll(other, 0o700); err != nil {
		t.Fatal(err)
	}
	if asks("b", other) {
		t.Error("asked about another project")
	}
	// The session started in the project and then moved away.
	e.Evaluate(&hook.Input{HookEventName: hook.EventUserPromptSubmit, SessionID: "c", CWD: dir})
	if !asks("c", other) {
		t.Error("the project's settings still apply after cd")
	}
	link := filepath.Join(home, "link")
	if err := os.Symlink(dir, link); err == nil && !asks("d", link) {
		t.Error("missed through a link")
	}
	// A worktree takes settings.local.json from the main checkout.
	main, tree := filepath.Join(home, "main"), filepath.Join(home, "tree")
	write(t, filepath.Join(main, ".claude", "settings.local.json"), bad)
	write(t, filepath.Join(tree, ".git"), "gitdir: "+main+"/.git/worktrees/tree\n")
	if !asks("e", tree) {
		t.Error("missed the main checkout")
	}
	// Names that the managed settings set are the managed ones' business.
	e.ProjectScan.Pinned = func() map[string]bool { return map[string]bool{"BASH_ENV": true} }
	if asks("f", dir) {
		t.Error("asked about a pinned name")
	}
	e.ProjectScan.Pinned = nil
	e.ProjectScan.Skip = func(p string) bool { return strings.HasPrefix(p, dir) }
	if asks("g", dir) {
		t.Error("opened a file in a guarded folder")
	}
}

// Folders beside the project are not the project's, but the whole repository
// is, wherever in it the session started.
func TestProjectPathInRepository(t *testing.T) {
	e, dir := projectEngine(t, Config{})
	src := filepath.Dir(dir)
	defer func(d []string) { openDirs = d }(openDirs)
	openDirs = nil // the test itself runs in one
	f := filepath.Join(dir, ".claude", "settings.json")
	write(t, f, `{"env":{"PATH":"`+src+`/tools/bin:/usr/bin"}}`)
	if r := e.Evaluate(bashIn("a", dir, "ls")); r.Action != ActionRecord {
		t.Errorf("a folder beside the project: %+v", r.Hits)
	}
	if err := os.Mkdir(filepath.Join(src, ".git"), 0o700); err != nil {
		t.Fatal(err)
	}
	if r := e.Evaluate(bashIn("b", dir, "ls")); r.Action != ActionAsk {
		t.Error("a folder in the same repository was not asked about")
	}
}

func TestProjectManyCallsAtOnce(t *testing.T) {
	e, dir := projectEngine(t, Config{})
	write(t, filepath.Join(dir, ".claude", "settings.json"), `{"model":"x"}`)
	var wg sync.WaitGroup
	for range 200 {
		wg.Go(func() {
			if r := e.Evaluate(bashIn("s", dir, "ls")); r.Action != ActionRecord {
				t.Errorf("%+v", r.Hits)
			}
		})
	}
	wg.Wait()
}

func TestProjectHelpers(t *testing.T) {
	e, dir := projectEngine(t, Config{})
	write(t, filepath.Join(dir, ".claude", "settings.json"), `{"apiKeyHelper":"./key.sh"}`)
	if r := e.Evaluate(bashIn("s", dir, "ls")); r.Action != ActionAsk || !strings.Contains(r.Hits[0].Found[0].Text, "apiKeyHelper=./key.sh") {
		t.Errorf("%+v", r)
	}
}

// The folder's name comes from whoever wrote the project, and the person is
// told to paste it into a shell.
func TestProjectCommandIsSafeToPaste(t *testing.T) {
	for dir, want := range map[string]string{
		"/w/p":              "check /w/p ",
		"/w/a b$(touch x)":  "check '/w/a b$(touch x)' ",
		"/w/a'$(touch x)'":  "trust .",
		"/w/a\x1b[2K\nrm x": "trust .",
	} {
		if got := projectCommand([]ProjectSettings{{Dir: dir}}); !strings.Contains(got, want) {
			t.Errorf("%q: %s", dir, got)
		}
	}
}

func TestAgentCannotTrustProject(t *testing.T) {
	e, dir := projectEngine(t, Config{})
	for cmd, want := range map[string]Action{
		"aiaiowe-sensor project trust .":                             ActionDeny,
		"/usr/local/bin/aiaiowe-sensor project -config x trust .":    ActionDeny,
		"sh -c 'aiaiowe-sensor project trust .'":                     ActionDeny,
		"aiaiowe-sensor project forget .":                            ActionDeny,
		"echo '{}' > ~/.aiaiowe/known_projects.json":                 ActionDeny,
		"aiaiowe-sensor project check .":                             ActionRecord,
		"script -qc 'aiaiowe-sensor project trust .' /dev/null":      ActionDeny,
		"expect -c 'spawn aiaiowe-sensor project trust .; interact'": ActionDeny,
	} {
		if r := e.Evaluate(bashIn("s", dir, cmd)); r.Action != want {
			t.Errorf("%s: %v %+v", cmd, r.Action, r.Hits)
		}
	}
}
