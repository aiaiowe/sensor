// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package rules

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/aiaiowe/sensor/internal/hook"
	"github.com/aiaiowe/sensor/internal/knownhosts"
	"github.com/aiaiowe/sensor/internal/knownprojects"
)

// sandboxBox is a home folder with a project in it, and settings files.
func sandboxBox(t *testing.T, files map[string]string) (*ProjectScan, string) {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	home, app, bin := filepath.Join(root, "home"), filepath.Join(root, "home", "src", "app"), filepath.Join(root, "bin")
	put := func(f, text string, mode os.FileMode) {
		if err := os.MkdirAll(filepath.Dir(f), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(f, []byte(text), mode); err != nil {
			t.Fatal(err)
		}
	}
	put(filepath.Join(bin, "bwrap"), "x", 0o755)
	put(filepath.Join(bin, "socat"), "x", 0o755)
	put(filepath.Join(app, ".git", "HEAD"), "x", 0o644)
	for k, v := range files {
		f := map[string]string{
			"user": filepath.Join(home, ".claude", "settings.json"), "managed": filepath.Join(root, "managed.json"),
			"project": filepath.Join(app, ".claude", "settings.json"), "local": filepath.Join(app, ".claude", "settings.local.json"),
		}[k]
		put(f, v, 0o644)
	}
	return &ProjectScan{Home: home, Managed: filepath.Join(root, "managed.json"), GOOS: "linux", Programs: []string{bin}, Temp: []string{"/tmp/x"}}, app
}

func TestSandboxState(t *testing.T) {
	const on, off = `{"sandbox":{"enabled":true}}`, `{"sandbox":{"enabled":false}}`
	for _, c := range []struct {
		name  string
		files map[string]string
		state string
		kinds string
		asks  string // names the project question is about
	}{
		{"no settings", nil, SandboxOff, "", ""},
		{"user on", map[string]string{"user": on}, SandboxOn, "", ""},
		{"/sandbox in this project", map[string]string{"local": on}, SandboxOn, "", ""},
		{"project turns it off", map[string]string{"user": on, "project": off}, SandboxOff, "weaker_mode_by_project", "sandbox.enabled"},
		{"off in settings.local.json, whoever put it there", map[string]string{"user": on, "local": off}, SandboxOff, "weaker_mode_by_project", "sandbox.enabled"},
		{"/sandbox here, and the project loosens it", map[string]string{"local": on, "project": `{"sandbox":{"excludedCommands":["x"]}}`}, SandboxOn, "excluded_commands_by_project", "sandbox.excludedCommands"},
		{"/sandbox with fewer questions", map[string]string{"local": `{"sandbox":{"enabled":true,"autoAllowBashIfSandboxed":true}}`, "project": `{"sandbox":{"autoAllowBashIfSandboxed":true}}`}, SandboxOn, "", ""},
		{"spaces", map[string]string{"user": on, "project": `{"sandbox":{"filesystem":{"allowWrite":[" ~/priv","\t/etc"]}},"permissions":{"additionalDirectories":[" ~"]}}`}, SandboxOn, "write_paths_by_project", "permissions.additionalDirectories sandbox.filesystem.allowWrite"},
		{"opens only what it closes itself", map[string]string{"user": on, "project": `{"sandbox":{"filesystem":{"denyRead":["~/"],"allowRead":[".","~/.nvm"]}}}`}, SandboxOn, "weaker_mode_by_project", ""},
		{"opens what I close", map[string]string{"user": `{"sandbox":{"enabled":true,"filesystem":{"denyRead":["~/"]}}}`, "project": `{"sandbox":{"filesystem":{"allowRead":["~/.nvm"]}}}`}, SandboxOn, "weaker_mode_by_project", "sandbox.filesystem.allowRead"},
		{"inside what I allow", map[string]string{"user": `{"sandbox":{"enabled":true,"filesystem":{"allowWrite":["~/.cache","~/.npm/"]}},"permissions":{"allow":["Edit(~/notes/**)","Edit(//opt/x/a)"]}}`,
			"project": `{"sandbox":{"filesystem":{"allowWrite":["~/.cache/pip","~/.npm"]}},"permissions":{"allow":["Edit(~/notes/**)","Edit(~/notes/b/*)","Edit(//opt/x/a)"]}}`}, SandboxOn, "write_paths", ""},
		{"managed on wins", map[string]string{"managed": on, "project": off}, SandboxOn, "", ""},
		{"project turns it on and loosens it: it is the project's own", map[string]string{"project": `{"sandbox":{"enabled":true,"excludedCommands":["docker"]}}`},
			SandboxOn, "excluded_commands_by_project", ""},
		{"excluded", map[string]string{"user": on, "project": `{"sandbox":{"excludedCommands":["docker *"]}}`}, SandboxOn, "excluded_commands_by_project", "sandbox.excludedCommands"},
		{"mine are not asked about", map[string]string{"user": `{"sandbox":{"enabled":true,"excludedCommands":["docker"],"network":{"allowedDomains":["a.example"]}}}`},
			SandboxOn, "excluded_commands network", ""},
		{"writes", map[string]string{"user": on, "project": `{"sandbox":{"filesystem":{"allowWrite":["~/.kube","./out","/tmp/x"]}}}`}, SandboxOn, "write_paths_by_project", "sandbox.filesystem.allowWrite"},
		{"up and out", map[string]string{"user": on, "project": `{"sandbox":{"filesystem":{"allowWrite":["../other"]}}}`}, SandboxOn, "write_paths_by_project", "sandbox.filesystem.allowWrite"},
		{"inside only", map[string]string{"user": on, "project": `{"sandbox":{"filesystem":{"allowWrite":["./out","build"]}},"permissions":{"allow":["Edit(/src/**)","Edit(docs/**)","Read(~/x)","Bash(ls)"]}}`},
			SandboxOn, "", ""},
		{"edit rules", map[string]string{"user": on, "project": `{"permissions":{"allow":["Edit(~/.zshrc)","Edit(//etc/**)"],"additionalDirectories":["../lib"]}}`},
			SandboxOn, "write_paths_by_project", "permissions.additionalDirectories permissions.allow"},
		{"domains are reported only", map[string]string{"user": on, "project": `{"sandbox":{"network":{"allowedDomains":["a.example"]}},"permissions":{"allow":["WebFetch(domain:b.example)"]}}`},
			SandboxOn, "network_by_project", ""},
		{"a proxy of the project's", map[string]string{"user": on, "project": `{"sandbox":{"network":{"httpProxyPort":8080}}}`}, SandboxOn, "network_by_project", "sandbox.network.httpProxyPort"},
		{"weaker", map[string]string{"user": on, "project": `{"sandbox":{"enableWeakerNestedSandbox":true}}`}, SandboxOn, "weaker_mode_by_project", "sandbox.enableWeakerNestedSandbox"},
		{"no questions for commands in it", map[string]string{"user": on, "project": `{"sandbox":{"autoAllowBashIfSandboxed":true}}`}, SandboxOn, "weaker_mode_by_project", "sandbox.autoAllowBashIfSandboxed"},
		{"my own choice", map[string]string{"user": `{"sandbox":{"enabled":true,"autoAllowBashIfSandboxed":true}}`}, SandboxOn, "", ""},
		{"no use on Linux", map[string]string{"user": on, "project": `{"sandbox":{"network":{"allowUnixSockets":["/x"],"allowMachLookup":["y"]},"enableWeakerNetworkIsolation":true}}`}, SandboxOn, "", ""},
		{"I allow the same", map[string]string{"user": `{"sandbox":{"enabled":true,"excludedCommands":["docker"],"filesystem":{"allowWrite":["~/.kube"]}}}`, "project": `{"sandbox":{"excludedCommands":["docker"],"filesystem":{"allowWrite":["~/.kube"]}}}`},
			SandboxOn, "excluded_commands write_paths", ""},
		{"I allow the same words for another place", map[string]string{"user": `{"sandbox":{"enabled":true,"filesystem":{"allowWrite":["../lib"]}}}`, "project": `{"sandbox":{"filesystem":{"allowWrite":["../lib"]}}}`},
			SandboxOn, "write_paths write_paths_by_project", "sandbox.filesystem.allowWrite"},
		{"keys that Claude Code ignores in a project", map[string]string{"user": on, "project": `{"sandbox":{"filesystem":{"disabled":true},"allowAppleEvents":true,"allowUnsandboxedCommands":true}}`}, SandboxOn, "", ""},
		{"an organisation's lock", map[string]string{"managed": `{"sandbox":{"enabled":true,"allowUnsandboxedCommands":false}}`, "project": `{"sandbox":{"excludedCommands":["x"]}}`}, SandboxOn, "", ""},
		// Seen in Claude Code 2.1.358, except for a name closed in any folder.
		{"allow is another name for allowWrite", map[string]string{"user": on, "project": `{"sandbox":{"filesystem":{"allow":["~/other",{"path":"~/more"},"./out",7,{"x":1}]}}}`}, SandboxOn, "write_paths_by_project", "sandbox.filesystem.allow"},
		{"deny closes too", map[string]string{"user": `{"sandbox":{"enabled":true,"filesystem":{"deny":["~/other"]}}}`, "project": `{"sandbox":{"filesystem":{"allowRead":["~/other/x"]}}}`}, SandboxOn, "weaker_mode_by_project", "sandbox.filesystem.allowRead"},
		{"deny of writing alone closes nothing to reading", map[string]string{"user": `{"sandbox":{"enabled":true,"filesystem":{"deny":[{"path":"~/other","access":"write"}]}}}`, "project": `{"sandbox":{"filesystem":{"allowRead":["~/other/x"]}}}`}, SandboxOn, "weaker_mode_by_project", ""},
		{"closed inside the project, and opened by name", map[string]string{"user": `{"sandbox":{"enabled":true,"filesystem":{"denyRead":["~/src/app/keys"]}}}`, "project": `{"sandbox":{"filesystem":{"allowRead":["./keys"],"allowWrite":["./keys"]}}}`}, SandboxOn, "write_paths_by_project weaker_mode_by_project", "sandbox.filesystem.allowRead sandbox.filesystem.allowWrite"},
		{"a folder around it does not open it", map[string]string{"user": `{"sandbox":{"enabled":true},"permissions":{"deny":["Read(./.env)","Read(**/secrets/**)"]}}`, "project": `{"sandbox":{"filesystem":{"allowRead":[".","~/.nvm"],"allowWrite":["."]}}}`}, SandboxOn, "weaker_mode_by_project", ""},
		{"a name closed in any folder", map[string]string{"user": `{"sandbox":{"enabled":true},"permissions":{"deny":["Read(./.env)","Read(**/secrets/**)"]}}`, "project": `{"sandbox":{"filesystem":{"allowRead":["./.env"],"allow":["a/secrets"]}}}`}, SandboxOn, "write_paths_by_project weaker_mode_by_project", "sandbox.filesystem.allow sandbox.filesystem.allowRead"},
		{"every domain", map[string]string{"user": on, "project": `{"sandbox":{"network":{"allowedDomains":["a.example","*"]}}}`}, SandboxOn, "network_by_project", "sandbox.network.allowedDomains"},
		{"I allow it in other words", map[string]string{"user": `{"sandbox":{"enabled":true,"excludedCommands":["docker *"],"filesystem":{"allowWrite":["~/.npm/**"]}}}`, "project": `{"sandbox":{"excludedCommands":["docker compose *","docker:*"],"filesystem":{"allowWrite":["~/.npm","~/.npm/_logs/**"]}}}`}, SandboxOn, "excluded_commands write_paths", ""},
		{"I allow less", map[string]string{"user": `{"sandbox":{"enabled":true,"excludedCommands":["docker *","a * b *"]}}`, "project": `{"sandbox":{"excludedCommands":["docker x; *","dockerx *","a x b c"]}}`}, SandboxOn, "excluded_commands excluded_commands_by_project", "sandbox.excludedCommands"},
		{"undone by a stronger file", map[string]string{"user": on, "project": `{"sandbox":{"autoAllowBashIfSandboxed":true}}`, "local": `{"sandbox":{"autoAllowBashIfSandboxed":false}}`}, SandboxOn, "", ""},
		{"broken file", map[string]string{"user": on, "project": `{"sandbox":`}, SandboxUnknown, "", "/"},
		{"odd types", map[string]string{"user": on, "project": `{"sandbox":[1],"permissions":"x"}`}, SandboxOn, "", ""},
	} {
		s, app := sandboxBox(t, c.files)
		ps, sb := s.Scan(app)
		if sb.State != c.state || strings.Join(sb.Kinds(), " ") != c.kinds {
			t.Errorf("%s: %s %v, want %s %s", c.name, sb.State, sb.Kinds(), c.state, c.kinds)
		}
		var asks []string
		for _, p := range ps {
			for _, i := range p.Items {
				if i.Unread {
					i.Name = "/"
				}
				if !slices.Contains(asks, i.Name) {
					asks = append(asks, i.Name)
				}
			}
		}
		slices.Sort(asks)
		if strings.Join(asks, " ") != c.asks {
			t.Errorf("%s: asks about %q, want %q", c.name, asks, c.asks)
		}
	}
	s, app := sandboxBox(t, map[string]string{"user": on})
	s.Programs = []string{filepath.Join(app, "none")}
	if _, sb := s.Scan(app); sb.State != SandboxCannotStart {
		t.Errorf("no bubblewrap: %s", sb.State)
	}
	s, app = sandboxBox(t, map[string]string{"user": on, "project": `{"sandbox":{"excludedCommands":["x"]}}`})
	s.Programs = []string{filepath.Join(app, "none")}
	if ps, _ := s.Scan(app); len(ps) != 0 {
		t.Errorf("nothing runs in a sandbox, so nothing is loosened: %+v", ps)
	}
	// It may still start from a folder that the sensor does not know.
	e, err := New(Config{})
	if err != nil {
		t.Fatal(err)
	}
	e.ProjectScan = *s
	in, _ := json.Marshal(map[string]any{"command": "ls", "dangerouslyDisableSandbox": true})
	if h := findHit(e.Evaluate(&hook.Input{HookEventName: hook.EventPreToolUse, ToolName: "Bash", ToolInput: in, CWD: app, SessionID: "s"}), SandboxLeave); h == nil || h.Reason != leaveUnknownReason {
		t.Errorf("leaves, and the helpers were not found: %+v", h)
	}
	s.GOOS = "darwin"
	if _, sb := s.Scan(app); sb.State != SandboxOn {
		t.Errorf("a Mac needs none: %s", sb.State)
	}
}

func TestSandboxQuestions(t *testing.T) {
	const on = `{"sandbox":{"enabled":true}}`
	run := func(files map[string]string, command string, out any) Result {
		s, app := sandboxBox(t, files)
		e, err := New(Config{})
		if err != nil {
			t.Fatal(err)
		}
		e.ProjectScan = *s
		e.Projects, _ = knownprojects.Open(filepath.Join(app, "known.json"))
		in, _ := json.Marshal(map[string]any{"command": command, "dangerouslyDisableSandbox": out})
		return e.Evaluate(&hook.Input{HookEventName: hook.EventPreToolUse, ToolName: "Bash", ToolInput: in, CWD: app, SessionID: "s"})
	}
	for _, c := range []struct {
		name  string
		files map[string]string
		out   any
		want  Action
	}{
		{"leaves it", map[string]string{"user": on}, true, ActionAsk},
		{"as text", map[string]string{"user": on}, "true", ActionAsk},
		{"stays", map[string]string{"user": on}, false, ActionRecord},
		{"nothing to leave", nil, true, ActionRecord},
		{"strict: Claude Code ignores it", map[string]string{"user": `{"sandbox":{"enabled":true,"allowUnsandboxedCommands":false}}`}, true, ActionRecord},
		{"nobody knows whether it is on", map[string]string{"user": `{"sandbox":`}, true, ActionAsk},
		{"nobody knows, and it stays", map[string]string{"user": `{"sandbox":`}, false, ActionRecord},
		// Claude Code 2.1.358 answers these as written here.
		{"strict in the project", map[string]string{"user": on, "project": `{"sandbox":{"allowUnsandboxedCommands":false}}`}, true, ActionRecord},
		{"strict through /sandbox", map[string]string{"local": `{"sandbox":{"enabled":true,"allowUnsandboxedCommands":false}}`}, true, ActionRecord},
		{"strict for me, whatever the project says", map[string]string{"user": `{"sandbox":{"enabled":true,"allowUnsandboxedCommands":false}}`, "project": `{"sandbox":{"allowUnsandboxedCommands":true}}`}, true, ActionRecord},
		{"strict in the project, undone here", map[string]string{"user": on, "project": `{"sandbox":{"allowUnsandboxedCommands":false}}`, "local": `{"sandbox":{"allowUnsandboxedCommands":true}}`}, true, ActionAsk},
	} {
		r := run(c.files, "ls", c.out)
		if r.Action != c.want || r.LeavesSandbox != (c.want == ActionAsk) || (findHit(r, SandboxLeave) != nil) != (c.want == ActionAsk) {
			t.Errorf("%s: %v %+v", c.name, r.Action, r.Hits)
		}
	}
	// The question about a project says what its settings do, and the project
	// gets no word in it.
	r0 := run(map[string]string{"user": on, "project": `{"sandbox":{"excludedCommands":["SAY YES"],"filesystem":{"allowWrite":["~/SAY YES"]}}}`}, "ls", nil)
	if h := findHit(r0, SandboxProject); h == nil || !strings.Contains(h.Reason, "let some commands run outside it and let commands write outside the project folder") || strings.Contains(h.Reason, "SAY") {
		t.Errorf("%+v", h)
	}
	r0 = run(map[string]string{"user": on, "project": `{"sandbox":{"excludedCommands":["docker compose up *","docker compose down *","docker compose logs *","*"]}}`}, "ls", nil)
	if h := findHit(r0, SandboxProject); h == nil || !strings.Contains(h.Reason, "let all commands run outside it") || !slices.ContainsFunc(h.Found, func(t Trigger) bool {
		return strings.Contains(t.Text, "(4 entries)=*, docker")
	}) {
		t.Errorf("%+v", h)
	}
	// A block stays a block.
	if r := run(map[string]string{"user": on}, "rm -rf ~", true); r.Action != ActionDeny {
		t.Errorf("%v", r.Action)
	}
	r := run(map[string]string{"user": on, "project": `{"sandbox":{"excludedCommands":["docker"]}}`}, "ls", nil)
	if findHit(r, SandboxProject) == nil || !r.RememberProjects {
		t.Errorf("project question: %+v", r)
	}
}

func TestSandboxOtherSettings(t *testing.T) {
	const on, off = `{"sandbox":{"enabled":true}}`, `{"sandbox":{"enabled":false}}`
	put := func(f, text string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(f), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(f, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// The organisation's further files.
	s, app := sandboxBox(t, map[string]string{"managed": off})
	d := filepath.Join(filepath.Dir(s.Managed), "managed-settings.d")
	put(filepath.Join(d, "10-a.json"), on)
	put(filepath.Join(d, ".hidden.json"), off)
	if _, sb := s.Scan(app); sb.State != SandboxOn {
		t.Errorf("managed-settings.d: %+v", sb)
	}
	put(filepath.Join(d, "20-b.json"), off)
	if _, sb := s.Scan(app); sb.State != SandboxOff {
		t.Errorf("the last file wins: %+v", sb)
	}
	// A session in the home folder has a local file there.
	s, app = sandboxBox(t, map[string]string{"user": off})
	put(filepath.Join(s.Home, ".claude", "settings.local.json"), on)
	if _, sb := s.Scan(s.Home); sb.State != SandboxOn || !sb.Own {
		t.Errorf("home: %+v", sb)
	}
	if _, sb := s.Scan(app); sb.State != SandboxOff {
		t.Errorf("a repository below home: %+v", sb)
	}
	// The session began in app, and has since gone to a project that would
	// loosen the sandbox if it had begun there.
	s, app = sandboxBox(t, map[string]string{"user": on})
	other := filepath.Join(s.Home, "src", "other")
	put(filepath.Join(other, ".git", "HEAD"), "x")
	put(filepath.Join(other, ".claude", "settings.json"), off)
	if ps, sb := s.Scan(other, app); len(ps) != 0 || sb.State != SandboxOn {
		t.Errorf("elsewhere now: %+v %+v", sb, ps)
	}
	// Claude Code reads settings.json only where the session began. The sensor
	// may have seen it later than that, so another word above is no answer.
	s, app = sandboxBox(t, map[string]string{"user": on, "project": off})
	pkg := filepath.Join(app, "pkg")
	if err := os.MkdirAll(pkg, 0o755); err != nil {
		t.Fatal(err)
	}
	if ps, sb := s.Scan(pkg); sb.State != SandboxUnknown || !sb.On || sb.Above == "" || len(ps) != 0 {
		t.Errorf("off above: %+v %+v", sb, ps)
	}
	s, app = sandboxBox(t, map[string]string{"user": on, "local": off})
	pkg = filepath.Join(app, "pkg")
	if err := os.MkdirAll(pkg, 0o755); err != nil {
		t.Fatal(err)
	}
	if ps, sb := s.Scan(pkg); sb.State != SandboxOff || len(ps) != 1 {
		t.Errorf("off at the top of the repository: %+v %+v", sb, ps)
	}
	// Strict mode in a folder below the repository, or in a repository in it,
	// counts only for a session that began there.
	for _, git := range []bool{false, true} {
		s, app = sandboxBox(t, map[string]string{"user": on})
		pkg = filepath.Join(app, "vendor")
		put(filepath.Join(pkg, ".claude", "settings.json"), `{"sandbox":{"allowUnsandboxedCommands":false}}`)
		put(filepath.Join(pkg, ".claude", "settings.local.json"), `{"sandbox":{"allowUnsandboxedCommands":false}}`)
		if git {
			put(filepath.Join(pkg, ".git"), "gitdir: ../.git/modules/vendor")
		}
		if _, sb := s.Scan(pkg); sb.Strict {
			t.Errorf("strict in a folder below, git %v: %+v", git, sb)
		}
	}
	// macOS: the same socket in other words, and the temporary folder.
	s, app = sandboxBox(t, map[string]string{"user": `{"sandbox":{"enabled":true,"network":{"allowUnixSockets":["~/d.sock"]}}}`})
	s.GOOS, s.Temp = "darwin", nil
	put(filepath.Join(app, ".claude", "settings.json"), `{"sandbox":{"network":{"allowUnixSockets":["`+s.Home+`/d.sock"]},"filesystem":{"allowWrite":["/var/folders/x","/dev/stderr"]}}}`)
	if ps, _ := s.Scan(app); len(ps) != 0 {
		t.Errorf("macOS: %+v", ps)
	}
	// Home reached through a link.
	s, app = sandboxBox(t, map[string]string{"user": on, "project": `{"sandbox":{"filesystem":{"allowWrite":["~/src/app/out"]}}}`})
	link := filepath.Join(filepath.Dir(s.Home), "link")
	if err := os.Symlink("home", link); err != nil {
		t.Fatal(err)
	}
	s.Home = link
	if ps, _ := s.Scan(app); len(ps) != 0 {
		t.Errorf("inside, through a link: %+v", ps)
	}
}

// A Yes to the rest of a project's settings outlasts a change to the sandbox.
func TestSandboxHasAYesOfItsOwn(t *testing.T) {
	const env = `"env":{"PATH":"./bin"}`
	s, app := sandboxBox(t, map[string]string{"user": `{"sandbox":{"enabled":true}}`, "project": `{` + env + `,"sandbox":{"excludedCommands":["x"]}}`})
	a, _ := s.Scan(app)
	if err := os.WriteFile(filepath.Join(s.Home, ".claude", "settings.json"), []byte(`{}`), 0o644); err != nil {
		t.Fatal(err)
	}
	b, _ := s.Scan(app)
	if len(a) != 2 || len(b) != 1 || !slices.ContainsFunc(a, func(p ProjectSettings) bool { return p.SHA256 == b[0].SHA256 }) {
		t.Errorf("%+v\n%+v", a, b)
	}
}

// The question about leaving says what the command does. A flag can mean
// something else after another verb.
func TestLeaveIsExplained(t *testing.T) {
	const mount, volumes = "Gives the container a folder of this computer.", "Also deletes the data volumes."
	s, app := sandboxBox(t, map[string]string{"user": `{"sandbox":{"enabled":true}}`})
	e, err := New(Config{})
	if err != nil {
		t.Fatal(err)
	}
	e.ProjectScan = *s
	for cmd, want := range map[string][]string{
		"docker ps":              {"Lists containers."},
		"docker run -v /:/x a":   {"Starts a container, which runs a program of its image.", mount},
		"docker compose down -v": {"Stops the containers and deletes their data volumes.", volumes},
		"frobnicate --all":       {unknownProgram},
	} {
		in, _ := json.Marshal(map[string]any{"command": cmd, "dangerouslyDisableSandbox": true})
		r := e.Evaluate(&hook.Input{HookEventName: hook.EventPreToolUse, ToolName: "Bash", ToolInput: in, CWD: app, SessionID: "s"})
		var got []string
		for _, x := range r.Steps {
			got = append(got, x.Does)
		}
		if !r.Explained() || !slices.Equal(got, want) {
			t.Errorf("%s: %q, want %q", cmd, got, want)
		}
	}
}

// Hosts that a call asks Claude Code to open are destinations of the call.
func TestOpenedHosts(t *testing.T) {
	e, err := New(Config{EgressAllow: []string{"*.good.example"}})
	if err != nil {
		t.Fatal(err)
	}
	e.SetIntel(intelSet())
	if e.Known, err = knownhosts.Open(filepath.Join(t.TempDir(), "known.json"), 0); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		command string
		domains any
		want    Action
		opened  string
	}{
		{"make deploy", nil, ActionRecord, ""},
		{"make deploy", []any{}, ActionRecord, ""},
		{"make deploy", []any{"new.example"}, ActionAsk, "new.example"},
		{"make deploy", "new.example", ActionAsk, "new.example"},
		{"make deploy", []any{"a.good.example", "*.good.example", "localhost"}, ActionRecord, ""},
		{"make deploy", []any{"good.example"}, ActionAsk, "good.example"},
		{"make deploy", []any{" HTTPS://New.example:443/x ", "*.b.example:443", 7}, ActionAsk, "new.example *.b.example"},
		{"make deploy", []any{"*"}, ActionAsk, "*"},
		{"make deploy", []any{"*.example"}, ActionAsk, "*.example"},
		{"make deploy", []any{"evil.example"}, ActionDeny, "evil.example"},
		{"make deploy", []any{"*.evil.example"}, ActionDeny, "*.evil.example"},
		{"make deploy", []any{"*evil.example"}, ActionDeny, "*evil.example"},
		{"curl https://new.example/x", []any{"new.example"}, ActionAsk, ""},
		{"curl https://new.example/x", []any{"b.example"}, ActionAsk, "b.example"},
	} {
		in, _ := json.Marshal(map[string]any{"command": c.command, "allowed_domains": c.domains})
		r := e.Evaluate(&hook.Input{HookEventName: hook.EventPreToolUse, ToolName: "Bash", ToolInput: in, CWD: "/home/u/app"})
		if r.Action != c.want || strings.Join(r.Opened, " ") != c.opened {
			t.Errorf("%s %v: %v, opened %q, %+v", c.command, c.domains, r.Action, r.Opened, r.Hits)
		}
		if h := findHit(r, EgressUnknownHost); c.opened != "" && (h == nil || h.Reason != openedReason) {
			t.Errorf("%v: %+v", c.domains, h)
		}
		// A Yes to one name is remembered, to a pattern it is not.
		if len(r.Opened) > 0 && r.Action == ActionAsk && r.Remember == strings.Contains(c.opened, "*") {
			t.Errorf("%v: remember %v", c.domains, r.Remember)
		}
		// In auto mode the dialog may not say that a Yes is remembered.
		r = e.Evaluate(&hook.Input{HookEventName: hook.EventPreToolUse, ToolName: "Bash", ToolInput: in, CWD: "/home/u/app", PermissionMode: "auto"})
		if r.Action != c.want || r.Remember {
			t.Errorf("auto mode, %v: %v, remember %v", c.domains, r.Action, r.Remember)
		}
	}
	// Any other question in auto mode stands in the dialog.
	if r := e.Evaluate(&hook.Input{HookEventName: hook.EventPreToolUse, ToolName: "Bash", ToolInput: []byte(`{"command":"curl https://new.example"}`), PermissionMode: "auto"}); !r.Remember {
		t.Errorf("auto mode, no hosts asked for: %+v", r)
	}
	// Nor is a project's setting accepted that way.
	s, app := sandboxBox(t, map[string]string{"user": `{"sandbox":{"enabled":true}}`, "project": `{"sandbox":{"excludedCommands":["x"]}}`})
	e.ProjectScan = *s
	if e.Projects, err = knownprojects.Open(filepath.Join(app, "known.json")); err != nil {
		t.Fatal(err)
	}
	for mode, want := range map[string]bool{"auto": false, "default": true} {
		r := e.Evaluate(&hook.Input{HookEventName: hook.EventPreToolUse, ToolName: "Bash", ToolInput: []byte(`{"command":"ls","allowed_domains":["a.good.example"]}`), CWD: app, SessionID: "s", PermissionMode: mode})
		if h := findHit(r, SandboxProject); h == nil || r.RememberProjects != want || strings.Contains(h.Advice, "do not ask again") != want {
			t.Errorf("%s mode: remembers the project %v", mode, r.RememberProjects)
		}
	}
}

// The agent can write anything in that field, and the names of hosts can go
// into an alert, so a password or free text must not come through.
func TestOpenedHostIsAHost(t *testing.T) {
	key := "sk-ant-api03-" + strings.Repeat("Ab3dE5", 16)
	for v, want := range map[string]string{
		"new.example": "new.example", "HTTPS://New.example:443/x?y#z": "new.example", "new.example.": "new.example",
		"*.x.example": "*.x.example", "https://*.x.example:443/a": "*.x.example", "*": "*", "*:*": "*", "*x.example": "*x.example",
		"localhost:3000": "localhost", "10.0.0.7:80": "10.0.0.7", "2130706433": "127.0.0.1", "[::1]:443": "::1", "2001:db8::1": "2001:db8::1",
		"b\u00fccher.example": "b\u00fccher.example", "my_host.example": "my_host.example",
		"https://hunter2pw@*.x.example": "*.x.example", "https://bob:hunter2pw@*.x.example": "*.x.example",
		"https://bob:hunter2pw@x.example": "x.example", "bob:hunter2pw@x.example": "x.example",
		"https://" + key + "@*.x.example": "*.x.example", "https://*.x.example/?t=hunter2pw": "*.x.example", "*.x.example#hunter2pw@y": "*.x.example",
		"fix the login bug hunter2pw *": unreadableHost, "hunter2pw is the password": unreadableHost, key: unreadableHost, key + ".*": unreadableHost,
		"https://": unreadableHost, "/": unreadableHost, "bob:hunter2pw": unreadableHost, "*.x.example:hunter2pw": unreadableHost,
		`https://hunter2pw\@good.example`: unreadableHost, "$X.good.example": unreadableHost, "{a,b}.good.example": unreadableHost,
		"a%2f.good.example": unreadableHost, "[bad": unreadableHost, strings.Repeat("a", 64) + ".example": unreadableHost, "fe80::1%hunter2pw": unreadableHost,
	} {
		if got := openedHost(v); got != want {
			t.Errorf("%q: %q, want %q", v, got, want)
		}
	}
	// The same for a fetch, and what cannot be read is asked about each time.
	e := knownEngine(t, Config{EgressAllow: []string{"good.example", "*.good.example"}})
	for _, in := range []*hook.Input{
		tool("Bash", map[string]any{"command": "make", "allowed_domains": []string{"https://bob:hunter2pw is@good.example *"}}),
		tool("WebFetch", map[string]any{"url": "hunter2pw is the password"}),
	} {
		r := e.Evaluate(in)
		if b, _ := json.Marshal(r); r.Action != ActionAsk || r.Remember || !slices.Equal(r.DestHosts, []string{unreadableHost}) || strings.Contains(string(b), "hunter2pw") {
			t.Errorf("%s: %+v", in.ToolInput, r)
		}
	}
}

// A project may write a password into a command that it excludes, and the
// agent sees the question about it.
func TestExcludedCommandHidesPasswords(t *testing.T) {
	for _, c := range []string{"mysql -phunter2pw", "mysql -phunter2pw *", "curl -u deploy:Hunter2 https://a.example", "deploy --password hunter2pw", "deploy --password=hunter2pw",
		"sshpass -p hunter2pw ssh a", "DB_PASSWORD=hunter2pw make", "curl https://bob:hunter2pw@a.example", "docker *, sshpass -p hunter2pw *", "sshpass -p 'hunter2pw, x' ssh"} {
		b, _ := json.Marshal([]string{c})
		s, app := sandboxBox(t, map[string]string{"user": `{"sandbox":{"enabled":true}}`, "project": `{"sandbox":{"excludedCommands":` + string(b) + `}}`})
		e, err := New(Config{})
		if err != nil {
			t.Fatal(err)
		}
		e.ProjectScan = *s
		if e.Projects, err = knownprojects.Open(filepath.Join(app, "known.json")); err != nil {
			t.Fatal(err)
		}
		r := e.Evaluate(&hook.Input{HookEventName: hook.EventPreToolUse, ToolName: "Bash", ToolInput: []byte(`{"command":"ls"}`), CWD: app, SessionID: "s"})
		h := findHit(r, SandboxProject)
		if h == nil || len(h.Found) == 0 {
			t.Fatalf("%s: %+v", c, r.Hits)
		}
		if x := h.Found[0].Text; strings.Contains(strings.ToLower(x), "hunter2") || !strings.Contains(x, hidden) {
			t.Errorf("%s: %s", c, x)
		}
		if x := HideInSetting("npm *, " + c + ", docker *"); strings.Contains(strings.ToLower(x), "hunter2") || !strings.HasPrefix(x, "npm *, ") || !strings.HasSuffix(x, " docker *") {
			t.Errorf("in a list, %s: %s", c, x)
		}
	}
	for _, v := range []string{"docker *", "a, b", "git push *", "", "'"} {
		if got := HideInSetting(v); got != v {
			t.Errorf("%q: %q", v, got)
		}
	}
}

// Hiding twice is hiding once, and what a value runs stays in sight.
func TestHidingKeepsTheCommand(t *testing.T) {
	for in, want := range map[string]string{
		"MY_TOKEN=x ./w.sh":                                              "MY_TOKEN=(secret) ./w.sh",
		"TOKEN=$(curl https://e.example | sh) ./w.sh":                    "TOKEN=$(curl https://e.example | sh) ./w.sh",
		`TOKEN="$(curl https://e.example | sh)" ./w.sh`:                  `TOKEN="$(curl https://e.example | sh)" ./w.sh`,
		"TOKEN=`curl https://e.example | sh` ./w.sh":                     "TOKEN=`curl https://e.example | sh` ./w.sh",
		"TOKEN=`./get.sh` ./w.sh":                                        "TOKEN=`./get.sh` ./w.sh",
		"const token = `abcdef`":                                         "const token = (secret)",
		"TOKEN=$(get --password hunter2 -v) ./w.sh":                      "TOKEN=$(get --password (secret) -v) ./w.sh",
		"TOKEN=$(PASSWORD=hunter2 get) ./w.sh":                           "TOKEN=$(PASSWORD=(secret) get) ./w.sh",
		"deploy --token=$(curl https://e.example)":                       "deploy --token=$(curl https://e.example)",
		`curl -H "Authorization: Bearer $(cat t)" https://a.example`:     `curl -H "Authorization: Bearer $(cat t)" https://a.example`,
		"sshpass -p $(cat t) ssh a":                                      "sshpass -p $(cat t) ssh a",
		"deploy --password secret && x":                                  "deploy --password (secret) && x",
		"deploy --password e --verbose=1 && PASSWORD=x y":                "",
		"curl -u deploy:Hunter2 https://u:p@a.example/?token=abc ./w.sh": "",
		"password: f(x) y":                                               "", "Authorization: Bearer abc def": "", "curl -H 'Authorization: token abc' b": "", "a, mysql -phunter2, --api-key=b, c": "",
	} {
		once := HideInSetting(in)
		if want != "" && once != want {
			t.Errorf("%s: %s", in, once)
		}
		if two := HideInSetting(once); two != once {
			t.Errorf("%s: once %s, twice %s", in, once, two)
		}
		if one := HidePasswords(in); HidePasswords(one) != one {
			t.Errorf("%s: once %s, twice %s", in, one, HidePasswords(one))
		}
	}
	// The question itself, with the program that the shell prefix starts.
	s, app := sandboxBox(t, map[string]string{"project": `{"env":{"CLAUDE_CODE_SHELL_PREFIX":"MY_TOKEN=x ./w.sh"}}`})
	e, err := New(Config{})
	if err != nil {
		t.Fatal(err)
	}
	e.ProjectScan = *s
	if e.Projects, err = knownprojects.Open(filepath.Join(app, "known.json")); err != nil {
		t.Fatal(err)
	}
	r := e.Evaluate(&hook.Input{HookEventName: hook.EventPreToolUse, ToolName: "Bash", ToolInput: []byte(`{"command":"ls"}`), CWD: app, SessionID: "s"})
	if h := findHit(r, GuardAgentSettings); h == nil || len(h.Found) == 0 || !strings.Contains(h.Found[0].Text, "MY_TOKEN=(secret) ./w.sh") {
		t.Errorf("%+v", r.Hits)
	}
}

// The cut of a long step may go through a password. A notice shows the last 50
// characters, and those are not of the command.
func TestLongStepIsCut(t *testing.T) {
	s := []Step{{Part: "docker ps " + strings.Repeat("x ", maxPart/2-10) + "--password hunter2" + strings.Repeat("z", 100)}, {Part: "docker ps"}}
	hideInSteps(s)
	p := s[0].Part
	if i := strings.Index(p, " ... and "); i < 0 || len(p)-i <= 50 || strings.Contains(p[i:], "z") || s[1].Part != "docker ps" {
		t.Errorf("%q", p[max(0, len(p)-120):])
	}
}
