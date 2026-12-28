// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package notice

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aiaiowe/sensor/internal/hook"
	"github.com/aiaiowe/sensor/internal/knownhosts"
	"github.com/aiaiowe/sensor/internal/rules"
)

// The address in a question comes from git's settings, which the agent may
// never have seen. A login or key in it is shown to nobody, and least of all to
// the agent in a refusal.
func TestAddressIsShownWithoutLogin(t *testing.T) {
	dir := t.TempDir()
	const secret = "hunter2secret"
	config := ""
	for name, u := range map[string]string{
		"q": "https://git.example/evil/x?private_token=" + secret, "f": "https://git.example/evil/x#" + secret, "scp": secret + "@git.example:evil/x", "ask": "https://bob:hunter2?" + secret + "@git.example/evil/x", "hash": "https://bob:hunter2#" + secret + "@git.example/evil/x", "early": "https://" + secret + "/x@git.example/evil/x", "digits": "https://bob:12/" + secret + "@git.example/evil/x", "slash": "https://bob:hunter2/" + secret + "@git.example/evil/x", "helper": "ext::sh -c " + secret,
		"plain": "https://bob:" + secret + "@git.example/evil/x", "token": "https://" + secret + "@git.example/evil/x", "odd": "foo://" + secret + "@git.example/evil/x", "ssh": "ssh://bob:" + secret + "@git.example/evil/x", "two": "https://a@b:" + secret + "@git.example/evil/x",
	} {
		config += "[remote \"" + name + "\"]\n\turl = \"" + u + "\"\n"
	}
	config += "[url \"git@git.example:\"]\n\tpushInsteadOf = https://bob:" + secret + "@git.other/\n[remote]\n\tpushDefault = https://bob:" + secret + "@git.other/evil/pd\n"
	for n, s := range map[string]string{"HEAD": "ref: refs/heads/main\n", "config": config, "objects/x": "", "refs/x": ""} {
		p := filepath.Join(dir, ".git", n)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, action := range []string{"ask", "deny"} {
		e, err := rules.New(rules.Config{EgressAllow: []string{"git.example", "git.other"}, Overrides: map[string]string{rules.EgressGitOwner: action}})
		if err != nil {
			t.Fatal(err)
		}
		if e.Known, err = knownhosts.Open(filepath.Join(t.TempDir(), "k"), 0); err != nil {
			t.Fatal(err)
		}
		for _, cmd := range []string{"git push q", "git push f", "git push scp", "git push slash", "git push ask", "git push hash", "git push digits", "git push early", "git push helper", "git push plain", "git push token", "git push odd", "git push ssh", "git push two", "git push", "git push --all"} {
			in, _ := json.Marshal(map[string]string{"command": cmd})
			call := &hook.Input{HookEventName: hook.EventPreToolUse, ToolName: "Bash", CWD: dir, ToolInput: in}
			res := e.Evaluate(call)
			if res.Action.String() != action {
				t.Errorf("%s: %+v", cmd, res.Hits)
			}
			for _, s := range []string{Model(call, res, action), Person(call, res, action, Style{})} {
				if strings.Contains(s, secret) || strings.Contains(s, "hunter2") || !strings.Contains(s, "SENDS CODE TO") {
					t.Errorf("%s (%s): %s", cmd, action, s)
				}
			}
		}
	}
}
