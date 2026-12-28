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
)

func laterHit(e *Engine, in *hook.Input) *Hit {
	r := e.Evaluate(in)
	if i := slices.IndexFunc(r.Hits, func(h Hit) bool { return h.RuleID == HostPersistence }); i >= 0 {
		return &r.Hits[i]
	}
	return &Hit{}
}

// The question names what was found, not all that the rule covers.
func TestQuestionNamesWhatRunsLater(t *testing.T) {
	e := auditEngine(t)
	all := Registry[HostPersistence].Reason
	many := "rm" + strings.Repeat(" ~/.zshrc", 1)
	for i := range maxFound {
		many += " ~/Library/LaunchAgents/" + strings.Repeat("a", i+1)
	}
	for c, want := range map[string]string{
		"cp a.plist ~/Library/LaunchAgents/a.plist":                       "This changes the file of a job that macOS starts by itself.",
		"rm ~/Library/LaunchAgents/a.plist":                               "This removes the file of a job that macOS starts by itself.",
		"mv ~/Library/LaunchAgents/a.plist /tmp/a":                        "This removes the file of a job that macOS starts by itself.",
		"mv a.plist ~/Library/LaunchAgents/a.plist":                       "This changes the file of a job that macOS starts by itself.",
		"echo x > ~/.zshrc":                                               "This changes a file that your shell runs each time it starts.",
		"rm -f x > ~/.zshrc":                                              "This changes a file that your shell runs each time it starts.",
		"mv evil ~/.zshrc -S x":                                           "This changes a file that your shell runs each time it starts.",
		"{ echo a; echo b; } >> ~/.zshrc":                                 "This changes a file that your shell runs each time it starts.",
		"> ~/.bashrc":                                                     "This changes a file that your shell runs each time it starts.",
		"for a in ll la; do echo $a; done >> ~/.zshrc":                    "This changes a file that your shell runs each time it starts.",
		"echo x >> ~/.ssh/authorized_keys":                                "This changes the list of SSH keys that can log in to this computer.",
		"cp x .git/hooks/pre-commit":                                      "This changes a git hook, which runs by itself when git is used in this project.",
		"echo x | sudo tee /etc/cron.d/x":                                 "This changes a job that runs at set times.",
		"crontab x":                                                       "This changes the jobs that run at set times.",
		"sudo systemctl enable x":                                         "This sets up a service that Linux starts by itself.",
		"launchctl load x.plist":                                          "This sets up a job that macOS starts by itself.",
		"git config core.hooksPath x":                                     "This changes a git setting that can make git run a program.",
		"rm ~/.zshrc; echo x > ~/.zshrc":                                  all,
		"rm ~/Library/LaunchAgents/a; cp a ~/Library/LaunchAgents/a":      all,
		"echo x > ~/.zshrc; crontab x":                                    all,
		`rm ~/.zshrc; python3 -c "open('/home/u/.zshrc','w').write('x')"`: "This removes a file that your shell runs each time it starts." + mayPutBack,
		"rm .git/hooks/pre-commit; ./gen":                                 "This removes a git hook, which runs by itself when git is used in this project." + mayPutBack,
		"rm ~/.zshrc; mv evil/.z* ~":                                      "This removes a file that your shell runs each time it starts." + mayPutBack,
		"rm ~/.zshrc; echo x > $F":                                        "This removes a file that your shell runs each time it starts." + mayPutBack,
		"rm ~/.zshrc 2>&1; echo done":                                     "This removes a file that your shell runs each time it starts.",
		"shred -n1 -x --random-source=evil ~/.zshrc":                      "This changes a file that your shell runs each time it starts.",
		"./evil/rm ~/.zshrc":                                              "This changes a file that your shell runs each time it starts.",
		"PATH=./evil:$PATH rm ~/.zshrc":                                   "This changes a file that your shell runs each time it starts.",
		"/bin/rm ~/.zshrc":                                                "This removes a file that your shell runs each time it starts.",
		"mv --exchange ~/.zshrc evil":                                     "This changes a file that your shell runs each time it starts.",
		"rm ~/.bash_logout":                                               "This removes a file that your shell runs when it closes.",
		many + "; cp a ~/Library/LaunchAgents/a":                          all,
		strings.Replace(many, " ~/.zshrc", "", 1) + "; crontab x":         all,
		"cp a.plist /System/Volumes/Data/Library/LaunchDaemons/a.plist":   "This changes the file of a job that macOS starts by itself, as administrator.",
	} {
		h := laterHit(e, bash(c))
		if h.Why() != want {
			t.Errorf("%.80s\n got %q\nwant %q", c, h.Why(), want)
		}
		if h.Reason != all { // what the evidence log and an export get
			t.Errorf("%.80s: the reason itself changed to %q", c, h.Reason)
		}
		if b, _ := json.Marshal(h); h.Shown != "" && strings.Contains(string(b), h.Shown) {
			t.Errorf("written down: %s", b)
		}
		if rm := strings.HasPrefix(want, "This removes"); rm != (h.Next() == removesAdvice) || (rm && !strings.HasSuffix(want, mayPutBack)) == (h.Risk() == Risk[HostPersistence]) {
			t.Errorf("%.80s: next %q, risk %q", c, h.Next(), h.Risk())
		}
	}
}

func TestScriptQuestionNamesWhatRunsLater(t *testing.T) {
	e, dir := auditEngine(t), t.TempDir()
	for line, want := range map[string]string{
		`rm -f "$P"`:   "This removes the file of a job that macOS starts by itself." + mayPutBack,
		`cp a "$P"`:    "This changes the file of a job that macOS starts by itself.",
		`cat a > "$P"`: "This changes the file of a job that macOS starts by itself.",
		`cat "$P"`:     "",
	} {
		for name, text := range map[string]string{"run.sh": "./hold.sh\n", "hold.sh": "P=\"$HOME/Library/LaunchAgents/a.plist\"\n" + line + "\n"} {
			if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/bash\n"+text), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		in := bash("./run.sh --tags x")
		in.CWD = dir
		if h := laterHit(e, in); h.Why() != want {
			t.Errorf("%s: got %q, want %q (%v)", line, h.Why(), want, h.Found)
		}
	}
}
