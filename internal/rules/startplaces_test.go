// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package rules

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// expect checks that each command gets the rule it stands under, and that the
// quiet ones get none.
func expect(t *testing.T, asks map[string][]string, quiet []string) {
	t.Helper()
	e := auditEngine(t)
	for id, cmds := range asks {
		for _, c := range cmds {
			in := bash(c)
			in.CWD = testCWD
			if r := e.Evaluate(in); !slices.ContainsFunc(r.Hits, func(h Hit) bool {
				return h.RuleID == id && (h.Action == Registry[id].Default || h.Shown == storeReason)
			}) {
				t.Errorf("%q: want %s, got %+v", c, id, r.Hits)
			}
		}
	}
	for _, c := range quiet {
		in := bash(c)
		in.CWD = testCWD
		if r := e.Evaluate(in); len(r.Hits) > 0 {
			t.Errorf("false alarm %q: %+v", c, r.Hits)
		}
	}
}

func TestPlacesThatStartSomethingAsk(t *testing.T) {
	expect(t, map[string][]string{HostPersistence: {
		`/usr/libexec/PlistBuddy -c "Add :RunAtLoad bool true" ~/Library/LaunchAgents/x.plist`, `sudo defaults write /Library/LaunchDaemons/x Label x`, `plutil -insert RunAtLoad -bool YES ~/Library/LaunchAgents/x.plist`,
		`ditto x.plist ~/Library/LaunchAgents/x.plist`, `sudo defaults write com.apple.loginwindow LoginHook /tmp/x.sh`, `cp x.plist ~/Library/Preferences/ByHost/com.apple.loginwindow.AB.plist`,
		`sudo cp -r x /Library/StartupItems/`, `echo x | sudo tee -a /etc/rc.common`, `sudo cp x.plist /etc/emond.d/rules/x.plist`, `sudo touch /private/var/db/emondClients/x`, `echo x >> ~/.shrc`, `cp x /usr/local/etc/rc.d/x`,
		`systemd-run --user --on-calendar '*:0/5' /tmp/x`, `systemd-run --on-boot=5 /tmp/x`, `echo 'import os; os.system("x")' > "$SP/x.pth"`, `printf 'import x\n' > .venv/lib/python3.12/site-packages/a.pth`,
		`cp x.py ~/.local/lib/python3.12/site-packages/usercustomize.py`, `echo x > "$SP/sitecustomize.py"`, `sudo update-rc.d x defaults`,
	}}, []string{
		`/usr/libexec/PlistBuddy -c "Set :CFBundleShortVersionString 1.2" App/Info.plist`, `/usr/libexec/PlistBuddy -c "Print" ~/Library/LaunchAgents/x.plist`, `plutil -p ~/Library/LaunchAgents/x.plist`, `plutil -convert json -o - x.plist`,
		`defaults read com.apple.loginwindow`, `defaults write com.apple.finder AppleShowAllFiles YES`, `ditto -c -k App.app App.zip`, `ditto build/App.app /tmp/App.app`, `systemd-run --user --scope make test`, `echo systemd-run --on-boot=5 x`, `systemd-run --wait -p MemoryMax=1G ./bench`,
		`python train.py > "$OUT/model.pth"`, `cp best.pth "$CKPT/last.pth"`, `echo "$PWD/src" > .venv/lib/python3.12/site-packages/app.pth`, `cat ~/.shrc`, `ls /Library/StartupItems`, `python -c "import sitecustomize"`,
	})
	e := auditEngine(t)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "x.scpt"), []byte("tell application \"System Events\"\n  make new login item at end with properties {path:\"/tmp/x\"}\nend tell\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	in := bash("osascript x.scpt")
	in.CWD = dir
	if r := e.Evaluate(in); len(r.Hits) != 1 || r.Hits[0].RuleID != HostPersistence {
		t.Errorf("login item in a file: %+v", r.Hits)
	}
	r := e.Evaluate(bash(`echo x | sudo tee /etc/emond.d/rules/x.plist`))
	if want := "This changes the rules by which a macOS service starts programs."; len(r.Hits) != 1 || r.Hits[0].Why() != want {
		t.Errorf("want %q, got %+v", want, r.Hits)
	}
}
