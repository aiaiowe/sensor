// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package rules

import "testing"

// A wrapper can start the command in another folder, and its short options may
// stand in one word.
func TestWrapperChangesTheFolder(t *testing.T) {
	e, err := New(Config{})
	if err != nil {
		t.Fatal(err)
	}
	for _, front := range []string{
		"cd ~ &&", "env -C ~", "env -C~", "env --chdir=~", "env --chdir ~", "env --ch=~", "env --ch ~", "env --c=~", "env --c ~", "env -iC ~", "genv -C ~", "env A=b -C ~", "env -u X -C ~", "sudo -D ~", "sudo -nD ~", "sudo --chdir=~", "systemd-run --working-directory=~",
		"env -C /home/dev", "sudo -nu ana env -C ~", "env -C ~ nohup", "timeout 9 env -C ~", "env -C /home env -C dev", "env -C web -C ~", "systemd-run --working-directory ~",
		// Here the folder is the value of another option, or belongs to
		// another program.
		"cd ~ && env -u -C/tmp/x", "cd ~ && env --unset -C/tmp/x", "cd ~ && sudo -p -D/tmp/x", "cd ~ && sudo -p --chdir=/tmp/x", "cd ~ && env unshare -rC", "cd ~ && env -- nice -C/tmp/x", "cd ~ && env --uns -C/tmp/x", "cd ~ && sudo --us -D/tmp/x", "cd ~ && env --argv0 -C/tmp/x",
		// The folder is known only when it runs.
		"cd ~ && env -C \"$X\"", "cd ~ && sudo -D \"$X\"", "cd ~ && env -C /tmp/x env -C \"$OLDPWD\"", "cd ~ && sudo --chd ~", "cd ~ && systemd-run --working-directory=/tmp/x -p WorkingDirectory=/home/dev",
	} {
		for _, c := range []string{"rm -rf *", "rm -rf .", "git clean -fdx"} {
			if r := runIn(e, "/home/dev/src/app", front+" "+c); r.Action < ActionAsk {
				t.Errorf("%s %s passes", front, c)
			}
		}
	}
	// These keep the command from being taken for the option's value.
	for _, c := range []string{"sudo -nu ana rm -rf ~", "env -iu X rm -rf ~", "timeout -vk 5 9 rm -rf ~", "nice -n5 rm -rf ~"} {
		if r := runIn(e, "/home/dev/src/app", c); r.Action < ActionDeny {
			t.Errorf("%s: %v", c, r.Action)
		}
	}
	for _, c := range []string{"env -C web npm test", "env -C build rm -rf out", "env --chdir=web make", "sudo -D /srv/app ls"} {
		if r := runIn(e, "/home/dev/src/app", c); r.Action >= ActionAsk {
			t.Errorf("%s: %v %v", c, r.Action, ruleIDs(r))
		}
	}
}
