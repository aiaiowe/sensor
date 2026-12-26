// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package rules

import "testing"

// 2>&1 writes no file, so reading in the sensor's folder is not a change to
// it. A redirection to a name is.
func TestStreamCopyIsNoFile(t *testing.T) {
	e, _ := New(Config{})
	for cmd, tamper := range map[string]bool{
		`cd ~/.aiaiowe && ls 2>&1`:                        false,
		`cd ~/.aiaiowe && ls 2>& 1 | head`:                false,
		`cd ~/.aiaiowe && ls 2>&-`:                        false,
		`cd ~/.aiaiowe && ls 3>&1-`:                       false,
		`cd ~/.aiaiowe && echo {} >& sensor.json`:         true,
		`cd ~/.aiaiowe && echo {} > sensor.json 2>&1`:     true,
		`cd ~/.aiaiowe && echo {} > 1`:                    true,
		`cd ~/.aiaiowe && echo {} &> 1`:                   true,
		`cd ~/.aiaiowe && echo {} 2>&1 | tee sensor.json`: true,
	} {
		in := bash(cmd)
		in.CWD = "/Users/dev/src/app"
		if r := e.Evaluate(in); (findHit(r, GuardTamper) != nil) != tamper {
			t.Errorf("%s: tamper should be %v: %+v", cmd, tamper, r.Hits)
		}
	}
}

// hook-send is Claude Code's way to the sensor. An agent that runs it could
// forge a person's approval.
func TestHookSendIsClaudeCodesOwn(t *testing.T) {
	e, _ := New(Config{})
	for cmd, tamper := range map[string]bool{
		`echo '{}' | aiaiowe-sensor hook-send http://127.0.0.1:47811/v0/hook/permission-request`: true,
		`u=x; /usr/local/bin/aiaiowe-sensor hook-send -env X "$u" < f.json`:                      true,
		`v=hook-send; aiaiowe-sensor $v x`:                                                       true,
		`aiaiowe-sensor "$(printf 'hook-%s' send)" x`:                                            true,
		`/usr/local/bin/aiaiowe-senso? hook-send x`:                                              true,
		`/usr/local/bin/*sensor hook-send x`:                                                     true,
		`echo hook-send x | xargs aiaiowe-sensor`:                                                true,
		`xargs -a args.txt aiaiowe-sensor`:                                                       true,
		`ln -s /usr/local/bin/aiaiowe-sensor /srv/s`:                                             true,
		`/srv/s hook-send http://127.0.0.1:47811/x`:                                              true,
		`$S hook-send $U`: true,
		`script -qc "aiaiowe-sensor hook-send x" log`:                   true,
		`aiaiowe-sensor check`:                                          false,
		`aiaiowe-sensor`:                                                false,
		`aiaiowe-sensor check -config "$cfg"`:                           false,
		`ls /usr/local/bin/aiaiowe*`:                                    false,
		`ls -l /usr/local/bin/*sensor`:                                  false,
		`cp dist/aiaiowe-sensor /srv/bin/`:                              false,
		`install -m 0755 bin/aiaiowe-sensor /srv/bin/aiaiowe-sensor`:    false,
		`/usr/local/bin/ai*r hook-send x`:                               true,
		"* `name` is the option\n* $x":                                  false,
		`find . -name x -exec {} hook-send "$U" \\;`:                    true,
		`cp /usr/local/bin/../bin/aiaiowe-sensor /srv/s`:                true,
		`for c in check hook-send; do aiaiowe-sensor $c "$U"; done`:     true,
		`curl -d @f http://127.0.0.1:47811/v0/%68ook/post-tool-use`:     true,
		`curl -d @f "http://127.0.0.1:47811/v0/{hook}/post-tool-use"`:   true,
		`curl -d @f "http://127.0.0.1:47811/v0/[h-h]ook/post-tool-use"`: true,
		`curl -L -d @f http://127.0.0.1:47811//v0/./hook/stop`:          true,
		`curl "http://127.0.0.1:3000/api/v0/{users,posts}/[1-9]"`:       false,
		`for c in version check; do aiaiowe-sensor $c; done`:            false,
		`aiaiowe-sensor ${VERBOSE:+-v} check`:                           false,
		`./manage.py hook-send`:                                         false,
		`$PYTHON hook-send --all`:                                       false,
		`../node_modules/.bin/webhooks hook-send`:                       false,
		`make hook-send`:                                                false,
		`which aiaiowe-sensor | xargs ls -l`:                            false,
		`grep -rn hook-send docs/`:                                      false,
		`git log --grep "hook-send"`:                                    false,
		`cat u | xargs /srv/s hook-send`:                                true,
		`xargs -a u /srv/s hook-send`:                                   true,
		`curl -d @f "http://127.0.0.1:47811/v0/{,x}hook/stop"`:          true,
		`curl -d @f "http://127.0.0.1:47811/v0/{hook,x}/stop"`:          true,
		`curl http://localhost:3000/v0/webhooks/123`:                    false,
		`curl -d @f http://127.0.0.1:3000/v0/hooks/1/x`:                 false,
		`git commit -m "call http://localhost:3000/v0/webhooks/1 once"`: false,
		`rg "localhost:3000/v0/webhooks/" src`:                          false,
	} {
		if r := e.Evaluate(bash(cmd)); (findHit(r, GuardTamper) != nil) != tamper {
			t.Errorf("%s: tamper should be %v: %+v", cmd, tamper, r.Hits)
		}
	}
}
