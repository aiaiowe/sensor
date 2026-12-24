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
