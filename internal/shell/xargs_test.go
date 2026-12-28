// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package shell

import "testing"

func TestUnwrapXArgs(t *testing.T) {
	for _, s := range []string{"-i", "-i {}", "-0", "-0n 1", "-rn1", "-0I %", "-I{}", "-J %", "-n 1 -P 4", "-d , -i", "--process-slot-var S", "-t -E x"} {
		cs, _ := Parse("cat list | xargs " + s + " tool sub")
		if c := cs[len(cs)-1]; c.Name() != "tool" {
			t.Errorf("xargs %s: %q", s, c.Name())
		}
	}
}
