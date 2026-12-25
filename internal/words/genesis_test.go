// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package words

import (
	"strings"
	"testing"
)

// Python's hashlib.scrypt gave the same words (docs/trust.md has the recipe).
func TestGenesis(t *testing.T) {
	for id, want := range map[string]string{
		"7fd191bd8a3c237c9c1ef05b58317c47cda513bc72194501506ada07f676d78a": "distant deceit unshipped compost",
		"6deded2f817e5968850f54907b37c6732c8414a16671069a221f1adcc998be45": "jiffy molar dyslexic shaking",
	} {
		if got, err := Genesis(id); err != nil || got != want {
			t.Errorf("%s: %q %v", id, got, err)
		}
	}
	for _, id := range []string{"", "7fd1", strings.Repeat("a", 40), strings.Repeat("g", 64), strings.Repeat("a", 66)} {
		if got, err := Genesis(id); err == nil {
			t.Errorf("%q gave %q", id, got)
		}
	}
}
