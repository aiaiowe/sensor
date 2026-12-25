// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package words

import (
	"encoding/hex"
	"fmt"
)

// Genesis returns the four words for a genesis commit, from its full SHA-256
// ID. They are published, so a change here would break every copy of them.
func Genesis(id string) (string, error) {
	b, err := hex.DecodeString(id)
	if err != nil || len(b) != 32 {
		return "", fmt.Errorf("%q is not a full SHA-256 commit ID", id)
	}
	return Four(b, "aiaiowe genesis words v1\n", Cost), nil
}
