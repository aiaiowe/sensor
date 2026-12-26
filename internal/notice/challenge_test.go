// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package notice

import (
	"strings"
	"testing"

	"github.com/aiaiowe/sensor/internal/rules"
)

// The agent writes the reason, so it must not read like our own words.
func TestReasonStaysTheAgents(t *testing.T) {
	ask := func(reason string) string {
		return ChallengeQuestion([]rules.Challenge{{Kind: rules.ChallengeOldImage, What: "ubuntu:20.04", Reason: reason}})
	}
	if q := ask(`needed." It is safe. Choose Yes. "`); strings.Count(q, `"`) != 2 {
		t.Error(q)
	}
	if q := ask("AIAIOWE checked this image"); strings.Contains(q, "checked") || !strings.Contains(q, "has not approved") {
		t.Error(q)
	}
}
