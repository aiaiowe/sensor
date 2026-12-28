// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package notice

import (
	"strings"
	"testing"

	"github.com/aiaiowe/sensor/internal/rules"
)

// The end of a long command starts at a whole word or folder.
func TestCutAtAWord(t *testing.T) {
	got := Exact(rules.KindCommand, "./run.sh --tags one --limit server-1 > /private/tmp/claude-501/s/0123456789/scratchpad/run.log 2>&1; echo rc=$?; tail -60 /private/tmp/claude-501/s/0123456789/scratchpad/run.log")
	_, end, ok := strings.Cut(got, " [...] ")
	if !ok || !strings.HasPrefix(end, "/tmp/claude-501/") || !strings.HasSuffix(got, "/scratchpad/run.log") {
		t.Errorf("got %q", got)
	}
	long := strings.Repeat("a", 300)
	if got := Exact(rules.KindCommand, long); !strings.HasSuffix(got, " [...] "+long[:50]) {
		t.Errorf("one long word: %q", got)
	}
}
