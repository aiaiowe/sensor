// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package notice

import (
	"strings"
	"testing"

	"github.com/aiaiowe/sensor/internal/readable"
)

func TestReplyMasksSecrets(t *testing.T) {
	token := "ghp_" + strings.Repeat("a1B2", 9)
	fs := []readable.Finding{
		{Kind: readable.Host, Raw: "https://www.github.com:Sup3rS3cret@git.example/a", Says: "opens git.example"},
		{Kind: readable.Base64, Raw: "ZXhwb3J0", Says: "export T=" + token + "; git clone https://me:Sup3rS3cret@git.example/a"},
	}
	for name, s := range map[string]string{"to the agent": AskAgain(fs), "to the person": StillUnreadable(fs, Style{}, ReplyCheckOff)} {
		if strings.Contains(s, token) || strings.Contains(s, "Sup3r") || !strings.Contains(s, "https://me:(secret)@git.example/a") {
			t.Errorf("%s: %s", name, s)
		}
	}
}
