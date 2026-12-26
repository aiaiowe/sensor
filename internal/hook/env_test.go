// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package hook

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestEnvFrom(t *testing.T) {
	for v, want := range map[string]Env{
		EnvValue: {Known: true}, "||": {Known: true}, "/k|c|dev": {true, "/k", "c", "dev"}, "": {}, "x": {}, "a|b|c|d": {},
	} {
		if got := EnvFrom(v); got != want {
			t.Errorf("%q: %+v", v, got)
		}
	}
	// It is not taken from the body, and does not get into the log.
	var in Input
	if err := json.Unmarshal([]byte(`{"Env":{"Known":true},"env":{"Known":true}}`), &in); err != nil || in.Env.Known {
		t.Error("read from the body")
	}
	in.Env = Env{true, "/secret/kube", "", ""}
	if b, _ := json.Marshal(in); strings.Contains(string(b), "secret") {
		t.Errorf("%s", b)
	}
}
