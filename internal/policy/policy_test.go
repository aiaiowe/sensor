package policy

import (
	"encoding/json"
	"testing"
)

func TestFailurePolicySplit(t *testing.T) {
	for _, pb := range []bool{false, true} {
		b, err := ManagedSettings(Options{Listen: "127.0.0.1:47811", TokenEnv: "AIAIOWE_SENSOR_TOKEN", PromptBlocking: pb})
		if err != nil {
			t.Fatal(err)
		}
		var doc struct {
			AllowManagedHooksOnly bool `json:"allowManagedHooksOnly"`
			Hooks                 map[string][]struct {
				Matcher string `json:"matcher"`
				Hooks   []struct {
					OnFailure string `json:"onFailure"`
					URL       string `json:"url"`
				} `json:"hooks"`
			} `json:"hooks"`
		}
		if err := json.Unmarshal(b, &doc); err != nil {
			t.Fatal(err)
		}
		if !doc.AllowManagedHooksOnly {
			t.Error("allowManagedHooksOnly must be true")
		}
		want := map[string]string{MatchFailClosed: "block", MatchMCP: "block", MatchOther: "block", MatchFailOpen: "continue"}
		for _, g := range doc.Hooks["PreToolUse"] {
			if g.Hooks[0].OnFailure != want[g.Matcher] {
				t.Errorf("matcher %q onFailure=%s want %s", g.Matcher, g.Hooks[0].OnFailure, want[g.Matcher])
			}
			delete(want, g.Matcher)
		}
		if len(want) != 0 {
			t.Errorf("missing matchers: %v", want)
		}
		wantPrompt := map[bool]string{false: "continue", true: "block"}[pb]
		if got := doc.Hooks["UserPromptSubmit"][0].Hooks[0].OnFailure; got != wantPrompt {
			t.Errorf("prompt blocking=%v: onFailure=%s want %s", pb, got, wantPrompt)
		}
	}
	if _, err := ManagedSettings(Options{Listen: "0.0.0.0:1", TokenEnv: "X"}); err == nil {
		t.Error("non-loopback listen accepted")
	}
}
