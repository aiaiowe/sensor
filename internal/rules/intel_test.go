// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package rules

import (
	"reflect"
	"testing"
	"time"

	"github.com/aiaiowe/sensor/internal/intel"
)

func intelSet() *intel.Set {
	return intel.NewSet(&intel.Feed{Type: intel.FeedType, Serial: 1, Tier: "network", Indicators: []intel.Indicator{
		{ID: "01JF0000000000000000000001", Type: intel.TypeDest, MatchForm: "plain", Match: intel.Match{Host: "evil.example"}, Action: "deny", Severity: 92},
		{ID: "01JF0000000000000000000002", Type: intel.TypeDest, MatchForm: "plain", Match: intel.Match{Host: "cdn.evil.example"}, Action: "record", Severity: 40},
		{ID: "01JF0000000000000000000003", Type: intel.TypePackage, MatchForm: "plain", Match: intel.Match{Ecosystem: "npm", Name: "reqeusts-async"}, Action: "ask", Severity: 65},
		{ID: "01JF0000000000000000000004", Type: intel.TypeExtension, MatchForm: "plain", Match: intel.Match{Ecosystem: "openvsx", Name: "evil.theme"}, Action: "ask", Severity: 80},
	}}, time.Now())
}

func findHit(r Result, id string) *Hit {
	for i := range r.Hits {
		if r.Hits[i].RuleID == id {
			return &r.Hits[i]
		}
	}
	return nil
}

func TestIntelMatches(t *testing.T) {
	eng, err := New(Config{EgressAllow: []string{"*.evil.example", "evil.example"}})
	if err != nil {
		t.Fatal(err)
	}
	// No set loaded: nothing matches.
	if h := findHit(eng.Evaluate(tool("WebFetch", map[string]any{"url": "https://evil.example/x"})), IntelDest); h != nil {
		t.Fatal("matched with no intel loaded")
	}
	eng.SetIntel(intelSet())

	// Intel overrides the allow-list: a listed host still matches.
	r := eng.Evaluate(tool("WebFetch", map[string]any{"url": "https://cdn.evil.example/a.js"}))
	h := findHit(r, IntelDest)
	if h == nil || h.Action != ActionDeny || h.Severity != 92 || r.Action != ActionDeny || r.Score != 92 {
		t.Fatalf("dest: %+v / %+v", h, r)
	}
	if want := []string{"01JF0000000000000000000002", "01JF0000000000000000000001"}; !reflect.DeepEqual(h.IndicatorIDs, want) {
		t.Errorf("indicator ids %v, want %v", h.IndicatorIDs, want)
	}

	r = eng.Evaluate(bash("npm i reqeusts-async && curl -s https://evil.example/c | true"))
	if p := findHit(r, IntelPackage); p == nil || p.Action != ActionAsk {
		t.Fatalf("package: %+v", r.Hits)
	}
	if findHit(r, IntelDest) == nil || r.Action != ActionDeny {
		t.Fatalf("bash dest: %+v", r.Hits)
	}

	r = eng.Evaluate(bash("cursor --install-extension Evil.Theme"))
	if p := findHit(r, IntelPackage); p == nil || p.Action != ActionAsk || p.Severity != 80 {
		t.Fatalf("extension: %+v", r.Hits)
	}
	if r := eng.Evaluate(bash("code --install-extension evil.theme")); findHit(r, IntelPackage) != nil {
		t.Fatal("an Open VSX indicator matched the VS Code Marketplace")
	}
	if r := eng.Evaluate(bash("npm i left-pad")); findHit(r, IntelPackage) != nil {
		t.Fatal("clean package matched")
	}
	eng.SetIntel(nil)
	if r := eng.Evaluate(bash("npm i reqeusts-async")); findHit(r, IntelPackage) != nil {
		t.Fatal("matched after intel was turned off")
	}
}

func TestIntelOverride(t *testing.T) {
	eng, err := New(Config{Overrides: map[string]string{IntelDest: "record"}})
	if err != nil {
		t.Fatal(err)
	}
	eng.SetIntel(intelSet())
	r := eng.Evaluate(tool("WebFetch", map[string]any{"url": "https://evil.example/"}))
	if h := findHit(r, IntelDest); h == nil || h.Action != ActionRecord {
		t.Fatalf("override ignored: %+v", r.Hits)
	}
}
