// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package intel

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestVerifyGoodFeed(t *testing.T) {
	f := newFixture(t)
	v, err := Verify(f.write(), f.roots(), State{}, f.now)
	if err != nil {
		t.Fatal(err)
	}
	if v.Stale || v.Feed.Serial != 5 || len(v.Feed.Indicators) != 2 {
		t.Fatalf("unexpected result: stale=%v serial=%d n=%d", v.Stale, v.Feed.Serial, len(v.Feed.Indicators))
	}
}

func TestVerifyStaleTimestampIsFlaggedNotRejected(t *testing.T) {
	f := newFixture(t)
	v, err := Verify(f.write(), f.roots(), State{}, f.now.Add(25*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if !v.Stale {
		t.Fatal("expired timestamp not flagged stale")
	}
}

func TestVerifyRejects(t *testing.T) {
	cases := map[string]struct {
		edit  func(f *fixture)
		state State
		want  string
	}{
		"delegation by a non-root key":  {edit: func(f *fixture) { f.signDlg = f.feedK }, want: "trusted key"},
		"delegation without PIN":        {edit: func(f *fixture) { f.root.flags = flagUserPresent }, want: "PIN"},
		"delegation expired":            {edit: func(f *fixture) { f.dlg.Expires = f.now.Add(-time.Hour) }, want: "expired"},
		"delegation rollback":           {state: State{DelegationSerial: 2}, want: "rollback"},
		"feed rollback":                 {state: State{FeedSerial: 6}, want: "rollback"},
		"timestamp key signs feed":      {edit: func(f *fixture) { f.signFeed = f.tsK }, want: "trusted key"},
		"feed key signs timestamp":      {edit: func(f *fixture) { f.signTS = f.feedK }, want: "trusted key"},
		"feed in timestamp namespace":   {edit: func(f *fixture) { f.feedNS = NamespaceTimestamp }, want: "namespace"},
		"root signature reused as git":  {edit: func(f *fixture) { f.dlgNS = "git" }, want: "namespace"},
		"feed hash mismatch":            {edit: func(f *fixture) { f.ts.FeedSHA256 = strings.Repeat("0", 64) }, want: "hash"},
		"timestamp from old delegation": {edit: func(f *fixture) { f.ts.DelegationSerial = 9 }, want: "different delegation"},
		"feed serial differs":           {edit: func(f *fixture) { f.feed.Serial = 4 }, want: "serial does not match"},
		"unknown field":                 {edit: func(f *fixture) { f.rawDlg = withField(f.dlg, "allow_all", true) }, want: "unknown field"},
		"bad indicator id":              {edit: func(f *fixture) { f.feed.Indicators[0].ID = "x" }, want: "ULID"},
		"uppercase host":                {edit: func(f *fixture) { f.feed.Indicators[0].Match.Host = "Evil.example" }, want: "lowercase"},
		"unnormalised package":          {edit: func(f *fixture) { f.feed.Indicators[1].Match.Name = "Reqeusts" }, want: "normalised"},
		"bad action":                    {edit: func(f *fixture) { f.feed.Indicators[0].Action = "allow" }, want: "action"},
		"duplicate id":                  {edit: func(f *fixture) { f.feed.Indicators[1].ID = f.feed.Indicators[0].ID }, want: "duplicate"},
		"hashed without salt": {edit: func(f *fixture) {
			f.feed.Indicators[0] = Indicator{ID: "01JF0000000000000000000009", Type: TypeDest, MatchForm: "hashed",
				Match: Match{SHA256: strings.Repeat("a", 64)}, Action: "ask"}
		}, want: "salt"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			if c.edit != nil {
				c.edit(f)
			}
			_, err := Verify(f.write(), f.roots(), c.state, f.now)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("got %v, want error containing %q", err, c.want)
			}
		})
	}
}

func TestVerifyKeepsNewerTypes(t *testing.T) {
	f := newFixture(t)
	f.feed.Indicators = append(f.feed.Indicators, Indicator{ID: "01JF0000000000000000000003", Type: "future_kind",
		MatchForm: "plain", Action: "record"})
	v, err := Verify(f.write(), f.roots(), State{}, f.now)
	if err != nil {
		t.Fatal(err)
	}
	if s := NewSet(&v.Feed, f.now); s.Unmatched != 1 || s.Active != 2 {
		t.Fatalf("active=%d unmatched=%d", s.Active, s.Unmatched)
	}
}

func withField(v any, k string, x any) []byte {
	b, _ := json.Marshal(v)
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	m[k] = x
	b, _ = json.Marshal(m)
	return b
}
