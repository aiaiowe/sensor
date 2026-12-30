// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package intel

import (
	"context"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

func TestNewest(t *testing.T) {
	f := newFixture(t)
	shipped := f.write()

	// A folder that a Manager keeps, with a feed issued a day later.
	later := *f
	later.feed.Serial, later.ts.Serial, later.feed.Issued = 6, 6, f.feed.Issued.Add(24*time.Hour)
	var pub atomic.Value
	var gets atomic.Int32
	pub.Store(later.write())
	kept := t.TempDir()
	m := &Manager{Dir: kept, URL: server(t, &pub, &gets).URL + "/", Roots: f.roots(), Now: func() time.Time { return f.now }}
	if _, err := m.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}

	bad := f.write()
	b, err := os.ReadFile(filepath.Join(bad, FeedFile))
	must(t, err)
	must(t, os.WriteFile(filepath.Join(bad, FeedFile), append(b, ' '), 0o600))
	empty, missing := t.TempDir(), filepath.Join(t.TempDir(), "none")

	for _, c := range []struct {
		name    string
		dirs    []string
		serial  uint64 // 0: none
		wantErr bool
	}{
		{"the shipped copy alone", []string{shipped}, 5, false},
		{"the later one wins", []string{shipped, kept}, 6, false},
		{"in any order", []string{kept, shipped}, 6, false},
		{"nothing downloaded yet", []string{empty, missing, shipped}, 5, false},
		{"no feed at all", []string{empty, missing}, 0, false},
		{"a changed feed is left out", []string{bad}, 0, true},
		{"and does not hide a good one", []string{bad, shipped}, 5, true},
		{"a relative folder is not used", []string{"feed"}, 0, true},
	} {
		v, err := Newest(c.dirs, f.roots(), f.now)
		if (err != nil) != c.wantErr {
			t.Errorf("%s: err = %v", c.name, err)
		}
		if got := v; c.serial == 0 && got != nil || c.serial != 0 && (got == nil || got.Feed.Serial != c.serial) {
			t.Errorf("%s: got %+v, want serial %d", c.name, got, c.serial)
		}
	}

	// Signed by somebody else.
	if v, err := Newest([]string{shipped}, newFixture(t).roots(), f.now); v != nil || err == nil {
		t.Errorf("a stranger's feed was used: %v", err)
	}
	// Old, but still ours: used, and marked.
	if v, _ := Newest([]string{shipped}, f.roots(), f.now.AddDate(0, 1, 0)); v == nil || !v.Stale {
		t.Errorf("an old copy: %+v", v)
	}
}
