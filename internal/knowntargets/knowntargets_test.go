// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package knowntargets

import (
	"os"
	"path/filepath"
	"testing"
)

func TestStore(t *testing.T) {
	p := filepath.Join(t.TempDir(), "t.json")
	s, err := Open(p)
	if err != nil || !s.Empty() {
		t.Fatal(err)
	}
	if added, err := s.Add("profile:dev", "context:arn:aws:eks:eu-west-2:1:cluster/dev"); err != nil || len(added) != 2 {
		t.Fatal(added, err)
	}
	if fi, _ := os.Stat(p); fi.Mode().Perm() != 0o600 {
		t.Error(fi.Mode())
	}
	// Another process sees it, and what it removes is gone here too.
	o, _ := Open(p)
	if !o.Known("profile:dev") || o.Known("profile:Dev") || o.Known("context:dev") {
		t.Error("names")
	}
	if gone, err := o.Forget("profile:dev", "profile:none"); err != nil || len(gone) != 1 {
		t.Error(gone, err)
	}
	if s.Known("profile:dev") {
		t.Error("still known")
	}
	for _, x := range []string{"dev", "stack:web", "profile:", "profile:$X", "profile:a b", "profile:*", "profile:-x", "profile:d\u0435v", "profile:a\nb"} {
		if _, err := s.Add(x); err == nil {
			t.Errorf("took %q", x)
		}
	}
	// A damaged file knows nothing, and is not written over.
	_ = os.WriteFile(p, []byte("{"), 0o600)
	if s.Known("context:arn:aws:eks:eu-west-2:1:cluster/dev") || !s.Empty() {
		t.Error("damaged file")
	}
	if _, err := s.Add("profile:dev"); err == nil {
		t.Error("wrote over a damaged file")
	}
}
