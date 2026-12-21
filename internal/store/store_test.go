// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package store

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestChainSurvivesReopenAndDetectsTamper(t *testing.T) {
	p := filepath.Join(t.TempDir(), "evidence.jsonl")
	l, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 19, 18, 0, 0, 0, time.UTC)
	for i := 0; i < 3; i++ {
		if _, err := l.Append(map[string]int{"i": i}, now); err != nil {
			t.Fatal(err)
		}
	}
	l.Close()

	l, err = Open(p)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.Append(map[string]int{"i": 3}, now); err != nil {
		t.Fatal(err)
	}
	l.Close()

	b, _ := os.ReadFile(p)
	if n, err := Verify(bytes.NewReader(b)); err != nil || n != 4 {
		t.Fatalf("verify: n=%d err=%v", n, err)
	}
	st, _ := os.Stat(p)
	if st.Mode().Perm() != 0o600 {
		t.Errorf("evidence file mode %v, want 0600", st.Mode().Perm())
	}

	tampered := bytes.Replace(b, []byte(`{"i":1}`), []byte(`{"i":9}`), 1)
	if _, err := Verify(bytes.NewReader(tampered)); err == nil {
		t.Fatal("tampered log verified")
	}
	lines := bytes.SplitAfter(b, []byte("\n"))
	dropped := append(append([]byte{}, lines[0]...), bytes.Join(lines[2:], nil)...)
	if _, err := Verify(bytes.NewReader(dropped)); err == nil {
		t.Fatal("log with a deleted record verified")
	}
}
