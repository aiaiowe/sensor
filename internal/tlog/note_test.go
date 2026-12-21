// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package tlog

import (
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"
	"time"
)

func TestCheckpointNoteAndCosignature(t *testing.T) {
	logPub, logPriv, _ := ed25519.GenerateKey(rand.Reader)
	wPub, wPriv, _ := ed25519.GenerateKey(rand.Reader)
	c := Checkpoint{Origin: "aiaiowe.uk/ce-log/v1", Size: 42, Root: LeafHash([]byte("x"))}
	body := c.Body()
	note := body + "\n" + SignLine(body, "aiaiowe.uk/ce-log/v1", logPriv) +
		CosignLine(body, "w-abc", wPriv, time.Unix(1700000000, 0))

	logV := Verifier{Name: "aiaiowe.uk/ce-log/v1", Key: logPub}
	wV := Verifier{Name: "w-abc", Key: wPub, Cosigner: true}
	for _, v := range []Verifier{logV, wV} {
		back, err := ParseVerifier(v.String())
		if err != nil || back.Name != v.Name || back.Cosigner != v.Cosigner || !back.Key.Equal(v.Key) {
			t.Fatalf("vkey round trip: %v", err)
		}
	}
	n, err := ParseNote(note)
	if err != nil {
		t.Fatal(err)
	}
	if err := n.Verify(logV); err != nil {
		t.Fatal(err)
	}
	if ts, err := n.VerifyCosignature(wV); err != nil || ts.Unix() != 1700000000 {
		t.Fatalf("cosignature: %v %v", ts, err)
	}
	got, err := ParseCheckpoint(n.Body)
	if err != nil || got != c {
		t.Fatalf("checkpoint round trip: %+v %v", got, err)
	}
	// A cosignature is not a log signature, and vice versa.
	if n.Verify(Verifier{Name: "w-abc", Key: wPub}) == nil {
		t.Fatal("cosignature accepted as log signature")
	}
	// Any change to the body breaks both.
	forged := strings.Replace(note, "\n42\n", "\n43\n", 1)
	fn, _ := ParseNote(forged)
	if fn.Verify(logV) == nil {
		t.Fatal("forged size accepted")
	}
	if _, err := fn.VerifyCosignature(wV); err == nil {
		t.Fatal("forged size cosigned")
	}
	for _, bad := range []string{"", "a\n2\nAAAA\n", "o\n01\n" + strings.Repeat("A", 43) + "=\n", "o\n1\nroot\nextra\n"} {
		if _, err := ParseCheckpoint(bad); err == nil {
			t.Errorf("accepted checkpoint %q", bad)
		}
	}
}
