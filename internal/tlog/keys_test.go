// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package tlog

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"strings"
	"testing"
)

func TestBuiltinKeys(t *testing.T) {
	all := append([]string{}, currentKeys...)
	for _, k := range retiredKeys {
		all = append(all, k.vkey)
	}
	seen := map[string]bool{}
	for _, k := range all {
		if v, err := ParseVerifier(k); err != nil || v.Cosigner || seen[k] {
			t.Errorf("bad or repeated built-in key %q: %v", k, err)
		}
		seen[k] = true
	}
	if BuiltinKey("metrics.aiaiowe.uk/ce-log/v1") != currentKeys[0] {
		t.Error("no key for our own log")
	}
	for _, o := range []string{"", "metrics.aiaiowe.uk", "metrics.aiaiowe.uk/ce-log/v2", "evil.example/ce-log/v1"} {
		if BuiltinKey(o) != "" {
			t.Errorf("built-in key offered to %q", o)
		}
	}
}

func TestRetiredKeyOnlyForOldReceipts(t *testing.T) {
	newKey := func() (ed25519.PrivateKey, string) {
		_, k, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return k, Verifier{Name: origin, Key: k.Public().(ed25519.PublicKey)}.String()
	}
	oldPriv, oldKey := newKey()
	curPriv, curKey := newKey()
	otherPriv, _ := newKey()
	saved := retiredKeys
	defer func() { retiredKeys = saved }()
	retiredKeys = []retiredKey{{oldKey, 2}}

	receipt := func(size int, priv ed25519.PrivateKey) Receipt {
		a := Anchor{V: AnchorVersion, Sensor: "s_0123456789abcdef", Hour: "2026-12-22T00:00:00Z", Head: strings.Repeat("0", 64), Seq: 1}
		var tr Tree
		tr.Append(LeafHash(a.Encode()))
		for i := 1; i < size; i++ {
			tr.Append(LeafHash([]byte{byte(i)}))
		}
		path, err := tr.InclusionProof(0, uint64(size))
		if err != nil {
			t.Fatal(err)
		}
		var proof []string
		for _, h := range path {
			proof = append(proof, base64.StdEncoding.EncodeToString(h[:]))
		}
		body := Checkpoint{Origin: origin, Size: uint64(size), Root: tr.Root(uint64(size))}.Body()
		return Receipt{Anchor: a.Encode(), Index: 0, Checkpoint: body + "\n" + SignLine(body, origin, priv), Proof: proof}
	}
	for _, c := range []struct {
		name string
		r    Receipt
		ok   bool
	}{
		{"current key", receipt(4, curPriv), true},
		{"retired key, in its time", receipt(2, oldPriv), true},
		{"retired key, after it was replaced", receipt(4, oldPriv), false},
		{"unknown key", receipt(2, otherPriv), false},
	} {
		if err := VerifyReceiptHistoric(c.r, curKey); (err == nil) != c.ok {
			t.Errorf("%s: %v", c.name, err)
		}
	}
	if VerifyReceipt(receipt(2, oldPriv), curKey) == nil {
		t.Error("strict check accepted a retired key")
	}
}
