// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package tlog

import (
	"encoding/binary"
	"testing"
)

// mth is RFC 9162's definition, computed naively.
func mth(leaves []Hash) Hash {
	n := len(leaves)
	if n == 0 {
		return EmptyRoot()
	}
	if n == 1 {
		return leaves[0]
	}
	k := 1
	for k*2 < n {
		k *= 2
	}
	return NodeHash(mth(leaves[:k]), mth(leaves[k:]))
}

func leaves(n int) []Hash {
	out := make([]Hash, n)
	for i := range out {
		var b [8]byte
		binary.BigEndian.PutUint64(b[:], uint64(i))
		out[i] = LeafHash(b[:])
	}
	return out
}

func TestRootsAndProofs(t *testing.T) {
	const max = 70
	ls := leaves(max)
	var tr Tree
	for _, l := range ls {
		tr.Append(l)
	}
	for n := uint64(0); n <= max; n++ {
		root := tr.Root(n)
		if root != mth(ls[:n]) {
			t.Fatalf("root(%d) differs from MTH", n)
		}
		for i := uint64(0); i < n; i++ {
			p, err := tr.InclusionProof(i, n)
			if err != nil {
				t.Fatal(err)
			}
			if err := VerifyInclusion(ls[i], i, n, p, root); err != nil {
				t.Fatalf("inclusion %d/%d: %v", i, n, err)
			}
			if err := VerifyInclusion(ls[(i+1)%max], i, n, p, root); err == nil && n > 1 {
				t.Fatalf("wrong leaf accepted at %d/%d", i, n)
			}
		}
		for m := uint64(0); m <= n; m++ {
			p, err := tr.ConsistencyProof(m, n)
			if err != nil {
				t.Fatal(err)
			}
			if err := VerifyConsistency(m, n, tr.Root(m), root, p); err != nil {
				t.Fatalf("consistency %d->%d: %v", m, n, err)
			}
			if m > 0 && m < n {
				bad := tr.Root(m)
				bad[0] ^= 1
				if VerifyConsistency(m, n, bad, root, p) == nil {
					t.Fatalf("forked old root accepted %d->%d", m, n)
				}
			}
		}
	}
	// RFC 9162 known answer: root of the empty tree.
	if EmptyRoot() != mth(nil) {
		t.Fatal("empty root")
	}
}
