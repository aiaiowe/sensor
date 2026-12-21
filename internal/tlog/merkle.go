// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

// Package tlog verifies the AIAIOWE community transparency log: an
// append-only Merkle tree (RFC 9162 hashing and proofs) whose signed
// checkpoints use the C2SP signed-note format, cosigned by tenants'
// sensors acting as witnesses. See docs/transparency-log.md.
//
// This package is the verifier, and lives in the open repository so that
// anyone can check the log without trusting AIAIOWE's server code.
package tlog

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"math/bits"
)

// Hash is a SHA-256 tree hash.
type Hash [32]byte

// LeafHash is RFC 9162 MTH of a single entry: SHA-256(0x00 || data).
func LeafHash(data []byte) Hash {
	h := sha256.New()
	h.Write([]byte{0})
	h.Write(data)
	var out Hash
	h.Sum(out[:0])
	return out
}

// NodeHash is SHA-256(0x01 || left || right).
func NodeHash(l, r Hash) Hash {
	h := sha256.New()
	h.Write([]byte{1})
	h.Write(l[:])
	h.Write(r[:])
	var out Hash
	h.Sum(out[:0])
	return out
}

// EmptyRoot is the root of the empty tree: SHA-256 of the empty string.
func EmptyRoot() Hash { return sha256.Sum256(nil) }

var errProof = errors.New("tlog: proof does not verify")

// VerifyInclusion checks that leaf is at index in the tree of size with
// root (RFC 9162 section 2.1.3.2).
func VerifyInclusion(leaf Hash, index, size uint64, proof []Hash, root Hash) error {
	if index >= size {
		return errProof
	}
	fn, sn := index, size-1
	r := leaf
	for _, p := range proof {
		if sn == 0 {
			return errProof
		}
		if fn&1 == 1 || fn == sn {
			r = NodeHash(p, r)
			if fn&1 == 0 {
				for fn&1 == 0 && fn != 0 {
					fn >>= 1
					sn >>= 1
				}
			}
		} else {
			r = NodeHash(r, p)
		}
		fn >>= 1
		sn >>= 1
	}
	if sn != 0 || r != root {
		return errProof
	}
	return nil
}

// VerifyConsistency checks that the tree of size2 with root2 extends the
// tree of size1 with root1 (RFC 9162 section 2.1.4.2).
func VerifyConsistency(size1, size2 uint64, root1, root2 Hash, proof []Hash) error {
	switch {
	case size1 > size2:
		return errProof
	case size1 == size2:
		if len(proof) != 0 || root1 != root2 {
			return errProof
		}
		return nil
	case size1 == 0:
		if len(proof) != 0 {
			return errProof
		}
		return nil
	}
	if len(proof) == 0 {
		return errProof
	}
	if size1&(size1-1) == 0 { // power of two: root1 is the first node
		proof = append([]Hash{root1}, proof...)
	}
	fn, sn := size1-1, size2-1
	for fn&1 == 1 {
		fn >>= 1
		sn >>= 1
	}
	fr, sr := proof[0], proof[0]
	for _, c := range proof[1:] {
		if sn == 0 {
			return errProof
		}
		if fn&1 == 1 || fn == sn {
			fr = NodeHash(c, fr)
			sr = NodeHash(c, sr)
			if fn&1 == 0 {
				for fn&1 == 0 && fn != 0 {
					fn >>= 1
					sn >>= 1
				}
			}
		} else {
			sr = NodeHash(sr, c)
		}
		fn >>= 1
		sn >>= 1
	}
	if sn != 0 || fr != root1 || sr != root2 {
		return errProof
	}
	return nil
}

// Tree is an in-memory Merkle tree with cached complete subtrees, used by
// tests here and as the reference for the server's implementation.
type Tree struct {
	levels [][]Hash // levels[k][i] = hash of complete subtree of 2^k leaves at i<<k
}

// Append adds a leaf hash.
func (t *Tree) Append(h Hash) {
	if len(t.levels) == 0 {
		t.levels = [][]Hash{nil}
	}
	t.levels[0] = append(t.levels[0], h)
	for k := 0; ; k++ {
		n := len(t.levels[k])
		if n%2 != 0 {
			return
		}
		if k+1 == len(t.levels) {
			t.levels = append(t.levels, nil)
		}
		t.levels[k+1] = append(t.levels[k+1], NodeHash(t.levels[k][n-2], t.levels[k][n-1]))
	}
}

// Size is the number of leaves.
func (t *Tree) Size() uint64 {
	if len(t.levels) == 0 {
		return 0
	}
	return uint64(len(t.levels[0]))
}

// Leaf returns the i-th leaf hash.
func (t *Tree) Leaf(i uint64) Hash { return t.levels[0][i] }

// rangeHash is MTH(D[start:start+n]) for n >= 1 within the tree.
func (t *Tree) rangeHash(start, n uint64) Hash {
	if n&(n-1) == 0 && start%n == 0 {
		k := bits.TrailingZeros64(n)
		return t.levels[k][start>>k]
	}
	k := uint64(1) << (63 - bits.LeadingZeros64(n-1)) // largest power of two < n
	return NodeHash(t.rangeHash(start, k), t.rangeHash(start+k, n-k))
}

// Root is the root of the first size leaves.
func (t *Tree) Root(size uint64) Hash {
	if size == 0 {
		return EmptyRoot()
	}
	return t.rangeHash(0, size)
}

// InclusionProof for index in the tree of size (RFC 9162 PATH).
func (t *Tree) InclusionProof(index, size uint64) ([]Hash, error) {
	if index >= size || size > t.Size() {
		return nil, errors.New("tlog: index or size out of range")
	}
	return t.path(index, 0, size), nil
}

func (t *Tree) path(m, start, n uint64) []Hash {
	if n == 1 {
		return nil
	}
	k := uint64(1) << (63 - bits.LeadingZeros64(n-1))
	if m < k {
		return append(t.path(m, start, k), t.rangeHash(start+k, n-k))
	}
	return append(t.path(m-k, start+k, n-k), t.rangeHash(start, k))
}

// ConsistencyProof between sizes m < n (RFC 9162 PROOF/SUBPROOF).
func (t *Tree) ConsistencyProof(m, n uint64) ([]Hash, error) {
	if m > n || n > t.Size() {
		return nil, errors.New("tlog: sizes out of range")
	}
	if m == 0 || m == n {
		return nil, nil
	}
	return t.subproof(m, 0, n, true), nil
}

func (t *Tree) subproof(m, start, n uint64, b bool) []Hash {
	if m == n {
		if b {
			return nil
		}
		return []Hash{t.rangeHash(start, n)}
	}
	k := uint64(1) << (63 - bits.LeadingZeros64(n-1))
	if m <= k {
		return append(t.subproof(m, start, k, b), t.rangeHash(start+k, n-k))
	}
	return append(t.subproof(m-k, start+k, n-k, false), t.rangeHash(start, k))
}

// Equal reports whether two proofs are identical (for tests).
func Equal(a, b []Hash) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if !bytes.Equal(a[i][:], b[i][:]) {
			return false
		}
	}
	return true
}
