// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

// Package words turns public data into four words that a person can compare by
// eye or read aloud. It is slow on purpose.
package words

import (
	"crypto/pbkdf2"
	"crypto/sha256"
	_ "embed"
	"encoding/binary"
	"math/bits"
	"strings"
)

// wordText is the EFF large word list (Electronic Frontier Foundation,
// CC BY 3.0 US), sorted. Any change to it changes everyone's words.
//
//go:embed words.txt
var wordText string

// Cost is the memory-hard work behind one set of words: 256 MB, about a
// second. Four words are 52 bits. With a fast hash, someone could try inputs
// of their own until one gives the same words (docs/ask-a-contact.md, "Why
// four words are enough"). Only tests use less.
const Cost = 1 << 18

// Four returns the four words for data. The label keeps one use apart from
// another: the same data under two labels has unrelated words. Changing a
// label, like changing the list, changes everyone's words.
func Four(data []byte, label string, cost int) string {
	list := List()
	k, err := scrypt(data, []byte(label), cost, 8, 8)
	if err != nil {
		panic(err) // only for sizes that are wrong in this repository
	}
	n := binary.BigEndian.Uint64(k)
	var out [4]string
	for i := range out {
		out[i] = list[n%uint64(len(list))]
		n /= uint64(len(list))
	}
	return strings.Join(out[:], " ")
}

// List returns the words that Four picks from.
func List() []string { return strings.Fields(wordText) }

// scrypt is RFC 7914 with p = 1. It is here because the standard library has
// no memory-hard function and this project takes no other dependencies. Its
// input is public, so timing tells an onlooker nothing.
func scrypt(password, salt []byte, n, r, size int) ([]byte, error) {
	b, err := pbkdf2.Key(sha256.New, string(password), salt, 1, 128*r)
	if err != nil {
		return nil, err
	}
	x := make([]uint32, 32*r)
	for i := range x {
		x[i] = binary.LittleEndian.Uint32(b[4*i:])
	}
	romix(x, n)
	for i := range x {
		binary.LittleEndian.PutUint32(b[4*i:], x[i])
	}
	return pbkdf2.Key(sha256.New, string(password), b, 1, size)
}

// romix fills n blocks of memory, then reads them in an order that depends on
// the data. The race detector is off here and below: this is one goroutine on
// its own memory, and checking each access takes a minute.
//
//go:norace
func romix(x []uint32, n int) {
	size := len(x)
	v := make([]uint32, n*size)
	y := make([]uint32, size)
	for i := range n {
		copy(v[i*size:], x)
		blockMix(x, y)
		x, y = y, x
	}
	for range n {
		j := int(x[size-16] & uint32(n-1))
		for i, w := range v[j*size : (j+1)*size] {
			x[i] ^= w
		}
		blockMix(x, y)
		x, y = y, x
	}
	// n is even, so x is the caller's slice again.
}

//go:norace
func blockMix(in, out []uint32) {
	var t [16]uint32
	copy(t[:], in[len(in)-16:])
	half := len(in) / 2
	for i := 0; i < len(in); i += 16 {
		for k, w := range in[i : i+16] {
			t[k] ^= w
		}
		salsa8(&t)
		at := i / 2
		if i%32 != 0 {
			at = half + (i-16)/2
		}
		copy(out[at:at+16], t[:])
	}
}

// salsa8 is the Salsa20/8 core of RFC 7914, section 3.
//
//go:norace
func salsa8(b *[16]uint32) {
	x0, x1, x2, x3, x4, x5, x6, x7 := b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]
	x8, x9, x10, x11, x12, x13, x14, x15 := b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]
	for range 4 {
		x4 ^= bits.RotateLeft32(x0+x12, 7)
		x8 ^= bits.RotateLeft32(x4+x0, 9)
		x12 ^= bits.RotateLeft32(x8+x4, 13)
		x0 ^= bits.RotateLeft32(x12+x8, 18)
		x9 ^= bits.RotateLeft32(x5+x1, 7)
		x13 ^= bits.RotateLeft32(x9+x5, 9)
		x1 ^= bits.RotateLeft32(x13+x9, 13)
		x5 ^= bits.RotateLeft32(x1+x13, 18)
		x14 ^= bits.RotateLeft32(x10+x6, 7)
		x2 ^= bits.RotateLeft32(x14+x10, 9)
		x6 ^= bits.RotateLeft32(x2+x14, 13)
		x10 ^= bits.RotateLeft32(x6+x2, 18)
		x3 ^= bits.RotateLeft32(x15+x11, 7)
		x7 ^= bits.RotateLeft32(x3+x15, 9)
		x11 ^= bits.RotateLeft32(x7+x3, 13)
		x15 ^= bits.RotateLeft32(x11+x7, 18)

		x1 ^= bits.RotateLeft32(x0+x3, 7)
		x2 ^= bits.RotateLeft32(x1+x0, 9)
		x3 ^= bits.RotateLeft32(x2+x1, 13)
		x0 ^= bits.RotateLeft32(x3+x2, 18)
		x6 ^= bits.RotateLeft32(x5+x4, 7)
		x7 ^= bits.RotateLeft32(x6+x5, 9)
		x4 ^= bits.RotateLeft32(x7+x6, 13)
		x5 ^= bits.RotateLeft32(x4+x7, 18)
		x11 ^= bits.RotateLeft32(x10+x9, 7)
		x8 ^= bits.RotateLeft32(x11+x10, 9)
		x9 ^= bits.RotateLeft32(x8+x11, 13)
		x10 ^= bits.RotateLeft32(x9+x8, 18)
		x12 ^= bits.RotateLeft32(x15+x14, 7)
		x13 ^= bits.RotateLeft32(x12+x15, 9)
		x14 ^= bits.RotateLeft32(x13+x12, 13)
		x15 ^= bits.RotateLeft32(x14+x13, 18)
	}
	for i, x := range [16]uint32{x0, x1, x2, x3, x4, x5, x6, x7, x8, x9, x10, x11, x12, x13, x14, x15} {
		b[i] += x
	}
}
