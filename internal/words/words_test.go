// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package words

import (
	"encoding/hex"
	"strings"
	"testing"
)

// The published vectors of RFC 7914, section 12, that have p = 1.
func TestScryptVectors(t *testing.T) {
	for _, c := range []struct {
		password, salt string
		n, r           int
		want           string
	}{
		{"", "", 16, 1, "77d6576238657b203b19ca42c18a0497f16b4844e3074ae8dfdffa3fede21442fcd0069ded0948f8326a753a0fc81f17e8d3e0fb2e0d3628cf35e20c38d18906"},
		{"pleaseletmein", "SodiumChloride", 16384, 8, "7023bdcb3afd7348461c06cd81fd38ebfda8fbba904f8e3ea9b543f6545da1f2d5432955613f0fcf62d49705242a9af9e61e85dc0d651e40dfcf017b45575887"},
	} {
		got, err := scrypt([]byte(c.password), []byte(c.salt), c.n, c.r, 64)
		if err != nil || hex.EncodeToString(got) != c.want {
			t.Errorf("%q: %x %v", c.password, got, err)
		}
	}
}

func TestList(t *testing.T) {
	list := List()
	seen := map[string]bool{}
	for _, w := range list {
		if seen[w] || w != strings.ToLower(w) {
			t.Errorf("bad word %q", w)
		}
		seen[w] = true
	}
	if len(list) != 7776 || seen["clam"] || !seen["chowder"] {
		t.Fatal(len(list))
	}
}

// The label is part of the input, and so is every byte of the data.
func TestFour(t *testing.T) {
	seen := map[string][2]string{}
	for _, c := range [][2]string{{"data", "one"}, {"data", "two"}, {"datb", "one"}, {"", "one"}} {
		w := Four([]byte(c[0]), c[1], 16)
		if len(strings.Fields(w)) != 4 {
			t.Fatal(w)
		}
		if was, ok := seen[w]; ok {
			t.Errorf("%q and %q have the same words", c, was)
		}
		seen[w] = c
	}
}
