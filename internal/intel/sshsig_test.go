// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package intel

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestVerifySignature(t *testing.T) {
	plain, sk, other := newKey(t, false), newKey(t, true), newKey(t, false)
	msg := []byte("feed bytes")
	keys := []PublicKey{plain.pub, sk.pub}
	strict := VerifyOptions{RequireUserVerified: true}

	if _, err := VerifySignature(plain.sign(msg, "ns"), msg, "ns", keys, strict); err != nil {
		t.Errorf("ed25519: %v", err)
	}
	if got, err := VerifySignature(sk.sign(msg, "ns"), msg, "ns", keys, strict); err != nil || got.Type != typeSKEd25519 {
		t.Errorf("sk: %v %v", got.Type, err)
	}
	bad := map[string]func() error{
		"wrong namespace": func() error { _, err := VerifySignature(plain.sign(msg, "git"), msg, "ns", keys, strict); return err },
		"untrusted key":   func() error { _, err := VerifySignature(other.sign(msg, "ns"), msg, "ns", keys, strict); return err },
		"changed message": func() error {
			_, err := VerifySignature(plain.sign(msg, "ns"), []byte("feed bytez"), "ns", keys, strict)
			return err
		},
		"not armored": func() error { _, err := VerifySignature([]byte("hello"), msg, "ns", keys, strict); return err },
		"no touch": func() error {
			sk.flags = flagUserVerified
			defer func() { sk.flags = flagUserPresent | flagUserVerified }()
			_, err := VerifySignature(sk.sign(msg, "ns"), msg, "ns", keys, VerifyOptions{})
			return err
		},
		"no PIN when required": func() error {
			sk.flags = flagUserPresent
			defer func() { sk.flags = flagUserPresent | flagUserVerified }()
			_, err := VerifySignature(sk.sign(msg, "ns"), msg, "ns", keys, strict)
			return err
		},
		"flags forged after signing": func() error {
			sk.flags = flagUserPresent
			sig := sk.sign(msg, "ns")
			sk.flags = flagUserPresent | flagUserVerified
			blob, _ := dearmor(sig)
			blob[len(blob)-5] |= flagUserVerified // the flags byte sits before the 4-byte counter
			return reArmorVerify(blob, msg, keys, strict)
		},
	}
	for name, f := range bad {
		if f() == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func reArmorVerify(blob, msg []byte, keys []PublicKey, opt VerifyOptions) error {
	var b bytes.Buffer
	b.WriteString("-----BEGIN SSH SIGNATURE-----\n")
	b.WriteString(base64Std(blob))
	b.WriteString("\n-----END SSH SIGNATURE-----\n")
	_, err := VerifySignature(b.Bytes(), msg, "ns", keys, opt)
	return err
}

// TestRootsMatchTrust keeps the embedded intel roots identical to the keys
// trusted for main.
func TestRootsMatchTrust(t *testing.T) {
	roots, err := Roots()
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join("..", "..", "trust", "allowed_signers"))
	if err != nil {
		t.Fatal(err)
	}
	var want []string
	for _, line := range strings.Split(string(data), "\n") {
		f := strings.Fields(line)
		if len(f) >= 4 && !strings.HasPrefix(f[0], "#") {
			want = append(want, f[2]+" "+f[3])
		}
	}
	var have []string
	for _, k := range roots {
		if k.Type != typeSKEd25519 {
			t.Errorf("root %s is not a hardware key", k)
		}
		have = append(have, k.String())
	}
	if strings.Join(have, "\n") != strings.Join(want, "\n") {
		t.Errorf("internal/intel/roots.allowed_signers differs from trust/allowed_signers:\nhave %q\nwant %q", have, want)
	}
}

// TestSSHKeygenInterop checks a signature made by OpenSSH itself, where
// ssh-keygen is installed (it is on the CI runners).
func TestSSHKeygenInterop(t *testing.T) {
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("ssh-keygen not installed")
	}
	dir := t.TempDir()
	key := filepath.Join(dir, "k")
	run := func(args ...string) {
		t.Helper()
		if out, err := exec.Command("ssh-keygen", args...).CombinedOutput(); err != nil {
			t.Fatalf("ssh-keygen %v: %v\n%s", args, err, out)
		}
	}
	run("-q", "-t", "ed25519", "-N", "", "-C", "", "-f", key)
	msg := filepath.Join(dir, "feed.json")
	must(t, os.WriteFile(msg, []byte(`{"type":"x"}`), 0o600))
	run("-Y", "sign", "-n", NamespaceFeed, "-f", key, msg)
	pubText, _ := os.ReadFile(key + ".pub")
	pub, err := ParsePublicKey(string(pubText))
	if err != nil {
		t.Fatal(err)
	}
	sig, _ := os.ReadFile(msg + ".sig")
	body, _ := os.ReadFile(msg)
	if _, err := VerifySignature(sig, body, NamespaceFeed, []PublicKey{pub}, VerifyOptions{}); err != nil {
		t.Fatalf("OpenSSH signature rejected: %v", err)
	}
}
