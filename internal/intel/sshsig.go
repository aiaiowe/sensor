// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package intel

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
)

// This file verifies OpenSSH signatures (PROTOCOL.sshsig) for the two key
// types AIAIOWE uses: plain ed25519 (online feed and timestamp keys) and
// ed25519-sk (the hardware root keys). It is stdlib only, so the sensor needs
// no ssh-keygen at run time. Signing stays with ssh-keygen -Y sign.

const (
	typeEd25519   = "ssh-ed25519"
	typeSKEd25519 = "sk-ssh-ed25519@openssh.com"

	// FIDO authenticator flags in an sk signature.
	flagUserPresent  = 0x01
	flagUserVerified = 0x04
)

// PublicKey is a parsed SSH public key that may verify signatures.
type PublicKey struct {
	Type        string
	Key         ed25519.PublicKey
	Application string // sk keys only
	blob        []byte
}

// String returns the key in authorized_keys form, without a comment.
func (k PublicKey) String() string {
	return k.Type + " " + base64.StdEncoding.EncodeToString(k.blob)
}

// ParsePublicKey reads "keytype base64" (any trailing comment is ignored).
func ParsePublicKey(s string) (PublicKey, error) {
	f := strings.Fields(s)
	if len(f) < 2 {
		return PublicKey{}, errors.New("public key: want \"keytype base64\"")
	}
	blob, err := base64.StdEncoding.DecodeString(f[1])
	if err != nil {
		return PublicKey{}, fmt.Errorf("public key: %w", err)
	}
	k, err := parseKeyBlob(blob)
	if err != nil {
		return PublicKey{}, err
	}
	if k.Type != f[0] {
		return PublicKey{}, errors.New("public key: type does not match its blob")
	}
	return k, nil
}

func parseKeyBlob(blob []byte) (PublicKey, error) {
	r := reader{b: blob}
	t := string(r.str())
	k := PublicKey{Type: t, blob: append([]byte(nil), blob...)}
	switch t {
	case typeEd25519:
		k.Key = ed25519.PublicKey(r.str())
	case typeSKEd25519:
		k.Key = ed25519.PublicKey(r.str())
		k.Application = string(r.str())
	default:
		return PublicKey{}, fmt.Errorf("public key: unsupported type %q", t)
	}
	if r.err != nil || len(r.b) != 0 || len(k.Key) != ed25519.PublicKeySize {
		return PublicKey{}, errors.New("public key: malformed")
	}
	return k, nil
}

// VerifyOptions says what a signature must show beyond a valid key and
// namespace.
type VerifyOptions struct {
	// RequireUserVerified demands the FIDO UV flag (PIN or biometric) on
	// sk signatures. Presence (touch) is always required for sk keys.
	RequireUserVerified bool
}

// VerifySignature checks an armored SSH signature over msg, made in namespace by one
// of keys. It returns the key that signed.
func VerifySignature(armored, msg []byte, namespace string, keys []PublicKey, opt VerifyOptions) (PublicKey, error) {
	blob, err := dearmor(armored)
	if err != nil {
		return PublicKey{}, err
	}
	r := reader{b: blob}
	magic := r.raw(6)
	version := r.u32()
	pub := r.str()
	ns := string(r.str())
	reserved := r.str()
	hashAlg := string(r.str())
	sig := r.str()
	if r.err != nil || len(r.b) != 0 || string(magic) != "SSHSIG" || version != 1 {
		return PublicKey{}, errors.New("signature: malformed")
	}
	if ns != namespace {
		return PublicKey{}, fmt.Errorf("signature: namespace %q, want %q", ns, namespace)
	}
	var signer PublicKey
	for _, k := range keys {
		if bytes.Equal(k.blob, pub) {
			signer = k
			break
		}
	}
	if signer.Type == "" {
		return PublicKey{}, errors.New("signature: not made by a trusted key")
	}
	var digest []byte
	switch hashAlg {
	case "sha512":
		h := sha512.Sum512(msg)
		digest = h[:]
	case "sha256":
		h := sha256.Sum256(msg)
		digest = h[:]
	default:
		return PublicKey{}, fmt.Errorf("signature: unsupported hash %q", hashAlg)
	}
	signed := signedData(ns, reserved, hashAlg, digest)

	sr := reader{b: sig}
	sigType := string(sr.str())
	sigBlob := sr.str()
	if sigType != signer.Type {
		return PublicKey{}, errors.New("signature: type does not match key")
	}
	switch signer.Type {
	case typeEd25519:
		if sr.err != nil || len(sr.b) != 0 {
			return PublicKey{}, errors.New("signature: malformed")
		}
		if !ed25519.Verify(signer.Key, signed, sigBlob) {
			return PublicKey{}, errors.New("signature: invalid")
		}
	case typeSKEd25519:
		flags := sr.raw(1)
		counter := sr.raw(4)
		if sr.err != nil || len(sr.b) != 0 {
			return PublicKey{}, errors.New("signature: malformed")
		}
		if !ed25519.Verify(signer.Key, skSignedData(signer.Application, flags[0], counter, signed), sigBlob) {
			return PublicKey{}, errors.New("signature: invalid")
		}
		if flags[0]&flagUserPresent == 0 {
			return PublicKey{}, errors.New("signature: security key was not touched")
		}
		if opt.RequireUserVerified && flags[0]&flagUserVerified == 0 {
			return PublicKey{}, errors.New("signature: security key PIN was not verified")
		}
	}
	return signer, nil
}

// signedData is the message an SSHSIG signature covers.
func signedData(ns string, reserved []byte, hashAlg string, digest []byte) []byte {
	var b bytes.Buffer
	b.WriteString("SSHSIG")
	putStr(&b, []byte(ns))
	putStr(&b, reserved)
	putStr(&b, []byte(hashAlg))
	putStr(&b, digest)
	return b.Bytes()
}

// skSignedData is what a FIDO authenticator signs for an sk key.
func skSignedData(app string, flags byte, counter, data []byte) []byte {
	a := sha256.Sum256([]byte(app))
	d := sha256.Sum256(data)
	out := append(a[:], flags)
	out = append(out, counter...)
	return append(out, d[:]...)
}

func dearmor(armored []byte) ([]byte, error) {
	s := strings.TrimSpace(string(armored))
	const begin, end = "-----BEGIN SSH SIGNATURE-----", "-----END SSH SIGNATURE-----"
	if !strings.HasPrefix(s, begin) || !strings.HasSuffix(s, end) {
		return nil, errors.New("signature: not an armored SSH signature")
	}
	body := strings.Join(strings.Fields(s[len(begin):len(s)-len(end)]), "")
	b, err := base64.StdEncoding.DecodeString(body)
	if err != nil {
		return nil, fmt.Errorf("signature: %w", err)
	}
	return b, nil
}

func putStr(b *bytes.Buffer, s []byte) {
	var n [4]byte
	binary.BigEndian.PutUint32(n[:], uint32(len(s)))
	b.Write(n[:])
	b.Write(s)
}

// reader parses SSH wire format; the first error sticks.
type reader struct {
	b   []byte
	err error
}

func (r *reader) raw(n int) []byte {
	if r.err != nil || n < 0 || len(r.b) < n {
		r.err = errors.New("short")
		return make([]byte, max(n, 0))
	}
	v := r.b[:n]
	r.b = r.b[n:]
	return v
}

func (r *reader) u32() uint32 { return binary.BigEndian.Uint32(r.raw(4)) }

func (r *reader) str() []byte {
	n := r.u32()
	if n > 1<<20 {
		r.err = errors.New("too long")
		return nil
	}
	return r.raw(int(n))
}
