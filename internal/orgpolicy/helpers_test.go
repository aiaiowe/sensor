// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package orgpolicy

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/aiaiowe/sensor/internal/intel"
)

// sshKey simulates an OpenSSH signer; sk keys simulate a FIDO token.
type sshKey struct {
	priv ed25519.PrivateKey
	pub  intel.PublicKey
	blob []byte
	sk   bool
}

func putStr(b *bytes.Buffer, s []byte) {
	var n [4]byte
	binary.BigEndian.PutUint32(n[:], uint32(len(s)))
	b.Write(n[:])
	b.Write(s)
}

func newSSHKey(t *testing.T, sk bool) *sshKey {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	var b bytes.Buffer
	typ := "ssh-ed25519"
	if sk {
		typ = "sk-ssh-ed25519@openssh.com"
	}
	putStr(&b, []byte(typ))
	putStr(&b, pub)
	if sk {
		putStr(&b, []byte("ssh:aiaiowe"))
	}
	k, err := intel.ParsePublicKey(typ + " " + base64.StdEncoding.EncodeToString(b.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	return &sshKey{priv: priv, pub: k, blob: b.Bytes(), sk: sk}
}

func (k *sshKey) sign(msg []byte, ns string) []byte {
	h := sha512.Sum512(msg)
	var data bytes.Buffer
	data.WriteString("SSHSIG")
	putStr(&data, []byte(ns))
	putStr(&data, nil)
	putStr(&data, []byte("sha512"))
	putStr(&data, h[:])
	var sig bytes.Buffer
	if k.sk {
		putStr(&sig, []byte("sk-ssh-ed25519@openssh.com"))
		app := sha256.Sum256([]byte("ssh:aiaiowe"))
		dh := sha256.Sum256(data.Bytes())
		flags := byte(0x05)
		counter := []byte{0, 0, 0, 9}
		signed := append(append(append(append([]byte(nil), app[:]...), flags), counter...), dh[:]...)
		putStr(&sig, ed25519.Sign(k.priv, signed))
		sig.WriteByte(flags)
		sig.Write(counter)
	} else {
		putStr(&sig, []byte("ssh-ed25519"))
		putStr(&sig, ed25519.Sign(k.priv, data.Bytes()))
	}
	var blob bytes.Buffer
	blob.WriteString("SSHSIG")
	binary.Write(&blob, binary.BigEndian, uint32(1))
	putStr(&blob, k.blob)
	putStr(&blob, []byte(ns))
	putStr(&blob, nil)
	putStr(&blob, []byte("sha512"))
	putStr(&blob, sig.Bytes())
	enc := base64.StdEncoding.EncodeToString(blob.Bytes())
	return []byte("-----BEGIN SSH SIGNATURE-----\n" + enc + "\n-----END SSH SIGNATURE-----\n")
}

// passkey simulates a WebAuthn authenticator.
type passkey struct {
	id   string
	priv *ecdsa.PrivateKey
	ed   ed25519.PrivateKey
}

func newPasskey(t *testing.T, id string, eddsa bool) *passkey {
	t.Helper()
	if eddsa {
		_, priv, _ := ed25519.GenerateKey(rand.Reader)
		return &passkey{id: id, ed: priv}
	}
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &passkey{id: id, priv: priv}
}

func (p *passkey) adminKey() AdminKey {
	var der []byte
	alg := "ES256"
	if p.ed != nil {
		der, _ = x509.MarshalPKIXPublicKey(p.ed.Public())
		alg = "EdDSA"
	} else {
		der, _ = x509.MarshalPKIXPublicKey(&p.priv.PublicKey)
	}
	return AdminKey{ID: p.id, Name: "admin " + p.id, Alg: alg, SPKI: base64.StdEncoding.EncodeToString(der)}
}

type assertOpts struct {
	rpID, origin, typ string
	flags             byte
	challenge         []byte
}

func (p *passkey) approve(policyJSON []byte, o assertOpts) Approval {
	if o.rpID == "" {
		o.rpID = "metrics.aiaiowe.uk"
	}
	if o.origin == "" {
		o.origin = "https://metrics.aiaiowe.uk"
	}
	if o.typ == "" {
		o.typ = "webauthn.get"
	}
	if o.flags == 0 {
		o.flags = flagUP | flagUV
	}
	if o.challenge == nil {
		o.challenge = Challenge(policyJSON)
	}
	rp := sha256.Sum256([]byte(o.rpID))
	auth := append(append(rp[:], o.flags), 0, 0, 0, 0)
	cdj, _ := json.Marshal(map[string]any{"type": o.typ, "challenge": base64.RawURLEncoding.EncodeToString(o.challenge), "origin": o.origin, "crossOrigin": false})
	ch := sha256.Sum256(cdj)
	msg := append(append([]byte(nil), auth...), ch[:]...)
	var sig []byte
	if p.ed != nil {
		sig = ed25519.Sign(p.ed, msg)
	} else {
		h := sha256.Sum256(msg)
		sig, _ = ecdsa.SignASN1(rand.Reader, p.priv, h[:])
	}
	enc := base64.RawURLEncoding.EncodeToString
	return Approval{KeyID: p.id, AuthenticatorData: enc(auth), ClientDataJSON: enc(cdj), Signature: enc(sig)}
}

// rig is a complete signing setup: root, online key, admins.
type rig struct {
	t      *testing.T
	root   *sshKey
	online *sshKey
	admins []*passkey
	now    time.Time
	trust  Trust
}

const testTenant = "t_aaaaaaaaaaaaaaaa"

func newRig(t *testing.T) *rig {
	r := &rig{t: t, root: newSSHKey(t, true), online: newSSHKey(t, false), now: time.Date(2027, 1, 10, 12, 0, 0, 0, time.UTC)}
	r.admins = []*passkey{newPasskey(t, "adminA", false), newPasskey(t, "adminB", true)}
	r.trust = Trust{Roots: []intel.PublicKey{r.root.pub}, Tenant: testTenant}
	return r
}

func (r *rig) admins2(threshold int, keys ...*passkey) Admins {
	a := Admins{Threshold: threshold, RPID: "metrics.aiaiowe.uk", Origin: "https://metrics.aiaiowe.uk"}
	for _, k := range keys {
		a.Keys = append(a.Keys, k.adminKey())
	}
	return a
}

func (r *rig) policy(serial uint64) *Policy {
	return &Policy{Type: TypePolicy, Tenant: testTenant, Serial: serial, Issued: r.now.Add(-time.Hour), Expires: r.now.Add(14 * 24 * time.Hour),
		Admins: r.admins2(1, r.admins...)}
}

// write publishes p into a fresh directory, approved by the given passkeys.
func (r *rig) write(p *Policy, approvers ...*passkey) (string, []byte) {
	r.t.Helper()
	dir := r.t.TempDir()
	d := Delegation{Type: TypeDelegation, Serial: 1, Expires: r.now.Add(365 * 24 * time.Hour), PolicyKeys: []string{r.online.pub.String()}}
	db, _ := json.Marshal(d)
	pb, _ := json.Marshal(p)
	var aps []Approval
	for _, a := range approvers {
		aps = append(aps, a.approve(pb, assertOpts{}))
	}
	ab, _ := json.Marshal(aps)
	files := map[string][]byte{
		DelegationFile: db, DelegationFile + SigSuffix: r.root.sign(db, NamespaceDelegation),
		PolicyFile: pb, PolicyFile + SigSuffix: r.online.sign(pb, NamespacePolicy),
		ApprovalsFile: ab,
	}
	for n, b := range files {
		if err := os.WriteFile(filepath.Join(dir, n), b, 0o600); err != nil {
			r.t.Fatal(err)
		}
	}
	return dir, pb
}
