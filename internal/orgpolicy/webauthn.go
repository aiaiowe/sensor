// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package orgpolicy

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
)

// An admin approves a policy with a WebAuthn assertion (navigator.credentials.get)
// whose challenge is the SHA-256 of the exact policy.json bytes. The sensor
// checks it as a relying party would (W3C WebAuthn Level 3, section 7.2),
// minus the parts that need a server session: the challenge is bound to
// the document instead of a nonce, and the signature counter is not
// checked because synced passkeys report 0.

// Approval is one admin's assertion over a policy. Fields are base64url
// without padding, as the browser's ArrayBuffers are usually sent.
type Approval struct {
	KeyID             string `json:"key_id"`
	AuthenticatorData string `json:"authenticator_data"`
	ClientDataJSON    string `json:"client_data_json"`
	Signature         string `json:"signature"`
}

// authenticator data flags (WebAuthn section 6.1).
const (
	flagUP = 0x01
	flagUV = 0x04
)

func (k AdminKey) publicKey() (any, error) {
	der, err := base64.StdEncoding.DecodeString(k.SPKI)
	if err != nil {
		return nil, errors.New("spki is not base64")
	}
	pub, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, err
	}
	switch k.Alg {
	case "ES256":
		ec, ok := pub.(*ecdsa.PublicKey)
		if !ok || ec.Curve != elliptic.P256() {
			return nil, errors.New("ES256 needs a P-256 key")
		}
		return ec, nil
	case "EdDSA":
		ed, ok := pub.(ed25519.PublicKey)
		if !ok {
			return nil, errors.New("EdDSA needs an Ed25519 key")
		}
		return ed, nil
	}
	return nil, fmt.Errorf("unsupported alg %q", k.Alg)
}

// Challenge returns the WebAuthn challenge for a policy document.
func Challenge(policyJSON []byte) []byte {
	sum := sha256.Sum256(policyJSON)
	return sum[:]
}

// VerifyApprovals returns the IDs of the admin keys in a whose approvals
// over policyJSON verify, and an error unless at least a.Threshold do.
// Each key counts once however many approvals name it.
func VerifyApprovals(policyJSON []byte, a *Admins, approvals []Approval) ([]string, error) {
	keys := map[string]AdminKey{}
	for _, k := range a.Keys {
		keys[k.ID] = k
	}
	want := base64.RawURLEncoding.EncodeToString(Challenge(policyJSON))
	rpHash := sha256.Sum256([]byte(a.RPID))
	ok := map[string]bool{}
	var good []string
	var lastErr error
	for _, ap := range approvals {
		k, found := keys[ap.KeyID]
		if !found || ok[ap.KeyID] {
			continue
		}
		if err := verifyOne(ap, k, want, a.Origin, rpHash[:]); err != nil {
			lastErr = fmt.Errorf("approval by %s: %w", ap.KeyID, err)
			continue
		}
		ok[ap.KeyID] = true
		good = append(good, ap.KeyID)
	}
	if len(good) < a.Threshold {
		if lastErr != nil {
			return good, fmt.Errorf("policy: %d of %d admin approvals needed (%v)", len(good), a.Threshold, lastErr)
		}
		return good, fmt.Errorf("policy: %d of %d admin approvals needed", len(good), a.Threshold)
	}
	return good, nil
}

type clientData struct {
	Type        string `json:"type"`
	Challenge   string `json:"challenge"`
	Origin      string `json:"origin"`
	CrossOrigin bool   `json:"crossOrigin"`
}

func verifyOne(ap Approval, k AdminKey, challenge, origin string, rpHash []byte) error {
	authData, err1 := b64url(ap.AuthenticatorData)
	cdj, err2 := b64url(ap.ClientDataJSON)
	sig, err3 := b64url(ap.Signature)
	if err := errors.Join(err1, err2, err3); err != nil {
		return errors.New("fields are not base64url")
	}
	var cd clientData
	if err := json.Unmarshal(cdj, &cd); err != nil {
		return errors.New("client data is not JSON")
	}
	if cd.Type != "webauthn.get" || cd.Challenge != challenge || cd.Origin != origin || cd.CrossOrigin {
		return errors.New("client data does not match this policy, origin or ceremony")
	}
	if len(authData) < 37 || !bytes.Equal(authData[:32], rpHash) {
		return errors.New("authenticator data is for another relying party")
	}
	if authData[32]&flagUP == 0 || authData[32]&flagUV == 0 {
		return errors.New("user presence and verification are both required")
	}
	cdHash := sha256.Sum256(cdj)
	msg := append(append([]byte(nil), authData...), cdHash[:]...)
	pub, err := k.publicKey()
	if err != nil {
		return err
	}
	switch p := pub.(type) {
	case *ecdsa.PublicKey:
		h := sha256.Sum256(msg)
		if !ecdsa.VerifyASN1(p, h[:], sig) {
			return errors.New("bad signature")
		}
	case ed25519.PublicKey:
		if !ed25519.Verify(p, msg, sig) {
			return errors.New("bad signature")
		}
	}
	return nil
}

func b64url(s string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(s)
}
