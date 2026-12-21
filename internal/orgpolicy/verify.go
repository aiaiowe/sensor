// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package orgpolicy

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/aiaiowe/sensor/internal/intel"
)

// Files in a policy directory.
const (
	DelegationFile = "delegation.json"
	PolicyFile     = "policy.json"
	ApprovalsFile  = "approvals.json"
	StateFile      = "state.json"
	SigSuffix      = ".sig"

	maxDocBytes    = 64 << 10
	maxPolicyBytes = 4 << 20
)

// rootSigners are the hardware root keys, limited to the policy delegation
// namespace. TestRootsMatchIntel keeps them equal to the intel roots, which
// are in turn tested against trust/allowed_signers.
//
//go:embed roots.allowed_signers
var rootSigners []byte

// Roots returns the built-in root keys.
func Roots() ([]intel.PublicKey, error) {
	return intel.ParseAllowedSigners(rootSigners, NamespaceDelegation)
}

// State is what a sensor remembers between policies: the highest serials
// accepted, and the admin set that must approve the next change.
type State struct {
	DelegationSerial uint64  `json:"delegation_serial"`
	PolicySerial     uint64  `json:"policy_serial"`
	Admins           *Admins `json:"admins,omitempty"`
}

// ReadState reads dir/state.json; a missing file is the zero state.
func ReadState(dir string) (State, error) {
	var s State
	b, err := os.ReadFile(filepath.Join(dir, StateFile))
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return s, err
	}
	return s, json.Unmarshal(b, &s)
}

// WriteState replaces dir/state.json atomically.
func WriteState(dir string, s State) error {
	b, _ := json.Marshal(s)
	return writeAtomic(filepath.Join(dir, StateFile), append(b, '\n'))
}

// Trust is what the sensor checks a policy against.
type Trust struct {
	Roots  []intel.PublicKey
	Tenant string // this sensor's tenant
	// Pin, if set, is the Fingerprint the first admin set must have. It
	// comes from the installer or enrolment, out of band from the policy
	// service, so the service cannot choose the first admins. Without it
	// the first admin set is trusted on first use.
	Pin string
}

// Verified is a policy that passed every check.
type Verified struct {
	Delegation Delegation
	Policy     Policy
	Raw        []byte   // exact policy.json bytes
	ApprovedBy []string // admin key IDs whose approvals verified
	// Stale means the policy has expired. A sensor keeps enforcing the
	// last verified policy when stale, and raises aiw.policy.stale; it
	// never falls back to no policy.
	Stale bool
}

// NextState is the state to save after accepting v.
func (v *Verified) NextState() State {
	a := v.Policy.Admins
	return State{DelegationSerial: v.Delegation.Serial, PolicySerial: v.Policy.Serial, Admins: &a}
}

// Verify checks a policy directory. It reads nothing outside dir and
// writes nothing.
//
//  1. delegation.json is signed by a root key with touch and PIN, has not
//     expired, and its serial is not below the last accepted one.
//  2. policy.json is signed by a key the delegation names.
//  3. The policy validates, names this tenant, and its serial is not below
//     the last accepted one. An expired policy is accepted only if it is
//     the one already in force (Stale).
//  4. approvals.json carries enough admin approvals: from the admin set
//     last accepted (or, for the first policy, the pinned or declared
//     set) and, when the policy changes the admin set, from the new set
//     too, so new keys prove they work before they are trusted.
func Verify(dir string, t Trust, last State, now time.Time) (*Verified, error) {
	var v Verified
	b, err := readSigned(dir, DelegationFile, NamespaceDelegation, t.Roots, maxDocBytes, intel.VerifyOptions{RequireUserVerified: true})
	if err != nil {
		return nil, err
	}
	if err := strictJSON(b, &v.Delegation); err != nil {
		return nil, fmt.Errorf("%s: %w", DelegationFile, err)
	}
	if err := v.Delegation.validate(now); err != nil {
		return nil, err
	}
	if v.Delegation.Serial < last.DelegationSerial {
		return nil, fmt.Errorf("delegation: serial %d is older than accepted %d (rollback)", v.Delegation.Serial, last.DelegationSerial)
	}
	var keys []intel.PublicKey
	for _, s := range v.Delegation.PolicyKeys {
		k, err := intel.ParsePublicKey(s)
		if err != nil {
			return nil, fmt.Errorf("delegation policy_keys: %w", err)
		}
		keys = append(keys, k)
	}

	v.Raw, err = readSigned(dir, PolicyFile, NamespacePolicy, keys, maxPolicyBytes, intel.VerifyOptions{})
	if err != nil {
		return nil, err
	}
	if err := strictJSON(v.Raw, &v.Policy); err != nil {
		return nil, fmt.Errorf("%s: %w", PolicyFile, err)
	}
	p := &v.Policy
	if err := p.Validate(); err != nil {
		return nil, err
	}
	if p.Tenant != t.Tenant {
		return nil, errors.New("policy: made for another tenant")
	}
	if p.Serial < last.PolicySerial {
		return nil, fmt.Errorf("policy: serial %d is older than accepted %d (rollback)", p.Serial, last.PolicySerial)
	}
	if !now.Before(p.Expires) {
		if p.Serial != last.PolicySerial {
			return nil, errors.New("policy: expired")
		}
		v.Stale = true
	}

	ab, err := readLimited(filepath.Join(dir, ApprovalsFile), maxDocBytes)
	if err != nil {
		return nil, err
	}
	var approvals []Approval
	if err := strictJSON(ab, &approvals); err != nil {
		return nil, fmt.Errorf("%s: %w", ApprovalsFile, err)
	}
	authority := last.Admins
	if authority == nil {
		if t.Pin != "" && p.Admins.Fingerprint() != t.Pin {
			return nil, errors.New("policy: admin set does not match the pinned fingerprint")
		}
		authority = &p.Admins
	}
	if v.ApprovedBy, err = VerifyApprovals(v.Raw, authority, approvals); err != nil {
		return nil, err
	}
	if authority.Fingerprint() != p.Admins.Fingerprint() {
		if _, err := VerifyApprovals(v.Raw, &p.Admins, approvals); err != nil {
			return nil, fmt.Errorf("new admin set: %w", err)
		}
	}
	return &v, nil
}

func readSigned(dir, name, ns string, keys []intel.PublicKey, limit int64, opt intel.VerifyOptions) ([]byte, error) {
	msg, err := readLimited(filepath.Join(dir, name), limit)
	if err != nil {
		return nil, err
	}
	sig, err := readLimited(filepath.Join(dir, name+SigSuffix), maxDocBytes)
	if err != nil {
		return nil, err
	}
	if _, err := intel.VerifySignature(sig, msg, ns, keys, opt); err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	return msg, nil
}

func readLimited(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var buf bytes.Buffer
	if _, err := buf.ReadFrom(io.LimitReader(f, limit+1)); err != nil {
		return nil, err
	}
	if int64(buf.Len()) > limit {
		return nil, fmt.Errorf("%s: larger than %d bytes", filepath.Base(path), limit)
	}
	return buf.Bytes(), nil
}

// strictJSON rejects unknown fields and trailing data, so a signed document
// means exactly what this version reads.
func strictJSON(b []byte, v any) error {
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		return err
	}
	if d.More() {
		return errors.New("trailing data")
	}
	return nil
}

func writeAtomic(path string, b []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
