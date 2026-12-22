// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package intel

import (
	"bufio"
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// File names in a feed directory.
const (
	DelegationFile = "delegation.json"
	TimestampFile  = "timestamp.json"
	FeedFile       = "feed.json"
	StateFile      = "state.json"
	SigSuffix      = ".sig"

	maxDocBytes  = 64 << 10
	maxFeedBytes = 32 << 20
)

// rootSigners lists the hardware root keys that may sign a delegation, in
// OpenSSH allowed_signers form with namespaces="aiaiowe-intel-delegation".
// They are the keys in trust/allowed_signers; a change here is a change to
// signed history on main, reviewed like any other.
//
//go:embed roots.allowed_signers
var rootSigners []byte

// Roots returns the built-in root keys.
func Roots() ([]PublicKey, error) { return ParseAllowedSigners(rootSigners, NamespaceDelegation) }

// ParseAllowedSigners reads "principal namespaces=\"NS\" keytype base64"
// lines and returns the keys whose namespaces option names ns exactly.
// Any line it cannot fully parse is an error.
func ParseAllowedSigners(data []byte, ns string) ([]PublicKey, error) {
	var keys []PublicKey
	sc := bufio.NewScanner(bytes.NewReader(data))
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Fields(line)
		if len(f) < 4 || f[1] != `namespaces="`+ns+`"` {
			return nil, fmt.Errorf("roots line %d: want principal namespaces=%q keytype key", n, ns)
		}
		k, err := ParsePublicKey(f[2] + " " + f[3])
		if err != nil {
			return nil, fmt.Errorf("roots line %d: %w", n, err)
		}
		keys = append(keys, k)
	}
	if len(keys) == 0 {
		return nil, errors.New("roots: no keys")
	}
	return keys, nil
}

// State is the highest serials this sensor has accepted. It is kept beside
// the feed so a restart cannot be rolled back either.
type State struct {
	DelegationSerial uint64 `json:"delegation_serial"`
	// FeedSerial is the community tier's serial, kept where older sensors
	// read it.
	FeedSerial uint64 `json:"feed_serial"`
	// Tier is the tier of the feed in use; empty means community.
	Tier string `json:"tier,omitempty"`
	// TierSerials holds the highest serial accepted per tier. Each tier
	// numbers its releases on its own, so a sensor that moves between the
	// live and the community feed keeps rollback protection on both.
	TierSerials map[string]uint64 `json:"tier_serials,omitempty"`
}

// CurrentTier is the tier of the feed in use.
func (s State) CurrentTier() string {
	if s.Tier == "" {
		return "community"
	}
	return s.Tier
}

// ForTier is the state to verify a feed of tier t against.
func (s State) ForTier(t string) State {
	out := State{DelegationSerial: s.DelegationSerial, FeedSerial: s.TierSerials[t], Tier: t}
	if t == "community" && s.FeedSerial > out.FeedSerial {
		out.FeedSerial = s.FeedSerial
	}
	return out
}

// Accept is the state after v becomes the feed in use.
func (s State) Accept(v *Verified) State {
	n := State{DelegationSerial: v.Delegation.Serial, FeedSerial: s.FeedSerial, Tier: v.Feed.Tier,
		TierSerials: map[string]uint64{}}
	for k, x := range s.TierSerials {
		n.TierSerials[k] = x
	}
	if s.FeedSerial > n.TierSerials["community"] {
		n.TierSerials["community"] = s.FeedSerial
	}
	n.TierSerials[v.Feed.Tier] = v.Feed.Serial
	if v.Feed.Tier == "community" {
		n.FeedSerial = v.Feed.Serial
	}
	return n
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

// Verified is a feed that passed every check.
type Verified struct {
	Delegation Delegation
	Timestamp  Timestamp
	Feed       Feed
	// Stale means the timestamp has expired: the feed is still used, but
	// nothing proves it is the newest one. Raise an alert.
	Stale bool
}

// Verify checks a feed directory against the root keys and the last
// accepted state. It reads nothing outside dir and writes nothing.
func Verify(dir string, roots []PublicKey, last State, now time.Time) (*Verified, error) {
	var v Verified

	// 1. Delegation: signed by a root key with touch and PIN.
	b, err := readSigned(dir, DelegationFile, NamespaceDelegation, roots, maxDocBytes, VerifyOptions{RequireUserVerified: true})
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
	feedKeys, err := parseKeys(v.Delegation.FeedKeys)
	if err != nil {
		return nil, fmt.Errorf("delegation feed_keys: %w", err)
	}
	tsKeys, err := parseKeys(v.Delegation.TimestampKeys)
	if err != nil {
		return nil, fmt.Errorf("delegation timestamp_keys: %w", err)
	}

	// 2. Timestamp: names the feed and the delegation it belongs to.
	b, err = readSigned(dir, TimestampFile, NamespaceTimestamp, tsKeys, maxDocBytes, VerifyOptions{})
	if err != nil {
		return nil, err
	}
	if err := strictJSON(b, &v.Timestamp); err != nil {
		return nil, fmt.Errorf("%s: %w", TimestampFile, err)
	}
	if err := v.Timestamp.validate(); err != nil {
		return nil, err
	}
	if v.Timestamp.DelegationSerial != v.Delegation.Serial {
		return nil, errors.New("timestamp: made under a different delegation")
	}
	if v.Timestamp.Serial < last.FeedSerial {
		return nil, fmt.Errorf("timestamp: feed serial %d is older than accepted %d (rollback)", v.Timestamp.Serial, last.FeedSerial)
	}
	v.Stale = !now.Before(v.Timestamp.Expires)

	// 3. Feed: the exact bytes the timestamp names, signed by a feed key.
	b, err = readSigned(dir, FeedFile, NamespaceFeed, feedKeys, maxFeedBytes, VerifyOptions{})
	if err != nil {
		return nil, err
	}
	if sha256Hex(b) != v.Timestamp.FeedSHA256 {
		return nil, errors.New("feed: hash does not match the timestamp")
	}
	if err := strictJSON(b, &v.Feed); err != nil {
		return nil, fmt.Errorf("%s: %w", FeedFile, err)
	}
	if v.Feed.Serial != v.Timestamp.Serial {
		return nil, errors.New("feed: serial does not match the timestamp")
	}
	if err := v.Feed.validate(); err != nil {
		return nil, err
	}
	return &v, nil
}

func readSigned(dir, name, ns string, keys []PublicKey, limit int64, opt VerifyOptions) ([]byte, error) {
	msg, err := readLimited(filepath.Join(dir, name), limit)
	if err != nil {
		return nil, err
	}
	sig, err := readLimited(filepath.Join(dir, name+SigSuffix), maxDocBytes)
	if err != nil {
		return nil, err
	}
	if _, err := VerifySignature(sig, msg, ns, keys, opt); err != nil {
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

func parseKeys(list []string) ([]PublicKey, error) {
	var out []PublicKey
	for _, s := range list {
		k, err := ParsePublicKey(s)
		if err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, nil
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
