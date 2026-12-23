// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package orgpolicy

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	mrand "math/rand/v2"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/aiaiowe/sensor/internal/upload"
)

// CurrentFile names the verified policy directory in use. It is replaced
// atomically, so a crash mid-update leaves the previous policy in place.
const CurrentFile = "current"

// Bundle is the policy service's answer to a sync: the files of a policy
// directory. Documents are base64 so their exact signed bytes survive.
type Bundle struct {
	Delegation    string     `json:"delegation"`
	DelegationSig string     `json:"delegation_sig"`
	Policy        string     `json:"policy"`
	PolicySig     string     `json:"policy_sig"`
	Approvals     []Approval `json:"approvals"`
}

// SyncRequest is what the sensor sends; it is signed with the sensor's
// enrolment key under upload.PolicySignContext.
type SyncRequest struct {
	Serial        uint64 `json:"serial"`
	SensorVersion string `json:"sensor_version"`
}

// Manager keeps the verified policy in a state directory up to date.
//
//	DIR/current                    name of the live policy directory
//	DIR/state.json                 serials and admin set (rollback protection)
//	DIR/policy-<serial>-<random>/  delegation, policy, approvals
//
// It pulls from the policy service, but a policy is only used once it
// verifies here: the service is a courier, not an authority.
type Manager struct {
	Dir      string
	URL      string // metrics base URL; empty means local only
	SensorID string
	Version  string
	Key      ed25519.PrivateKey
	Trust    Trust
	Client   *http.Client
	Log      *slog.Logger
	Now      func() time.Time
	// Check is a last veto before a policy is committed (the rules engine
	// refusing an override, say). A refused policy is not saved.
	Check func(*Verified) error
	// OnUpdate receives each verified policy; it must not block.
	OnUpdate func(*Verified)
	// OnChange receives each newly fetched policy before it goes into
	// force, with the one it replaces (nil: none). It must not block.
	OnChange func(prev, next *Verified)

	mu   sync.Mutex
	last *Verified
}

func (m *Manager) now() time.Time {
	if m.Now != nil {
		return m.Now()
	}
	return time.Now()
}

// Last returns the policy in force, or nil.
func (m *Manager) Last() *Verified {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.last
}

// Load verifies the policy already on disk. No policy yet is not an error.
func (m *Manager) Load() (*Verified, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.loadLocked()
}

func (m *Manager) loadLocked() (*Verified, error) {
	cur, err := CurrentDir(m.Dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	st, err := ReadState(m.Dir)
	if err != nil {
		return nil, err
	}
	// The policy on disk was accepted under the admin set that came before
	// it; state now holds its own set, which a re-check must also accept.
	v, err := Verify(cur, m.Trust, st, m.now())
	if err != nil {
		return nil, err
	}
	if m.Check != nil {
		if err := m.Check(v); err != nil {
			return nil, err
		}
	}
	m.accept(v)
	return v, nil
}

// Refresh asks the policy service for a newer policy, verifies it and
// swaps it in. Anything that fails a check is discarded and the current
// policy stays.
func (m *Manager) Refresh(ctx context.Context) (*Verified, error) {
	if m.URL == "" {
		return nil, errors.New("policy: no service URL")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	st, err := ReadState(m.Dir)
	if err != nil {
		return nil, err
	}
	b, err := m.fetch(ctx, st.PolicySerial)
	if err != nil || b == nil {
		if err == nil && m.last != nil {
			m.refreshStale()
		}
		return m.last, err
	}
	if err := os.MkdirAll(m.Dir, 0o700); err != nil {
		return nil, err
	}
	stage, err := os.MkdirTemp(m.Dir, ".incoming-")
	if err != nil {
		return nil, err
	}
	keep := false
	defer func() {
		if !keep {
			os.RemoveAll(stage)
		}
	}()
	if err := writeBundle(stage, b); err != nil {
		return nil, err
	}
	v, err := Verify(stage, m.Trust, st, m.now())
	if err != nil {
		return nil, err
	}
	if v.Policy.Serial == st.PolicySerial && m.last != nil {
		return m.last, nil // same policy re-sent
	}
	if m.Check != nil {
		if err := m.Check(v); err != nil {
			return nil, err
		}
	}
	name := "policy-" + strconv.FormatUint(v.Policy.Serial, 10) + "-" + randHex(8)
	if err := os.Rename(stage, filepath.Join(m.Dir, name)); err != nil {
		return nil, err
	}
	keep = true
	old, _ := CurrentDir(m.Dir)
	if err := WriteState(m.Dir, v.NextState()); err != nil {
		return nil, err
	}
	if err := writeAtomic(filepath.Join(m.Dir, CurrentFile), []byte(name+"\n")); err != nil {
		return nil, err
	}
	if old != "" && filepath.Base(old) != name {
		os.RemoveAll(old)
	}
	if m.OnChange != nil {
		m.OnChange(m.last, v)
	}
	m.accept(v)
	return v, nil
}

// refreshStale re-checks expiry of the policy in force.
func (m *Manager) refreshStale() {
	if !m.last.Stale && !m.now().Before(m.last.Policy.Expires) {
		v := *m.last
		v.Stale = true
		m.accept(&v)
	}
}

// Run refreshes every interval (with up to 10% jitter) until ctx ends.
func (m *Manager) Run(ctx context.Context, interval time.Duration) {
	for {
		if v, err := m.Refresh(ctx); err != nil {
			m.log().Warn("policy refresh failed; keeping the current policy", "err", err)
		} else if v != nil && v.Stale {
			m.log().Warn("organisation policy has expired; still enforcing it", "serial", v.Policy.Serial, "expired", v.Policy.Expires)
		}
		wait := interval + time.Duration(mrand.Int64N(int64(interval)/10+1))
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

func (m *Manager) accept(v *Verified) {
	m.last = v
	if m.OnUpdate != nil {
		m.OnUpdate(v)
	}
}

func (m *Manager) log() *slog.Logger {
	if m.Log != nil {
		return m.Log
	}
	return slog.Default()
}

// fetch returns nil, nil when the service has nothing newer (204) or no
// policy for this tenant (404).
func (m *Manager) fetch(ctx context.Context, serial uint64) (*Bundle, error) {
	if err := upload.CheckURL(m.URL); err != nil {
		return nil, err
	}
	body, _ := json.Marshal(SyncRequest{Serial: serial, SensorVersion: m.Version})
	ts := m.now().Unix()
	sig := ed25519.Sign(m.Key, upload.SigningMessageFor(upload.PolicySignContext, m.SensorID, ts, body))
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(m.URL, "/")+upload.PolicySyncPath, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(upload.HeaderSensor, m.SensorID)
	req.Header.Set(upload.HeaderTimestamp, strconv.FormatInt(ts, 10))
	req.Header.Set(upload.HeaderSignature, base64.StdEncoding.EncodeToString(sig))
	c := m.Client
	if c == nil {
		c = &http.Client{Timeout: 30 * time.Second}
	}
	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusNoContent, http.StatusNotFound:
		return nil, nil
	case http.StatusOK:
	default:
		return nil, fmt.Errorf("policy: service answered %s", resp.Status)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 2*maxPolicyBytes))
	if err != nil {
		return nil, err
	}
	var b Bundle
	if err := strictJSON(raw, &b); err != nil {
		return nil, fmt.Errorf("policy: bundle: %w", err)
	}
	return &b, nil
}

func writeBundle(dir string, b *Bundle) error {
	dec := func(s string) ([]byte, error) { return base64.StdEncoding.DecodeString(s) }
	d, err1 := dec(b.Delegation)
	p, err2 := dec(b.Policy)
	if err := errors.Join(err1, err2); err != nil {
		return fmt.Errorf("policy: bundle: %w", err)
	}
	ap, _ := json.Marshal(b.Approvals)
	if b.Approvals == nil {
		ap = []byte("[]")
	}
	for name, data := range map[string][]byte{
		DelegationFile: d, DelegationFile + SigSuffix: []byte(b.DelegationSig),
		PolicyFile: p, PolicyFile + SigSuffix: []byte(b.PolicySig), ApprovalsFile: ap,
	} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			return err
		}
	}
	return nil
}

// CurrentDir returns the live policy directory under dir.
func CurrentDir(dir string) (string, error) {
	b, err := os.ReadFile(filepath.Join(dir, CurrentFile))
	if err != nil {
		return "", err
	}
	name := strings.TrimSpace(string(b))
	if !strings.HasPrefix(name, "policy-") || strings.ContainsAny(name, `/\`) || name != filepath.Base(name) {
		return "", fmt.Errorf("policy: bad %s file", CurrentFile)
	}
	return filepath.Join(dir, name), nil
}

func randHex(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return hex.EncodeToString(b)
}
