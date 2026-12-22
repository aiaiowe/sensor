// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package intel

import (
	"context"
	crand "crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// CurrentFile names the verified feed directory in use. It is replaced
// atomically, so a crash mid-update leaves the previous feed in place.
const CurrentFile = "current"

// Manager keeps the verified feed in a state directory up to date.
//
//	DIR/current          name of the live feed directory
//	DIR/state.json       highest accepted serials (rollback protection)
//	DIR/feed-<serial>-<random>/    delegation, timestamp and feed, each with .sig
type Manager struct {
	Dir string
	URL string // base URL of the published feed; empty means local only
	// LiveURL is the live (network) tier, fetched with a pass from Pass.
	// When Pass reports ErrNoLiveFeed or fails, the sensor uses URL.
	LiveURL string
	Pass    func(ctx context.Context) (string, time.Time, error)
	Roots   []PublicKey
	Client  *http.Client
	Log     *slog.Logger
	Now     func() time.Time
	// OnUpdate receives each newly verified set; it must not block.
	OnUpdate func(*Set, *Verified)

	mu   sync.Mutex
	last *Verified

	pass       string
	passExpiry time.Time
	passNote   string // last pass outcome logged, so a steady state logs once
}

// ErrNoLiveFeed means the account has no live feed: use the community one.
var ErrNoLiveFeed = errors.New("intel: no live feed for this account")

// PassHeader carries the live-feed pass.
const PassHeader = "X-Aiaiowe-Pass"

func (m *Manager) now() time.Time {
	if m.Now != nil {
		return m.Now()
	}
	return time.Now()
}

// Load verifies the feed already on disk. No feed yet is not an error.
func (m *Manager) Load() (*Verified, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	cur, err := m.currentDir()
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
	v, err := Verify(cur, m.Roots, st.ForTier(st.CurrentTier()), m.now())
	if err != nil {
		return nil, err
	}
	if v.Feed.Tier != st.CurrentTier() {
		return nil, fmt.Errorf("intel: feed on disk is the %s tier, state says %s", v.Feed.Tier, st.CurrentTier())
	}
	m.accept(v)
	return v, nil
}

// source picks the live feed when a pass is at hand, else the community
// feed. A pass is renewed when it has under an hour left; a failed renewal
// keeps using a pass that is still valid.
func (m *Manager) source(ctx context.Context) (base, tier, pass string) {
	if m.LiveURL == "" || m.Pass == nil {
		return m.URL, "community", ""
	}
	now := m.now()
	if m.pass == "" || now.Add(time.Hour).After(m.passExpiry) {
		p, exp, err := m.Pass(ctx)
		switch {
		case err == nil:
			m.pass, m.passExpiry = p, exp
			m.note("live", "intel: using the live feed", "pass_expires", exp)
		case errors.Is(err, ErrNoLiveFeed):
			m.pass = ""
			m.note("none", "intel: this account has no live feed; using the community feed")
		default:
			if m.pass == "" || !now.Before(m.passExpiry) {
				m.pass = ""
				m.note("failed", "intel: live feed pass failed; using the community feed", "err", err)
			}
		}
	}
	if m.pass == "" {
		return m.URL, "community", ""
	}
	return m.LiveURL, "network", m.pass
}

func (m *Manager) note(key, msg string, args ...any) {
	if m.passNote == key {
		return
	}
	m.passNote = key
	if key == "failed" {
		m.log().Warn(msg, args...)
	} else {
		m.log().Info(msg, args...)
	}
}

// Refresh fetches the published feed, verifies it and swaps it in. A feed
// that fails any check is discarded and the current one stays.
func (m *Manager) Refresh(ctx context.Context) (*Verified, error) {
	if m.URL == "" {
		return nil, errors.New("intel: no feed URL configured")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	base, tier, pass := m.source(ctx)
	v, err := m.refresh(ctx, base, tier, pass)
	if err != nil && pass != "" && errors.Is(err, errPassRefused) {
		// The edge refused the pass (a rotated key, a lapsed account):
		// drop it and fall back to the community feed now.
		m.pass = ""
		m.note("refused", "intel: live feed refused the pass; using the community feed")
		return m.refresh(ctx, m.URL, "community", "")
	}
	return v, err
}

var errPassRefused = errors.New("intel: live feed pass refused")

func (m *Manager) refresh(ctx context.Context, base, tier, pass string) (*Verified, error) {
	if err := CheckURL(base); err != nil {
		return nil, err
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

	small := []string{DelegationFile, DelegationFile + SigSuffix, TimestampFile, TimestampFile + SigSuffix, FeedFile + SigSuffix}
	for _, name := range small {
		if err := m.download(ctx, base, pass, name, filepath.Join(stage, name), maxDocBytes); err != nil {
			return nil, err
		}
	}
	// Reuse the feed body when the timestamp still names it. Verify checks
	// the hash again, so this is only a saving, never a trust decision.
	reused := false
	if cur, err := m.currentDir(); err == nil && m.last != nil {
		var ts Timestamp
		if b, err := os.ReadFile(filepath.Join(stage, TimestampFile)); err == nil &&
			json.Unmarshal(b, &ts) == nil && ts.FeedSHA256 == m.last.Timestamp.FeedSHA256 {
			if b, err := os.ReadFile(filepath.Join(cur, FeedFile)); err == nil && sha256Hex(b) == m.last.Timestamp.FeedSHA256 {
				reused = os.WriteFile(filepath.Join(stage, FeedFile), b, 0o600) == nil
			}
		}
	}
	if !reused {
		if err := m.download(ctx, base, pass, FeedFile, filepath.Join(stage, FeedFile), maxFeedBytes); err != nil {
			return nil, err
		}
	}

	st, err := ReadState(m.Dir)
	if err != nil {
		return nil, err
	}
	v, err := Verify(stage, m.Roots, st.ForTier(tier), m.now())
	if err != nil {
		return nil, err
	}
	if v.Feed.Tier != tier {
		return nil, fmt.Errorf("intel: %s serves the %s tier, expected %s", base, v.Feed.Tier, tier)
	}
	name := "feed-" + strconv.FormatUint(v.Feed.Serial, 10) + "-" + randHex(8)
	if err := os.Rename(stage, filepath.Join(m.Dir, name)); err != nil {
		return nil, err
	}
	keep = true
	old, _ := m.currentDir()
	if err := WriteState(m.Dir, st.Accept(v)); err != nil {
		return nil, err
	}
	if err := writeAtomic(filepath.Join(m.Dir, CurrentFile), []byte(name+"\n")); err != nil {
		return nil, err
	}
	if old != "" && filepath.Base(old) != name {
		os.RemoveAll(old)
	}
	m.accept(v)
	return v, nil
}

// Run refreshes every interval (with up to 10% jitter) until ctx ends.
func (m *Manager) Run(ctx context.Context, interval time.Duration) {
	for {
		if v, err := m.Refresh(ctx); err != nil {
			m.log().Warn("intel feed refresh failed; keeping the current feed", "err", err)
		} else if v.Stale {
			m.log().Warn("intel feed timestamp has expired", "serial", v.Feed.Serial, "expired", v.Timestamp.Expires)
		}
		wait := interval + time.Duration(rand.Int64N(int64(interval)/10+1))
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
		m.OnUpdate(NewSet(&v.Feed, m.now()), v)
	}
}

func (m *Manager) log() *slog.Logger {
	if m.Log != nil {
		return m.Log
	}
	return slog.Default()
}

func (m *Manager) currentDir() (string, error) {
	b, err := os.ReadFile(filepath.Join(m.Dir, CurrentFile))
	if err != nil {
		return "", err
	}
	name := strings.TrimSpace(string(b))
	if !strings.HasPrefix(name, "feed-") || strings.ContainsAny(name, `/\`) || name != filepath.Base(name) {
		return "", fmt.Errorf("intel: bad %s file", CurrentFile)
	}
	return filepath.Join(m.Dir, name), nil
}

func (m *Manager) download(ctx context.Context, base, pass, name, dst string, limit int64) error {
	u, err := url.JoinPath(base, name)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	if pass != "" {
		req.Header.Set(PassHeader, pass)
	}
	c := m.Client
	if c == nil {
		c = &http.Client{Timeout: 60 * time.Second}
	}
	resp, err := c.Do(req)
	if err != nil {
		return fmt.Errorf("intel: get %s: %w", name, err)
	}
	defer resp.Body.Close()
	if pass != "" && (resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden) {
		return fmt.Errorf("%w: get %s: %s", errPassRefused, name, resp.Status)
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("intel: get %s: %s", name, resp.Status)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return fmt.Errorf("intel: get %s: %w", name, err)
	}
	if int64(len(b)) > limit {
		return fmt.Errorf("intel: %s is larger than %d bytes", name, limit)
	}
	return os.WriteFile(dst, b, 0o600)
}

// CheckURL requires HTTPS, except to a loopback address (tests, a local
// mirror). Signatures protect the content either way; TLS keeps what a
// sensor fetches, and when, from the network path.
func CheckURL(s string) error {
	u, err := url.Parse(s)
	if err != nil {
		return fmt.Errorf("intel: feed URL: %w", err)
	}
	if u.Scheme == "https" && u.Host != "" {
		return nil
	}
	if u.Scheme == "http" {
		if ip := net.ParseIP(u.Hostname()); ip != nil && ip.IsLoopback() {
			return nil
		}
	}
	return errors.New("intel: feed URL must be https")
}

func randHex(n int) string {
	b := make([]byte, n)
	_, _ = crand.Read(b)
	return hex.EncodeToString(b)
}
