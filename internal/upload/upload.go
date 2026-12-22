// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

// Package upload sends the egress spool to the AIAIOWE metrics server.
//
// The spool (egress.jsonl) holds only records that passed the egress
// contract. The uploader reads it from a saved offset, sends batches of
// complete lines, and moves the offset only after the server accepts a
// batch, so nothing is lost across restarts and customers can read
// exactly what was sent.
//
// Each request is signed by the sensor's own Ed25519 key, registered at
// enrolment. The server takes the tenant from that key, never from the
// records, so a sensor cannot write into another tenant.
package upload

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// Protocol constants shared with the metrics server.
const (
	SignContext     = "aiaiowe-ingest-v1"
	HeaderSensor    = "X-Aiaiowe-Sensor"
	HeaderTimestamp = "X-Aiaiowe-Timestamp"
	HeaderSignature = "X-Aiaiowe-Signature"
	IngestPath      = "/v1/ingest"
	// PolicySyncPath is where a sensor asks for its organisation policy,
	// signed like ingest but under PolicySignContext.
	PolicySyncPath    = "/v1/policy/sync"
	PolicySignContext = "aiaiowe-policy-sync-v1"
	EnrollPath        = "/v1/enroll"
	// MaxBatchBytes caps one request body before compression.
	MaxBatchBytes = 1 << 20
)

// Config is the "upload" section of the sensor config.
type Config struct {
	// URL of the metrics server, https only (http allowed on loopback for
	// tests). Empty turns uploading off: the spool still fills.
	URL string `json:"url"`
	// KeyFile holds the sensor's Ed25519 seed, hex. Created by enroll.
	KeyFile string `json:"key_file"`
	// IntervalSeconds between sends when idle. Default 10.
	IntervalSeconds int `json:"interval_seconds"`
	// BatchMax records per request. Default 500.
	BatchMax int `json:"batch_max"`
}

// CheckURL accepts https URLs, and http only to a loopback address.
func CheckURL(s string) error {
	u, err := url.Parse(s)
	if err != nil {
		return fmt.Errorf("upload: url: %w", err)
	}
	if u.Scheme == "https" && u.Host != "" && u.User == nil {
		return nil
	}
	if u.Scheme == "http" {
		if ip := net.ParseIP(u.Hostname()); ip != nil && ip.IsLoopback() {
			return nil
		}
	}
	return errors.New("upload: url must be https")
}

// SigningMessage is what the sensor signs for one request body.
func SigningMessage(sensorID string, ts int64, body []byte) []byte {
	return SigningMessageFor(SignContext, sensorID, ts, body)
}

// SigningMessageFor is SigningMessage under another context string, so a
// signature for one endpoint cannot be replayed at another.
func SigningMessageFor(context, sensorID string, ts int64, body []byte) []byte {
	sum := sha256.Sum256(body)
	return []byte(context + "\n" + sensorID + "\n" + strconv.FormatInt(ts, 10) + "\n" + hex.EncodeToString(sum[:]))
}

// LoadKey reads a hex Ed25519 seed.
func LoadKey(path string) (ed25519.PrivateKey, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	seed, err := hex.DecodeString(strings.TrimSpace(string(b)))
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("upload: %s must hold a 32-byte hex Ed25519 seed", path)
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

// LoadOrCreateKey returns the key in path, creating it (0600) if absent.
func LoadOrCreateKey(path string) (ed25519.PrivateKey, error) {
	if _, err := os.Stat(path); err == nil {
		return LoadKey(path)
	}
	seed := make([]byte, ed25519.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, err
	}
	if _, err := f.WriteString(hex.EncodeToString(seed) + "\n"); err != nil {
		f.Close()
		return nil, err
	}
	if err := f.Close(); err != nil {
		return nil, err
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

// Uploader drains the spools. Each spool's progress is kept beside it in
// <spool>.offset, so the server's acceptance survives restarts.
type Uploader struct {
	Cfg      Config
	Spools   []string
	SensorID string
	Key      ed25519.PrivateKey
	Client   *http.Client
	Log      *slog.Logger
	Now      func() time.Time

	sent, rejected, failures atomic.Uint64
}

// Stats for logs.
func (u *Uploader) Stats() map[string]uint64 {
	return map[string]uint64{"upload_sent": u.sent.Load(), "upload_rejected": u.rejected.Load(),
		"upload_failures": u.failures.Load()}
}

// ErrAuth means the server refused the sensor's key: re-enrol.
var ErrAuth = errors.New("upload: server refused this sensor's key; run enroll again")

// Run sends until ctx ends, backing off on errors up to 5 minutes.
func (u *Uploader) Run(ctx context.Context) {
	idle := time.Duration(u.Cfg.IntervalSeconds) * time.Second
	if idle <= 0 {
		idle = 10 * time.Second
	}
	backoff := idle
	for {
		n, err := u.SendOnce(ctx)
		wait := idle
		switch {
		case err != nil:
			u.failures.Add(1)
			u.Log.Warn("upload failed", "err", err, "retry_in", backoff.String())
			wait = backoff
			backoff = min(backoff*2, 5*time.Minute)
			if errors.Is(err, ErrAuth) {
				wait = 5 * time.Minute
			}
		case n > 0:
			backoff = idle
			wait = 0 // more may be waiting
		default:
			backoff = idle
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

// SendOnce sends at most one batch from each spool and returns how many
// records the server took. A batch the server rejects as malformed is
// skipped and counted, so one bad record cannot stall a spool for ever.
func (u *Uploader) SendOnce(ctx context.Context) (int, error) {
	total := 0
	for _, sp := range u.Spools {
		n, err := u.sendSpool(ctx, sp)
		total += n
		if err != nil {
			return total, err
		}
	}
	return total, nil
}

func (u *Uploader) sendSpool(ctx context.Context, spool string) (int, error) {
	state := spool + ".offset"
	off, fp := readState(state)
	f, err := os.Open(spool)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, nil
		}
		return 0, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return 0, err
	}
	if st.Size() < off || (off > 0 && fp != fingerprint(f, off)) { // spool truncated or replaced
		off = 0
	}
	if _, err := f.Seek(off, io.SeekStart); err != nil {
		return 0, err
	}
	max := u.Cfg.BatchMax
	if max <= 0 {
		max = 500
	}
	br := bufio.NewReaderSize(f, 64<<10)
	var batch bytes.Buffer
	n := 0
	for n < max {
		line, err := br.ReadBytes('\n')
		if err != nil {
			break // EOF or a partial last line: wait for the writer
		}
		if batch.Len()+len(line) > MaxBatchBytes && n > 0 {
			break
		}
		batch.Write(line)
		n++
	}
	if n == 0 {
		return 0, nil
	}
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	zw.Write(batch.Bytes())
	zw.Close()
	body := gz.Bytes()

	now := time.Now
	if u.Now != nil {
		now = u.Now
	}
	ts := now().Unix()
	sig := ed25519.Sign(u.Key, SigningMessage(u.SensorID, ts, body))
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(u.Cfg.URL, "/")+IngestPath, bytes.NewReader(body))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/x-ndjson")
	req.Header.Set("Content-Encoding", "gzip")
	req.Header.Set(HeaderSensor, u.SensorID)
	req.Header.Set(HeaderTimestamp, strconv.FormatInt(ts, 10))
	req.Header.Set(HeaderSignature, base64.StdEncoding.EncodeToString(sig))
	resp, err := u.client().Do(req)
	if err != nil {
		return 0, err
	}
	io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	resp.Body.Close()
	switch {
	case resp.StatusCode >= 200 && resp.StatusCode < 300:
		u.sent.Add(uint64(n))
	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
		return 0, ErrAuth
	case resp.StatusCode == http.StatusBadRequest || resp.StatusCode == http.StatusRequestEntityTooLarge ||
		resp.StatusCode == http.StatusUnprocessableEntity:
		u.rejected.Add(uint64(n))
		u.Log.Error("metrics server rejected a batch; skipped", "status", resp.StatusCode, "records", n)
	default:
		return 0, fmt.Errorf("upload: server answered %s", resp.Status)
	}
	next := off + int64(batch.Len())
	if err := writeState(state, next, fingerprint(f, next)); err != nil {
		return n, err
	}
	return n, nil
}

func (u *Uploader) client() *http.Client {
	if u.Client != nil {
		return u.Client
	}
	return &http.Client{Timeout: 30 * time.Second}
}

// fingerprint hashes up to the first 256 already-sent bytes of the spool,
// so a spool that was truncated and refilled past the old offset is still
// noticed. Those bytes never change while the spool is only appended to.
func fingerprint(f *os.File, upto int64) string {
	b := make([]byte, min(upto, 256))
	n, _ := f.ReadAt(b, 0)
	sum := sha256.Sum256(b[:n])
	return hex.EncodeToString(sum[:8])
}

// The offset file holds "<offset> <fingerprint>".
func readState(path string) (int64, string) {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0, ""
	}
	parts := strings.Fields(string(b))
	if len(parts) == 0 {
		return 0, ""
	}
	n, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil || n < 0 {
		return 0, ""
	}
	fp := ""
	if len(parts) > 1 {
		fp = parts[1]
	}
	return n, fp
}

func writeState(path string, n int64, fp string) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(strconv.FormatInt(n, 10)+" "+fp+"\n"), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// EnrollRequest is sent once, with a single-use code from the tenant's
// admin page.
type EnrollRequest struct {
	Code          string `json:"code"`
	SensorID      string `json:"sensor_id"`
	PublicKey     string `json:"public_key"` // base64, 32 bytes
	SensorVersion string `json:"sensor_version"`
}

// EnrollResponse names the tenant the sensor now belongs to.
type EnrollResponse struct {
	TenantID string `json:"tenant_id"`
}

// Enroll registers key with the metrics server and returns the tenant ID.
func Enroll(ctx context.Context, client *http.Client, base, code, sensorID, version string, key ed25519.PrivateKey) (string, error) {
	if err := CheckURL(base); err != nil {
		return "", err
	}
	pub := key.Public().(ed25519.PublicKey)
	b, _ := json.Marshal(EnrollRequest{Code: code, SensorID: sensorID,
		PublicKey: base64.StdEncoding.EncodeToString(pub), SensorVersion: version})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(base, "/")+EnrollPath, bytes.NewReader(b))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return "", fmt.Errorf("enroll: server answered %s: %s", resp.Status, strings.TrimSpace(string(msg)))
	}
	var out EnrollResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&out); err != nil {
		return "", fmt.Errorf("enroll: %w", err)
	}
	return out.TenantID, nil
}

// Live-feed passes (metrics server POST /v1/feed-pass).
const (
	FeedPassPath        = "/v1/feed-pass"
	FeedPassSignContext = "aiaiowe-feed-pass-v1"
)

// ErrNoLiveFeed is the metrics server's 402: this account has no live
// feed, so the sensor uses the free community feed.
var ErrNoLiveFeed = errors.New("upload: this account has no live feed")

// FeedPass asks the metrics server at base for a live-feed pass. The
// request is signed with the enrolment key, like ingest, over an empty
// body. It returns the pass and when it expires.
func FeedPass(ctx context.Context, client *http.Client, base, sensorID string, key ed25519.PrivateKey, now time.Time) (string, time.Time, error) {
	if err := CheckURL(base); err != nil {
		return "", time.Time{}, err
	}
	ts := now.Unix()
	sig := ed25519.Sign(key, SigningMessageFor(FeedPassSignContext, sensorID, ts, nil))
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(base, "/")+FeedPassPath, nil)
	if err != nil {
		return "", time.Time{}, err
	}
	req.Header.Set(HeaderSensor, sensorID)
	req.Header.Set(HeaderTimestamp, strconv.FormatInt(ts, 10))
	req.Header.Set(HeaderSignature, base64.StdEncoding.EncodeToString(sig))
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", time.Time{}, err
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusPaymentRequired:
		return "", time.Time{}, ErrNoLiveFeed
	default:
		return "", time.Time{}, fmt.Errorf("upload: feed pass: %s", resp.Status)
	}
	var out struct {
		Pass    string `json:"pass"`
		Expires int64  `json:"expires"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&out); err != nil {
		return "", time.Time{}, fmt.Errorf("upload: feed pass: %w", err)
	}
	if out.Pass == "" || strings.ContainsAny(out.Pass, "\r\n ") || len(out.Pass) > 200 {
		return "", time.Time{}, errors.New("upload: feed pass: malformed")
	}
	return out.Pass, time.Unix(out.Expires, 0), nil
}
