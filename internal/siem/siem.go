// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

// Package siem exports sensor findings to the customer's SIEM.
//
// Formats: CEF over syslog (RFC 5424 framing, UDP/TCP/TLS), OCSF JSON
// (Detection Finding, class 2004) to a file or stdout, and a signed HTTPS
// webhook carrying the OCSF JSON.
//
// Export is asynchronous: a bounded queue sits between the inline decision
// path and the sinks, so a slow or dead SIEM never delays a hook response.
// When the queue is full, events are dropped and counted; the drop count is
// itself exported as soon as the queue drains.
//
// By default the SIEM receives the same derived features that go to the
// SaaS plus rule names. Many SIEMs are hosted, so raw prompts and commands
// are never exported. IncludeLocalContext adds the destination host and the
// local user name, for customers whose SIEM sits inside their boundary.
package siem

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/aiaiowe/sensor/internal/features"
	"github.com/aiaiowe/sensor/internal/rules"
)

// Finding is what the sensor hands to the exporter.
type Finding struct {
	Event   features.Event
	Reasons []string // static rule reasons from rules.Registry
	// Local context, exported only when IncludeLocalContext is set.
	DestHosts []string
	Actor     string
}

// Sink delivers one finding.
type Sink interface {
	Send(ctx context.Context, f *Finding) error
	Close() error
}

// Config selects sinks and filtering.
type Config struct {
	Syslog              *SyslogConfig  `json:"syslog,omitempty"`
	OCSFFile            string         `json:"ocsf_file,omitempty"` // path or "-" for stdout
	Webhook             *WebhookConfig `json:"webhook,omitempty"`
	MinScore            int            `json:"min_score"`             // export tool/prompt events at or above this score
	ExportAll           bool           `json:"export_all"`            // export every event, not just findings
	IncludeLocalContext bool           `json:"include_local_context"` // add dest host + local user
	QueueSize           int            `json:"queue_size"`
}

// Exporter fans findings out to sinks off the hot path.
type Exporter struct {
	cfg     Config
	sinks   []Sink
	q       chan *Finding
	dropped atomic.Uint64
	wg      sync.WaitGroup
	log     *slog.Logger
	version string
}

// New builds the exporter and starts its worker.
func New(cfg Config, version string, log *slog.Logger) (*Exporter, error) {
	if cfg.QueueSize <= 0 {
		cfg.QueueSize = 4096
	}
	x := &Exporter{cfg: cfg, q: make(chan *Finding, cfg.QueueSize), log: log, version: version}
	if cfg.Syslog != nil {
		s, err := newSyslog(*cfg.Syslog, version)
		if err != nil {
			return nil, err
		}
		x.sinks = append(x.sinks, s)
	}
	if cfg.OCSFFile != "" {
		s, err := newOCSFFile(cfg.OCSFFile, version)
		if err != nil {
			return nil, err
		}
		x.sinks = append(x.sinks, s)
	}
	if cfg.Webhook != nil {
		s, err := newWebhook(*cfg.Webhook, version)
		if err != nil {
			return nil, err
		}
		x.sinks = append(x.sinks, s)
	}
	x.wg.Add(1)
	go x.run()
	return x, nil
}

// Wants reports whether an event should be exported.
func (x *Exporter) Wants(ev *features.Event) bool {
	if len(x.sinks) == 0 {
		return false
	}
	if x.cfg.ExportAll || ev.Kind == features.KindCoverageGap || ev.Kind == features.KindSensorStart {
		return true
	}
	return len(ev.RuleIDs) > 0 && ev.RiskScore >= x.cfg.MinScore
}

var reHostName = regexp.MustCompile(`^[\p{L}\p{N}_]([\p{L}\p{N}._-]{0,251}[\p{L}\p{N}_])?$`)

// hostNames keeps what has the form of a name or an IP address. Where a
// command could not be read to the end, the sensor's list of hosts can hold a
// piece of its text, which stays here. A single word of it, such as a file
// name, has the form of a name too and passes.
func hostNames(hosts []string) []string {
	var out []string
	for _, h := range hosts {
		if a, err := netip.ParseAddr(h); err == nil && a.Zone() == "" || reHostName.MatchString(h) {
			out = append(out, h)
		}
	}
	return out
}

// Submit enqueues a finding without blocking.
func (x *Exporter) Submit(f *Finding) {
	if !x.cfg.IncludeLocalContext {
		f.DestHosts, f.Actor = nil, ""
	}
	f.DestHosts = hostNames(f.DestHosts)
	select {
	case x.q <- f:
	default:
		x.dropped.Add(1)
	}
}

// Dropped returns the number of findings lost to a full queue.
func (x *Exporter) Dropped() uint64 { return x.dropped.Load() }

// Close drains the queue and closes sinks.
func (x *Exporter) Close() error {
	close(x.q)
	x.wg.Wait()
	var first error
	for _, s := range x.sinks {
		if err := s.Close(); err != nil && first == nil {
			first = err
		}
	}
	return first
}

func (x *Exporter) run() {
	defer x.wg.Done()
	var reported uint64
	for f := range x.q {
		x.deliver(f)
		if d := x.dropped.Load(); d > reported && len(x.q) == 0 {
			x.log.Warn("siem queue overflow", "dropped_total", d)
			reported = d
		}
	}
}

func (x *Exporter) deliver(f *Finding) {
	for _, s := range x.sinks {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		err := s.Send(ctx, f)
		cancel()
		if err != nil {
			x.log.Warn("siem send failed", "sink", fmt.Sprintf("%T", s), "err", err)
		}
	}
}

// ---------- CEF over syslog ----------

// SyslogConfig configures the syslog sink.
type SyslogConfig struct {
	Network  string `json:"network"` // udp | tcp | tls
	Address  string `json:"address"` // host:port
	CAFile   string `json:"ca_file,omitempty"`
	Hostname string `json:"hostname,omitempty"`
}

type syslogSink struct {
	cfg     SyslogConfig
	version string
	mu      sync.Mutex
	conn    net.Conn
}

func newSyslog(cfg SyslogConfig, version string) (*syslogSink, error) {
	switch cfg.Network {
	case "udp", "tcp", "tls":
	default:
		return nil, fmt.Errorf("siem: syslog network must be udp, tcp or tls")
	}
	if cfg.Hostname == "" {
		cfg.Hostname, _ = os.Hostname()
	}
	return &syslogSink{cfg: cfg, version: version}, nil
}

func (s *syslogSink) dial(ctx context.Context) (net.Conn, error) {
	d := &net.Dialer{Timeout: 3 * time.Second}
	switch s.cfg.Network {
	case "tls":
		tc := &tls.Config{MinVersion: tls.VersionTLS12}
		if s.cfg.CAFile != "" {
			pool, err := loadCA(s.cfg.CAFile)
			if err != nil {
				return nil, err
			}
			tc.RootCAs = pool
		}
		return (&tls.Dialer{NetDialer: d, Config: tc}).DialContext(ctx, "tcp", s.cfg.Address)
	default:
		return d.DialContext(ctx, s.cfg.Network, s.cfg.Address)
	}
}

func (s *syslogSink) Send(ctx context.Context, f *Finding) error {
	msg := FormatSyslog(f, s.cfg.Hostname, s.version)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.conn == nil {
		c, err := s.dial(ctx)
		if err != nil {
			return err
		}
		s.conn = c
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = s.conn.SetWriteDeadline(dl)
	}
	var frame []byte
	if s.cfg.Network == "udp" {
		frame = []byte(msg)
	} else { // RFC 6587 octet counting
		frame = []byte(strconv.Itoa(len(msg)) + " " + msg)
	}
	if _, err := s.conn.Write(frame); err != nil {
		s.conn.Close()
		s.conn = nil
		return err
	}
	return nil
}

func (s *syslogSink) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.conn != nil {
		return s.conn.Close()
	}
	return nil
}

// FormatSyslog renders an RFC 5424 message with a CEF payload.
func FormatSyslog(f *Finding, hostname, version string) string {
	ev := &f.Event
	sev := cefSeverity(ev.RiskScore)
	// PRI: facility local4 (20), severity mapped from CEF 0-10.
	pri := 20*8 + syslogSeverity(sev)
	return fmt.Sprintf("<%d>1 %s %s aiaiowe-sensor - - - %s",
		pri, ev.Time, sdSafe(hostname), FormatCEF(f, version))
}

// FormatCEF renders the CEF:0 line.
func FormatCEF(f *Finding, version string) string {
	ev := &f.Event
	sigID, name := signature(f)
	rt, _ := time.Parse("2006-01-02T15:04:05Z", ev.Time)
	ext := []string{
		"rt=" + strconv.FormatInt(rt.UnixMilli(), 10),
		"act=" + cefExt(ev.Decision),
		"externalId=" + cefExt(ev.EventID),
		"cs1Label=ruleIds", "cs1=" + cefExt(strings.Join(ev.RuleIDs, ",")),
		"cs2Label=tool", "cs2=" + cefExt(ev.ToolName),
		"cs3Label=toolClass", "cs3=" + cefExt(ev.ToolClass),
		"cn1Label=riskScore", "cn1=" + strconv.Itoa(ev.RiskScore),
		"cn2Label=latencyMicros", "cn2=" + strconv.Itoa(ev.LatencyMicros),
	}
	if ev.SessionHMAC != "" {
		ext = append(ext, "cs4Label=sessionHmac", "cs4="+ev.SessionHMAC)
	}
	if ev.EvidenceHash != "" {
		ext = append(ext, "cs5Label=evidenceHash", "cs5="+ev.EvidenceHash)
	}
	if ev.GapSeconds > 0 {
		ext = append(ext, "cn3Label=gapSeconds", "cn3="+strconv.Itoa(ev.GapSeconds))
	}
	if len(f.Reasons) > 0 {
		ext = append(ext, "msg="+cefExt(strings.Join(f.Reasons, " ")))
	}
	if len(f.DestHosts) > 0 {
		ext = append(ext, "dhost="+cefExt(f.DestHosts[0]))
	}
	if f.Actor != "" {
		ext = append(ext, "suser="+cefExt(f.Actor))
	}
	return fmt.Sprintf("CEF:0|AIAIOWE|sensor|%s|%s|%s|%d|%s",
		cefHdr(version), cefHdr(sigID), cefHdr(name), cefSeverity(ev.RiskScore), strings.Join(ext, " "))
}

func signature(f *Finding) (id, name string) {
	ev := &f.Event
	switch ev.Kind {
	case features.KindCoverageGap:
		return "aiw.sensor.coverage_gap", "Sensor coverage gap: hook calls may have run unchecked"
	case features.KindSensorStart:
		return "aiw.sensor.start", "Sensor started"
	}
	if len(ev.RuleIDs) == 0 {
		return "aiw." + ev.Kind, "Agent " + strings.ReplaceAll(ev.Kind, "_", " ")
	}
	top := ev.RuleIDs[0]
	for _, id := range ev.RuleIDs {
		if rules.Registry[id].Severity > rules.Registry[top].Severity {
			top = id
		}
	}
	return top, "Agent action " + ev.Decision + ": " + top
}

func cefSeverity(score int) int {
	s := (score + 5) / 10
	if s > 10 {
		s = 10
	}
	return s
}

func syslogSeverity(cef int) int {
	switch {
	case cef >= 9:
		return 2 // critical
	case cef >= 7:
		return 3 // error
	case cef >= 4:
		return 4 // warning
	case cef >= 1:
		return 5 // notice
	}
	return 6 // informational
}

var (
	cefHdrRepl = strings.NewReplacer(`\`, `\\`, `|`, `\|`, "\n", " ", "\r", " ")
	cefExtRepl = strings.NewReplacer(`\`, `\\`, `=`, `\=`, "\n", `\n`, "\r", `\r`)
)

func cefHdr(s string) string { return cefHdrRepl.Replace(s) }
func cefExt(s string) string { return cefExtRepl.Replace(s) }

func sdSafe(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r > 32 && r < 127 {
			b.WriteRune(r)
		}
	}
	if b.Len() == 0 {
		return "-"
	}
	return b.String()
}

// ---------- OCSF ----------

// OCSF builds an OCSF 1.3 Detection Finding (class_uid 2004).
func OCSF(f *Finding, version string) map[string]any {
	ev := &f.Event
	sigID, title := signature(f)
	t, _ := time.Parse("2006-01-02T15:04:05Z", ev.Time)
	actionID := 0 // unknown
	switch ev.Decision {
	case "none":
		actionID = 1 // allowed
	case "deny", "block":
		actionID = 2 // denied
	case "ask":
		actionID = 99 // other: escalated to the user
	}
	types := ev.RuleIDs
	if len(types) == 0 {
		types = []string{sigID}
	}
	o := map[string]any{
		"class_uid":    2004,
		"category_uid": 2,
		"activity_id":  1,
		"type_uid":     200401,
		"time":         t.UnixMilli(),
		"severity_id":  ocsfSeverity(ev.RiskScore),
		"status_id":    1, // new
		"action_id":    actionID,
		"message":      strings.Join(f.Reasons, " "),
		"metadata": map[string]any{
			"version": "1.3.0",
			"uid":     ev.EventID,
			"product": map[string]any{"name": "AIAIOWE sensor", "vendor_name": "AIAIOWE", "version": version},
		},
		"finding_info": map[string]any{
			"uid":   ev.EventID,
			"title": title,
			"types": types,
		},
		"risk_score": ev.RiskScore,
		"unmapped":   ev, // the full egress record, already schema-validated
	}
	if f.Actor != "" {
		o["actor"] = map[string]any{"user": map[string]any{"name": f.Actor}}
	}
	if len(f.DestHosts) > 0 {
		o["dst_endpoint"] = map[string]any{"hostname": f.DestHosts[0]}
	}
	return o
}

func ocsfSeverity(score int) int {
	switch {
	case score >= 80:
		return 5 // critical
	case score >= 60:
		return 4 // high
	case score >= 40:
		return 3 // medium
	case score >= 20:
		return 2 // low
	}
	return 1 // informational
}

type ocsfFile struct {
	mu      sync.Mutex
	w       io.WriteCloser
	version string
}

func newOCSFFile(path, version string) (*ocsfFile, error) {
	if path == "-" {
		return &ocsfFile{w: nopCloser{os.Stdout}, version: version}, nil
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return nil, err
	}
	return &ocsfFile{w: f, version: version}, nil
}

func (o *ocsfFile) Send(_ context.Context, f *Finding) error {
	b, err := json.Marshal(OCSF(f, o.version))
	if err != nil {
		return err
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	_, err = o.w.Write(append(b, '\n'))
	return err
}

func (o *ocsfFile) Close() error { return o.w.Close() }

type nopCloser struct{ io.Writer }

func (nopCloser) Close() error { return nil }

// ---------- Webhook ----------

// WebhookConfig configures the signed webhook sink. The receiver verifies
// X-AIAIOWE-Signature = "sha256=" + hex(HMAC-SHA256(secret, timestamp + "." + body)).
type WebhookConfig struct {
	URL       string `json:"url"`
	SecretEnv string `json:"secret_env"` // env var holding the HMAC secret
}

type webhook struct {
	url     string
	secret  []byte
	client  *http.Client
	version string
}

func newWebhook(cfg WebhookConfig, version string) (*webhook, error) {
	if !strings.HasPrefix(cfg.URL, "https://") && !strings.HasPrefix(cfg.URL, "http://127.0.0.1") && !strings.HasPrefix(cfg.URL, "http://localhost") {
		return nil, fmt.Errorf("siem: webhook URL must be https (or loopback http)")
	}
	secret := os.Getenv(cfg.SecretEnv)
	if len(secret) < 32 {
		return nil, fmt.Errorf("siem: webhook secret in $%s must be at least 32 bytes", cfg.SecretEnv)
	}
	return &webhook{
		url: cfg.URL, secret: []byte(secret), version: version,
		client: &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
			TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}, Proxy: http.ProxyFromEnvironment,
		}},
	}, nil
}

func (w *webhook) Send(ctx context.Context, f *Finding) error {
	body, err := json.Marshal(OCSF(f, w.version))
	if err != nil {
		return err
	}
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, w.url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-AIAIOWE-Timestamp", ts)
	req.Header.Set("X-AIAIOWE-Signature", "sha256="+Sign(w.secret, ts, body))
	resp, err := w.client.Do(req)
	if err != nil {
		return err
	}
	io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("webhook status %d", resp.StatusCode)
	}
	return nil
}

func (w *webhook) Close() error { return nil }

// Sign computes the webhook signature.
func Sign(secret []byte, ts string, body []byte) string {
	m := hmac.New(sha256.New, secret)
	m.Write([]byte(ts))
	m.Write([]byte("."))
	m.Write(body)
	return hex.EncodeToString(m.Sum(nil))
}

func loadCA(path string) (*x509.CertPool, error) {
	pem, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("siem: no certificates in %s", path)
	}
	return pool, nil
}
