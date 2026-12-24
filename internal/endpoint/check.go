// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package endpoint

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/aiaiowe/sensor/internal/rules"
)

// Rule IDs reported by the checker (registered in package rules).
const (
	RuleDNSOutOfRange = rules.EndpointDNSOutOfRange
	RuleHostsOverride = rules.EndpointHostsOverride
	RuleBaseURL       = rules.EndpointBaseURL
	RuleTLSUntrusted  = rules.EndpointTLSUntrusted
	RulePinMismatch   = rules.EndpointPinMismatch
	RuleTLSInspected  = rules.EndpointTLSInspected
	RuleCAChanged     = rules.EndpointCAChanged
)

// Critical reports whether a finding means the endpoint is spoofed or its
// traffic readable by an unknown party. These raise the spoof alarm; the
// others are reported but never block.
func Critical(rule string) bool {
	switch rule {
	case RuleDNSOutOfRange, RuleHostsOverride, RuleTLSUntrusted, RulePinMismatch:
		return true
	}
	return false
}

// Config is the "endpoint" section of the sensor config.
type Config struct {
	// Disabled turns the periodic check off. The hook rules still run.
	Disabled bool `json:"disabled"`
	// IntervalMinutes between checks. Default 15.
	IntervalMinutes int `json:"interval_minutes"`
	// OnSpoof is "alert" (default: report only) or "block": while a
	// critical finding stands, prompts and network-capable tools are
	// refused so nothing more is sent to the spoofed endpoint.
	OnSpoof string `json:"on_spoof"`
	// CAPins are SPKI pins ("sha256/BASE64", as curl --pinnedpubkey) of
	// intermediate or root CAs. A chain must include one of them. Empty
	// means trust-on-first-use: the sensor remembers the CAs it saw and
	// reports a change.
	CAPins []string `json:"ca_pins"`
	// InspectionCAs are the SPKI pins of the customer's own TLS-inspection
	// proxy. A chain through one is reported as inspected, not spoofed.
	InspectionCAs []string `json:"inspection_cas"`
	// ApprovedGateways are hosts allowed in ANTHROPIC_BASE_URL and its
	// siblings (an LLM gateway, the future AIAIOWE egress proxy).
	ApprovedGateways []string `json:"approved_gateways"`
	// SkipTLS turns off the certificate probe (DNS, hosts-file and
	// base-URL checks still run).
	SkipTLS bool `json:"skip_tls"`
	// CertStore, if set, goes into managed settings as
	// CLAUDE_CODE_CERT_STORE: "bundled" (Mozilla set shipped with Claude
	// Code only) or "system" (OS store only).
	CertStore string `json:"cert_store"`
}

// Validate checks the config.
func (c Config) Validate() error {
	switch c.OnSpoof {
	case "", "alert", "block":
	default:
		return fmt.Errorf("endpoint.on_spoof must be alert or block")
	}
	switch c.CertStore {
	case "", "bundled", "system":
	default:
		return fmt.Errorf("endpoint.cert_store must be bundled or system")
	}
	if c.IntervalMinutes < 0 || c.IntervalMinutes > 24*60 {
		return fmt.Errorf("endpoint.interval_minutes must be 0 (default 15) to 1440")
	}
	for _, p := range append(slices.Clone(c.CAPins), c.InspectionCAs...) {
		if !validPin(p) {
			return fmt.Errorf("endpoint: pin %q must be sha256/ followed by 44 base64 characters", p)
		}
	}
	return nil
}

// Interval returns the check interval.
func (c Config) Interval() time.Duration {
	if c.IntervalMinutes == 0 {
		return 15 * time.Minute
	}
	return time.Duration(c.IntervalMinutes) * time.Minute
}

func validPin(p string) bool {
	b, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(p, "sha256/"))
	return strings.HasPrefix(p, "sha256/") && err == nil && len(b) == sha256.Size
}

// Pin returns the SPKI pin of a certificate: sha256/ + base64 of the
// SHA-256 of its SubjectPublicKeyInfo. Same format as curl --pinnedpubkey
// and RFC 7469. It survives re-issuance under the same key.
func Pin(c *x509.Certificate) string {
	h := sha256.Sum256(c.RawSubjectPublicKeyInfo)
	return "sha256/" + base64.StdEncoding.EncodeToString(h[:])
}

// Finding is one problem. Detail and Addr stay in local evidence; only the
// rule ID and a keyed hash of Host leave the machine.
type Finding struct {
	Rule   string `json:"rule"`
	Host   string `json:"host,omitempty"`
	Addr   string `json:"addr,omitempty"`
	Detail string `json:"detail,omitempty"`
}

// Key identifies a finding across checks, to report changes only.
func (f Finding) Key() string { return f.Rule + "|" + f.Host + "|" + f.Addr + "|" + f.Detail }

// HostReport is what one check saw for one host.
type HostReport struct {
	Name   string   `json:"name"`
	Addrs  []string `json:"addrs,omitempty"`
	Via    string   `json:"via,omitempty"` // address or proxy the TLS probe used
	CAPins []string `json:"ca_pins,omitempty"`
	Issuer string   `json:"issuer,omitempty"`
	Error  string   `json:"error,omitempty"`
}

// Report is the result of one check.
type Report struct {
	Time     time.Time    `json:"time"`
	Manifest string       `json:"manifest_checked"`
	Hosts    []HostReport `json:"hosts"`
	Findings []Finding    `json:"findings"`
}

// Spoofed reports whether any finding is critical.
func (r *Report) Spoofed() bool {
	for _, f := range r.Findings {
		if Critical(f.Rule) {
			return true
		}
	}
	return false
}

// Checker runs the checks. Every outside dependency is a field so tests can
// replace it.
type Checker struct {
	M *Manifest
	C Config
	// Roots verifies TLS chains. Nil means the system store, which is
	// what Claude Code trusts by default (bundled Mozilla set + system).
	Roots *x509.CertPool
	// Resolve looks up a host. Nil uses the system resolver.
	Resolve func(ctx context.Context, host string) ([]netip.Addr, error)
	// Probe returns the certificates a TLS server sends for host. addr is
	// the resolved address to dial; via names the proxy or address used.
	Probe func(ctx context.Context, host string, addr netip.Addr) (certs []*x509.Certificate, via string, err error)
	// HostsFiles are static host tables to inspect. Nil uses the OS one.
	HostsFiles []string
	// SettingsFiles are Claude Code settings files whose "env" block may
	// redirect the API. Nil uses the user and managed settings paths.
	SettingsFiles []string
	// Getenv reads the environment. Nil uses os.Getenv.
	Getenv func(string) string
	// State remembers CA pins per host for trust-on-first-use. May be nil.
	State *State
	Now   func() time.Time
}

// Run performs one check of every host.
func (c *Checker) Run(ctx context.Context) Report {
	now := time.Now()
	if c.Now != nil {
		now = c.Now()
	}
	r := Report{Time: now.UTC(), Manifest: c.M.Checked}
	r.Findings = append(r.Findings, c.checkHostsFiles()...)
	r.Findings = append(r.Findings, c.checkBaseURLs()...)
	for _, h := range c.M.Hosts {
		hr, fs := c.checkHost(ctx, h, now)
		r.Hosts = append(r.Hosts, hr)
		r.Findings = append(r.Findings, fs...)
	}
	sort.SliceStable(r.Findings, func(i, j int) bool { return r.Findings[i].Key() < r.Findings[j].Key() })
	return r
}

func (c *Checker) checkHost(ctx context.Context, h Host, now time.Time) (HostReport, []Finding) {
	hr := HostReport{Name: h.Name}
	var fs []Finding
	resolve := c.Resolve
	if resolve == nil {
		resolve = systemResolve
	}
	rctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	addrs, err := resolve(rctx, h.Name)
	cancel()
	if err != nil {
		// A failed lookup is an outage, not evidence of a spoof.
		hr.Error = "resolve: " + err.Error()
		return hr, nil
	}
	var probeAt netip.Addr
	for _, a := range addrs {
		a = a.Unmap()
		hr.Addrs = append(hr.Addrs, a.String())
		bad := ""
		switch {
		case c.M.IsPhasedOut(a):
			bad = "phased-out Anthropic address"
		case !a.IsGlobalUnicast() || a.IsPrivate():
			bad = "non-public address"
		case h.InRange && !c.M.InRange(a):
			bad = "outside Anthropic's published inbound ranges"
		}
		if bad != "" {
			fs = append(fs, Finding{Rule: RuleDNSOutOfRange, Host: h.Name, Addr: a.String(), Detail: bad})
		} else if !probeAt.IsValid() {
			probeAt = a
		}
	}
	if !h.TLS || c.C.SkipTLS || !probeAt.IsValid() {
		return hr, fs
	}
	probe := c.Probe
	if probe == nil {
		probe = systemProbe
	}
	pctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	certs, via, err := probe(pctx, h.Name, probeAt)
	cancel()
	hr.Via = via
	if err != nil {
		hr.Error = "tls: " + err.Error()
		return hr, fs
	}
	pins, issuer, f := c.judgeTLS(h.Name, certs, now)
	hr.CAPins, hr.Issuer = pins, issuer
	if f != nil {
		f.Addr = via
		fs = append(fs, *f)
	}
	return hr, fs
}

// judgeTLS decides what a presented chain means. It never pins the leaf:
// Anthropic can re-key a leaf at any time, but swapping the CA is rare and
// shows up in Certificate Transparency first.
func (c *Checker) judgeTLS(host string, certs []*x509.Certificate, now time.Time) (pins []string, issuer string, f *Finding) {
	if len(certs) == 0 {
		return nil, "", &Finding{Rule: RuleTLSUntrusted, Host: host, Detail: "no certificate"}
	}
	issuer = certs[0].Issuer.String()
	inter := x509.NewCertPool()
	for _, ct := range certs[1:] {
		inter.AddCert(ct)
	}
	chains, verr := certs[0].Verify(x509.VerifyOptions{DNSName: host, Roots: c.Roots, Intermediates: inter, CurrentTime: now})
	seen := map[string]bool{}
	add := func(ct *x509.Certificate) {
		if p := Pin(ct); !seen[p] {
			seen[p] = true
			pins = append(pins, p)
		}
	}
	if verr == nil {
		for _, ch := range chains {
			for _, ct := range ch[1:] {
				add(ct)
			}
		}
	} else {
		for _, ct := range certs[1:] {
			add(ct)
		}
	}
	sort.Strings(pins)
	if overlap(pins, c.C.InspectionCAs) {
		return pins, issuer, &Finding{Rule: RuleTLSInspected, Host: host, Detail: issuer}
	}
	if verr != nil {
		return pins, issuer, &Finding{Rule: RuleTLSUntrusted, Host: host, Detail: verr.Error()}
	}
	if len(c.C.CAPins) > 0 {
		if !overlap(pins, c.C.CAPins) {
			return pins, issuer, &Finding{Rule: RulePinMismatch, Host: host, Detail: issuer}
		}
		return pins, issuer, nil
	}
	if c.State != nil {
		prev := c.State.Get(host)
		c.State.Add(host, pins)
		if len(prev) > 0 && !overlap(prev, pins) {
			return pins, issuer, &Finding{Rule: RuleCAChanged, Host: host, Detail: issuer}
		}
	}
	return pins, issuer, nil
}

func overlap(a, b []string) bool {
	for _, x := range a {
		if slices.Contains(b, x) {
			return true
		}
	}
	return false
}

// checkHostsFiles reports static host-table entries for Anthropic names.
// The oldest spoof there is: one line in /etc/hosts.
func (c *Checker) checkHostsFiles() []Finding {
	files := c.HostsFiles
	if files == nil {
		files = []string{"/etc/hosts"}
		if runtime.GOOS == "windows" {
			files = []string{filepath.Join(os.Getenv("SystemRoot"), `System32\drivers\etc\hosts`)}
		}
	}
	var fs []Finding
	for _, path := range files {
		b, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(bytes.NewReader(b))
		for sc.Scan() {
			line, _, _ := strings.Cut(sc.Text(), "#")
			fields := strings.Fields(line)
			if len(fields) < 2 {
				continue
			}
			for _, name := range fields[1:] {
				// An entry pinning a name to one of Anthropic's own
				// published addresses is brittle, not a spoof.
				if a, err := netip.ParseAddr(fields[0]); err == nil && c.M.InRange(a) {
					continue
				}
				if _, ok := c.M.Host(name); ok {
					fs = append(fs, Finding{Rule: RuleHostsOverride, Host: canon(name), Addr: fields[0], Detail: path})
				}
			}
		}
	}
	return fs
}

// checkBaseURLs reports settings that send Claude Code's API traffic, or
// its trust decisions, somewhere other than Anthropic.
func (c *Checker) checkBaseURLs() []Finding {
	getenv := c.Getenv
	if getenv == nil {
		getenv = os.Getenv
	}
	files := c.SettingsFiles
	if files == nil {
		files = DefaultSettingsFiles()
	}
	type src struct{ where, name, val string }
	var vals []src
	names := append(slices.Clone(c.M.BaseURLVars), "NODE_TLS_REJECT_UNAUTHORIZED")
	for _, n := range names {
		if v := getenv(n); v != "" {
			vals = append(vals, src{"environment", n, v})
		}
	}
	for _, path := range files {
		b, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		var s struct {
			Env map[string]string `json:"env"`
		}
		if json.Unmarshal(b, &s) != nil {
			continue
		}
		for _, n := range names {
			if v := s.Env[n]; v != "" {
				vals = append(vals, src{path, n, v})
			}
		}
	}
	var fs []Finding
	for _, v := range vals {
		if v.name == "NODE_TLS_REJECT_UNAUTHORIZED" {
			if strings.TrimSpace(v.val) == "0" {
				fs = append(fs, Finding{Rule: RuleTLSUntrusted, Detail: v.name + "=0 in " + v.where})
			}
			continue
		}
		u, err := url.Parse(strings.TrimSpace(v.val))
		host := ""
		if err == nil {
			host = canon(u.Hostname())
		}
		if host != "" && c.approved(host) && (u.Scheme == "https") {
			continue
		}
		fs = append(fs, Finding{Rule: RuleBaseURL, Host: host, Detail: v.name + " in " + v.where})
	}
	return fs
}

// Approved reports whether host may receive Claude's API traffic: one of
// Anthropic's, or a gateway named in the config.
func (c *Checker) Approved(host string) bool { return c.approved(canon(host)) }

func (c *Checker) approved(host string) bool {
	if _, ok := c.M.Host(host); ok {
		return true
	}
	// Claude Platform on AWS and Google Cloud's managed endpoint, as
	// published on the IP addresses page.
	if strings.HasPrefix(host, "aws-external-anthropic.") && strings.HasSuffix(host, ".api.aws") || host == "claude.googleapis.com" {
		return true
	}
	for _, g := range c.C.ApprovedGateways {
		if canon(g) == host {
			return true
		}
	}
	return false
}

// DefaultSettingsFiles are the Claude Code settings files whose env block
// applies to every session of this user.
func DefaultSettingsFiles() []string {
	var out []string
	if home, err := os.UserHomeDir(); err == nil {
		out = append(out, filepath.Join(home, ".claude", "settings.json"))
	}
	switch runtime.GOOS {
	case "darwin":
		out = append(out, "/Library/Application Support/ClaudeCode/managed-settings.json")
	case "windows":
		out = append(out, `C:\Program Files\ClaudeCode\managed-settings.json`)
	default:
		out = append(out, "/etc/claude-code/managed-settings.json")
	}
	return out
}

func systemResolve(ctx context.Context, host string) ([]netip.Addr, error) {
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}

// systemProbe opens a TLS connection the way Claude Code would: through
// the HTTPS proxy in the environment if there is one, otherwise straight
// to addr. It sends one HEAD request with no credentials and keeps the
// presented chain; verification happens in judgeTLS.
func systemProbe(ctx context.Context, host string, addr netip.Addr) ([]*x509.Certificate, string, error) {
	target := &url.URL{Scheme: "https", Host: host, Path: "/"}
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, target.String(), nil)
	if err != nil {
		return nil, "", err
	}
	proxy, err := http.ProxyFromEnvironment(req)
	if err != nil {
		return nil, "", err
	}
	via := netip.AddrPortFrom(addr, 443).String()
	var certs []*x509.Certificate
	tr := &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		TLSClientConfig: &tls.Config{
			ServerName:         host,
			MinVersion:         tls.VersionTLS12,
			InsecureSkipVerify: true, // judged by judgeTLS, which keeps the chain either way
			VerifyConnection: func(cs tls.ConnectionState) error {
				certs = cs.PeerCertificates
				return nil
			},
		},
		DisableKeepAlives:   true,
		TLSHandshakeTimeout: 8 * time.Second,
	}
	if proxy == nil {
		d := &net.Dialer{Timeout: 5 * time.Second}
		tr.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
			return d.DialContext(ctx, network, via)
		}
	} else {
		via = "proxy " + proxy.Host
	}
	defer tr.CloseIdleConnections()
	resp, err := (&http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}).Do(req)
	if resp != nil {
		resp.Body.Close()
	}
	if len(certs) == 0 {
		if err == nil {
			err = errors.New("no certificate presented")
		}
		return nil, via, err
	}
	return certs, via, nil
}
