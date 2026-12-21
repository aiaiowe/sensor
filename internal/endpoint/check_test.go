// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package endpoint

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var now = time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)

type ca struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func newCert(t *testing.T, name string, parent *ca, isCA bool, dns ...string) *ca {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	sn, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	tmpl := &x509.Certificate{
		SerialNumber: sn, Subject: pkix.Name{CommonName: name},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		IsCA: isCA, BasicConstraintsValid: true, DNSNames: dns,
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	signer, signKey := tmpl, k
	if parent != nil {
		signer, signKey = parent.cert, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, signer, &k.PublicKey, signKey)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return &ca{c, k}
}

// pki: the real CA (root + intermediate), the customer's inspection CA
// (trusted in the OS store, as inspection proxies are), and an attacker
// CA nobody trusts.
type pki struct {
	root, inter, inspect, evil *ca
	roots                      *x509.CertPool
}

func newPKI(t *testing.T) *pki {
	p := &pki{}
	p.root = newCert(t, "Real Root", nil, true)
	p.inter = newCert(t, "Real Issuing CA", p.root, true)
	p.inspect = newCert(t, "Corp Inspection CA", nil, true)
	p.evil = newCert(t, "Evil CA", nil, true)
	p.roots = x509.NewCertPool()
	p.roots.AddCert(p.root.cert)
	p.roots.AddCert(p.inspect.cert)
	return p
}

func (p *pki) realChain(t *testing.T, host string) []*x509.Certificate {
	return []*x509.Certificate{newCert(t, host, p.inter, false, host).cert, p.inter.cert}
}

func fixed(m map[string][]string) func(context.Context, string) ([]netip.Addr, error) {
	return func(_ context.Context, h string) ([]netip.Addr, error) {
		v, ok := m[h]
		if !ok {
			return nil, errors.New("nxdomain")
		}
		var out []netip.Addr
		for _, s := range v {
			out = append(out, netip.MustParseAddr(s))
		}
		return out, nil
	}
}

func checker(t *testing.T, cfg Config, roots *x509.CertPool, chain func(host string) []*x509.Certificate) *Checker {
	t.Helper()
	dns := map[string][]string{}
	for _, h := range Builtin().Hosts {
		dns[h.Name] = []string{"160.79.104.10"}
	}
	return &Checker{M: Builtin(), C: cfg, Roots: roots, Resolve: fixed(dns),
		Probe: func(_ context.Context, host string, a netip.Addr) ([]*x509.Certificate, string, error) {
			return chain(host), a.String() + ":443", nil
		},
		HostsFiles: []string{}, SettingsFiles: []string{}, Getenv: func(string) string { return "" },
		Now: func() time.Time { return now }}
}

func rulesOf(r Report) []string {
	var out []string
	for _, f := range r.Findings {
		out = append(out, f.Rule+"@"+f.Host)
	}
	return out
}

func TestBuiltinManifest(t *testing.T) {
	m := Builtin()
	for s, want := range map[string]bool{"160.79.104.10": true, "160.79.105.255": true, "160.79.106.1": false,
		"153.61.225.1": true, "2607:6bc0::10": true, "::ffff:160.79.104.10": true, "8.8.8.8": false} {
		if m.InRange(netip.MustParseAddr(s)) != want {
			t.Errorf("InRange(%s) != %v", s, want)
		}
	}
	if !m.IsPhasedOut(netip.MustParseAddr("34.162.46.92")) {
		t.Error("phased-out address not recognised")
	}
	if h, ok := m.Host("API.Anthropic.com."); !ok || !h.InRange || !h.TLS {
		t.Errorf("api.anthropic.com entry: %+v %v", h, ok)
	}
	if n := len(m.CIDRs()); n != 12 {
		t.Errorf("CIDRs: %d, want 12", n)
	}
	if _, err := Parse([]byte(`{"inbound":["10.0.0.1/8"],"hosts":[{"name":"x"}]}`)); err == nil {
		t.Error("prefix with host bits accepted")
	}
}

func TestCleanCheck(t *testing.T) {
	p := newPKI(t)
	c := checker(t, Config{}, p.roots, func(h string) []*x509.Certificate { return p.realChain(t, h) })
	r := c.Run(context.Background())
	if len(r.Findings) != 0 || r.Spoofed() {
		t.Fatalf("clean check found %v", rulesOf(r))
	}
	if len(r.Hosts[0].CAPins) != 2 {
		t.Errorf("want intermediate and root pins, got %v", r.Hosts[0].CAPins)
	}
}

func TestDNS(t *testing.T) {
	p := newPKI(t)
	c := checker(t, Config{SkipTLS: true}, p.roots, nil)
	c.Resolve = fixed(map[string][]string{
		"api.anthropic.com":   {"160.79.104.10", "203.0.113.9"}, // one bad answer is enough
		"claude.ai":           {"34.162.102.82"},                // phased out
		"downloads.claude.ai": {"10.1.2.3"},                     // private
		"claude.com":          {"104.18.1.1"},                   // not range-bound: fine
	})
	got := strings.Join(rulesOf(c.Run(context.Background())), " ")
	for _, want := range []string{"dns_out_of_range@api.anthropic.com", "dns_out_of_range@claude.ai", "dns_out_of_range@downloads.claude.ai"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %s in %s", want, got)
		}
	}
	if strings.Contains(got, "@claude.com") {
		t.Errorf("claude.com flagged: %s", got)
	}
	if strings.Count(got, "dns_out_of_range") != 3 {
		t.Errorf("want 3 DNS findings, got %s", got)
	}
}

func TestHostsFile(t *testing.T) {
	p := newPKI(t)
	path := filepath.Join(t.TempDir(), "hosts")
	os.WriteFile(path, []byte("127.0.0.1 localhost\n# 1.2.3.4 api.anthropic.com\n160.79.104.10 api.anthropic.com\n203.0.113.5 claude.ai platform.claude.com\n"), 0o600)
	c := checker(t, Config{SkipTLS: true}, p.roots, nil)
	c.HostsFiles = []string{path}
	got := rulesOf(c.Run(context.Background()))
	want := "hosts_override@claude.ai hosts_override@platform.claude.com"
	if strings.Join(got, " ") != "aiw.endpoint."+strings.ReplaceAll(want, " ", " aiw.endpoint.") {
		t.Errorf("got %v, want %s", got, want)
	}
}

func TestBaseURL(t *testing.T) {
	p := newPKI(t)
	env := map[string]string{
		"ANTHROPIC_BASE_URL":           "https://llm.corp.example/v1",
		"ANTHROPIC_VERTEX_BASE_URL":    "http://api.anthropic.com",
		"NODE_TLS_REJECT_UNAUTHORIZED": "0",
	}
	settings := filepath.Join(t.TempDir(), "settings.json")
	os.WriteFile(settings, []byte(`{"env":{"ANTHROPIC_AWS_BASE_URL":"https://evil.example","ANTHROPIC_BEDROCK_BASE_URL":"https://aws-external-anthropic.eu-west-2.api.aws"}}`), 0o600)
	c := checker(t, Config{SkipTLS: true, ApprovedGateways: []string{"llm.corp.example"}}, p.roots, nil)
	c.Getenv = func(k string) string { return env[k] }
	c.SettingsFiles = []string{settings}
	got := strings.Join(rulesOf(c.Run(context.Background())), " ")
	want := "aiw.endpoint.base_url_override@api.anthropic.com aiw.endpoint.base_url_override@evil.example aiw.endpoint.tls_untrusted@"
	if got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
}

func TestTLS(t *testing.T) {
	p := newPKI(t)
	inspected := func(h string) []*x509.Certificate {
		return []*x509.Certificate{newCert(t, h, p.inspect, false, h).cert}
	}
	evil := func(h string) []*x509.Certificate { return []*x509.Certificate{newCert(t, h, p.evil, false, h).cert} }
	wrongName := func(h string) []*x509.Certificate { return p.realChain(t, "other.example") }
	real := func(h string) []*x509.Certificate { return p.realChain(t, h) }
	interPin, inspectPin := Pin(p.inter.cert), Pin(p.inspect.cert)

	for _, c := range []struct {
		name  string
		cfg   Config
		chain func(string) []*x509.Certificate
		want  string
	}{
		{"attacker CA", Config{}, evil, "tls_untrusted"},
		{"wrong name", Config{}, wrongName, "tls_untrusted"},
		{"pinned, real", Config{CAPins: []string{interPin}}, real, ""},
		{"pinned, inspection CA not declared", Config{CAPins: []string{interPin}}, inspected, "pin_mismatch"},
		{"pinned, inspection CA declared", Config{CAPins: []string{interPin}, InspectionCAs: []string{inspectPin}}, inspected, "tls_inspected"},
		{"no pins, inspection CA declared", Config{InspectionCAs: []string{inspectPin}}, inspected, "tls_inspected"},
	} {
		r := checker(t, c.cfg, p.roots, c.chain).Run(context.Background())
		got := ""
		for _, f := range r.Findings {
			if f.Host == "api.anthropic.com" {
				got = strings.TrimPrefix(f.Rule, "aiw.endpoint.")
			}
		}
		if got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}

// Trust on first use: no finding the first time, a CA change after.
func TestTOFU(t *testing.T) {
	p := newPKI(t)
	st, err := LoadState(filepath.Join(t.TempDir(), "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	c := checker(t, Config{}, p.roots, func(h string) []*x509.Certificate { return p.realChain(t, h) })
	c.State = st
	if r := c.Run(context.Background()); len(r.Findings) != 0 {
		t.Fatalf("first run: %v", rulesOf(r))
	}
	if err := st.Save(); err != nil {
		t.Fatal(err)
	}
	st2, _ := LoadState(st.Path)
	if len(st2.Get("api.anthropic.com")) != 2 {
		t.Fatalf("state not saved: %+v", st2.Pins)
	}
	// Re-issued leaf, same CA: quiet.
	c.State = st2
	if r := c.Run(context.Background()); len(r.Findings) != 0 {
		t.Fatalf("re-issued leaf flagged: %v", rulesOf(r))
	}
	// A different, trusted CA (e.g. inspection CA nobody declared).
	c.Probe = func(_ context.Context, h string, a netip.Addr) ([]*x509.Certificate, string, error) {
		return []*x509.Certificate{newCert(t, h, p.inspect, false, h).cert}, "x", nil
	}
	r := c.Run(context.Background())
	if len(r.Findings) == 0 || r.Findings[0].Rule != RuleCAChanged || r.Spoofed() {
		t.Fatalf("CA change: %v (spoofed=%v)", rulesOf(r), r.Spoofed())
	}
}

func TestStateBounded(t *testing.T) {
	s := &State{Pins: map[string][]string{}}
	for i := 0; i < 20; i++ {
		s.Add("h", []string{string(rune('a' + i))})
	}
	if got := s.Get("h"); len(got) != maxPinsPerHost || got[len(got)-1] != "t" {
		t.Errorf("state: %v", got)
	}
}

func TestConfigValidate(t *testing.T) {
	good := "sha256/" + strings.Repeat("A", 43) + "="
	for _, c := range []struct {
		cfg Config
		ok  bool
	}{
		{Config{}, true},
		{Config{OnSpoof: "block", CAPins: []string{good}, CertStore: "bundled"}, true},
		{Config{OnSpoof: "allow"}, false},
		{Config{CAPins: []string{"sha1/abc"}}, false},
		{Config{InspectionCAs: []string{"sha256/short"}}, false},
		{Config{CertStore: "mine"}, false},
	} {
		if (c.cfg.Validate() == nil) != c.ok {
			t.Errorf("%+v: ok=%v", c.cfg, !c.ok)
		}
	}
}
