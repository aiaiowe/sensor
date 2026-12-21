// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

// Package endpoint checks that the Anthropic endpoints Claude Code talks to
// are the real ones: names resolve inside Anthropic's published address
// ranges, nothing overrides them locally, and TLS chains to an expected
// certificate authority. See docs/endpoints.md.
package endpoint

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"net/netip"
	"sort"
	"strings"
)

//go:embed anthropic.json
var builtin []byte

// Manifest is Anthropic's published endpoint data, copied from the pages
// named in Source and HostsSource. cmd/endpointscheck compares it with the
// live page every week, so a change fails CI instead of going stale.
type Manifest struct {
	Source      string   `json:"source"`
	HostsSource string   `json:"hosts_source"`
	Checked     string   `json:"checked"`
	Inbound     []string `json:"inbound"`    // your network to Anthropic
	Outbound    []string `json:"outbound"`   // Anthropic to your systems
	PhasedOut   []string `json:"phased_out"` // no longer used by Anthropic
	Hosts       []Host   `json:"hosts"`
	BaseURLVars []string `json:"base_url_vars"`

	inbound, phasedOut []netip.Prefix
}

// Host is one Anthropic host name Claude Code depends on.
type Host struct {
	Name string `json:"name"`
	// InRange: Anthropic documents that this host is served from the
	// inbound ranges, so any address outside them is a spoof.
	InRange bool `json:"in_range"`
	// TLS: probe the certificate chain on every check.
	TLS bool `json:"tls"`
}

// Builtin returns the manifest compiled into this binary.
func Builtin() *Manifest {
	m, err := Parse(builtin)
	if err != nil {
		panic("endpoint: built-in manifest: " + err.Error())
	}
	return m
}

// Parse reads and validates a manifest.
func Parse(b []byte) (*Manifest, error) {
	var m Manifest
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, err
	}
	var err error
	if m.inbound, err = prefixes(m.Inbound); err != nil {
		return nil, err
	}
	if m.phasedOut, err = prefixes(m.PhasedOut); err != nil {
		return nil, err
	}
	if _, err = prefixes(m.Outbound); err != nil {
		return nil, err
	}
	if len(m.inbound) == 0 || len(m.Hosts) == 0 {
		return nil, fmt.Errorf("manifest needs inbound ranges and hosts")
	}
	for i, h := range m.Hosts {
		m.Hosts[i].Name = canon(h.Name)
	}
	return &m, nil
}

func prefixes(ss []string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, s := range ss {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return nil, fmt.Errorf("manifest: %w", err)
		}
		if p != p.Masked() {
			return nil, fmt.Errorf("manifest: %s has host bits set", s)
		}
		out = append(out, p)
	}
	return out, nil
}

// InRange reports whether a is inside Anthropic's published inbound ranges.
func (m *Manifest) InRange(a netip.Addr) bool {
	a = a.Unmap()
	for _, p := range m.inbound {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// IsPhasedOut reports whether a is an address Anthropic no longer uses.
func (m *Manifest) IsPhasedOut(a netip.Addr) bool {
	a = a.Unmap()
	for _, p := range m.phasedOut {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// Host returns the manifest entry for a host name.
func (m *Manifest) Host(name string) (Host, bool) {
	name = canon(name)
	for _, h := range m.Hosts {
		if h.Name == name {
			return h, true
		}
	}
	return Host{}, false
}

// CIDRs returns every published range, sorted, for comparison with the
// live documentation page.
func (m *Manifest) CIDRs() []string {
	seen := map[string]bool{}
	for _, l := range [][]string{m.Inbound, m.Outbound, m.PhasedOut} {
		for _, s := range l {
			seen[s] = true
		}
	}
	out := make([]string, 0, len(seen))
	for s := range seen {
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

func canon(h string) string { return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(h)), ".") }
