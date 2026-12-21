// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

// Command endpointscheck compares the built-in Anthropic endpoint manifest
// (internal/endpoint/anthropic.json) with Anthropic's live documentation.
// It exits 1 if a published address range was added or removed, or a host
// the sensor checks is no longer listed, so a weekly CI run catches drift
// before it turns into false alarms or blind spots.
//
//	go run ./cmd/endpointscheck
package main

import (
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/aiaiowe/sensor/internal/endpoint"
)

const (
	ipPage    = "https://platform.claude.com/docs/en/api/ip-addresses.md"
	hostsPage = "https://code.claude.com/docs/en/network-config.md"
)

func main() {
	flag.Parse()
	m := endpoint.Builtin()
	ipDoc, err := fetch(ipPage)
	if err != nil {
		fail(err)
	}
	hostDoc, err := fetch(hostsPage)
	if err != nil {
		fail(err)
	}
	added, removed := diff(m.CIDRs(), CIDRs(ipDoc))
	gone, fresh := hostDrift(m, hostDoc)
	for _, h := range fresh {
		fmt.Printf("note: %s is listed in the Claude Code network requirements but not checked by the sensor\n", h)
	}
	if len(added)+len(removed)+len(gone) == 0 {
		fmt.Printf("ok: %d ranges and %d hosts match Anthropic's documentation (manifest checked %s)\n",
			len(m.CIDRs()), len(m.Hosts), m.Checked)
		return
	}
	for _, c := range added {
		fmt.Printf("ADDED on %s: %s\n", ipPage, c)
	}
	for _, c := range removed {
		fmt.Printf("REMOVED from %s: %s\n", ipPage, c)
	}
	for _, h := range gone {
		fmt.Printf("HOST no longer listed on %s: %s\n", hostsPage, h)
	}
	fmt.Println("update internal/endpoint/anthropic.json and its \"checked\" date")
	os.Exit(1)
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "endpointscheck:", err)
	os.Exit(2)
}

func fetch(u string) (string, error) {
	c := &http.Client{Timeout: 30 * time.Second}
	resp, err := c.Get(u)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("%s: %s", u, resp.Status)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	return string(b), err
}

var reCIDR = regexp.MustCompile(`[0-9A-Fa-f:.]+/\d{1,3}\b`)

// CIDRs returns every valid prefix written on the page, sorted.
func CIDRs(doc string) []string {
	seen := map[string]bool{}
	for _, s := range reCIDR.FindAllString(doc, -1) {
		if p, err := netip.ParsePrefix(s); err == nil && p == p.Masked() {
			seen[p.String()] = true
		}
	}
	out := make([]string, 0, len(seen))
	for s := range seen {
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

func diff(have, live []string) (added, removed []string) {
	for _, c := range live {
		if !slices.Contains(have, c) {
			added = append(added, c)
		}
	}
	for _, c := range have {
		if !slices.Contains(live, c) {
			removed = append(removed, c)
		}
	}
	return
}

var reHostCell = regexp.MustCompile("(?m)^\\|\\s*`([a-z0-9.*-]+)`")

// hostDrift returns manifest hosts missing from the page, and Anthropic
// hosts on the page that the manifest does not check.
func hostDrift(m *endpoint.Manifest, doc string) (gone, fresh []string) {
	listed := map[string]bool{}
	for _, mm := range reHostCell.FindAllStringSubmatch(doc, -1) {
		listed[mm[1]] = true
	}
	for _, h := range m.Hosts {
		if !listed[h.Name] {
			gone = append(gone, h.Name)
		}
	}
	for h := range listed {
		if _, ok := m.Host(h); !ok && !strings.HasPrefix(h, "*") && anthropicOwned(h) {
			fresh = append(fresh, h)
		}
	}
	sort.Strings(fresh)
	return
}

func anthropicOwned(h string) bool {
	for _, s := range []string{"anthropic.com", "claude.ai", "claude.com", "claudeusercontent.com"} {
		if h == s || strings.HasSuffix(h, "."+s) {
			return true
		}
	}
	return false
}
