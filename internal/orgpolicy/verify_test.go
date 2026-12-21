// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package orgpolicy

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aiaiowe/sensor/internal/intel"
)

func TestRootsMatchIntel(t *testing.T) {
	a, err := Roots()
	if err != nil {
		t.Fatal(err)
	}
	b, err := intel.Roots()
	if err != nil {
		t.Fatal(err)
	}
	if len(a) != len(b) {
		t.Fatalf("policy roots %d, intel roots %d", len(a), len(b))
	}
	for i := range a {
		if a[i].String() != b[i].String() {
			t.Errorf("root %d differs: %s vs %s", i, a[i], b[i])
		}
	}
}

func TestVerifyGood(t *testing.T) {
	r := newRig(t)
	dir, _ := r.write(r.policy(3), r.admins[0])
	v, err := Verify(dir, r.trust, State{}, r.now)
	if err != nil {
		t.Fatal(err)
	}
	if v.Policy.Serial != 3 || v.Stale || len(v.ApprovedBy) != 1 {
		t.Fatalf("got %+v", v)
	}
	st := v.NextState()
	if st.PolicySerial != 3 || st.Admins.Fingerprint() != v.Policy.Admins.Fingerprint() {
		t.Fatal("bad next state")
	}
}

func TestVerifyEdDSAAdmin(t *testing.T) {
	r := newRig(t)
	dir, _ := r.write(r.policy(1), r.admins[1])
	if _, err := Verify(dir, r.trust, State{}, r.now); err != nil {
		t.Fatal(err)
	}
}

// AIAIOWE's keys alone cannot make a policy: no approval, no policy.
func TestVerifyNeedsAdmin(t *testing.T) {
	r := newRig(t)
	dir, _ := r.write(r.policy(1))
	if _, err := Verify(dir, r.trust, State{}, r.now); err == nil || !strings.Contains(err.Error(), "admin approvals") {
		t.Fatalf("want approval error, got %v", err)
	}
}

func TestVerifyThreshold(t *testing.T) {
	r := newRig(t)
	p := r.policy(1)
	p.Admins.Threshold = 2
	dir, _ := r.write(p, r.admins[0], r.admins[0])
	if _, err := Verify(dir, r.trust, State{}, r.now); err == nil {
		t.Fatal("one admin approving twice met a threshold of 2")
	}
	dir, _ = r.write(p, r.admins[0], r.admins[1])
	if _, err := Verify(dir, r.trust, State{}, r.now); err != nil {
		t.Fatal(err)
	}
}

func TestVerifyRefusals(t *testing.T) {
	r := newRig(t)
	cases := map[string]func() (string, State, Trust){
		"other tenant": func() (string, State, Trust) {
			p := r.policy(1)
			p.Tenant = "t_bbbbbbbbbbbbbbbb"
			d, _ := r.write(p, r.admins[0])
			return d, State{}, r.trust
		},
		"rollback": func() (string, State, Trust) {
			d, _ := r.write(r.policy(2), r.admins[0])
			return d, State{PolicySerial: 3}, r.trust
		},
		"new policy already expired": func() (string, State, Trust) {
			p := r.policy(5)
			p.Issued, p.Expires = r.now.Add(-48*time.Hour), r.now.Add(-time.Hour)
			d, _ := r.write(p, r.admins[0])
			return d, State{PolicySerial: 4}, r.trust
		},
		"pin mismatch": func() (string, State, Trust) {
			d, _ := r.write(r.policy(1), r.admins[0])
			tr := r.trust
			tr.Pin = strings.Repeat("0", 64)
			return d, State{}, tr
		},
		"wrong root": func() (string, State, Trust) {
			d, _ := r.write(r.policy(1), r.admins[0])
			tr := r.trust
			tr.Roots = []intel.PublicKey{newSSHKey(t, true).pub}
			return d, State{}, tr
		},
		"unknown field": func() (string, State, Trust) {
			d, pb := r.write(r.policy(1), r.admins[0])
			bad := []byte(strings.Replace(string(pb), `"type"`, `"allow":["*"],"type"`, 1))
			os.WriteFile(filepath.Join(d, PolicyFile), bad, 0o600)
			os.WriteFile(filepath.Join(d, PolicyFile+SigSuffix), r.online.sign(bad, NamespacePolicy), 0o600)
			return d, State{}, r.trust
		},
		"policy signed by root namespace key only": func() (string, State, Trust) {
			d, pb := r.write(r.policy(1), r.admins[0])
			os.WriteFile(filepath.Join(d, PolicyFile+SigSuffix), r.root.sign(pb, NamespacePolicy), 0o600)
			return d, State{}, r.trust
		},
	}
	for name, mk := range cases {
		dir, st, tr := mk()
		if _, err := Verify(dir, tr, st, r.now); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestVerifyPinAndStale(t *testing.T) {
	r := newRig(t)
	p := r.policy(4)
	dir, _ := r.write(p, r.admins[0])
	tr := r.trust
	tr.Pin = p.Admins.Fingerprint()
	v, err := Verify(dir, tr, State{}, r.now)
	if err != nil {
		t.Fatal(err)
	}
	// The same policy after it expires: kept, marked stale.
	later := r.now.Add(30 * 24 * time.Hour)
	tr.Roots = r.trust.Roots
	st := v.NextState()
	// delegation is still valid a month later
	v2, err := Verify(dir, tr, st, later)
	if err != nil || !v2.Stale {
		t.Fatalf("want stale, got %v %v", v2, err)
	}
}

// Changing the admin set needs the old set and the new set to approve.
func TestAdminRotation(t *testing.T) {
	r := newRig(t)
	p1 := r.policy(1)
	p1.Admins = r.admins2(1, r.admins[0])
	dir, _ := r.write(p1, r.admins[0])
	v, err := Verify(dir, r.trust, State{}, r.now)
	if err != nil {
		t.Fatal(err)
	}
	st := v.NextState()

	mallory := newPasskey(t, "mallory", false)
	p2 := r.policy(2)
	p2.Admins = r.admins2(1, mallory)
	dir, _ = r.write(p2, mallory)
	if _, err := Verify(dir, r.trust, st, r.now); err == nil {
		t.Fatal("new admin set took over without the old admin")
	}
	dir, _ = r.write(p2, r.admins[0])
	if _, err := Verify(dir, r.trust, st, r.now); err == nil {
		t.Fatal("new admin key trusted without proving it works")
	}
	dir, _ = r.write(p2, r.admins[0], mallory)
	if _, err := Verify(dir, r.trust, st, r.now); err != nil {
		t.Fatal(err)
	}
}

func TestApprovalChecks(t *testing.T) {
	r := newRig(t)
	p := r.policy(1)
	pb, _ := json.Marshal(p)
	a := &p.Admins
	k := r.admins[0]
	bad := map[string]Approval{
		"other rp":        k.approve(pb, assertOpts{rpID: "evil.example"}),
		"other origin":    k.approve(pb, assertOpts{origin: "https://evil.example"}),
		"create ceremony": k.approve(pb, assertOpts{typ: "webauthn.create"}),
		"no UV":           k.approve(pb, assertOpts{flags: flagUP}),
		"other document":  k.approve(pb, assertOpts{challenge: Challenge([]byte("{}"))}),
		"unknown key":     newPasskey(t, "adminA", false).approve(pb, assertOpts{}),
	}
	for name, ap := range bad {
		if _, err := VerifyApprovals(pb, a, []Approval{ap}); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := VerifyApprovals(pb, a, []Approval{k.approve(pb, assertOpts{})}); err != nil {
		t.Fatal(err)
	}
}

func TestValidate(t *testing.T) {
	r := newRig(t)
	bad := map[string]func(p *Policy){
		"allow action": func(p *Policy) { p.Packages.Rules = []PackageRule{{Eco: "npm", Name: "x", Action: "allow"}} },
		"name and scope": func(p *Policy) {
			p.Packages.Rules = []PackageRule{{Eco: "npm", Name: "x", Scope: "@x", Action: "deny"}}
		},
		"scope on pypi": func(p *Policy) { p.Packages.Rules = []PackageRule{{Eco: "pypi", Scope: "@x", Action: "deny"}} },
		"caret range": func(p *Policy) {
			p.Packages.Rules = []PackageRule{{Eco: "npm", Name: "x", Versions: "^1.2.0", Action: "deny"}}
		},
		"bad eco": func(p *Policy) { p.Packages.Rules = []PackageRule{{Eco: "maven", Name: "x", Action: "deny"}} },
		"mcp both": func(p *Policy) {
			p.MCP.Servers = []MCPServer{{URL: "https://a/*", Command: []string{"x"}, Action: "deny"}}
		},
		"mcp no scheme":     func(p *Policy) { p.MCP.Servers = []MCPServer{{URL: "a.example/*", Action: "deny"}} },
		"default allow":     func(p *Policy) { p.Packages.Default = "allow" },
		"long lifetime":     func(p *Policy) { p.Expires = p.Issued.Add(MaxLifetime + time.Hour) },
		"origin outside rp": func(p *Policy) { p.Admins.Origin = "https://evil.example" },
		"threshold 0":       func(p *Policy) { p.Admins.Threshold = 0 },
		"exception deny": func(p *Policy) {
			p.Packages.IntelExceptions = []IntelException{{Indicator: "x", Action: "none", Expires: r.now}}
		},
		"marketplace": func(p *Policy) { p.ClaudeCode.StrictKnownMarketplaces = []Marketplace{{Source: "npm"}} },
	}
	for name, f := range bad {
		p := r.policy(1)
		f(p)
		if err := p.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if err := r.policy(1).Validate(); err != nil {
		t.Fatal(err)
	}
}
