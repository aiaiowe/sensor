// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

// Package orgpolicy reads and verifies an organisation's signed policy
// (docs/policy.md): the central allow, deny and ask lists for packages and
// MCP servers, rule overrides, and the Claude Code settings the sensor's
// policy helper emits.
//
// A policy is trusted only when two parties have signed it: an online
// AIAIOWE key named in a root-signed delegation, and a threshold of the
// customer's own admin passkeys (WebAuthn). AIAIOWE alone cannot produce a
// valid policy, so a breach of AIAIOWE cannot weaken any customer's rules.
//
// The format has no "allow". Actions are deny, ask, record and none; none
// means "no opinion from policy" and only exempts a package or server from
// the policy's own default. Built-in rules still run.
package orgpolicy

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Document types and signature namespaces.
const (
	TypePolicy     = "aiaiowe.policy.v0"
	TypeDelegation = "aiaiowe.policy.delegation.v0"

	NamespaceDelegation = "aiaiowe-policy-delegation"
	NamespacePolicy     = "aiaiowe-policy"

	// MaxLifetime bounds expires - issued, so a captured policy cannot be
	// replayed for long after the customer replaced it.
	MaxLifetime = 90 * 24 * time.Hour
)

// Policy is one tenant's signed policy.
type Policy struct {
	Type       string     `json:"type"`
	Tenant     string     `json:"tenant"`
	Serial     uint64     `json:"serial"`
	Issued     time.Time  `json:"issued"`
	Expires    time.Time  `json:"expires"`
	Admins     Admins     `json:"admins"`
	Rules      Rules      `json:"rules"`
	Packages   Packages   `json:"packages"`
	MCP        MCP        `json:"mcp"`
	ClaudeCode ClaudeCode `json:"claude_code"`
}

// Admins are the customer's passkeys that must approve each policy.
type Admins struct {
	Threshold int        `json:"threshold"`
	RPID      string     `json:"rp_id"`
	Origin    string     `json:"origin"`
	Keys      []AdminKey `json:"keys"`
}

// AdminKey is one WebAuthn credential public key.
type AdminKey struct {
	ID   string `json:"id"`   // credential ID, base64url
	Name string `json:"name"` // display label only; never trusted
	Alg  string `json:"alg"`  // ES256 or EdDSA
	SPKI string `json:"spki"` // SubjectPublicKeyInfo DER, base64 (std)
}

// Rules tunes the built-in rules engine.
type Rules struct {
	Overrides         map[string]string `json:"overrides,omitempty"`
	EgressAllow       []string          `json:"egress_allow,omitempty"`
	ProtectedBranches []string          `json:"protected_branches,omitempty"`
}

// Packages controls installs named in agent shell commands.
type Packages struct {
	Mode            string           `json:"mode,omitempty"`    // enforce (default) or monitor
	Default         string           `json:"default,omitempty"` // none (default), ask or deny
	Rules           []PackageRule    `json:"rules,omitempty"`
	IntelExceptions []IntelException `json:"intel_exceptions,omitempty"`
}

// PackageRule matches one package (Name) or every npm package in a scope.
type PackageRule struct {
	Eco      string `json:"eco"`
	Name     string `json:"name,omitempty"`
	Scope    string `json:"scope,omitempty"`
	Versions string `json:"versions,omitempty"`
	Action   string `json:"action"`
	Reason   string `json:"reason,omitempty"` // admin's note; local evidence only
}

// IntelException lowers one intel indicator's deny to ask until Expires.
type IntelException struct {
	Indicator string    `json:"indicator"`
	Action    string    `json:"action"`
	Expires   time.Time `json:"expires"`
}

// MCP controls which MCP servers the agent may call. Servers are named by
// URL pattern or exact command, never by the label a user gives them.
type MCP struct {
	Mode    string      `json:"mode,omitempty"`
	Default string      `json:"default,omitempty"`
	Servers []MCPServer `json:"servers,omitempty"`
}

// MCPServer matches a remote server by URL pattern (* wildcards) or a
// stdio server by its exact command and arguments.
type MCPServer struct {
	URL     string   `json:"url,omitempty"`
	Command []string `json:"command,omitempty"`
	Action  string   `json:"action"`
}

// ClaudeCode holds restrictions passed to Claude Code itself through the
// policy helper. Only restrictions: nothing here can widen access.
type ClaudeCode struct {
	PermissionsDeny          []string      `json:"permissions_deny,omitempty"`
	DisableBypassPermissions bool          `json:"disable_bypass_permissions,omitempty"`
	StrictKnownMarketplaces  []Marketplace `json:"strict_known_marketplaces,omitempty"`
}

// Marketplace is one allowed plugin marketplace source.
type Marketplace struct {
	Source string `json:"source"`
	Repo   string `json:"repo,omitempty"`
	URL    string `json:"url,omitempty"`
}

// Actions a policy may use. There is deliberately no "allow".
const (
	ActNone   = "none"
	ActRecord = "record"
	ActAsk    = "ask"
	ActDeny   = "deny"
)

// Rank orders actions; higher is stricter. Unknown actions rank -1.
func Rank(a string) int {
	switch a {
	case ActNone:
		return 0
	case ActRecord:
		return 1
	case ActAsk:
		return 2
	case ActDeny:
		return 3
	}
	return -1
}

var (
	reTenant = regexp.MustCompile(`^t_[a-z0-9]{16,32}$`)
	reRuleID = regexp.MustCompile(`^aiw\.[a-z_]+\.[a-z_]+$`)
	reCredID = regexp.MustCompile(`^[A-Za-z0-9_-]{1,1000}$`)
	// reOwner is a host with an owner of repositories on it, or * for all of
	// them, for aiw.egress.git_owner.
	reOwner    = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*/(\*|~|~?[a-z0-9_.][a-z0-9_.-]*)$`)
	reHost     = regexp.MustCompile(`^(\*\.)?[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$`)
	reNpmScope = regexp.MustCompile(`^@[a-z0-9][a-z0-9._-]*$`)
	ecosystems = map[string]bool{"npm": true, "pypi": true, "go": true, "cargo": true, "rubygems": true}
	sources    = map[string]bool{"github": true, "git": true, "url": true}
)

// Validate checks everything that does not need keys or the clock.
func (p *Policy) Validate() error {
	if p.Type != TypePolicy {
		return fmt.Errorf("policy: type %q, want %q", p.Type, TypePolicy)
	}
	if !reTenant.MatchString(p.Tenant) {
		return errors.New("policy: bad tenant id")
	}
	if p.Serial == 0 {
		return errors.New("policy: serial must be positive")
	}
	if !p.Expires.After(p.Issued) || p.Expires.Sub(p.Issued) > MaxLifetime {
		return fmt.Errorf("policy: expires must be after issued and within %s", MaxLifetime)
	}
	if err := p.Admins.validate(); err != nil {
		return err
	}
	for id, a := range p.Rules.Overrides {
		if !reRuleID.MatchString(id) || Rank(a) < 0 {
			return fmt.Errorf("policy: bad override %s=%s", id, a)
		}
	}
	for _, h := range p.Rules.EgressAllow {
		if !reHost.MatchString(h) && !reOwner.MatchString(h) {
			return fmt.Errorf("policy: bad egress_allow entry %q", h)
		}
	}
	for _, b := range p.Rules.ProtectedBranches {
		if b == "" || strings.ContainsAny(b, " \t\n") {
			return fmt.Errorf("policy: bad protected branch %q", b)
		}
	}
	if err := p.Packages.validate(); err != nil {
		return err
	}
	if err := p.MCP.validate(); err != nil {
		return err
	}
	return p.ClaudeCode.validate()
}

func (a *Admins) validate() error {
	if len(a.Keys) == 0 || len(a.Keys) > 10 {
		return errors.New("policy: admins: 1 to 10 keys")
	}
	if a.Threshold < 1 || a.Threshold > len(a.Keys) {
		return errors.New("policy: admins: threshold must be between 1 and the number of keys")
	}
	if !reHost.MatchString(a.RPID) || strings.HasPrefix(a.RPID, "*.") {
		return errors.New("policy: admins: bad rp_id")
	}
	u, err := url.Parse(a.Origin)
	if err != nil || u.Scheme != "https" || u.Path != "" || u.RawQuery != "" || u.User != nil {
		return errors.New("policy: admins: origin must be https://host[:port]")
	}
	if h := u.Hostname(); h != a.RPID && !strings.HasSuffix(h, "."+a.RPID) {
		return errors.New("policy: admins: origin is not within rp_id")
	}
	seen := map[string]bool{}
	for _, k := range a.Keys {
		if !reCredID.MatchString(k.ID) || seen[k.ID] {
			return errors.New("policy: admins: bad or repeated key id")
		}
		seen[k.ID] = true
		if _, err := k.publicKey(); err != nil {
			return fmt.Errorf("policy: admins: key %s: %w", k.ID, err)
		}
	}
	return nil
}

func validMode(m string) bool       { return m == "" || m == "enforce" || m == "monitor" }
func validDefault(d string) bool    { return d == "" || d == ActNone || d == ActAsk || d == ActDeny }
func validRuleAction(a string) bool { return Rank(a) >= 0 }

func (p *Packages) validate() error {
	if !validMode(p.Mode) || !validDefault(p.Default) {
		return errors.New("policy: packages: bad mode or default")
	}
	if len(p.Rules) > 5000 {
		return errors.New("policy: packages: more than 5000 rules")
	}
	for i, r := range p.Rules {
		if !ecosystems[r.Eco] || !validRuleAction(r.Action) {
			return fmt.Errorf("policy: packages rule %d: bad eco or action", i)
		}
		if (r.Name == "") == (r.Scope == "") {
			return fmt.Errorf("policy: packages rule %d: set exactly one of name and scope", i)
		}
		if r.Scope != "" && (r.Eco != "npm" || !reNpmScope.MatchString(r.Scope)) {
			return fmt.Errorf("policy: packages rule %d: scope is for npm, as @scope", i)
		}
		if r.Scope != "" && r.Versions != "" {
			return fmt.Errorf("policy: packages rule %d: a scope rule takes no versions", i)
		}
		if r.Versions != "" {
			if _, err := ParseRange(r.Versions); err != nil {
				return fmt.Errorf("policy: packages rule %d: %w", i, err)
			}
		}
	}
	for i, x := range p.IntelExceptions {
		if x.Indicator == "" || x.Action != ActAsk || x.Expires.IsZero() {
			return fmt.Errorf("policy: intel exception %d: needs indicator, action ask and expires", i)
		}
	}
	return nil
}

func (m *MCP) validate() error {
	if !validMode(m.Mode) || !validDefault(m.Default) {
		return errors.New("policy: mcp: bad mode or default")
	}
	if len(m.Servers) > 1000 {
		return errors.New("policy: mcp: more than 1000 servers")
	}
	for i, s := range m.Servers {
		if !validRuleAction(s.Action) || (s.URL == "") == (len(s.Command) == 0) {
			return fmt.Errorf("policy: mcp server %d: set exactly one of url and command, and an action", i)
		}
		if s.URL != "" && !strings.HasPrefix(s.URL, "https://") && !strings.HasPrefix(s.URL, "http://") && !strings.HasPrefix(s.URL, "*://") {
			return fmt.Errorf("policy: mcp server %d: url needs a scheme", i)
		}
		for _, a := range s.Command {
			if a == "" {
				return fmt.Errorf("policy: mcp server %d: empty command word", i)
			}
		}
	}
	return nil
}

func (c *ClaudeCode) validate() error {
	if len(c.PermissionsDeny) > 1000 {
		return errors.New("policy: claude_code: more than 1000 deny rules")
	}
	for _, r := range c.PermissionsDeny {
		if strings.TrimSpace(r) == "" || strings.ContainsAny(r, "\n\r") {
			return errors.New("policy: claude_code: bad deny rule")
		}
	}
	for _, m := range c.StrictKnownMarketplaces {
		if !sources[m.Source] || (m.Repo == "" && m.URL == "") {
			return errors.New("policy: claude_code: marketplace needs source github, git or url, and a repo or url")
		}
	}
	return nil
}

// Fingerprint identifies an admin set: what a sensor pins. Key IDs and
// names are labels and are left out; the threshold, relying party, origin
// and public keys are what matter.
func (a *Admins) Fingerprint() string {
	lines := []string{"aiaiowe-policy-admins-v0", "rp_id=" + a.RPID, "origin=" + a.Origin, fmt.Sprintf("threshold=%d", a.Threshold)}
	var keys []string
	for _, k := range a.Keys {
		keys = append(keys, "key="+k.Alg+":"+k.SPKI)
	}
	sort.Strings(keys)
	sum := sha256.Sum256([]byte(strings.Join(append(lines, keys...), "\n") + "\n"))
	return hex.EncodeToString(sum[:])
}

// Delegation names the online keys that may countersign policies. It is
// signed by a hardware root key with touch and PIN.
type Delegation struct {
	Type       string    `json:"type"`
	Serial     uint64    `json:"serial"`
	Expires    time.Time `json:"expires"`
	PolicyKeys []string  `json:"policy_keys"`
}

func (d *Delegation) validate(now time.Time) error {
	if d.Type != TypeDelegation || d.Serial == 0 || len(d.PolicyKeys) == 0 {
		return errors.New("delegation: bad type, serial or keys")
	}
	if !now.Before(d.Expires) {
		return errors.New("delegation: expired")
	}
	return nil
}
