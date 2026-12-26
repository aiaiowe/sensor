// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

// Package intel loads, verifies and matches the AIAIOWE threat-intelligence
// feed: AV-style definitions for AI agents, pulled by the sensor and matched
// locally. No lookup ever leaves the machine at decision time.
//
// A feed directory holds three signed documents, each with a detached
// OpenSSH signature (FILE.sig):
//
//	delegation.json  which keys may sign feeds and timestamps; signed by a
//	                 hardware root key (PIN + touch), rarely changed
//	timestamp.json   the current feed serial and hash; re-signed hourly by
//	                 an online key and valid for 24 hours (stops freeze)
//	feed.json        the indicators; signed by the feed key at release
//
// Serials never go down (stops rollback). The format is documented in
// docs/intel.md. The format and this code are open (AGPL); the data in a
// feed is licensed separately.
package intel

import (
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"regexp"
	"strings"
	"time"
)

// Document types and signature namespaces.
const (
	DelegationType = "aiaiowe.intel.delegation.v0"
	TimestampType  = "aiaiowe.intel.timestamp.v0"
	FeedType       = "aiaiowe.intel.feed.v0"

	NamespaceDelegation = "aiaiowe-intel-delegation"
	NamespaceTimestamp  = "aiaiowe-intel-timestamp"
	NamespaceFeed       = "aiaiowe-intel-feed"
)

// Delegation names the online keys. Only a root key may sign it.
type Delegation struct {
	Type          string    `json:"type"`
	Serial        uint64    `json:"serial"`
	Expires       time.Time `json:"expires"`
	FeedKeys      []string  `json:"feed_keys"`
	TimestampKeys []string  `json:"timestamp_keys"`
}

// Timestamp pins the current feed. It is short-lived by design.
type Timestamp struct {
	Type             string    `json:"type"`
	Serial           uint64    `json:"serial"`
	DelegationSerial uint64    `json:"delegation_serial"`
	FeedSHA256       string    `json:"feed_sha256"`
	Expires          time.Time `json:"expires"`
}

// Feed is one release of the indicator set.
type Feed struct {
	Type   string    `json:"type"`
	Serial uint64    `json:"serial"`
	Issued time.Time `json:"issued"`
	Tier   string    `json:"tier"` // community or network
	// Salt is mixed into hashed indicators (match_form "hashed").
	Salt       string      `json:"salt,omitempty"`
	Indicators []Indicator `json:"indicators"`
}

// Indicator is one published threat indicator. Types the sensor does not
// match yet are kept and counted, so older sensors accept newer feeds.
type Indicator struct {
	ID         string    `json:"id"`
	Type       string    `json:"type"`
	MatchForm  string    `json:"match_form"` // plain or hashed
	Match      Match     `json:"match"`
	Action     string    `json:"action"` // record, ask or deny
	Severity   int       `json:"severity"`
	Confidence int       `json:"confidence"`
	ATLAS      []string  `json:"atlas,omitempty"`
	FirstSeen  string    `json:"first_seen,omitempty"`
	LastSeen   string    `json:"last_seen,omitempty"`
	Expires    time.Time `json:"expires,omitzero"`
	Tenants    string    `json:"tenants_bucket,omitempty"`
	Source     string    `json:"source_class,omitempty"`
	TLP        string    `json:"tlp,omitempty"`
	Revoked    bool      `json:"revoked,omitempty"`
}

// Match holds the type-specific fields. Plain indicators set the readable
// fields; hashed ones set SHA256 only (see HashValue).
type Match struct {
	Host      string   `json:"host,omitempty"`    // dest: host and its subdomains
	IPCIDR    string   `json:"ip_cidr,omitempty"` // dest
	Ecosystem string   `json:"ecosystem,omitempty"`
	Name      string   `json:"name,omitempty"`     // package, or an extension's publisher.name
	Versions  []string `json:"versions,omitempty"` // package, extension; empty means all
	SHA256    string   `json:"sha256,omitempty"`   // hashed form, or a content hash
}

// Indicator types. This sensor version matches dest, package and extension,
// and the types in system.go.
const (
	TypeDest        = "dest"
	TypePackage     = "package"
	TypeExtension   = "extension"
	TypeMCPServer   = "mcp_server"
	TypeAgentConfig = "agent_config"
	TypeInjection   = "injection"
	TypeSequence    = "sequence"
	TypeUsage       = "usage"
)

var knownTypes = map[string]bool{TypeDest: true, TypePackage: true, TypeExtension: true, TypeMCPServer: true,
	TypeAgentConfig: true, TypeInjection: true, TypeSequence: true, TypeUsage: true,
	TypeSystemPackage: true, TypeSystemPackageFixed: true, TypeBaseImageOld: true, TypeBaseImageCurrent: true}

// Ecosystems whose install commands the sensor recognises.
var Ecosystems = map[string]bool{"npm": true, "pypi": true, "go": true, "cargo": true, "rubygems": true}

var (
	reULID = regexp.MustCompile(`^[0-9A-HJKMNP-TV-Z]{26}$`)
	reHex  = regexp.MustCompile(`^[0-9a-f]{64}$`)
	reHost = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,62}\.)*[a-z0-9-]{1,63}$`)
)

func (d *Delegation) validate(now time.Time) error {
	if d.Type != DelegationType {
		return fmt.Errorf("delegation: type %q", d.Type)
	}
	if d.Serial == 0 || len(d.FeedKeys) == 0 || len(d.TimestampKeys) == 0 {
		return errors.New("delegation: serial and both key lists are required")
	}
	if !now.Before(d.Expires) {
		return fmt.Errorf("delegation: expired at %s", d.Expires.Format(time.RFC3339))
	}
	return nil
}

func (t *Timestamp) validate() error {
	if t.Type != TimestampType {
		return fmt.Errorf("timestamp: type %q", t.Type)
	}
	if t.Serial == 0 || t.DelegationSerial == 0 || !reHex.MatchString(t.FeedSHA256) {
		return errors.New("timestamp: serial, delegation_serial and feed_sha256 are required")
	}
	return nil
}

func (f *Feed) validate() error {
	if f.Type != FeedType {
		return fmt.Errorf("feed: type %q", f.Type)
	}
	if f.Serial == 0 {
		return errors.New("feed: serial is required")
	}
	if f.Tier != "community" && f.Tier != "network" {
		return fmt.Errorf("feed: tier %q", f.Tier)
	}
	if f.Salt != "" && !reHex.MatchString(f.Salt) {
		return errors.New("feed: salt must be 64 lowercase hex")
	}
	seen := map[string]bool{}
	for i := range f.Indicators {
		in := &f.Indicators[i]
		if err := in.validate(f.Salt != ""); err != nil {
			return fmt.Errorf("feed: indicator %d (%s): %w", i, in.ID, err)
		}
		if seen[in.ID] {
			return fmt.Errorf("feed: duplicate indicator id %s", in.ID)
		}
		seen[in.ID] = true
	}
	return nil
}

func (in *Indicator) validate(haveSalt bool) error {
	if !reULID.MatchString(in.ID) {
		return errors.New("id must be a ULID")
	}
	if in.Type == "" {
		return errors.New("type is required")
	}
	switch in.Action {
	case "record", "ask", "deny":
	default:
		return fmt.Errorf("action %q", in.Action)
	}
	if in.Severity < 0 || in.Severity > 100 || in.Confidence < 0 || in.Confidence > 100 {
		return errors.New("severity and confidence must be 0 to 100")
	}
	if !knownTypes[in.Type] {
		return nil // a newer type: kept, counted, not matched
	}
	m := in.Match
	switch in.Type {
	case TypeSystemPackage, TypeSystemPackageFixed, TypeBaseImageOld, TypeBaseImageCurrent:
		if why := validSystem(in); why != "" {
			return errors.New(in.Type + " " + why)
		}
		return nil
	}
	switch in.MatchForm {
	case "hashed":
		if !haveSalt {
			return errors.New("hashed indicator in a feed with no salt")
		}
		if !reHex.MatchString(m.SHA256) || m.Host != "" || m.IPCIDR != "" || m.Name != "" {
			return errors.New("hashed indicators carry sha256 only")
		}
		if in.Type == TypePackage && !Ecosystems[m.Ecosystem] {
			return fmt.Errorf("ecosystem %q", m.Ecosystem)
		}
		return nil
	case "plain":
	default:
		return fmt.Errorf("match_form %q", in.MatchForm)
	}
	switch in.Type {
	case TypeDest:
		switch {
		case m.Host != "" && m.IPCIDR == "":
			if m.Host != strings.ToLower(m.Host) || !reHost.MatchString(m.Host) || !strings.Contains(m.Host, ".") {
				return errors.New("dest host must be a lowercase DNS name")
			}
		case m.IPCIDR != "" && m.Host == "":
			if _, _, err := net.ParseCIDR(m.IPCIDR); err != nil {
				return errors.New("dest ip_cidr is not a CIDR")
			}
		default:
			return errors.New("dest needs exactly one of host or ip_cidr")
		}
	case TypePackage:
		if !Ecosystems[m.Ecosystem] || m.Name == "" || m.Name != NormalizePackage(m.Ecosystem, m.Name) {
			return errors.New("package needs a known ecosystem and a normalised name")
		}
	case TypeExtension:
		// A marketplace this version does not know is kept and counted.
		if m.Ecosystem == "" || !reExtension.MatchString(m.Name) {
			return errors.New("extension needs a marketplace and a lower-case publisher.name")
		}
	default:
		if m.SHA256 != "" && !reHex.MatchString(m.SHA256) {
			return errors.New("sha256 must be 64 lowercase hex")
		}
	}
	return nil
}

// HashValue is the hashed form of a matchable value: SHA-256 over the feed
// salt and the canonical key, for example "dest:host:evil.example" or
// "package:npm:left-pad". It hides the list from casual copying; it is not
// a secret, since anyone with the feed can test a guess.
func HashValue(saltHex, key string) string {
	salt, _ := hex.DecodeString(saltHex)
	return sha256Hex(append(salt, key...))
}
