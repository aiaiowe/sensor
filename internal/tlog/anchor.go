// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package tlog

import (
	"encoding/json"
	"errors"
	"regexp"
	"time"
)

// AnchorVersion is the v field of every anchor.
const AnchorVersion = "aiaiowe.anchor.v1"

// Anchor is one log entry: a sensor's evidence-chain head at the end of an
// hour. It is the whole of what a sensor puts in the log. Head is the hash
// of a salted chain record, so it reveals nothing about the evidence; Seq
// is the record count.
type Anchor struct {
	V      string `json:"v"`
	Sensor string `json:"sensor"`
	Hour   string `json:"hour"` // RFC 3339, UTC, on the hour
	Head   string `json:"head"` // 64 lowercase hex
	Seq    uint64 `json:"seq"`
}

var (
	reSensor = regexp.MustCompile(`^s_[a-z0-9]{16,32}$`)
	reHex64  = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// Validate checks every field's shape.
func (a Anchor) Validate() error {
	t, err := time.Parse(time.RFC3339, a.Hour)
	switch {
	case a.V != AnchorVersion:
		return errors.New("tlog: anchor version")
	case !reSensor.MatchString(a.Sensor):
		return errors.New("tlog: anchor sensor")
	case err != nil || !t.Equal(t.Truncate(time.Hour)) || t.UTC().Format(time.RFC3339) != a.Hour:
		return errors.New("tlog: anchor hour must be RFC 3339 UTC on the hour")
	case !reHex64.MatchString(a.Head):
		return errors.New("tlog: anchor head")
	}
	return nil
}

// Encode is the canonical form whose LeafHash goes in the tree.
func (a Anchor) Encode() []byte {
	b, _ := json.Marshal(a)
	return b
}

// ParseAnchor accepts only the canonical encoding of a valid anchor.
func ParseAnchor(b []byte) (Anchor, error) {
	var a Anchor
	if err := json.Unmarshal(b, &a); err != nil {
		return Anchor{}, errors.New("tlog: anchor is not JSON")
	}
	if err := a.Validate(); err != nil {
		return Anchor{}, err
	}
	if string(a.Encode()) != string(b) {
		return Anchor{}, errors.New("tlog: anchor is not in canonical form")
	}
	return a, nil
}

// WitnessName is the cosigner name for a sensor key: it identifies the key
// without naming the sensor or its tenant.
func WitnessName(pub []byte) string {
	h := LeafHash(append([]byte("aiaiowe.witness.v1\x00"), pub...))
	return "aiaiowe-witness-" + hexs(h[:8])
}

func hexs(b []byte) string {
	const d = "0123456789abcdef"
	out := make([]byte, 2*len(b))
	for i, c := range b {
		out[2*i], out[2*i+1] = d[c>>4], d[c&15]
	}
	return string(out)
}

// SignContext prefixes the signed request messages of the log API, so a
// signature made for egress upload can never be replayed here.
const SignContext = "aiaiowe-log-v1"
