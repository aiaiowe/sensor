// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package tlog

import (
	"fmt"
	"strings"
)

// Log keys built into the sensor, so they arrive under the root signature of
// a release instead of being trusted on first sight. Each vkey names its log's
// origin, so it is never used for another log. An explicit tlog.log_key in the
// config wins.
var (
	currentKeys = []string{
		"metrics.aiaiowe.uk/ce-log/v1+f397bec4+AXGOWiRhJxg+hTUmU5zJDSx5ZYKSXkXmSRGx1D/E7Mxh",
	}
	// retiredKeys still verify receipts issued before their replacement, and
	// nothing else. Copies of a retired private key may exist, so it is
	// believed only up to the tree size at which it was replaced.
	retiredKeys = []retiredKey{
		{"metrics.aiaiowe.uk/ce-log/v1+24060e3c+AXq2aOJrJ2rnpGj3MRsvJSaSkAbuzE4vZhB2CMMunMP8", 15}, // replaced 2026-12-22
	}
)

type retiredKey struct {
	vkey    string
	maxSize uint64
}

func forOrigin(vkey, origin string) bool { return strings.HasPrefix(vkey, origin+"+") }

// BuiltinKey returns the log key this release pins for origin, or "".
func BuiltinKey(origin string) string {
	for _, k := range currentKeys {
		if forOrigin(k, origin) {
			return k
		}
	}
	return ""
}

// VerifyReceiptHistoric is VerifyReceipt for logKey, or for a retired key of
// the same log if the receipt's checkpoint is from that key's time.
func VerifyReceiptHistoric(r Receipt, logKey string) error {
	err := VerifyReceipt(r, logKey)
	if err == nil {
		return nil
	}
	origin, _, _ := strings.Cut(logKey, "+")
	for _, k := range retiredKeys {
		if !forOrigin(k.vkey, origin) || VerifyReceipt(r, k.vkey) != nil {
			continue
		}
		n, _ := ParseNote(r.Checkpoint) // parsed by VerifyReceipt just now
		if cp, cerr := ParseCheckpoint(n.Body); cerr != nil || cp.Size > k.maxSize {
			return fmt.Errorf("tlog: signed by a key retired at size %d", k.maxSize)
		}
		return nil
	}
	return err
}
