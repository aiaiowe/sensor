// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package watch

import (
	"encoding/hex"
	"encoding/json"
	"fmt"

	"github.com/aiaiowe/sensor/internal/store"
	"github.com/aiaiowe/sensor/internal/tlog"
)

// Chain checks the evidence log record by record. The hashes alone find a
// record that was changed, taken out or damaged. They hold no secret, so
// somebody who rewrites the whole file gets them right again. The anchors find
// that: they are chain heads that the transparency log has signed for.
type Chain struct {
	Records uint64 // the number of the last record
	Matched int    // anchors that fit this log
	Broken  int    // faults found
	First   string // the first fault, in words

	prev   string
	hashes map[uint64][32]byte
	seen   map[tlog.Anchor]bool
}

// Status is what a Chain has found so far. It is safe to hand to another goroutine.
type Status struct {
	Records         uint64
	Matched, Broken int
	First           string
}

func (c *Chain) Status() Status { return Status{c.Records, c.Matched, c.Broken, c.First} }

func (c *Chain) fault(format string, a ...any) {
	if c.Broken++; c.Broken == 1 {
		c.First = fmt.Sprintf(format, a...)
	}
}

// Add takes the next line of the log, from the first line on.
func (c *Chain) Add(line []byte) {
	if c.hashes == nil {
		c.hashes, c.prev = map[uint64][32]byte{}, store.GenesisHash
	}
	var r store.Record
	if err := json.Unmarshal(line, &r); err != nil {
		c.fault("The line after record %d cannot be read.", c.Records)
		return
	}
	switch {
	case store.HashRecord(&r) != r.Hash:
		c.fault("Record %d was changed or damaged after it was written.", r.Seq)
	case r.Seq <= c.Records:
		c.fault("After record %d comes record %d: the log was replaced, or records were put in.", c.Records, r.Seq)
	case r.Seq != c.Records+1:
		c.fault("Records are missing between %d and %d.", c.Records, r.Seq)
	case r.PrevHash != c.prev:
		c.fault("Record %d does not follow from the one before it.", r.Seq)
	}
	// Go on from here, so that one fault counts once.
	c.Records, c.prev = r.Seq, r.Hash
	var h [32]byte
	if b, err := hex.DecodeString(r.Hash); err == nil {
		copy(h[:], b)
	}
	c.hashes[r.Seq] = h
}

// Anchors compares the log with what was anchored. Call it with receipts that
// were read before the log was: the sensor anchors only what it has written.
func (c *Chain) Anchors(as []tlog.Anchor) {
	if c.seen == nil {
		c.seen = map[tlog.Anchor]bool{}
	}
	for _, a := range as {
		if a.Seq == 0 || c.seen[a] {
			continue
		}
		c.seen[a] = true
		h, ok := c.hashes[a.Seq]
		switch {
		case !ok && a.Seq > c.Records:
			c.fault("The log ends at record %d, but record %d was anchored: the end was cut off.", c.Records, a.Seq)
		case !ok:
			c.fault("Record %d was anchored, and is missing.", a.Seq)
		case hex.EncodeToString(h[:]) != a.Head:
			c.fault("Record %d is not the one that was anchored: the log was rewritten.", a.Seq)
		default:
			c.Matched++
		}
	}
}
