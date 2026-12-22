// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package tlog

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"time"
)

// Finding rule IDs raised by the witness.
const (
	RuleSplitView   = "aiw.log.split_view"    // checkpoint not consistent with one we saw
	RuleRollback    = "aiw.log.rollback"      // checkpoint smaller than one we saw
	RuleKeyChanged  = "aiw.log.key_changed"   // log key differs from the pinned one
	RuleBadSig      = "aiw.log.bad_signature" // checkpoint not signed by the log key
	RuleNotIncluded = "aiw.log.not_included"  // our anchor missing or proof fails
)

// Witness anchors this sensor's evidence head every hour, checks each new
// checkpoint against the last one it accepted, proves its own anchors are
// in the tree, and cosigns what it checked.
type Witness struct {
	Client    *Client
	Origin    string // expected checkpoint origin, e.g. metrics.aiaiowe.uk/ce-log/v1
	PinnedKey string // vkey from config or this release; empty = trust on first use
	StatePath string // witness state (JSON)
	Receipts  string // inclusion receipts (JSONL), kept for auditors
	Head      func() (seq uint64, hash string, err error)
	Finding   func(rule, detail string)
	Log       *slog.Logger
	Now       func() time.Time
}

// State is what the witness remembers between runs.
type State struct {
	LogKey   string    `json:"log_key"`
	Size     uint64    `json:"size"`
	Root     string    `json:"root"` // base64
	LastHour string    `json:"last_hour"`
	Pending  []Pending `json:"pending"`
	Included uint64    `json:"included"`
	Halted   string    `json:"halted,omitempty"` // set on split view: stop cosigning
}

// Pending is an anchor not yet proven included.
type Pending struct {
	Index  uint64 `json:"index"`
	Leaf   string `json:"leaf"` // hex
	Hour   string `json:"hour"`
	Tries  int    `json:"tries"`
	Anchor string `json:"anchor"` // canonical JSON
}

// Receipt proves one anchor's inclusion under a checkpoint the sensor
// verified and cosigned.
type Receipt struct {
	Anchor     json.RawMessage `json:"anchor"`
	Index      uint64          `json:"index"`
	Checkpoint string          `json:"checkpoint"` // signed note body + log signature
	Proof      []string        `json:"proof"`      // base64
}

func (w *Witness) now() time.Time {
	if w.Now != nil {
		return w.Now()
	}
	return time.Now()
}

func (w *Witness) load() (*State, error) {
	b, err := os.ReadFile(w.StatePath)
	if errors.Is(err, os.ErrNotExist) {
		return &State{}, nil
	}
	if err != nil {
		return nil, err
	}
	var s State
	if err := json.Unmarshal(b, &s); err != nil {
		return nil, fmt.Errorf("tlog: witness state: %w", err)
	}
	return &s, nil
}

func (w *Witness) save(s *State) error {
	b, _ := json.MarshalIndent(s, "", " ")
	tmp := w.StatePath + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, w.StatePath)
}

func (w *Witness) finding(rule, detail string) {
	if w.Finding != nil {
		w.Finding(rule, detail)
	}
}

// Run steps every interval until ctx ends.
func (w *Witness) Run(ctx context.Context, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		if err := w.Step(ctx); err != nil && w.Log != nil {
			w.Log.Warn("transparency log step", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// Step does one round: anchor (once per hour), check the checkpoint,
// prove pending anchors, cosign.
func (w *Witness) Step(ctx context.Context) error {
	s, err := w.load()
	if err != nil {
		return err
	}
	defer func() {
		if err := w.save(s); err != nil && w.Log != nil {
			w.Log.Error("witness state save", "err", err)
		}
	}()

	// 1. Anchor the evidence head once per hour (the previous full hour).
	hour := w.now().UTC().Truncate(time.Hour).Format(time.RFC3339)
	if s.LastHour != hour {
		seq, head, err := w.Head()
		if err != nil {
			return err
		}
		a := Anchor{V: AnchorVersion, Sensor: w.Client.SensorID, Hour: hour, Head: head, Seq: seq}
		// A failed append is retried next step; it must not stop the
		// checkpoint checks below.
		if idx, err := w.Client.Append(ctx, a); err != nil {
			if w.Log != nil {
				w.Log.Warn("transparency log anchor", "hour", hour, "err", err)
			}
		} else {
			lh := LeafHash(a.Encode())
			s.Pending = append(s.Pending, Pending{Index: idx, Leaf: hex.EncodeToString(lh[:]), Hour: hour, Anchor: string(a.Encode())})
			s.LastHour = hour
		}
	}

	// 2. The log key: pinned, or first use.
	vkey := w.PinnedKey
	if vkey == "" {
		vkey = s.LogKey
	}
	if vkey == "" {
		k, err := w.Client.VerifierKey(ctx)
		if err != nil {
			return err
		}
		vkey = k
	}
	v, err := ParseVerifier(vkey)
	if err != nil || v.Cosigner || v.Name != w.Origin {
		return fmt.Errorf("tlog: log key %q unusable for origin %s", vkey, w.Origin)
	}
	if s.LogKey != "" && s.LogKey != vkey {
		w.finding(RuleKeyChanged, "log key changed from "+s.LogKey+" to "+vkey)
	}
	s.LogKey = vkey

	// 3. Check the new checkpoint.
	raw, err := w.Client.Checkpoint(ctx)
	if err != nil {
		return err
	}
	note, err := ParseNote(raw)
	if err == nil {
		err = note.Verify(v)
	}
	if err != nil {
		w.finding(RuleBadSig, err.Error())
		return err
	}
	cp, err := ParseCheckpoint(note.Body)
	if err != nil || cp.Origin != w.Origin {
		w.finding(RuleBadSig, "checkpoint origin or format wrong")
		return errors.New("tlog: bad checkpoint")
	}
	if s.Halted != "" {
		return errors.New("tlog: witness halted after " + s.Halted + "; investigate, then delete the state file")
	}
	if s.Root != "" {
		old, _ := base64.StdEncoding.DecodeString(s.Root)
		var oldRoot Hash
		copy(oldRoot[:], old)
		switch {
		case cp.Size < s.Size:
			s.Halted = RuleRollback
			w.finding(RuleRollback, fmt.Sprintf("checkpoint size %d is smaller than %d seen before", cp.Size, s.Size))
			return errors.New("tlog: rollback")
		case cp.Size == s.Size && cp.Root != oldRoot:
			s.Halted = RuleSplitView
			w.finding(RuleSplitView, fmt.Sprintf("two roots for size %d", cp.Size))
			return errors.New("tlog: split view")
		case cp.Size > s.Size:
			p, err := w.Client.ConsistencyProof(ctx, s.Size, cp.Size)
			if err != nil {
				return err
			}
			if err := VerifyConsistency(s.Size, cp.Size, oldRoot, cp.Root, p); err != nil {
				s.Halted = RuleSplitView
				w.finding(RuleSplitView, fmt.Sprintf("size %d is not an extension of size %d", cp.Size, s.Size))
				return errors.New("tlog: split view")
			}
		}
	}
	s.Size, s.Root = cp.Size, base64.StdEncoding.EncodeToString(cp.Root[:])

	// 4. Prove our pending anchors.
	var still []Pending
	for _, p := range s.Pending {
		if p.Index >= cp.Size {
			p.Tries++
			if p.Tries == 24 { // checkpoints every 5 minutes: 24 tries ~ 2 hours
				w.finding(RuleNotIncluded, fmt.Sprintf("anchor %d for %s not in any checkpoint after 24 checks", p.Index, p.Hour))
			}
			still = append(still, p)
			continue
		}
		proof, err := w.Client.InclusionProof(ctx, p.Index, cp.Size)
		lb, _ := hex.DecodeString(p.Leaf)
		var leaf Hash
		copy(leaf[:], lb)
		if err == nil {
			err = VerifyInclusion(leaf, p.Index, cp.Size, proof, cp.Root)
		}
		if err != nil {
			w.finding(RuleNotIncluded, fmt.Sprintf("anchor %d for %s: %v", p.Index, p.Hour, err))
			still = append(still, p)
			continue
		}
		if err := w.receipt(p, raw, proof); err != nil {
			return err
		}
		s.Included++
	}
	s.Pending = still

	// 5. Cosign what we checked (an empty tree has nothing to witness).
	if cp.Size == 0 {
		return nil
	}
	pub := w.Client.Key.Public().(ed25519.PublicKey)
	line := CosignLine(note.Body, WitnessName(pub), w.Client.Key, w.now())
	return w.Client.Cosign(ctx, cp.Size, line)
}

func (w *Witness) receipt(p Pending, note string, proof []Hash) error {
	if w.Receipts == "" {
		return nil
	}
	ps := make([]string, len(proof))
	for i, h := range proof {
		ps[i] = base64.StdEncoding.EncodeToString(h[:])
	}
	b, _ := json.Marshal(Receipt{Anchor: json.RawMessage(p.Anchor), Index: p.Index, Checkpoint: note, Proof: ps})
	if err := os.MkdirAll(filepath.Dir(w.Receipts), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(w.Receipts, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.Write(append(b, '\n'))
	return err
}

// VerifyReceipt checks a stored receipt offline against the log key.
func VerifyReceipt(r Receipt, logKey string) error {
	v, err := ParseVerifier(logKey)
	if err != nil {
		return err
	}
	n, err := ParseNote(r.Checkpoint)
	if err != nil {
		return err
	}
	if err := n.Verify(v); err != nil {
		return err
	}
	cp, err := ParseCheckpoint(n.Body)
	if err != nil {
		return err
	}
	if _, err := ParseAnchor(r.Anchor); err != nil {
		return err
	}
	proof := make([]Hash, len(r.Proof))
	for i, s := range r.Proof {
		b, err := base64.StdEncoding.DecodeString(s)
		if err != nil || len(b) != 32 {
			return errors.New("tlog: malformed receipt proof")
		}
		copy(proof[i][:], b)
	}
	return VerifyInclusion(LeafHash(r.Anchor), r.Index, cp.Size, proof, cp.Root)
}
