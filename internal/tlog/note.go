// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package tlog

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Key types from C2SP signed-note and tlog-cosignature.
const (
	algEd25519     = 0x01
	algCosignature = 0x04
)

// Checkpoint is a C2SP tlog-checkpoint body.
type Checkpoint struct {
	Origin string
	Size   uint64
	Root   Hash
}

// Body is the checkpoint's note text, ending in a newline.
func (c Checkpoint) Body() string {
	return fmt.Sprintf("%s\n%d\n%s\n", c.Origin, c.Size, base64.StdEncoding.EncodeToString(c.Root[:]))
}

// ParseCheckpoint reads a checkpoint body (extension lines are refused:
// this log has none).
func ParseCheckpoint(body string) (Checkpoint, error) {
	lines := strings.Split(body, "\n")
	if len(lines) != 4 || lines[3] != "" || lines[0] == "" {
		return Checkpoint{}, errors.New("tlog: malformed checkpoint")
	}
	n, err := strconv.ParseUint(lines[1], 10, 64)
	if err != nil || strconv.FormatUint(n, 10) != lines[1] {
		return Checkpoint{}, errors.New("tlog: malformed checkpoint size")
	}
	r, err := base64.StdEncoding.DecodeString(lines[2])
	if err != nil || len(r) != 32 {
		return Checkpoint{}, errors.New("tlog: malformed checkpoint root")
	}
	c := Checkpoint{Origin: lines[0], Size: n}
	copy(c.Root[:], r)
	return c, nil
}

// Verifier is a named Ed25519 key, either the log's (signed-note) or a
// witness's (cosignature/v1).
type Verifier struct {
	Name     string
	Key      ed25519.PublicKey
	Cosigner bool
}

func (v Verifier) alg() byte {
	if v.Cosigner {
		return algCosignature
	}
	return algEd25519
}

// KeyID is SHA-256(name || "\n" || alg || key)[:4].
func (v Verifier) KeyID() [4]byte {
	h := sha256.New()
	h.Write([]byte(v.Name + "\n"))
	h.Write([]byte{v.alg()})
	h.Write(v.Key)
	var id [4]byte
	copy(id[:], h.Sum(nil))
	return id
}

// String is the vkey encoding: name+hex(keyID)+base64(alg || key).
func (v Verifier) String() string {
	id := v.KeyID()
	return v.Name + "+" + hex.EncodeToString(id[:]) + "+" + base64.StdEncoding.EncodeToString(append([]byte{v.alg()}, v.Key...))
}

// ParseVerifier reads a vkey.
func ParseVerifier(s string) (Verifier, error) {
	parts := strings.SplitN(s, "+", 3)
	if len(parts) != 3 || !validName(parts[0]) {
		return Verifier{}, errors.New("tlog: malformed verifier key")
	}
	raw, err := base64.StdEncoding.DecodeString(parts[2])
	if err != nil || len(raw) != 1+ed25519.PublicKeySize || (raw[0] != algEd25519 && raw[0] != algCosignature) {
		return Verifier{}, errors.New("tlog: unsupported verifier key")
	}
	v := Verifier{Name: parts[0], Key: ed25519.PublicKey(raw[1:]), Cosigner: raw[0] == algCosignature}
	id := v.KeyID()
	if parts[1] != hex.EncodeToString(id[:]) {
		return Verifier{}, errors.New("tlog: verifier key ID mismatch")
	}
	return v, nil
}

func validName(s string) bool {
	return s != "" && !strings.ContainsAny(s, "+ \n\t") && strings.TrimSpace(s) == s
}

const dash = "\u2014 " // "— ", the signature line prefix

// SignLine signs body as the log: "— name base64(keyID || sig)\n".
func SignLine(body, name string, priv ed25519.PrivateKey) string {
	v := Verifier{Name: name, Key: priv.Public().(ed25519.PublicKey)}
	id := v.KeyID()
	sig := ed25519.Sign(priv, []byte(body))
	return dash + name + " " + base64.StdEncoding.EncodeToString(append(id[:], sig...)) + "\n"
}

func cosignedMessage(body string, ts uint64) []byte {
	return []byte("cosignature/v1\ntime " + strconv.FormatUint(ts, 10) + "\n" + body)
}

// CosignLine signs a checkpoint body as a witness (tlog-cosignature v1).
func CosignLine(body, name string, priv ed25519.PrivateKey, now time.Time) string {
	v := Verifier{Name: name, Key: priv.Public().(ed25519.PublicKey), Cosigner: true}
	id := v.KeyID()
	ts := uint64(now.Unix())
	var tsb [8]byte
	binary.BigEndian.PutUint64(tsb[:], ts)
	sig := ed25519.Sign(priv, cosignedMessage(body, ts))
	val := append(append(id[:], tsb[:]...), sig...)
	return dash + name + " " + base64.StdEncoding.EncodeToString(val) + "\n"
}

// Note is a parsed signed note.
type Note struct {
	Body  string
	Lines []string // signature lines, each without the trailing newline
}

// ParseNote splits a signed note into its text and signature lines.
func ParseNote(note string) (Note, error) {
	i := strings.LastIndex(note, "\n\n")
	if i < 0 || !strings.HasSuffix(note, "\n") || len(note) > 1<<16 {
		return Note{}, errors.New("tlog: malformed note")
	}
	n := Note{Body: note[:i+1]}
	for _, l := range strings.Split(strings.TrimSuffix(note[i+2:], "\n"), "\n") {
		if !strings.HasPrefix(l, dash) {
			return Note{}, errors.New("tlog: malformed signature line")
		}
		n.Lines = append(n.Lines, l)
	}
	if len(n.Lines) == 0 {
		return Note{}, errors.New("tlog: unsigned note")
	}
	return n, nil
}

func (n Note) find(v Verifier) ([]byte, bool) {
	id := v.KeyID()
	for _, l := range n.Lines {
		rest := strings.TrimPrefix(l, dash)
		sp := strings.LastIndexByte(rest, ' ')
		if sp < 0 || rest[:sp] != v.Name {
			continue
		}
		raw, err := base64.StdEncoding.DecodeString(rest[sp+1:])
		if err != nil || len(raw) < 4 || !bytes.Equal(raw[:4], id[:]) {
			continue
		}
		return raw[4:], true
	}
	return nil, false
}

// Verify checks the log's signature on the note.
func (n Note) Verify(v Verifier) error {
	sig, ok := n.find(v)
	if !ok || v.Cosigner || len(sig) != ed25519.SignatureSize || !ed25519.Verify(v.Key, []byte(n.Body), sig) {
		return errors.New("tlog: no valid signature by " + v.Name)
	}
	return nil
}

// VerifyCosignature checks a witness cosignature and returns its time.
func (n Note) VerifyCosignature(v Verifier) (time.Time, error) {
	raw, ok := n.find(v)
	if !ok || !v.Cosigner || len(raw) != 8+ed25519.SignatureSize {
		return time.Time{}, errors.New("tlog: no cosignature by " + v.Name)
	}
	ts := binary.BigEndian.Uint64(raw[:8])
	if !ed25519.Verify(v.Key, cosignedMessage(n.Body, ts), raw[8:]) {
		return time.Time{}, errors.New("tlog: bad cosignature by " + v.Name)
	}
	return time.Unix(int64(ts), 0).UTC(), nil
}
