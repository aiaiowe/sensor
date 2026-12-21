// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

// Package store is the local evidence log: an append-only, hash-chained
// JSONL file that stays inside the customer boundary.
//
// v0 scope: hash chain + file permissions 0600. Threshold encryption
// (per-day data key split 2-of-3 by Shamir) and hourly Merkle anchoring are
// the evidence vault v0 milestone and wrap this log without changing its
// chain format. Until then the log is plaintext on the developer's machine,
// at the same trust level as Claude Code's own transcripts in ~/.claude.
package store

import (
	"bufio"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"time"
)

// GenesisHash is the prev_hash of the first record.
const GenesisHash = "0000000000000000000000000000000000000000000000000000000000000000"

// Record is one evidence entry. Salt makes the hash unguessable, so the
// hash can leave the boundary without enabling confirmation attacks on
// short content such as "ls".
type Record struct {
	Seq      uint64          `json:"seq"`
	Time     time.Time       `json:"time"`
	PrevHash string          `json:"prev_hash"`
	Salt     string          `json:"salt"`
	Body     json.RawMessage `json:"body"`
	Hash     string          `json:"hash"`
}

// Log is safe for concurrent use.
type Log struct {
	mu   sync.Mutex
	f    *os.File
	w    *bufio.Writer
	seq  uint64
	prev string
}

// Open opens or creates the log and recovers the chain head.
func Open(path string) (*Log, error) {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return nil, err
	}
	l := &Log{f: f, prev: GenesisHash}
	last, err := lastLine(f)
	if err != nil {
		f.Close()
		return nil, err
	}
	if len(last) > 0 {
		var r Record
		if err := json.Unmarshal(last, &r); err != nil {
			f.Close()
			return nil, fmt.Errorf("store: corrupt tail record: %w", err)
		}
		l.seq, l.prev = r.Seq, r.Hash
	}
	l.w = bufio.NewWriterSize(f, 64<<10)
	return l, nil
}

// Append writes body as the next record and returns its hash.
func (l *Log) Append(body any, now time.Time) (string, error) {
	b, err := json.Marshal(body)
	if err != nil {
		return "", err
	}
	var salt [16]byte
	if _, err := rand.Read(salt[:]); err != nil {
		return "", err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	r := Record{Seq: l.seq + 1, Time: now.UTC(), PrevHash: l.prev, Salt: hex.EncodeToString(salt[:]), Body: b}
	r.Hash = HashRecord(&r)
	line, err := json.Marshal(&r)
	if err != nil {
		return "", err
	}
	if _, err := l.w.Write(append(line, '\n')); err != nil {
		return "", err
	}
	l.seq, l.prev = r.Seq, r.Hash
	return r.Hash, nil
}

// Head returns the sequence number and hash of the last record (0 and
// GenesisHash for an empty log).
func (l *Log) Head() (uint64, string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.seq, l.prev
}

// Sync flushes buffered records to disk. The sensor calls it every second
// and on shutdown, trading at most one second of evidence on a crash for
// keeping fsync off the inline decision path.
func (l *Log) Sync() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := l.w.Flush(); err != nil {
		return err
	}
	return l.f.Sync()
}

// Close flushes and closes the log.
func (l *Log) Close() error {
	err := l.Sync()
	if cerr := l.f.Close(); err == nil {
		err = cerr
	}
	return err
}

// HashRecord computes the chain hash over every field except Hash, in a
// fixed, length-prefixed encoding (not JSON) so it is stable across
// encoders.
func HashRecord(r *Record) string {
	h := sha256.New()
	field := func(b []byte) {
		var n [8]byte
		for i := 0; i < 8; i++ {
			n[i] = byte(uint64(len(b)) >> (56 - 8*i))
		}
		h.Write(n[:])
		h.Write(b)
	}
	field([]byte("aiaiowe.evidence.v0"))
	field([]byte(fmt.Sprintf("%d", r.Seq)))
	field([]byte(r.Time.UTC().Format(time.RFC3339Nano)))
	field([]byte(r.PrevHash))
	field([]byte(r.Salt))
	field(r.Body)
	return hex.EncodeToString(h.Sum(nil))
}

// Verify walks a log and checks every link. It returns the number of
// records checked and the first error found.
func Verify(rd io.Reader) (uint64, error) {
	sc := bufio.NewScanner(rd)
	sc.Buffer(make([]byte, 1<<20), 16<<20)
	prev, n := GenesisHash, uint64(0)
	for sc.Scan() {
		var r Record
		if err := json.Unmarshal(sc.Bytes(), &r); err != nil {
			return n, fmt.Errorf("record %d: %w", n+1, err)
		}
		if r.Seq != n+1 {
			return n, fmt.Errorf("record %d: sequence gap (got %d)", n+1, r.Seq)
		}
		if r.PrevHash != prev {
			return n, fmt.Errorf("record %d: broken chain", r.Seq)
		}
		if HashRecord(&r) != r.Hash {
			return n, fmt.Errorf("record %d: hash mismatch", r.Seq)
		}
		prev, n = r.Hash, r.Seq
	}
	return n, sc.Err()
}

func lastLine(f *os.File) ([]byte, error) {
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	size := st.Size()
	if size == 0 {
		return nil, nil
	}
	const chunk = 64 << 10
	var buf []byte
	for off := size; off > 0; {
		n := int64(chunk)
		if off < n {
			n = off
		}
		off -= n
		b := make([]byte, n)
		if _, err := f.ReadAt(b, off); err != nil && !errors.Is(err, io.EOF) {
			return nil, err
		}
		buf = append(b, buf...)
		end := len(buf)
		for end > 0 && buf[end-1] == '\n' {
			end--
		}
		for i := end - 1; i >= 0; i-- {
			if buf[i] == '\n' {
				return buf[i+1 : end], nil
			}
		}
		if off == 0 {
			return buf[:end], nil
		}
	}
	return nil, nil
}
