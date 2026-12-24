// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package rules

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"time"
)

// What became of a script, in local evidence.
const (
	scriptJudged     = "judged"
	scriptCut        = "judged_part" // the start and the end of a long file, or what the time allowed
	scriptBinary     = "binary"
	scriptUnreadable = "unreadable"
	scriptSkipped    = "skipped" // over a limit, or in a folder macOS guards
	scriptMissing    = "missing"
)

// A longer file is read at its start and its end.
const (
	maxScriptBytes = 256 << 10
	maxScriptTail  = 64 << 10
)

var homeDir, _ = os.UserHomeDir()

// scriptReads bounds how many reads may hang at once, on a dead network
// drive for example.
var scriptReads = make(chan struct{}, 8)

// readScript returns the start of the file at p and what became of it. It
// gives up after limit: a file system may hang, and the decision may not.
// named says that an interpreter was told to run the file.
func readScript(p string, named bool, skip func(string) bool, limit time.Duration) ([]byte, string) {
	type result struct {
		b     []byte
		state string
	}
	select {
	case scriptReads <- struct{}{}:
	default:
		return nil, scriptUnreadable
	}
	done := make(chan result, 1)
	go func() {
		defer func() { <-scriptReads }()
		b, state := readFile(p, named, skip)
		done <- result{b, state}
	}()
	t := time.NewTimer(limit)
	defer t.Stop()
	select {
	case r := <-done:
		return r.b, r.state
	case <-t.C:
		return nil, scriptUnreadable
	}
}

func readFile(p string, named bool, skip func(string) bool) ([]byte, string) {
	real, err := filepath.EvalSymlinks(p)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, scriptMissing
	} else if err != nil {
		return nil, scriptUnreadable
	}
	if skip != nil && skip(real) {
		return nil, scriptSkipped
	}
	// Not a pipe or a device, which could block or never end.
	i, err := os.Stat(real)
	if err == nil && i.IsDir() {
		return nil, scriptMissing // nothing runs a folder
	} else if err != nil || !i.Mode().IsRegular() {
		return nil, scriptUnreadable
	}
	size := i.Size()
	f, err := os.Open(real)
	if err != nil {
		return nil, scriptUnreadable
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxScriptBytes+1))
	if err != nil {
		return nil, scriptUnreadable
	}
	if isProgram(b, named) {
		return nil, scriptBinary
	}
	if len(b) > maxScriptBytes {
		b = b[:maxScriptBytes]
		tail, err := io.ReadAll(io.LimitReader(io.NewSectionReader(f, max(maxScriptBytes, size-maxScriptTail), maxScriptTail), maxScriptTail))
		if err != nil {
			return nil, scriptUnreadable
		}
		if size-maxScriptTail > maxScriptBytes { // starts inside a line
			if i := bytes.IndexByte(tail, '\n'); i >= 0 {
				tail = tail[i+1:]
			}
		}
		return append(b, tail...), scriptCut
	}
	return b, scriptJudged
}

// isProgram reports a file that no script reader takes. A zero byte is not
// enough: sh, node and perl run the lines after one. For a file run by its
// own name, bash looks for one in the first line.
func isProgram(b []byte, named bool) bool {
	l, _, _ := bytes.Cut(b, []byte("\n"))
	return !named && !bytes.HasPrefix(b, []byte("#!")) && bytes.IndexByte(l, 0) >= 0
}

func fileExists(p string) bool {
	i, err := os.Stat(p)
	return err == nil && i.Mode().IsRegular()
}

func sameFile(a, b string) bool {
	x, err := os.Stat(a)
	if err != nil {
		return false
	}
	y, err := os.Stat(b)
	return err == nil && os.SameFile(x, y)
}

func sha256Hex(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}
