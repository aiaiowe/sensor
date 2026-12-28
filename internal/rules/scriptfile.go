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
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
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
// named says that an interpreter was told to run the file. part is as in
// readParts.
func readScript(p string, named bool, skip func(string) bool, limit time.Duration) (text []byte, part linePart, state string) {
	type result struct {
		b     []byte
		part  linePart
		state string
	}
	select {
	case scriptReads <- struct{}{}:
	default:
		return nil, linePart{}, scriptUnreadable
	}
	done := make(chan result, 1)
	go func() {
		defer func() { <-scriptReads }()
		b, part, state := readParts(p, named, skip)
		done <- result{b, part, state}
	}()
	t := time.NewTimer(limit)
	defer t.Stop()
	select {
	case r := <-done:
		return r.b, r.part, r.state
	case <-t.C:
		return nil, linePart{}, scriptUnreadable
	}
}

// Same reports whether the file still holds what was judged. skip is as in
// Engine.SkipScript.
func (s Script) Same(skip func(string) bool) bool {
	text, part, _ := readScript(s.Path, true, skip, time.Second)
	if part.whole != nil {
		return sha256Hex(part.whole) == s.SHA256
	}
	return len(text) > 0 && sha256Hex([]byte(withPart(string(text), string(part.rest)))) == s.SHA256
}

func readFile(p string, named bool, skip func(string) bool) ([]byte, string) {
	b, _, state := readParts(p, named, skip)
	return b, state
}

// linePart is a line of a long file that starts before the end that is read.
type linePart struct {
	rest  []byte // what the end holds of it, if another line follows
	whole []byte // the whole file, if it seems to hold a source map that is not all in the two parts
}

// readParts reads the start and the end of the file at p. The end may start
// inside a line. That part of a line is not in text, because it does not read
// as shell or code; it is returned as part.
func readParts(p string, named bool, skip func(string) bool) (text []byte, part linePart, state string) {
	real, err := filepath.EvalSymlinks(p)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, part, scriptMissing
	} else if err != nil {
		return nil, part, scriptUnreadable
	}
	if skip != nil && skip(real) {
		return nil, part, scriptSkipped
	}
	// Not a pipe or a device, which could block or never end.
	i, err := os.Stat(real)
	if err == nil && i.IsDir() {
		return nil, part, scriptMissing // nothing runs a folder
	} else if err != nil || !i.Mode().IsRegular() {
		return nil, part, scriptUnreadable
	}
	size := i.Size()
	f, err := os.Open(real)
	if err != nil {
		return nil, part, scriptUnreadable
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxScriptBytes+1))
	if err != nil {
		return nil, part, scriptUnreadable
	}
	if isProgram(b, named) {
		return nil, part, scriptBinary
	}
	if len(b) > maxScriptBytes {
		b = b[:maxScriptBytes]
		tail, err := io.ReadAll(io.LimitReader(io.NewSectionReader(f, max(maxScriptBytes, size-maxScriptTail), maxScriptTail), maxScriptTail))
		if err != nil {
			return nil, part, scriptUnreadable
		}
		if size <= maxMapFile && (bytes.Contains(b, []byte(mapMark)) || bytes.Contains(tail, []byte(mapMark)) || endsInMap(tail)) {
			if part.whole, err = io.ReadAll(io.LimitReader(io.NewSectionReader(f, 0, maxMapFile), maxMapFile)); err != nil {
				return nil, part, scriptUnreadable
			}
		}
		if size-maxScriptTail > maxScriptBytes { // starts inside a line
			if i := bytes.IndexByte(tail, '\n'); i >= 0 {
				part.rest, tail = tail[:i+1], tail[i+1:]
			}
		}
		return append(b, tail...), part, scriptCut
	}
	return b, part, scriptJudged
}

// maxMapFile is the longest file that is read whole to look into a source map.
const maxMapFile = 16 << 20

// endsInMap reports that the end of a file may be the end of a source map:
// encoded text without a break, but for a comment that some tools add.
func endsInMap(tail []byte) bool {
	tail = bytes.TrimRight(tail, " \t\r\n")
	if i := bytes.LastIndexByte(tail, '\n'); i >= 0 && bytes.HasPrefix(tail[i+1:], []byte("//# sourceURL=")) {
		tail = bytes.TrimRight(tail[:i], " \t\r\n")
	}
	for _, c := range tail {
		if !inEncoded[c] {
			return false
		}
	}
	return true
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

// maxGlobNames bounds how many names of a folder are compared.
const maxGlobNames = 1 << 16

// globFiles lists the files that the pattern p names, in order. It gives up
// after limit, and leaves out folders that skip names. more reports that
// there may be others.
func globFiles(p string, skip func(string) bool, limit time.Duration) (files []string, more bool) {
	select {
	case scriptReads <- struct{}{}:
	default:
		return nil, true
	}
	type found struct {
		files []string
		more  bool
	}
	done := make(chan found, 1)
	until := time.Now().Add(limit)
	go func() {
		defer func() { <-scriptReads }()
		files, more := globIn(p, skip, until, fileExists)
		done <- found{files, more}
	}()
	t := time.NewTimer(limit)
	defer t.Stop()
	select {
	case f := <-done:
		return f.files, f.more
	case <-t.C:
		return nil, true
	}
}

func globIn(p string, skip func(string) bool, until time.Time, wanted func(string) bool) (at []string, more bool) {
	at = []string{filepath.VolumeName(p) + string(filepath.Separator)}
	parts := strings.Split(strings.Trim(filepath.ToSlash(p[len(filepath.VolumeName(p)):]), "/"), "/")
	for i, part := range parts {
		last := i == len(parts)-1
		var next []string
		for _, dir := range at {
			if time.Now().After(until) {
				return nil, true
			}
			if !strings.ContainsAny(part, "*?[") {
				if f := filepath.Join(dir, part); !last || wanted(f) {
					next = append(next, f)
				}
				continue
			}
			real, err := filepath.EvalSymlinks(dir)
			if err != nil || skip != nil && skip(filepath.Join(real, "x")) {
				continue
			}
			d, err := os.Open(real)
			if err != nil {
				continue
			}
			names, _ := d.Readdirnames(maxGlobNames)
			d.Close()
			more = more || len(names) == maxGlobNames
			pattern := goPattern(part)
			for _, n := range names {
				if ok, _ := path.Match(pattern, n); !ok || n[0] == '.' && part[0] != '.' {
					continue
				}
				if f := filepath.Join(dir, n); !last || wanted(f) {
					next = append(next, f)
				}
				if len(next) > maxGlobNames {
					return nil, true
				}
			}
		}
		slices.Sort(next)
		at = slices.Compact(next)
	}
	if len(at) > 2*maxNamedFiles {
		at, more = at[:2*maxNamedFiles], true
	}
	return at, more
}

// goPattern writes a pattern of the shell as Go does: [!a] is [^a]. What Go
// has no word for, such as [[:alpha:]], becomes a ? that matches more.
func goPattern(p string) string {
	p = reCharClass.ReplaceAllString(p, "?")
	p = strings.ReplaceAll(p, "[!", "[^")
	if _, err := path.Match(p, ""); err != nil {
		p = reBrackets.ReplaceAllString(p, "?")
	}
	return p
}

var (
	reCharClass = regexp.MustCompile(`\[[!^]?\]?[^\[\]/]*(?:\[[:.=][^\]/]*\][^\[\]/]*)+\]`)
	reBrackets  = regexp.MustCompile(`\[[!^]?\]?[^\]/]*\]`)
)
