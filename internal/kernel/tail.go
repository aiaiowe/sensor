// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package kernel

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"time"
)

// Follower reads whole lines appended to a file, across rotation by rename
// (Tetragon's exporter rotates that way). Not safe for concurrent use.
type Follower struct {
	Path string
	// FromStart reads existing content first; otherwise reading starts at
	// the current end of the file.
	FromStart bool
	// MaxLine bounds one line; longer lines are dropped.
	MaxLine int

	f       *os.File
	ino     uint64
	partial []byte
	opened  bool
}

func (t *Follower) open(seekEnd bool) error {
	f, err := os.Open(t.Path)
	if err != nil {
		return err
	}
	fi, err := f.Stat()
	if err != nil {
		f.Close()
		return err
	}
	if seekEnd {
		if _, err := f.Seek(0, io.SeekEnd); err != nil {
			f.Close()
			return err
		}
	}
	t.f, t.ino, t.partial = f, inode(fi), nil
	return nil
}

// Lines returns the complete lines appended since the last call.
func (t *Follower) Lines() ([][]byte, error) {
	if t.MaxLine == 0 {
		t.MaxLine = 1 << 20
	}
	if t.f == nil {
		if err := t.open(!t.FromStart && !t.opened); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil, nil
			}
			return nil, err
		}
		t.opened = true
	}
	out, err := t.drain()
	if err != nil {
		return out, err
	}
	fi, err := os.Stat(t.Path)
	if err != nil {
		return out, nil // rotated away and not yet recreated
	}
	pos, _ := t.f.Seek(0, io.SeekCurrent)
	if inode(fi) != t.ino || fi.Size() < pos {
		// Rotated or truncated: what we have read is complete; start the
		// new file from its beginning.
		t.f.Close()
		t.f = nil
		if err := t.open(false); err == nil {
			more, err := t.drain()
			return append(out, more...), err
		}
	}
	return out, nil
}

func (t *Follower) drain() ([][]byte, error) {
	var out [][]byte
	buf := make([]byte, 64<<10)
	for {
		n, err := t.f.Read(buf)
		if n > 0 {
			t.partial = append(t.partial, buf[:n]...)
			for {
				i := bytes.IndexByte(t.partial, '\n')
				if i < 0 {
					break
				}
				if i <= t.MaxLine {
					out = append(out, append([]byte(nil), t.partial[:i]...))
				}
				t.partial = t.partial[i+1:]
			}
			if len(t.partial) > t.MaxLine {
				t.partial = t.partial[:0] // overlong line: drop what we have
			}
		}
		if errors.Is(err, io.EOF) {
			return out, nil
		}
		if err != nil {
			return out, err
		}
	}
}

// Close releases the file.
func (t *Follower) Close() error {
	if t.f == nil {
		return nil
	}
	return t.f.Close()
}

// evidenceLine is the subset of a sensor evidence record that describes a
// hook call (see internal/server).
type evidenceLine struct {
	Time time.Time `json:"time"`
	Body struct {
		Kind  string `json:"kind"`
		Input *struct {
			HookEventName string `json:"hook_event_name"`
			ToolName      string `json:"tool_name"`
		} `json:"input"`
		Decision  string   `json:"decision"`
		DestHosts []string `json:"dest_hosts"`
		Run       string   `json:"run"`
	} `json:"body"`
}

// ParseHook decodes a PreToolUse record from the sensor's evidence log.
// Other records return ErrSkip.
func ParseHook(b []byte) (Hook, error) {
	var l evidenceLine
	if err := json.Unmarshal(b, &l); err != nil {
		return Hook{}, err
	}
	if l.Body.Kind != "hook" || l.Body.Input == nil || l.Body.Input.HookEventName != "PreToolUse" {
		return Hook{}, ErrSkip
	}
	return Hook{Time: l.Time, Run: l.Body.Run, Tool: l.Body.Input.ToolName,
		Decision: l.Body.Decision, Hosts: l.Body.DestHosts}, nil
}
