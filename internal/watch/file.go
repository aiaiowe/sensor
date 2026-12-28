// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package watch

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/aiaiowe/sensor/internal/notice"
	"github.com/aiaiowe/sensor/internal/rules"
)

const (
	maxFile  = 2 << 20 // bytes of a file that are shown
	maxLines = 50000
)

// page is a file on the screen. It is read again when it changes.
type page struct {
	path  string
	note  string // why there is nothing to show
	lines []string
	size  int64
	mod   time.Time
	more  bool // the file is longer than what is shown

	width int // rows are made for this width
	rows  []Row
}

// load reads the file if it is new or has changed. It never runs a program for
// it: a pager or an editor reads settings that a project may have written.
func (p *page) load() {
	fi, err := os.Stat(p.path)
	switch {
	case errors.Is(err, os.ErrNotExist):
		p.fail("This file is not there any more.")
		return
	case err != nil:
		p.fail("Cannot read this file: " + err.Error())
		return
	case fi.Size() == p.size && fi.ModTime().Equal(p.mod) && !p.mod.IsZero():
		return
	}
	real, err := filepath.EvalSymlinks(p.path)
	if err != nil {
		p.fail("Cannot read this file: " + err.Error())
		return
	}
	if rules.CredentialFile(p.path) || rules.CredentialFile(real) {
		p.fail("This looks like a file with passwords or keys, so it is not shown here. Open it yourself if you need to.")
		return
	}
	b, more, err := readFile(real)
	if err != nil {
		p.fail("Cannot show this file: " + err.Error())
		return
	}
	*p = page{path: p.path, size: fi.Size(), mod: fi.ModTime(), more: more}
	if bytes.IndexByte(b, 0) >= 0 {
		p.note = "This is not a text file."
		return
	}
	text := rules.HideInFile(string(b))
	p.lines = strings.Split(strings.TrimSuffix(text, "\n"), "\n")
	if len(p.lines) > maxLines {
		p.lines, p.more = p.lines[:maxLines], true
	}
}

func (p *page) fail(why string) { *p = page{path: p.path, note: why} }

func readFile(path string) (b []byte, more bool, err error) {
	// Without waiting: a pipe has no end, and may have nobody at the other one.
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, false, err
	}
	defer f.Close()
	if fi, err := f.Stat(); err != nil {
		return nil, false, err
	} else if !fi.Mode().IsRegular() {
		return nil, false, errors.New("it is not a regular file")
	}
	b, err = io.ReadAll(io.LimitReader(f, maxFile+1))
	if len(b) > maxFile {
		return b[:maxFile], true, err
	}
	return b, false, err
}

// layout breaks the lines for a screen of w columns.
func (p *page) layout(w int) []Row {
	if p.note != "" {
		return []Row{{}, row(Span{Colour: Yellow, Text: "  " + notice.Printable(p.note, 500)})}
	}
	if p.rows != nil && p.width == w {
		return p.rows
	}
	digits := len(fmt.Sprint(len(p.lines)))
	room := max(10, w-digits-4)
	p.width, p.rows = w, nil
	for i, l := range p.lines {
		no := fmt.Sprintf("%*d", digits, i+1)
		for _, part := range chop(notice.Plain(strings.TrimSuffix(l, "\r")), room) {
			p.rows = append(p.rows, row(Span{Colour: Dim, Text: " " + pad(no, digits) + "  "}, Span{Colour: Strong, Text: part}))
			no = ""
		}
	}
	if p.more {
		p.rows = append(p.rows, row(Span{Colour: Yellow, Text: "  The file goes on, but this view stops here."}))
	}
	return p.rows
}

// chop cuts s into parts of at most w columns.
func chop(s string, w int) (out []string) {
	from, n := 0, 0
	for i, r := range s {
		if k := runeWidth(r); n+k > w {
			out = append(out, s[from:i])
			from, n = i, k
		} else {
			n += k
		}
	}
	return append(out, s[from:])
}

// about says how long the file is and when it last changed.
func (p *page) about(now time.Time) string {
	if p.note != "" {
		return ""
	}
	n := fmt.Sprintf("%d lines", len(p.lines))
	if len(p.lines) == 1 {
		n = "1 line"
	}
	return fmt.Sprintf("   %s, changed %s ago", n, Ago(now.Sub(p.mod)))
}
