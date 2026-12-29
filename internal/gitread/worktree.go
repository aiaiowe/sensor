// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package gitread

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// Staged is a file in the index: what the next commit holds.
type Staged struct {
	Path        string
	Mode        uint32
	ID          OID
	Size        uint32
	MtimeSec    uint32
	MtimeNano   uint32
	NotYetAdded bool // git add -N
	CtimeSec    uint32
	CtimeNano   uint32
	// Kept: the person told git to take no notice of the file on disk.
	Kept     bool
	SkipTree bool // the same, by git sparse-checkout or git update-index
}

// Rules are settings of git that say which files git add takes.
type Rules struct {
	Excludes   string   // the person's own list of ignored files
	Attributes []string // the same for attributes, and those of the system
	NoCase     bool     // core.ignoreCase
	Sparse     bool     // core.sparseCheckout
}

// Index lists the files that the next commit holds. No index is an empty one.
func (r *Repo) Index() (out []Staged, err error) {
	b, err := r.file(filepath.Join(r.dir, "index"), 4*maxText)
	if err != nil || b == nil {
		return nil, err
	}
	if len(b) < 12+r.size || string(b[:4]) != "DIRC" {
		return nil, ErrBroken
	}
	version, n := binary.BigEndian.Uint32(b[4:]), int(binary.BigEndian.Uint32(b[8:]))
	if version < 2 || version > 4 {
		return nil, ErrBroken
	}
	at, last := 12, ""
	for i := range n {
		if i&0xfff == 0 && r.Late() {
			return nil, ErrTime
		}
		start := at
		if at+42+r.size > len(b) {
			return nil, ErrBroken
		}
		u := func(o int) uint32 { return binary.BigEndian.Uint32(b[start+o:]) }
		e := Staged{CtimeSec: u(0), CtimeNano: u(4), MtimeSec: u(8), MtimeNano: u(12), Mode: u(24), Size: u(36), ID: OID(b[start+40 : start+40+r.size])}
		at += 40 + r.size
		flags := binary.BigEndian.Uint16(b[at:])
		at += 2
		e.Kept = flags&0x8000 != 0
		if flags&0x4000 != 0 {
			if version < 3 || at+2 > len(b) {
				return nil, ErrBroken
			}
			more := binary.BigEndian.Uint16(b[at:])
			e.NotYetAdded, e.SkipTree = more&0x2000 != 0, more&0x4000 != 0
			at += 2
		}
		if version == 4 {
			cut := 0
			for first := true; ; first = false {
				if at >= len(b) || cut > len(b) {
					return nil, ErrBroken
				}
				c := b[at]
				at++
				if !first {
					cut++
				}
				cut = cut<<7 | int(c&0x7f)
				if c&0x80 == 0 {
					break
				}
			}
			if cut > len(last) {
				return nil, ErrBroken
			}
			last = last[:len(last)-cut]
		} else {
			last = ""
		}
		k := bytes.IndexByte(b[at:], 0)
		if k < 0 {
			return nil, ErrBroken
		}
		last += string(b[at : at+k])
		at += k + 1
		if version < 4 {
			at = start + (at-1-start+8)/8*8
		}
		e.Path = last
		out = append(out, e)
	}
	for at+8 <= len(b)-r.size { // what follows the files
		if string(b[at:at+4]) == "link" { // most files are in another index
			return nil, ErrBroken
		}
		at += 8 + int(binary.BigEndian.Uint32(b[at+4:]))
	}
	return out, nil
}

// Changed says that the file on disk may differ from the one in the index.
func (s *Staged) Changed(fi fs.FileInfo) bool {
	// The time of the last change of any kind can't be set back by hand.
	if sec, nano, ok := changeTime(fi); ok && (sec != s.CtimeSec || s.CtimeNano != 0 && nano != s.CtimeNano) {
		return true
	}
	return uint32(fi.Size()) != s.Size || uint32(fi.ModTime().Unix()) != s.MtimeSec || s.MtimeNano != 0 && uint32(fi.ModTime().Nanosecond()) != s.MtimeNano || s.NotYetAdded
}

// WorkFile is a file in the folder of the project that git add would take.
type WorkFile struct {
	Path string // from the top of the project, with slashes
	Was  OID    // what the index holds, or ""
	// Filtered: a program changes the file on its way into git, as git-crypt
	// does, so git may store something else.
	Filtered bool
	Filter   string // its name
	// Unclear: a list of attributes has something in it that is not followed
	// here, so another one may count.
	Unclear bool
	Link    bool // git keeps where the link leads
	// Encoding: git turns the file from this encoding into UTF-8.
	Encoding string
}

// WorkFiles calls f for the files below top that differ from the index. With
// untracked, also for new files that no list tells git to ignore. only are the
// paths to look at, from top, or none for all. A path that names a file is
// taken in any case, as with git add --force.
func (r *Repo) WorkFiles(top string, index []Staged, only []string, untracked, force bool, set Rules, f func(WorkFile) error) error {
	known := make(map[string]*Staged, len(index))
	for i := range index {
		known[index[i].Path] = &index[i]
	}
	wanted := func(p string) bool {
		for _, o := range only {
			if o == "." || p == o || strings.HasPrefix(p, o+"/") {
				return true
			}
		}
		return len(only) == 0
	}
	type attrList struct {
		ps      []pattern
		unclear bool
	}
	attrs := map[string]attrList{}
	give := func(w WorkFile) error {
		look := func(file, from string) error {
			l, ok := attrs[file]
			if !ok {
				var err error
				if l.ps, l.unclear, err = r.attributes(file, from, set.NoCase); err != nil {
					return err
				}
				attrs[file] = l
			}
			w.Unclear = w.Unclear || l.unclear
			for i := range l.ps {
				fits := l.ps[i].match(w.Path, false)
				w.Unclear = w.Unclear || fits == tooLong || fits == byVersion
				if fits != yes {
					continue
				}
				for _, a := range l.ps[i].attrs {
					n, v, _ := strings.Cut(strings.TrimLeft(a, "-!"), "=")
					switch n {
					case "filter":
						w.Filtered, w.Filter = v != "", v
					case "working-tree-encoding":
						w.Encoding = v
					}
				}
			}
			return nil
		}
		for _, f := range set.Attributes { // of the user and the system
			if err := look(f, ""); err != nil && !errors.Is(err, ErrGuarded) {
				return err
			} else if err != nil {
				w.Unclear = true
			}
		}
		for i := -1; i < len(w.Path); i++ {
			if i < 0 || w.Path[i] == '/' {
				if n := w.Path[:i+1] + ".gitattributes"; known[n] != nil {
					// Git reads the one in the index if the file is gone.
					if _, err := os.Lstat(filepath.Join(top, filepath.FromSlash(n))); err != nil {
						w.Unclear = true
					}
				}
				if err := look(filepath.Join(top, filepath.FromSlash(w.Path[:max(i, 0)]), ".gitattributes"), w.Path[:i+1]); err != nil {
					return err
				}
			}
		}
		if err := look(filepath.Join(r.common, "info", "attributes"), ""); err != nil {
			return err
		}
		return f(w)
	}
	guard := func(p string) error {
		if r.Late() {
			return ErrTime
		}
		if r.guarded(p) {
			return ErrGuarded
		}
		return nil
	}
	for i := range index {
		s := &index[i]
		// Git looks at files that a sparse checkout left out if they are there.
		if s.Mode&0o170000 == 0o160000 || (s.Kept || s.SkipTree && !set.Sparse) && !force || !wanted(s.Path) {
			continue
		}
		p := filepath.Join(top, filepath.FromSlash(s.Path))
		if err := guard(p); err != nil {
			return err
		}
		if fi, err := os.Lstat(p); err == nil && (fi.Mode().IsRegular() || fi.Mode()&fs.ModeSymlink != 0) && s.Changed(fi) {
			was := s.ID
			if s.NotYetAdded {
				was = ""
			}
			if err := give(WorkFile{Path: s.Path, Was: was, Link: !fi.Mode().IsRegular()}); err != nil {
				return err
			}
		}
	}
	if !untracked {
		return nil
	}
	var first []pattern
	var err error
	if set.Excludes != "" {
		if first, err = r.patterns(set.Excludes, "", set.NoCase); err != nil && !errors.Is(err, ErrGuarded) {
			return err // without the list there are more files, not fewer
		}
	}
	more, err := r.patterns(filepath.Join(r.common, "info", "exclude"), "", set.NoCase)
	if err != nil {
		return err
	}
	first = append(first, more...)
	named := map[string]bool{}
	for _, o := range only {
		named[o] = true
	}
	var walk func(at string, ps []pattern, ignored bool) error
	walk = func(at string, ps []pattern, ignored bool) error {
		d := filepath.Join(top, filepath.FromSlash(at))
		if err := guard(filepath.Join(d, "x")); err != nil {
			return err
		}
		es, err := os.ReadDir(d)
		if err != nil {
			if errors.Is(err, fs.ErrPermission) {
				return ErrGuarded
			}
			return ErrBroken
		}
		from := ""
		if at != "" {
			from = at + "/"
		}
		own, err := r.patterns(filepath.Join(d, ".gitignore"), from, set.NoCase)
		if err != nil {
			return err
		}
		ps = append(ps[:len(ps):len(ps)], own...)
		for _, e := range es {
			if e.Name() == ".git" {
				continue
			}
			p, off := from+e.Name(), ignored
			if !off {
				for i := range ps {
					switch ps[i].match(p, e.IsDir()) {
					case tooLong:
						return ErrBig
					case yes:
						off = !ps[i].not
					case byVersion: // left out only if each git does so
						off = off && !ps[i].not
					}
				}
			}
			if off && !force && !e.IsDir() && !named[p] {
				continue
			}
			if e.IsDir() {
				inside := wanted(p)
				for _, o := range only {
					inside = inside || strings.HasPrefix(o, p+"/")
				}
				if !inside || off && !force && !leadsToNamed(only, p) {
					continue
				}
				if isRepo(filepath.Join(d, e.Name(), ".git")) {
					continue // a repository of its own: git takes only its commit
				}
				if err := walk(p, ps, off); err != nil {
					return err
				}
				continue
			}
			link := e.Type()&fs.ModeSymlink != 0
			if !e.Type().IsRegular() && !link || known[p] != nil || !wanted(p) {
				continue
			}
			if r.Late() {
				return ErrTime
			}
			if err := give(WorkFile{Path: p, Link: link}); err != nil {
				return err
			}
		}
		return nil
	}
	return walk("", first, false)
}

// isRepo says that p, a .git in a folder, is one for git: a folder with what git
// asks for, or a file that leads to one. Of any other, git takes the files
// beside it.
func isRepo(p string) bool {
	if fi, err := os.Stat(p); err != nil {
		return false
	} else if fi.Mode().IsRegular() {
		to, ok := strings.CutPrefix(oneLine(p), "gitdir: ")
		if !ok || to == "" {
			return false
		}
		if !filepath.IsAbs(to) {
			to = filepath.Join(filepath.Dir(p), to)
		}
		p = to
	}
	if !reHead.MatchString(oneLine(filepath.Join(p, "HEAD"))) {
		return false
	}
	common := p
	if _, err := os.Lstat(filepath.Join(p, "commondir")); err == nil { // a worktree
		if common = oneLine(filepath.Join(p, "commondir")); common == "" {
			return false
		}
		if !filepath.IsAbs(common) {
			common = filepath.Join(p, common)
		}
	}
	for _, n := range []string{"objects", "refs"} {
		if fi, err := os.Stat(filepath.Join(common, n)); err != nil || !fi.IsDir() {
			return false
		}
	}
	return true
}

// oneLine is a small file without the end of its line.
func oneLine(p string) string {
	if fi, err := os.Stat(p); err != nil || !fi.Mode().IsRegular() || fi.Size() > 4096 {
		return ""
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return ""
	}
	return strings.TrimRight(string(b), "\r\n")
}

var reHead = regexp.MustCompile(`^(?:ref:\s*refs/|[0-9a-f]{40})`)

func leadsToNamed(only []string, p string) bool {
	for _, o := range only {
		if strings.HasPrefix(o, p+"/") {
			return true
		}
	}
	return false
}

// list reads a file with one pattern on each line.
func (r *Repo) list(file string) ([]byte, error) {
	if strings.HasPrefix(filepath.Base(file), ".git") {
		// Git does not follow a link here.
		if fi, err := os.Lstat(file); err == nil && !fi.Mode().IsRegular() {
			return nil, nil
		}
	}
	b, err := r.file(file, 1<<20)
	return bytes.TrimPrefix(b, []byte("\xef\xbb\xbf")), err
}

func (r *Repo) patterns(file, from string, noCase bool) (out []pattern, err error) {
	b, err := r.list(file)
	for l := range strings.Lines(string(b)) {
		if p, ok := newPattern(ignoreLine(l), from, noCase); ok {
			out = append(out, p)
		}
	}
	return out, err
}

var reAttribute = regexp.MustCompile(`^(?:[-!]?[A-Za-z0-9_.][-A-Za-z0-9_.]*|[A-Za-z0-9_.][-A-Za-z0-9_.]*=.*)$`)

// attributes reads a .gitattributes. unclear says that a line is not one of the
// plain kind: a macro, a name in quotes, or one that git passes over.
func (r *Repo) attributes(file, from string, noCase bool) (out []pattern, unclear bool, err error) {
	b, err := r.list(file)
	for l := range strings.Lines(string(b)) {
		f := strings.FieldsFunc(l, func(c rune) bool { return strings.ContainsRune(" \t\r\n", c) })
		if len(f) == 0 || f[0][0] == '#' {
			continue
		}
		if len(l) >= 2048 || strings.HasPrefix(f[0], "[attr]") || f[0][0] == '"' || f[0][0] == '!' || strings.Contains(l, "\x00") {
			unclear = true
			continue
		}
		// Git passes over a line with an attribute that it can't read.
		unclear = unclear || slices.ContainsFunc(f[1:], func(a string) bool { return !reAttribute.MatchString(a) })
		if p, ok := newPattern(f[0], from, noCase); ok {
			p.attrs = f[1:]
			out = append(out, p)
		}
	}
	return out, unclear, err
}

// Work reads a file in the folder of the project.
func (r *Repo) Work(top, p string) ([]byte, error) {
	return r.file(filepath.Join(top, filepath.FromSlash(p)), maxObject)
}
