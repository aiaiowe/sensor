// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

// Package gitread reads a git repository from its files: objects, references,
// the index and the lists of ignored files. It never starts git, because git
// runs programs that a project's own settings name. It writes nothing.
//
// It fails rather than guesses: what it cannot read is an error, never "nothing
// there" (docs/push-secrets.md).
package gitread

import (
	"bufio"
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"maps"
	"math"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

// What can go wrong.
var (
	ErrMissing = errors.New("gitread: no such object")
	ErrTime    = errors.New("gitread: out of time")
	ErrBig     = errors.New("gitread: too large")
	ErrBroken  = errors.New("gitread: not readable")
	ErrGuarded = errors.New("gitread: must not be opened")
)

const (
	maxObject = 64 << 20 // one object, unpacked
	maxCache  = 64 << 20
	maxText   = 32 << 20 // packed-refs, or an index
	maxChain  = 5000     // deltas on top of each other; git makes 50, or 4095 at most
	maxRefs   = 200_000
	clockSlop = 3600 // seconds that a clock may be wrong
)

// OID is the ID of an object, as raw bytes: 20, or 32 with SHA-256.
type OID string

func (o OID) String() string { return hex.EncodeToString([]byte(o)) }

// Short is the ID as people write it.
func (o OID) Short() string { return o.String()[:min(8, 2*len(o))] }

// Repo is one repository. It is not safe for use by several goroutines.
type Repo struct {
	dir, common string
	size        int // of an ID in bytes
	until       time.Time
	skip        func(string) bool
	objects     []string // folders with objects
	packs       []*pack
	listed      bool
	cache       map[OID]object
	cached      int
	refs        map[string]OID
	shallow     map[OID]bool
	promisor    bool
	bases       map[place]object // that others are changes to
	based       int
	buf         *bufio.Reader
	z           io.ReadCloser
}

// place is where an object stands.
type place struct {
	p  *pack
	at int64
}

type object struct {
	kind string
	data []byte
}

type pack struct {
	idx, data *os.File
	fan       [256]uint32
	n         int64
}

// Open looks at the repository with the folder dir (.git, or that of a
// worktree) and the folder common that worktrees share. Reading ends at until.
// skip names files that must not be opened, or is nil.
func Open(dir, common string, sha256, promisor bool, until time.Time, skip func(string) bool) (*Repo, error) {
	r := &Repo{dir: dir, common: common, size: 20, until: until, skip: skip, cache: map[OID]object{}, bases: map[place]object{}, promisor: promisor}
	if sha256 {
		r.size = 32
	}
	if err := r.addObjects(filepath.Join(common, "objects"), 0); err != nil {
		r.Close()
		return nil, err
	}
	return r, nil
}

// Close closes the packs.
func (r *Repo) Close() {
	for _, p := range r.packs {
		p.idx.Close()
		p.data.Close()
	}
	r.packs = nil
}

// Late says that the time is up.
func (r *Repo) Late() bool { return !time.Now().Before(r.until) }

func (r *Repo) guarded(p string) bool { return r.skip != nil && r.skip(p) }

// file reads a small file. A file that is not there is no error.
func (r *Repo) file(p string, most int64) ([]byte, error) {
	if r.guarded(p) {
		return nil, ErrGuarded
	}
	fi, err := os.Stat(p)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) || strings.Contains(err.Error(), "not a directory") {
			return nil, nil
		}
		return nil, ErrBroken
	}
	if real, err := filepath.EvalSymlinks(p); err != nil {
		return nil, ErrBroken
	} else if r.guarded(real) {
		return nil, ErrGuarded
	}
	if !fi.Mode().IsRegular() {
		return nil, ErrBroken
	}
	if fi.Size() > most {
		return nil, ErrBig
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return nil, ErrBroken
	}
	return b, nil
}

// addObjects adds a folder with objects and those that it borrows from.
func (r *Repo) addObjects(d string, depth int) error {
	if slices.Contains(r.objects, d) {
		return nil
	}
	if r.guarded(filepath.Join(d, "x")) {
		return ErrGuarded
	}
	if depth > 5 {
		return ErrBroken
	}
	r.objects = append(r.objects, d)
	b, err := r.file(filepath.Join(d, "info", "alternates"), maxText)
	if err != nil {
		return err
	}
	for l := range strings.Lines(string(b)) {
		l = strings.TrimRight(l, "\r\n")
		if l == "" || l[0] == '#' {
			continue
		}
		if strings.HasPrefix(l, `"`) {
			return ErrBroken // quoted: nobody does that
		}
		if !filepath.IsAbs(l) {
			l = filepath.Join(d, l)
		}
		if err := r.addObjects(l, depth+1); err != nil {
			return err
		}
	}
	return nil
}

// openPacks lists the packs, once.
func (r *Repo) openPacks() error {
	if r.listed {
		return nil
	}
	r.listed = true
	for _, d := range r.objects {
		es, err := os.ReadDir(filepath.Join(d, "pack"))
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return ErrBroken
		}
		for _, e := range es {
			n, ok := strings.CutSuffix(e.Name(), ".idx")
			if !ok {
				continue
			}
			if r.Late() {
				return ErrTime
			}
			p, err := r.openPack(filepath.Join(d, "pack", n))
			if err != nil {
				return err
			}
			if p != nil {
				r.packs = append(r.packs, p)
			}
		}
	}
	return nil
}

func (r *Repo) openPack(name string) (*pack, error) {
	for _, x := range []string{".idx", ".pack"} {
		if fi, err := os.Stat(name + x); errors.Is(err, fs.ErrNotExist) {
			return nil, nil // half a pack is none
		} else if err != nil || !fi.Mode().IsRegular() || r.guarded(name+x) {
			return nil, ErrBroken
		}
	}
	idx, err := os.Open(name + ".idx")
	if err != nil {
		return nil, ErrBroken
	}
	data, err := os.Open(name + ".pack")
	if err != nil {
		idx.Close()
		return nil, ErrBroken
	}
	p := &pack{idx: idx, data: data}
	head := make([]byte, 8+1024)
	_, err = idx.ReadAt(head, 0)
	ok := err == nil && string(head[:8]) == "\xfftOc\x00\x00\x00\x02"
	for i := range p.fan {
		p.fan[i] = binary.BigEndian.Uint32(head[8+4*i:])
		ok = ok && (i == 0 || p.fan[i] >= p.fan[i-1])
	}
	if !ok {
		idx.Close()
		data.Close()
		return nil, ErrBroken // version 1 is from before 2007
	}
	p.n = int64(p.fan[255])
	return p, nil
}

// at finds the first entry of the pack that is not below id, which may be the
// start of an ID.
func (r *Repo) at(p *pack, id string) (int64, OID, error) {
	lo, hi := int64(0), int64(p.fan[id[0]])
	if id[0] > 0 {
		lo = int64(p.fan[id[0]-1])
	}
	b := make([]byte, r.size)
	for lo < hi {
		m := (lo + hi) / 2
		if _, err := p.idx.ReadAt(b, 1032+m*int64(r.size)); err != nil {
			return 0, "", ErrBroken
		}
		if string(b) < id {
			lo = m + 1
		} else {
			hi = m
		}
	}
	if lo >= p.n {
		return lo, "", nil
	}
	if _, err := p.idx.ReadAt(b, 1032+lo*int64(r.size)); err != nil {
		return 0, "", ErrBroken
	}
	return lo, OID(b), nil
}

// offset is where object number i stands in the pack.
func (r *Repo) offset(p *pack, i int64) (int64, error) {
	base := 1032 + p.n*int64(r.size+4)
	b := make([]byte, 8)
	if _, err := p.idx.ReadAt(b[:4], base+4*i); err != nil {
		return 0, ErrBroken
	}
	o := binary.BigEndian.Uint32(b)
	if o>>31 == 0 {
		return int64(o), nil
	}
	if _, err := p.idx.ReadAt(b, base+4*p.n+8*int64(o&^(1<<31))); err != nil {
		return 0, ErrBroken
	}
	return int64(binary.BigEndian.Uint64(b)), nil
}

func (r *Repo) find(id OID) (*pack, int64, error) {
	if err := r.openPacks(); err != nil {
		return nil, 0, err
	}
	for k, p := range r.packs {
		i, got, err := r.at(p, string(id))
		if err != nil {
			return nil, 0, err
		}
		if got == id {
			if k > 0 { // the next one is often in the same pack
				copy(r.packs[1:k+1], r.packs[:k])
				r.packs[0] = p
			}
			o, err := r.offset(p, i)
			return p, o, err
		}
	}
	return nil, 0, nil
}

// Object reads one object: commit, tree, blob or tag.
func (r *Repo) Object(id OID) (kind string, data []byte, err error) {
	if o, ok := r.cache[id]; ok {
		return o.kind, o.data, nil
	}
	if len(id) != r.size {
		return "", nil, ErrBroken
	}
	if r.Late() {
		return "", nil, ErrTime
	}
	o, err := r.loose(id)
	if errors.Is(err, ErrMissing) {
		var p *pack
		var at int64
		if p, at, err = r.find(id); err != nil {
			return "", nil, err
		}
		if p == nil {
			return "", nil, ErrMissing
		}
		o, err = r.packed(p, at)
	}
	if err != nil {
		return "", nil, err
	}
	r.keep(id, o)
	return o.kind, o.data, nil
}

func (r *Repo) keep(id OID, o object) {
	if len(o.data) > maxCache/8 {
		return
	}
	if r.cached += len(o.data); r.cached > maxCache {
		clear(r.cache)
		r.cached = len(o.data)
	}
	r.cache[id] = o
}

// inflate unpacks exactly n bytes, or all if n is below zero.
func (r *Repo) inflate(from io.Reader, n int64) ([]byte, error) {
	if r.buf == nil {
		r.buf = bufio.NewReaderSize(from, 32<<10)
	} else {
		r.buf.Reset(from)
	}
	if r.z == nil {
		z, err := zlib.NewReader(r.buf)
		if err != nil {
			return nil, ErrBroken
		}
		r.z = z
	} else if r.z.(zlib.Resetter).Reset(r.buf, nil) != nil {
		return nil, ErrBroken
	}
	size := n
	if n < 0 {
		size = 8 << 10
	}
	b := make([]byte, 0, size+1) // one more, to see the end
	for {
		if r.Late() {
			return nil, ErrTime
		}
		if len(b) == cap(b) {
			if n >= 0 {
				return nil, ErrBroken // longer than it says
			}
			b = slices.Grow(b, len(b))
		}
		m, err := r.z.Read(b[len(b):min(cap(b), len(b)+1<<20)])
		b = b[:len(b)+m]
		if len(b) > maxObject+64 {
			return nil, ErrBig
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, ErrBroken
		}
	}
	if n >= 0 && int64(len(b)) != n {
		return nil, ErrBroken
	}
	return b, nil
}

func (r *Repo) loose(id OID) (object, error) {
	h := id.String()
	for _, d := range r.objects {
		f, err := os.Open(filepath.Join(d, h[:2], h[2:]))
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return object{}, ErrBroken
		}
		b, err := func() ([]byte, error) {
			defer f.Close()
			if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
				return nil, ErrBroken
			}
			return r.inflate(f, -1)
		}()
		if err != nil {
			return object{}, err
		}
		head, data, ok := bytes.Cut(b, []byte{0})
		kind, size, ok2 := strings.Cut(string(head), " ")
		if n, err := strconv.Atoi(size); !ok || !ok2 || err != nil || n != len(data) {
			return object{}, ErrBroken
		}
		return object{kind, data}, nil
	}
	return object{}, ErrMissing
}

var kinds = [8]string{1: "commit", 2: "tree", 3: "blob", 4: "tag"}

// packed reads the object at an offset, with the ones that it is a change to.
func (r *Repo) packed(p *pack, at int64) (object, error) {
	var deltas [][]byte
	var o object
	var places []int64 // of the deltas
	total := 0
	for {
		if len(deltas) > maxChain {
			return o, ErrBroken
		}
		if b, ok := r.bases[place{p, at}]; ok {
			o = b
			break
		}
		head := make([]byte, 64)
		n, err := p.data.ReadAt(head, at)
		if err != nil && err != io.EOF {
			return o, ErrBroken
		}
		head = head[:n]
		if len(head) < 2 {
			return o, ErrBroken
		}
		kind := head[0] >> 4 & 7
		size, shift, i := int64(head[0]&15), 4, 1
		for head[i-1]&0x80 != 0 {
			if i >= len(head) || shift > 56 {
				return o, ErrBroken
			}
			size |= int64(head[i]&0x7f) << shift
			shift += 7
			i++
		}
		if size > maxObject || size < 0 {
			return o, ErrBig
		}
		var base OID
		next := int64(0)
		switch kind {
		case 6:
			back := int64(0)
			for first := true; ; first = false {
				if i >= len(head) || back > 1<<50 {
					return o, ErrBroken
				}
				if !first {
					back++
				}
				back = back<<7 | int64(head[i]&0x7f)
				i++
				if head[i-1]&0x80 == 0 {
					break
				}
			}
			if next = at - back; back <= 0 || next <= 0 {
				return o, ErrBroken
			}
		case 7:
			if len(head) < i+r.size {
				return o, ErrBroken
			}
			base = OID(head[i : i+r.size])
			i += r.size
		case 1, 2, 3, 4:
		default:
			return o, ErrBroken
		}
		b, err := r.inflate(io.NewSectionReader(p.data, at+int64(i), 1<<62-at), size)
		if err != nil {
			return o, err
		}
		if kind < 6 {
			o = object{kinds[kind], b}
			if len(deltas) > 0 {
				r.base(place{p, at}, o)
			}
			break
		}
		if total += len(b); total > maxObject {
			return o, ErrBig
		}
		deltas, places = append(deltas, b), append(places, at)
		if kind == 6 {
			at = next
			continue
		}
		k, d, err := r.Object(base) // git writes these only in packs that it sends
		if err != nil {
			return o, err
		}
		o = object{k, d}
		break
	}
	for i, d := range slices.Backward(deltas) {
		if r.Late() {
			return o, ErrTime
		}
		b, ok := apply(o.data, d)
		if !ok {
			return o, ErrBroken
		}
		o.data = b
		r.base(place{p, places[i]}, o)
	}
	return o, nil
}

func (r *Repo) base(at place, o object) {
	if len(o.data) > maxCache/8 {
		return
	}
	if r.based += len(o.data); r.based > maxCache {
		clear(r.bases)
		r.based = len(o.data)
	}
	r.bases[at] = o
}

// apply makes the changes in d to base.
func apply(base, d []byte) ([]byte, bool) {
	size := func() (n int) {
		for s := 0; len(d) > 0 && s < 56; s += 7 {
			c := d[0]
			d = d[1:]
			n |= int(c&0x7f) << s
			if c&0x80 == 0 {
				return n
			}
		}
		return -1
	}
	if size() != len(base) {
		return nil, false
	}
	n := size()
	if n < 0 || n > maxObject {
		return nil, false
	}
	out := make([]byte, 0, n)
	for len(d) > 0 {
		c := d[0]
		d = d[1:]
		if c&0x80 == 0 {
			if c == 0 || int(c) > len(d) {
				return nil, false
			}
			out = append(out, d[:c]...)
			d = d[c:]
			continue
		}
		var v [7]int
		for i := range v {
			if c>>i&1 == 1 {
				if len(d) == 0 {
					return nil, false
				}
				v[i] = int(d[0])
				d = d[1:]
			}
		}
		from, count := v[0]|v[1]<<8|v[2]<<16|v[3]<<24, v[4]|v[5]<<8|v[6]<<16
		if count == 0 {
			count = 0x10000
		}
		if from+count > len(base) || len(out)+count > n {
			return nil, false
		}
		out = append(out, base[from:from+count]...)
	}
	return out, len(out) == n
}

// ParseID reads an ID in hex.
func (r *Repo) ParseID(s string) (OID, bool) {
	b, err := hex.DecodeString(strings.TrimSpace(s))
	return OID(b), err == nil && len(b) == r.size
}

// Refs lists all references by their full name, without HEAD.
func (r *Repo) Refs() (map[string]OID, error) {
	if r.refs != nil {
		return r.refs, nil
	}
	refs := map[string]OID{}
	if _, err := os.Lstat(filepath.Join(r.common, "reftable")); err == nil {
		return nil, ErrBroken
	}
	b, err := r.file(filepath.Join(r.common, "packed-refs"), maxText)
	if err != nil {
		return nil, err
	}
	for l := range strings.Lines(string(b)) {
		if id, n, ok := strings.Cut(strings.TrimRight(l, "\r\n"), " "); ok && l[0] != '#' && l[0] != '^' {
			o, ok := r.ParseID(id)
			if !ok {
				return nil, ErrBroken
			}
			refs[n] = o
		}
	}
	links := map[string]string{}
	roots := []string{r.common}
	if r.dir != r.common {
		roots = append(roots, r.dir) // refs/bisect and refs/worktree
	}
	for _, root := range roots {
		top := filepath.Join(root, "refs")
		if r.guarded(filepath.Join(top, "x")) {
			return nil, ErrGuarded
		}
		err := filepath.WalkDir(top, func(p string, e fs.DirEntry, err error) error {
			if r.Late() {
				return ErrTime
			}
			if err != nil {
				if errors.Is(err, fs.ErrNotExist) {
					return nil
				}
				return ErrBroken
			}
			if e.IsDir() || strings.HasSuffix(p, ".lock") {
				return nil
			}
			rel, _ := filepath.Rel(root, p)
			n := filepath.ToSlash(rel)
			if strings.HasPrefix(path.Base(n), ".") {
				return nil // .DS_Store: no name of a branch
			}
			if to, err := os.Readlink(p); err == nil && strings.HasPrefix(to, "refs/") {
				links[n] = to
				return nil
			}
			b, err := r.file(p, 4096)
			if err != nil {
				return err
			}
			if to, ok := strings.CutPrefix(string(b), "ref:"); ok {
				links[n] = strings.TrimSpace(to)
			} else if o, ok := r.firstID(b); ok {
				refs[n] = o
			} else if len(b) > 0 { // an empty one leads nowhere, in git as well
				return ErrBroken
			}
			if len(refs) > maxRefs {
				return ErrBig
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	if err := r.follow(refs, links); err != nil {
		return nil, err
	}
	r.refs = refs
	return refs, nil
}

// follow finds the commits of the names that stand for another name, such as
// refs/remotes/origin/HEAD. One of them can lead to the next, and to HEAD. If
// the last one is not there, git finds nothing either.
func (r *Repo) follow(refs map[string]OID, links map[string]string) error {
	if len(links) == 0 {
		return nil
	}
	b, err := r.file(filepath.Join(r.dir, "HEAD"), 4096)
	if err != nil {
		return err
	}
	at := map[string]OID{}
	if to, ok := strings.CutPrefix(string(b), "ref:"); ok {
		links["HEAD"] = strings.TrimSpace(to)
	} else if o, ok := r.firstID(b); ok {
		at["HEAD"] = o
	}
	for n := range links {
		to := n
		for k := 0; ; k++ {
			next, more := links[to]
			if !more {
				break
			}
			if to = next; k > 10 || to != "HEAD" && (!strings.HasPrefix(to, "refs/") || path.Clean(to) != to) {
				return ErrBroken
			}
		}
		o, ok := at[to]
		if !ok {
			if o, ok, err = named(refs, to); err != nil {
				return err
			}
		}
		if ok && n != "HEAD" {
			at[n] = o
		}
	}
	delete(at, "HEAD")
	maps.Copy(refs, at)
	return nil
}

// named looks a full name up. Where a disk takes no notice of case, as on a
// Mac, git finds main under MAIN too. So one that differs only in that counts,
// and two are too many.
func named(refs map[string]OID, n string) (id OID, ok bool, err error) {
	if id, ok = refs[n]; ok {
		return id, true, nil
	}
	for m, o := range refs {
		if len(m) == len(n) && strings.EqualFold(m, n) {
			if ok && o != id {
				return "", false, ErrBroken
			}
			id, ok = o, true
		}
	}
	return id, ok, nil
}

// Head is the commit that is checked out. ok is false before the first one.
func (r *Repo) Head() (id OID, ok bool, err error) {
	b, err := r.file(filepath.Join(r.dir, "HEAD"), 4096)
	if err != nil {
		return "", false, err
	}
	refs, err := r.Refs()
	if err != nil {
		return "", false, err
	}
	if to, isRef := strings.CutPrefix(string(b), "ref:"); isRef {
		return named(refs, strings.TrimSpace(to))
	}
	if id, ok = r.firstID(b); !ok {
		return "", false, ErrBroken
	}
	return id, true, nil
}

// firstID reads an ID at the start of a text. Git takes no notice of what
// follows after a space.
func (r *Repo) firstID(b []byte) (OID, bool) {
	if len(b) < 2*r.size || len(b) > 2*r.size && strings.IndexByte(" \t\r\n", b[2*r.size]) < 0 {
		return "", false
	}
	return r.ParseID(string(b[:2*r.size]))
}

// logged finds where the branch n was before its last k changes.
func (r *Repo) logged(n string, k int) (id OID, ok bool, err error) {
	root := r.common
	if n == "HEAD" {
		root = r.dir
	}
	b, err := r.file(filepath.Join(root, "logs", filepath.FromSlash(n)), maxText)
	if err != nil {
		return "", false, err
	}
	ls := bytes.Split(bytes.TrimRight(b, "\n"), []byte("\n"))
	switch i := len(ls) - 1 - k; {
	case len(b) == 0 || i < -1:
		return "", false, nil
	case i == -1: // what it was before the first line
		id, ok = r.firstID(ls[0])
	case len(ls[i]) > 2*r.size:
		id, ok = r.firstID(ls[i][2*r.size+1:])
	}
	return id, ok && strings.Trim(string(id), "\x00") != "", nil
}

// names git keeps in files of their own.
var ownFiles = []string{"ORIG_HEAD", "FETCH_HEAD", "MERGE_HEAD", "CHERRY_PICK_HEAD", "REVERT_HEAD", "REBASE_HEAD", "BISECT_HEAD", "AUTO_MERGE"}

var (
	reLogged    = regexp.MustCompile(`^(.*)@\{(\d{1,6})\}$`)
	reDescribed = regexp.MustCompile(`-g([0-9a-f]{4,64})$`)
	rePeeled    = regexp.MustCompile(`^\{(?:commit|tree|tag|object|)\}`)
)

// Resolve finds the object that a name stands for: a branch, a tag, HEAD, an
// ID that may be cut short, with ~2 and ^ behind it. ok is false for a name
// that is not known here, or is written in another way.
func (r *Repo) Resolve(name string) (id OID, ok bool, err error) {
	if strings.Contains(name, ":") { // a file in a commit, or a search
		return "", false, nil
	}
	base := name
	if i := strings.IndexAny(name, "~^"); i > 0 {
		base = name[:i]
	}
	steps := name[len(base):]
	refs, err := r.Refs()
	if err != nil {
		return "", false, err
	}
	ref := func(n string) (string, OID, bool) {
		for _, p := range []string{"", "refs/", "refs/tags/", "refs/heads/", "refs/remotes/"} {
			if p == "" && !strings.HasPrefix(n, "refs/") {
				continue
			}
			if id, ok := refs[p+n]; ok {
				return p + n, id, true
			}
		}
		id, ok := refs["refs/remotes/"+n+"/HEAD"]
		return "refs/remotes/" + n + "/HEAD", id, ok
	}
	switch m := reLogged.FindStringSubmatch(base); {
	case base == "HEAD" || base == "@":
		id, ok, err = r.Head()
	case m != nil:
		k, _ := strconv.Atoi(m[2])
		n := m[1]
		if n == "" { // of the branch that is checked out
			b, err := r.file(filepath.Join(r.dir, "HEAD"), 4096)
			if err != nil {
				return "", false, err
			}
			n = "HEAD"
			if to, isRef := strings.CutPrefix(string(b), "ref:"); isRef {
				n = strings.TrimSpace(to)
			}
		} else if n != "HEAD" {
			full, _, known := ref(n)
			if !known {
				return "", false, nil
			}
			n = full
		}
		id, ok, err = r.logged(n, k)
	case slices.Contains(ownFiles, base):
		b, err := r.file(filepath.Join(r.dir, base), 4096)
		if err != nil {
			return "", false, err
		}
		if base == "FETCH_HEAD" && bytes.Count(b, []byte("\n")) > 1 {
			return "", false, nil // git merge takes them all
		}
		if id, ok = r.firstID(b); !ok {
			return "", false, nil
		}
	default:
		if _, id, ok = ref(base); !ok {
			if id, ok, err = r.short(base); err == nil && !ok {
				if m := reDescribed.FindStringSubmatch(base); m != nil {
					id, ok, err = r.short(m[1])
				}
			}
			for _, p := range []string{"", "refs/", "refs/tags/", "refs/heads/", "refs/remotes/"} {
				if err == nil && !ok && strings.HasPrefix(p+base, "refs/") {
					id, ok, err = named(refs, p+base)
				}
			}
		}
	}
	for err == nil && ok && steps != "" {
		op := steps[0]
		steps = steps[1:]
		if strings.HasPrefix(steps, "{") { // ^{commit}: the caller goes on to that
			m := rePeeled.FindString(steps)
			if m == "" { // ^{/text} looks for a commit
				return "", false, nil
			}
			steps = steps[len(m):]
			continue
		}
		n, digits := 1, 0
		for digits < len(steps) && steps[digits] >= '0' && steps[digits] <= '9' {
			digits++
		}
		if digits > 0 {
			if n, err = strconv.Atoi(steps[:digits]); err != nil {
				return "", false, nil
			}
			steps = steps[digits:]
		}
		if op != '~' && op != '^' {
			return "", false, nil
		}
		for k := 0; k < 1 || op == '~' && k < n; k++ {
			if n == 0 {
				break
			}
			c, err := r.Commit(id)
			if err != nil {
				return "", false, err
			}
			i := 0
			if op == '^' {
				i = n - 1
			}
			if i >= len(c.Parents) {
				return "", false, nil
			}
			id = c.Parents[i]
		}
	}
	return id, ok, err
}

// short finds an object by the start of its ID.
func (r *Repo) short(s string) (OID, bool, error) {
	if o, ok := r.ParseID(s); ok {
		return o, true, nil
	}
	if len(s) < 4 || len(s) > 2*r.size || strings.Trim(strings.ToLower(s), "0123456789abcdef") != "" {
		return "", false, nil
	}
	s = strings.ToLower(s)
	found := map[OID]bool{}
	for _, d := range r.objects {
		es, _ := os.ReadDir(filepath.Join(d, s[:2]))
		for _, e := range es {
			if o, ok := r.ParseID(s[:2] + e.Name()); ok && strings.HasPrefix(s[:2]+e.Name(), s) {
				found[o] = true
			}
		}
	}
	if err := r.openPacks(); err != nil {
		return "", false, err
	}
	even, _ := hex.DecodeString(s[:len(s)/2*2])
	from := string(even)
	if len(s)%2 == 1 {
		b, _ := hex.DecodeString(s[len(s)-1:] + "0")
		from += string(b)
	}
	for _, p := range r.packs {
		i, o, err := r.at(p, from)
		for ; err == nil && o != "" && strings.HasPrefix(o.String(), s) && len(found) < 3; i++ {
			found[o] = true
			b := make([]byte, r.size)
			if i+1 >= p.n {
				break
			}
			if _, err = p.idx.ReadAt(b, 1032+(i+1)*int64(r.size)); err == nil {
				o = OID(b)
			}
		}
		if err != nil {
			return "", false, ErrBroken
		}
	}
	// git takes a commit before a file of the same start.
	var hits []OID
	for o := range found {
		hits = append(hits, o)
	}
	if len(hits) > 1 {
		hits = slices.DeleteFunc(hits, func(o OID) bool { k, _, err := r.Object(o); return err == nil && k != "commit" && k != "tag" })
	}
	if len(hits) != 1 {
		return "", false, nil
	}
	return hits[0], true, nil
}

// Commit is what matters of a commit.
type Commit struct {
	ID      OID
	Tree    OID
	Parents []OID
	Date    int64
	Text    []byte // all of it: the message, and the names in front of it
}

// Commit reads a commit. A parent that a shallow clone left out is not listed.
func (r *Repo) Commit(id OID) (*Commit, error) {
	kind, b, err := r.Object(id)
	if err != nil {
		return nil, err
	}
	if kind != "commit" {
		return nil, ErrBroken
	}
	if r.shallow == nil {
		r.shallow = map[OID]bool{}
		s, err := r.file(filepath.Join(r.common, "shallow"), maxText)
		if err != nil {
			return nil, err
		}
		for l := range strings.Lines(string(s)) {
			if o, ok := r.ParseID(l); ok {
				r.shallow[o] = true
			}
		}
	}
	c := &Commit{ID: id, Text: b}
	head, _, _ := bytes.Cut(b, []byte("\n\n"))
	for l := range strings.Lines(string(head)) {
		k, v, _ := strings.Cut(strings.TrimSuffix(l, "\n"), " ")
		switch k {
		case "tree", "parent":
			o, ok := r.ParseID(v)
			if !ok {
				return nil, ErrBroken
			}
			if k == "tree" {
				c.Tree = o
			} else if !r.shallow[id] {
				c.Parents = append(c.Parents, o)
			}
		case "committer":
			if f := strings.Fields(v[strings.LastIndexByte(v, '>')+1:]); len(f) > 0 {
				c.Date, _ = strconv.ParseInt(f[0], 10, 64)
			}
		}
	}
	if c.Tree == "" {
		return nil, ErrBroken
	}
	return c, nil
}

// Entry is one line of a tree.
type Entry struct {
	Name string
	Mode uint32
	ID   OID
}

// IsDir and IsFile: what is neither is a submodule.
func (e Entry) IsDir() bool  { return e.Mode&0o170000 == 0o040000 }
func (e Entry) IsFile() bool { return e.Mode&0o170000 == 0o100000 || e.Mode&0o170000 == 0o120000 }

// Tree lists a folder. No ID is an empty one.
func (r *Repo) Tree(id OID) (out []Entry, err error) {
	if id == "" {
		return nil, nil
	}
	kind, b, err := r.Object(id)
	if err != nil {
		return nil, err
	}
	if kind != "tree" {
		return nil, ErrBroken
	}
	for len(b) > 0 {
		head, rest, ok := bytes.Cut(b, []byte{0})
		mode, name, ok2 := strings.Cut(string(head), " ")
		m, err := strconv.ParseUint(mode, 8, 32)
		if !ok || !ok2 || err != nil || len(rest) < r.size {
			return nil, ErrBroken
		}
		out = append(out, Entry{name, uint32(m), OID(rest[:r.size])})
		b = rest[r.size:]
	}
	return out, nil
}

// Change is a file that a tree holds and none of the others in the same form.
type Change struct {
	Path string
	Mode uint32
	ID   OID
	Old  []OID // what the others have at that path
}

// Changes calls f for each file of the tree id that is in none of the trees
// old.
func (r *Repo) Changes(id OID, old []OID, f func(Change) error) error {
	return r.changes(id, old, "", 0, f)
}

func (r *Repo) changes(id OID, old []OID, at string, depth int, f func(Change) error) error {
	if slices.Contains(old, id) {
		return nil
	}
	if depth > 1000 {
		return ErrBroken
	}
	es, err := r.Tree(id)
	if err != nil {
		return err
	}
	before := make([]map[string]Entry, 0, len(old))
	for _, o := range old {
		oes, err := r.Tree(o)
		if err != nil {
			return err
		}
		m := make(map[string]Entry, len(oes))
		for _, e := range oes {
			m[e.Name] = e
		}
		before = append(before, m)
	}
	for _, e := range es {
		var was []OID
		same := false
		for _, m := range before {
			if o, ok := m[e.Name]; ok && o.IsDir() == e.IsDir() && (o.IsDir() || o.IsFile()) {
				same = same || o.ID == e.ID
				was = append(was, o.ID)
			}
		}
		if same {
			continue
		}
		if e.IsDir() {
			err = r.changes(e.ID, was, at+e.Name+"/", depth+1, f)
		} else if e.IsFile() {
			err = f(Change{at + e.Name, e.Mode, e.ID, was})
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// Find looks up the file p in a tree.
func (r *Repo) Find(tree OID, p string) (OID, error) {
	for {
		es, err := r.Tree(tree)
		if err != nil {
			return "", err
		}
		first, rest, more := strings.Cut(p, "/")
		i := slices.IndexFunc(es, func(e Entry) bool { return e.Name == first && e.IsDir() == more })
		if i < 0 {
			return "", nil
		}
		if !more {
			return es[i].ID, nil
		}
		tree, p = es[i].ID, rest
	}
}

// Peel follows a tag to what it is about, and returns the tags on the way.
func (r *Repo) Peel(id OID) (kind string, to OID, tags []OID, err error) {
	for range 20 {
		k, b, err := r.Object(id)
		if err != nil {
			return "", "", nil, err
		}
		if k != "tag" {
			return k, id, tags, nil
		}
		tags = append(tags, id)
		l, _, _ := strings.Cut(string(b), "\n")
		o, ok := r.ParseID(strings.TrimPrefix(l, "object "))
		if !ok {
			return "", "", nil, ErrBroken
		}
		id = o
	}
	return "", "", nil, ErrBroken
}

// Outgoing lists the commits that lead to tips and not to have, the oldest
// first. If the clocks of their authors were wrong, it may list a few that lead
// to have as well, and never leaves one out.
func (r *Repo) Outgoing(tips, have []OID) ([]*Commit, error) {
	type state struct {
		c         *Commit
		had, done bool
	}
	seen := map[OID]*state{}
	var queue []*state // sorted, the newest last
	open := 0          // in the queue, and not had
	add := func(id OID, had bool) error {
		s := seen[id]
		if s == nil {
			c, err := r.Commit(id)
			if had && errors.Is(err, ErrMissing) {
				return nil // a branch of the remote that was not fetched whole
			}
			if err != nil {
				return err
			}
			s = &state{c: c, had: had}
			seen[id] = s
			i := sort.Search(len(queue), func(i int) bool { return queue[i].c.Date >= c.Date })
			queue = slices.Insert(queue, i, s)
			if !had {
				open++
			}
			return nil
		}
		// It turns out that the remote has it, and so all before it.
		for todo := []*state{s}; had && len(todo) > 0; {
			x := todo[len(todo)-1]
			todo = todo[:len(todo)-1]
			if x.had {
				continue
			}
			x.had = true
			if !x.done {
				open--
				continue
			}
			for _, p := range x.c.Parents {
				if y := seen[p]; y != nil {
					todo = append(todo, y)
				}
			}
		}
		return nil
	}
	for _, id := range have {
		if err := add(id, true); err != nil {
			return nil, err
		}
	}
	for _, id := range tips {
		if err := add(id, false); err != nil {
			return nil, err
		}
	}
	var out []*state
	oldest := int64(math.MaxInt64)
	for len(queue) > 0 {
		s := queue[len(queue)-1]
		// What is left was made before all that was found, so it can't lead there.
		if open == 0 && s.c.Date < oldest-clockSlop {
			break
		}
		queue = queue[:len(queue)-1]
		s.done = true
		if !s.had {
			open--
			out = append(out, s)
			oldest = min(oldest, s.c.Date)
		}
		for _, p := range s.c.Parents {
			if err := add(p, s.had); err != nil {
				return nil, err
			}
		}
	}
	var cs []*Commit
	for _, s := range slices.Backward(out) {
		if !s.had {
			cs = append(cs, s.c)
		}
	}
	return cs, nil
}

// Lazy says that this clone leaves objects out and fetches them when they are
// needed. One that is missing is then on the remote.
func (r *Repo) Lazy() bool { return r.promisor }
