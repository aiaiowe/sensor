// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

// Package knownhosts remembers the network hosts a person has approved, the
// way ssh keeps known_hosts: asked on first contact, quiet afterwards
// (docs/known-hosts.md). It holds names only and stays on this machine.
package knownhosts

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
)

// DefaultExpiry forgets a host nobody has contacted for this long. A domain
// can lapse and be bought by someone else; a name in daily use has not.
const DefaultExpiry = 90 * 24 * time.Hour

// Sources of an approval.
const (
	SourcePrompt  = "prompt"  // a Yes in Claude Code's permission dialog
	SourceCommand = "command" // aiaiowe-sensor hosts trust
)

// Entry is one approved host.
type Entry struct {
	Host     string    `json:"host"`
	Approved time.Time `json:"approved"`
	LastUsed time.Time `json:"last_used"`
	Source   string    `json:"source"`
}

type fileData struct {
	Hosts []Entry `json:"hosts"`
}

// Store is the approved-host list, backed by one JSON file. The sensor and
// the hosts command both write it, so it is read again when it changes.
type Store struct {
	Path   string
	Expiry time.Duration    // 0 = DefaultExpiry
	Now    func() time.Time // nil = time.Now

	mu    sync.Mutex
	hosts map[string]Entry
	stamp stamp
}

type stamp struct {
	mod  time.Time
	size int64
	ok   bool
}

// Open reads path, or starts empty if it does not exist.
func Open(path string, expiry time.Duration) (*Store, error) {
	s := &Store{Path: path, Expiry: expiry}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s, s.reload()
}

func (s *Store) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *Store) reload() error {
	fi, err := os.Stat(s.Path)
	if errors.Is(err, os.ErrNotExist) {
		s.hosts, s.stamp = map[string]Entry{}, stamp{}
		return nil
	}
	if err != nil {
		return err
	}
	st := stamp{fi.ModTime(), fi.Size(), true}
	if s.hosts != nil && st == s.stamp {
		return nil
	}
	// Any failure below means an empty list: ask again, never pass.
	s.hosts, s.stamp = map[string]Entry{}, stamp{}
	b, err := os.ReadFile(s.Path)
	if err != nil {
		return err
	}
	var d fileData
	if err := json.Unmarshal(b, &d); err != nil {
		return fmt.Errorf("known hosts: %s: %w", s.Path, err)
	}
	for _, e := range d.Hosts {
		if h, ok := Name(e.Host); ok {
			e.Host = h
			s.hosts[h] = e
		}
	}
	s.stamp = st
	return nil
}

func (s *Store) save() error {
	b, err := json.MarshalIndent(fileData{Hosts: s.sorted()}, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.Path + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, s.Path); err != nil {
		return err
	}
	fi, err := os.Stat(s.Path)
	if err != nil {
		return err
	}
	s.stamp = stamp{fi.ModTime(), fi.Size(), true}
	return nil
}

func (s *Store) sorted() []Entry {
	out := make([]Entry, 0, len(s.hosts))
	for _, e := range s.hosts {
		out = append(out, e)
	}
	slices.SortFunc(out, func(a, b Entry) int { return strings.Compare(a.Host, b.Host) })
	return out
}

func (s *Store) live(e Entry) bool {
	x := s.Expiry
	if x <= 0 {
		x = DefaultExpiry
	}
	return s.now().Sub(e.LastUsed) < x
}

// Known reports whether host is approved and has not lapsed, and notes the
// use (to the day, so that a busy host does not mean constant writes).
func (s *Store) Known(host string) bool {
	h, ok := Name(host)
	if !ok {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.reload() != nil {
		return false
	}
	e, ok := s.hosts[h]
	if !ok || !s.live(e) {
		return false
	}
	if now := s.now().UTC(); now.Sub(e.LastUsed) >= 24*time.Hour {
		e.LastUsed = now
		s.hosts[h] = e
		_ = s.save() // worst case the entry lapses early and the person is asked again
	}
	return true
}

// Add approves hosts and returns the ones that were not already approved.
func (s *Store) Add(source string, hosts ...string) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.reload(); err != nil {
		return nil, err
	}
	var added []string
	now := s.now().UTC()
	for _, host := range hosts {
		h, ok := Name(host)
		if !ok {
			return nil, fmt.Errorf("known hosts: %q is not a host or HOST/OWNER, such as github.com/acme", host)
		}
		if e, ok := s.hosts[h]; ok && s.live(e) {
			continue
		}
		s.hosts[h] = Entry{Host: h, Approved: now, LastUsed: now, Source: source}
		added = append(added, h)
	}
	if len(added) == 0 {
		return nil, nil
	}
	return added, s.save()
}

// Forget removes hosts and returns the ones that were there.
func (s *Store) Forget(hosts ...string) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.reload(); err != nil {
		return nil, err
	}
	var gone []string
	for _, host := range hosts {
		h, _ := Name(host)
		if _, ok := s.hosts[h]; ok {
			delete(s.hosts, h)
			gone = append(gone, h)
		}
	}
	if len(gone) == 0 {
		return nil, nil
	}
	return gone, s.save()
}

// List returns every entry by name, and whether each still counts.
func (s *Store) List() (entries []Entry, live []bool, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.reload(); err != nil {
		return nil, nil, err
	}
	entries = s.sorted()
	for _, e := range entries {
		live = append(live, s.live(e))
	}
	return entries, live, nil
}

var reHost = regexp.MustCompile(`^[a-z0-9_]([a-z0-9_-]{0,62})(\.[a-z0-9_]([a-z0-9_-]{0,62}))*$`)

// reNumber matches a last label that makes a name an odd way to write an IP
// address, or no host at all.
var reNumber = regexp.MustCompile(`^(?:[0-9]+|0x[0-9a-f]*)$`)

// Normal returns the form a host is stored under. It refuses anything a
// person could misread in a prompt: wildcards, control characters, and
// internationalised names, which can imitate a familiar one.
func Normal(h string) (string, bool) {
	if len(h) > 2 && h[0] == '[' && h[len(h)-1] == ']' {
		h = h[1 : len(h)-1]
	}
	h = strings.ToLower(strings.TrimSuffix(h, "."))
	if ip, err := netip.ParseAddr(h); err == nil && ip.Zone() == "" {
		return ip.Unmap().String(), true
	}
	if len(h) > 253 || !reHost.MatchString(h) || strings.HasPrefix(h, "xn--") || strings.Contains(h, ".xn--") || reNumber.MatchString(h[strings.LastIndexByte(h, '.')+1:]) {
		return "", false
	}
	return h, true
}

// reOwner matches the owner of repositories on a host, or * for all of them.
var reOwner = regexp.MustCompile(`^(?:\*|~|~?[a-z0-9_.][a-z0-9_.-]{0,99})$`)

// Name is Normal for all that the list holds: a host, or an owner of
// repositories as host/owner. An owner answers for pushes to that owner and
// never for the host, and the host never for its owners.
func Name(s string) (string, bool) {
	h, o, is := strings.Cut(s, "/")
	h, ok := Normal(h)
	if !is {
		return h, ok
	}
	o = strings.ToLower(o)
	return h + "/" + o, ok && reOwner.MatchString(o) && strings.Trim(o, ".") != ""
}
