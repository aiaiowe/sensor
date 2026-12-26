// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

// Package knowntargets holds the test targets that a person named, such as
// profile:dev, so that AIAIOWE does not ask about changes there
// (docs/live-changes.md). Only the targets command adds one: a Yes to a
// question covers one run. It holds names only and stays on this machine.
package knowntargets

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
)

// Entry is one test target.
type Entry struct {
	Target   string    `json:"target"`
	Approved time.Time `json:"approved"`
}

type fileData struct {
	Targets []Entry `json:"targets"`
}

// Store is the list, backed by one JSON file. The targets command writes it
// while the sensor runs, so it is read again when it changes.
type Store struct {
	Path string

	mu      sync.Mutex
	entries []Entry
	mod     time.Time
	size    int64
	loaded  bool
}

// Open reads path, or starts empty if it does not exist. The store works even
// when Open returns an error: it then knows no target.
func Open(path string) (*Store, error) {
	s := &Store{Path: path}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s, s.reload()
}

func (s *Store) reload() error {
	fi, err := os.Stat(s.Path)
	if err != nil {
		s.entries, s.loaded = nil, false
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if s.loaded && fi.ModTime().Equal(s.mod) && fi.Size() == s.size {
		return nil
	}
	// Any failure below means an empty list: ask, never pass.
	s.entries, s.loaded = nil, false
	b, err := os.ReadFile(s.Path)
	if err != nil {
		return err
	}
	var d fileData
	if err := json.Unmarshal(b, &d); err != nil {
		return fmt.Errorf("known targets: %s: %w", s.Path, err)
	}
	for _, e := range d.Targets {
		if t, ok := Normal(e.Target); ok && t == e.Target {
			s.entries = append(s.entries, e)
		}
	}
	s.mod, s.size, s.loaded = fi.ModTime(), fi.Size(), true
	return nil
}

func (s *Store) save() error {
	slices.SortFunc(s.entries, func(a, b Entry) int { return strings.Compare(a.Target, b.Target) })
	b, err := json.MarshalIndent(fileData{s.entries}, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.Path + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0o600); err != nil {
		return err
	}
	s.loaded = false // read it back next time
	return os.Rename(tmp, s.Path)
}

func (s *Store) index(t string) int {
	return slices.IndexFunc(s.entries, func(e Entry) bool { return e.Target == t })
}

// Known reports whether the person named this target. Names differ by case.
func (s *Store) Known(target string) bool {
	t, ok := Normal(target)
	s.mu.Lock()
	defer s.mu.Unlock()
	return ok && s.reload() == nil && s.index(t) >= 0
}

// Empty reports whether there is no test target.
func (s *Store) Empty() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.reload() != nil || len(s.entries) == 0
}

// Add names test targets and returns the new ones.
func (s *Store) Add(targets ...string) (added []string, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.reload(); err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	for _, x := range targets {
		t, ok := Normal(x)
		if !ok {
			return nil, fmt.Errorf("%q is not a target. Use profile:NAME (AWS), context:NAME (Kubernetes), project:NAME (Google Cloud) or subscription:NAME (Azure)", x)
		}
		if s.index(t) < 0 {
			s.entries = append(s.entries, Entry{t, now})
			added = append(added, t)
		}
	}
	if len(added) == 0 {
		return nil, nil
	}
	return added, s.save()
}

// Forget removes targets and returns the ones that were there.
func (s *Store) Forget(targets ...string) (gone []string, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.reload(); err != nil {
		return nil, err
	}
	for _, t := range targets {
		if i := s.index(t); i >= 0 {
			s.entries = slices.Delete(s.entries, i, i+1)
			gone = append(gone, t)
		}
	}
	if len(gone) == 0 {
		return nil, nil
	}
	return gone, s.save()
}

// List returns every target by name.
func (s *Store) List() ([]Entry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	err := s.reload()
	return slices.Clone(s.entries), err
}

var reTarget = regexp.MustCompile(`^(?:profile|context|project|subscription):[A-Za-z0-9_][\w.@:/-]{0,199}$`)

// Normal checks the form of a target. It refuses what a shell would fill in or
// a person could misread: variables, patterns, spaces and control characters.
func Normal(t string) (string, bool) { return t, reTarget.MatchString(t) }
