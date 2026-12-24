// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

// Package knownprojects remembers which project settings a person has
// accepted (docs/project-settings.md). An entry holds a folder, the names of
// the settings and a hash of their values, so any change asks again. It stays
// on this machine.
package knownprojects

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"sync"
	"time"
)

// Sources of an approval.
const (
	SourcePrompt  = "prompt"  // a Yes in Claude Code's permission dialog
	SourceCommand = "command" // aiaiowe-sensor project trust
)

// Entry is one accepted set of settings.
type Entry struct {
	Dir      string    `json:"dir"`
	SHA256   string    `json:"sha256"`
	Names    []string  `json:"names"`
	Approved time.Time `json:"approved"`
	Source   string    `json:"source"`
}

type fileData struct {
	Projects []Entry `json:"projects"`
}

// Store is the list, backed by one JSON file. The sensor and the project
// command both write it, so it is read again when it changes.
type Store struct {
	Path string
	Now  func() time.Time // nil = time.Now

	mu      sync.Mutex
	entries []Entry
	mod     time.Time
	size    int64
	loaded  bool
}

// Open reads path, or starts empty if it does not exist. The store works even
// when Open returns an error: it then knows no project.
func Open(path string) (*Store, error) {
	s := &Store{Path: path}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s, s.reload()
}

func (s *Store) reload() error {
	fi, err := os.Stat(s.Path)
	if errors.Is(err, os.ErrNotExist) {
		s.entries, s.loaded = nil, false
		return nil
	} else if err != nil {
		s.entries, s.loaded = nil, false
		return err
	}
	if s.loaded && fi.ModTime().Equal(s.mod) && fi.Size() == s.size {
		return nil
	}
	// Any failure below means an empty list: ask again, never pass.
	s.entries, s.loaded = nil, false
	b, err := os.ReadFile(s.Path)
	if err != nil {
		return err
	}
	var d fileData
	if err := json.Unmarshal(b, &d); err != nil {
		return fmt.Errorf("known projects: %s: %w", s.Path, err)
	}
	s.entries, s.mod, s.size, s.loaded = d.Projects, fi.ModTime(), fi.Size(), true
	return nil
}

func (s *Store) save() error {
	slices.SortStableFunc(s.entries, func(a, b Entry) int { return strings.Compare(a.Dir, b.Dir) })
	b, err := json.MarshalIndent(fileData{s.entries}, "", "  ")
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
	s.loaded = false // read it back next time
	return nil
}

func (s *Store) index(dir, sum string) int {
	return slices.IndexFunc(s.entries, func(e Entry) bool { return e.Dir == dir && e.SHA256 == sum })
}

// Known reports whether exactly these settings of dir are accepted.
func (s *Store) Known(dir, sum string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.reload() == nil && s.index(dir, sum) >= 0
}

// Add accepts settings and returns the entries that are new. A damaged list
// is set aside first: it must not stop a person from accepting anything.
func (s *Store) Add(source string, add ...Entry) ([]Entry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.reload(); err != nil {
		if rerr := os.Rename(s.Path, s.Path+".damaged"); rerr != nil {
			return nil, errors.Join(err, rerr)
		}
	}
	now := time.Now
	if s.Now != nil {
		now = s.Now
	}
	var added []Entry
	for _, e := range add {
		if s.index(e.Dir, e.SHA256) >= 0 {
			continue
		}
		e.Approved, e.Source = now().UTC(), source
		s.entries = append(s.entries, e)
		added = append(added, e)
	}
	if len(added) == 0 {
		return nil, nil
	}
	return added, s.save()
}

// Forget drops everything accepted for dirs and returns the ones that were
// there.
func (s *Store) Forget(dirs ...string) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.reload(); err != nil {
		return nil, err
	}
	var gone []string
	s.entries = slices.DeleteFunc(s.entries, func(e Entry) bool {
		if !slices.Contains(dirs, e.Dir) {
			return false
		}
		if !slices.Contains(gone, e.Dir) {
			gone = append(gone, e.Dir)
		}
		return true
	})
	if len(gone) == 0 {
		return nil, nil
	}
	return gone, s.save()
}

// List returns every entry by folder.
func (s *Store) List() ([]Entry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	err := s.reload()
	return slices.Clone(s.entries), err
}
