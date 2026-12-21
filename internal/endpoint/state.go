// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package endpoint

import (
	"encoding/json"
	"os"
	"slices"
	"sync"
)

// maxPinsPerHost bounds what trust-on-first-use remembers, so a host that
// rotates CAs over the years does not keep every old one trusted.
const maxPinsPerHost = 8

// State is the trust-on-first-use memory: the CA pins seen per host. It is
// local only and holds public data (CA key hashes).
type State struct {
	mu   sync.Mutex
	Path string
	Pins map[string][]string `json:"pins"`
}

// LoadState reads path, or starts empty if it does not exist.
func LoadState(path string) (*State, error) {
	s := &State{Path: path, Pins: map[string][]string{}}
	b, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(b, s); err != nil {
		return nil, err
	}
	if s.Pins == nil {
		s.Pins = map[string][]string{}
	}
	return s, nil
}

// Get returns the pins remembered for host.
func (s *State) Get(host string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.Pins[host])
}

// Add remembers pins for host, newest last.
func (s *State) Add(host string, pins []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cur := s.Pins[host]
	for _, p := range pins {
		if i := slices.Index(cur, p); i >= 0 {
			cur = slices.Delete(cur, i, i+1)
		}
		cur = append(cur, p)
	}
	if len(cur) > maxPinsPerHost {
		cur = cur[len(cur)-maxPinsPerHost:]
	}
	s.Pins[host] = cur
}

// Save writes the state (0600) if it has a path.
func (s *State) Save() error {
	if s.Path == "" {
		return nil
	}
	s.mu.Lock()
	b, err := json.MarshalIndent(s, "", "  ")
	s.mu.Unlock()
	if err != nil {
		return err
	}
	tmp := s.Path + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.Path)
}
