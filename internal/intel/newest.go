// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package intel

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// Newest verifies the feed in each directory and returns the one issued last,
// or nil when none can be used. A directory is one that a Manager keeps
// (with a "current" file), or the plain documents of one feed, such as a copy
// that came with an install. It downloads nothing and writes nothing.
//
// A directory without a feed is no error: nothing was downloaded yet. A feed
// that fails a check is left out and reported.
func Newest(dirs []string, roots []PublicKey, now time.Time) (*Verified, error) {
	var best *Verified
	var errs []error
	for _, dir := range dirs {
		v, err := loadDir(dir, roots, now)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", dir, err))
			continue
		}
		if v != nil && (best == nil || v.Feed.Issued.After(best.Feed.Issued)) {
			best = v
		}
	}
	return best, errors.Join(errs...)
}

func loadDir(dir string, roots []PublicKey, now time.Time) (*Verified, error) {
	if !filepath.IsAbs(dir) {
		return nil, errors.New("not a full path") // it would depend on the project's folder
	}
	if _, err := os.Stat(filepath.Join(dir, CurrentFile)); err == nil {
		return (&Manager{Dir: dir, Roots: roots, Now: func() time.Time { return now }}).Load()
	}
	if _, err := os.Stat(filepath.Join(dir, FeedFile)); errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	return Verify(dir, roots, State{}, now)
}
