// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

//go:build unix

package main

import (
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/aiaiowe/sensor/internal/intel"
)

// A pipe in the feed folder has no end. The call is judged without the feed.
func TestHookEvalFeedThatNeverEnds(t *testing.T) {
	d := t.TempDir()
	if err := syscall.Mkfifo(filepath.Join(d, intel.CurrentFile), 0o600); err != nil {
		t.Skip(err)
	}
	start := time.Now()
	if feedFrom([]string{d}) != nil {
		t.Error("a feed from a pipe")
	}
	if took := time.Since(start); took > feedTime+2*time.Second {
		t.Errorf("waited %v", took)
	}
}
