// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package gitread

import (
	"io/fs"
	"syscall"
)

// changeTime is when anything about a file last changed.
func changeTime(fi fs.FileInfo) (sec, nano uint32, ok bool) {
	s, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, 0, false
	}
	return uint32(s.Ctimespec.Sec), uint32(s.Ctimespec.Nsec), true
}
