// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

//go:build !linux && !darwin

package gitread

import "io/fs"

// changeTime is when anything about a file last changed.
func changeTime(fi fs.FileInfo) (sec, nano uint32, ok bool) {
	return 0, 0, false
}
