// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

//go:build race

package posing

import "time"

const (
	slow = 20 * time.Second
	long = piece / 16 // the race detector is slow
)
