// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

//go:build !race

package posing

import "time"

const (
	slow = 4 * time.Second
	long = 16 * piece // as much as the sensor takes
)
