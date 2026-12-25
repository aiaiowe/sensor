// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

//go:build race

package rules

import "time"

// slowPacked is how long the check for packed scripts may take, with the race detector.
const slowPacked = 20 * time.Second
