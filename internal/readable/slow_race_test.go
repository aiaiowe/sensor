// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

//go:build race

package readable

import "time"

// The race detector makes this package about seven times slower.
const slow = 20 * time.Second
