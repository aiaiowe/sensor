// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

//go:build !race

package rules

import "time"

// slowPacked is how long the check for packed scripts may take.
const slowPacked = time.Second

// slowText is how long a text of the greatest size may take. A hook has 5 s.
const slowText = 2 * time.Second

// slowCall is how long a call with long text for an MCP server may take.
const slowCall = 4 * time.Second
