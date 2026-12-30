// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

//go:build race

package rules

import "time"

// slowPacked is how long the check for packed scripts may take, with the race detector.
const slowPacked = 20 * time.Second

// slowText is how long a text of the greatest size may take, with the race
// detector, which is about 20 times slower here.
const slowText = 20 * time.Second

// slowCall is how long a call with long text for an MCP server may take.
const slowCall = 60 * time.Second
