// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

// Command trustcheck verifies signed history from a pinned genesis commit.
// See docs/trust.md.
package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/aiaiowe/sensor/internal/trust"
	"github.com/aiaiowe/sensor/internal/words"
)

func main() {
	fs := flag.NewFlagSet("trustcheck", flag.ContinueOnError)
	repo := fs.String("repo", "", "repository directory")
	genesis := fs.String("genesis", "", "full commit ID of the trust anchor")
	head := fs.String("head", "HEAD", "ref to verify")
	four := fs.Bool("words", false, "after a pass, print the four words for the genesis ID")
	if err := fs.Parse(os.Args[1:]); err != nil {
		os.Exit(1)
	}
	if *repo == "" || *genesis == "" || fs.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "usage: trustcheck -repo DIR -genesis FULL_SHA [-head REF] [-words]")
		os.Exit(1)
	}
	n, err := trust.Verify(*repo, *genesis, *head)
	if err != nil {
		fmt.Fprintln(os.Stderr, "trustcheck: FAILED:", err)
		os.Exit(1)
	}
	fmt.Printf("trustcheck: OK: %d commits verified\n", n)
	if *four {
		w, err := words.Genesis(*genesis)
		if err != nil {
			fmt.Fprintln(os.Stderr, "trustcheck: FAILED:", err)
			os.Exit(1)
		}
		fmt.Printf("genesis words: %s\n", w)
	}
}
