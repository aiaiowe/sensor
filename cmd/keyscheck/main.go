// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

// Command keyscheck compares a repository's trust directory with a signed
// version of the keys in the AIAIOWE trust repository. See docs/trust.md.
package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/aiaiowe/sensor/internal/trust"
	"github.com/aiaiowe/sensor/internal/words"
)

func main() {
	var reg trust.Registry
	fs := flag.NewFlagSet("keyscheck", flag.ContinueOnError)
	repo := fs.String("repo", "", "repository directory")
	head := fs.String("head", "HEAD", "ref to check")
	fs.StringVar(&reg.Dir, "registry", "", "full clone of the trust repository")
	fs.StringVar(&reg.Genesis, "registry-genesis", "", "full commit ID of its trust anchor")
	fs.StringVar(&reg.Tag, "tag", "", "signed tag that names the version of the keys")
	fs.StringVar(&reg.Commit, "registry-commit", "", "full commit ID the tag must point at (optional)")
	four := fs.Bool("words", false, "after a pass, print the four words for the genesis ID")
	if err := fs.Parse(os.Args[1:]); err != nil {
		os.Exit(1)
	}
	if *repo == "" || reg.Dir == "" || reg.Genesis == "" || reg.Tag == "" || fs.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "usage: keyscheck -repo DIR -registry DIR -registry-genesis FULL_SHA -tag NAME [-registry-commit FULL_SHA] [-head REF] [-words]")
		os.Exit(1)
	}
	if err := trust.CompareKeys(*repo, *head, reg); err != nil {
		fmt.Fprintln(os.Stderr, "keyscheck: FAILED:", err)
		os.Exit(1)
	}
	fmt.Printf("keyscheck: OK: keys match %s\n", reg.Tag)
	if *four {
		w, err := words.Genesis(reg.Genesis)
		if err != nil {
			fmt.Fprintln(os.Stderr, "keyscheck: FAILED:", err)
			os.Exit(1)
		}
		fmt.Printf("genesis words: %s\n", w)
	}
}
