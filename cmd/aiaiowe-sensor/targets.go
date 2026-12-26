// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/aiaiowe/sensor/internal/config"
	"github.com/aiaiowe/sensor/internal/knowntargets"
)

// cmdTargets lists and edits the test targets that a person named. The running
// sensor picks up a change on its next decision.
func cmdTargets(args []string) error {
	fs := flag.NewFlagSet("targets", flag.ExitOnError)
	cfg := fs.String("config", "", "config file (default ~/.aiaiowe/sensor.json)")
	fs.Parse(args)
	if *cfg == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return err
		}
		*cfg = filepath.Join(home, ".aiaiowe", "sensor.json")
	}
	c, err := config.Load(*cfg)
	if err != nil {
		return err
	}
	s, err := knowntargets.Open(c.KnownTargets)
	if err != nil {
		return err
	}
	return targets(os.Stdout, s, fs.Args())
}

func targets(w io.Writer, s *knowntargets.Store, args []string) error {
	cmd := "list"
	if len(args) > 0 {
		cmd, args = args[0], args[1:]
	}
	entries, err := s.List()
	if err != nil {
		return err
	}
	switch {
	case cmd == "list" && len(args) == 0:
		if len(entries) == 0 {
			fmt.Fprintln(w, "No test targets. AIAIOWE asks before every command that changes something live. To stop that for a test account or cluster: aiaiowe-sensor targets trust profile:NAME")
			return nil
		}
		for _, e := range entries {
			fmt.Fprintf(w, "%-40s  since %s\n", e.Target, e.Approved.Local().Format("2006-01-02"))
		}
		return nil
	case cmd == "trust" && len(args) > 0:
		added, err := s.Add(args...)
		if err != nil {
			return err
		}
		return report(w, "AIAIOWE will not ask about changes that name", added, "already on the list")
	case cmd == "forget" && len(args) == 1 && args[0] == "-all":
		args = nil
		for _, e := range entries {
			args = append(args, e.Target)
		}
		fallthrough
	case cmd == "forget" && (len(args) > 0 || len(entries) == 0):
		gone, err := s.Forget(args...)
		if err != nil {
			return err
		}
		return report(w, "forgot", gone, "nothing to forget")
	}
	return errors.New("targets: use list, trust TARGET..., forget TARGET... or forget -all, where TARGET is profile:NAME, context:NAME, project:NAME or subscription:NAME")
}
