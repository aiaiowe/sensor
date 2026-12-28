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
	"strings"

	"github.com/aiaiowe/sensor/internal/config"
	"github.com/aiaiowe/sensor/internal/knownhosts"
)

// cmdHosts lists and edits the hosts a person has approved. The running
// sensor picks up a change on its next decision.
func cmdHosts(args []string) error {
	fs := flag.NewFlagSet("hosts", flag.ExitOnError)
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
	s, err := c.KnownHosts.Open()
	if err != nil {
		return err
	}
	if s == nil {
		return errors.New("hosts: turned off by known_hosts.disabled in the config")
	}
	return hosts(os.Stdout, s, fs.Args())
}

func hosts(w io.Writer, s *knownhosts.Store, args []string) error {
	cmd := "list"
	if len(args) > 0 {
		cmd, args = args[0], args[1:]
	}
	switch {
	case cmd == "list" && len(args) == 0:
		entries, live, err := s.List()
		if err != nil {
			return err
		}
		if len(entries) == 0 {
			fmt.Fprintln(w, "No approved hosts or code owners yet. Claude Code asks the first time an agent contacts one.")
			return nil
		}
		for i, e := range entries {
			note := ""
			if !live[i] {
				note = "  (lapsed: will ask again)"
			}
			fmt.Fprintf(w, "%-40s  approved %s  last used %s  by %s%s\n", e.Host,
				e.Approved.Local().Format("2006-01-02"), e.LastUsed.Local().Format("2006-01-02"), e.Source, note)
		}
		return nil
	case cmd == "trust" && len(args) > 0:
		added, err := s.Add(knownhosts.SourceCommand, args...)
		if err != nil {
			return err
		}
		return report(w, "approved", added, "already approved")
	case cmd == "forget" && len(args) == 1 && args[0] == "-all":
		entries, _, err := s.List()
		if err != nil {
			return err
		}
		args = nil
		for _, e := range entries {
			args = append(args, e.Host)
		}
		fallthrough
	case cmd == "forget" && len(args) > 0:
		gone, err := s.Forget(args...)
		if err != nil {
			return err
		}
		return report(w, "forgot", gone, "nothing to forget")
	}
	return errors.New("hosts: use list, trust HOST..., trust HOST/OWNER... (for git push), forget NAME... or forget -all")
}

func report(w io.Writer, verb string, hosts []string, none string) error {
	if len(hosts) == 0 {
		fmt.Fprintln(w, none)
		return nil
	}
	fmt.Fprintf(w, "%s %s\n", verb, strings.Join(hosts, ", "))
	return nil
}
