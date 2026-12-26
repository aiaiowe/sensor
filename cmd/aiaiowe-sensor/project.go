// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/aiaiowe/sensor/internal/config"
	"github.com/aiaiowe/sensor/internal/endpoint"
	"github.com/aiaiowe/sensor/internal/knownprojects"
	"github.com/aiaiowe/sensor/internal/notice"
	"github.com/aiaiowe/sensor/internal/rules"
)

// cmdProject shows and accepts the Claude Code settings that projects bring
// along. The running sensor picks up a change on its next decision.
func cmdProject(args []string) error {
	fs := flag.NewFlagSet("project", flag.ExitOnError)
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	cfg := fs.String("config", filepath.Join(home, ".aiaiowe", "sensor.json"), "config file")
	fs.Parse(args)
	c, err := config.Load(*cfg)
	if err != nil {
		return err
	}
	s, err := knownprojects.Open(c.KnownProjects)
	if err != nil {
		fmt.Fprintln(os.Stderr, "the list of accepted settings is damaged and counts as empty:", err)
	}
	return project(os.Stdout, s, projectScan(c, home), fs.Args())
}

// projectScan is how the sensor and the project command read a project, so
// that both see the same.
func projectScan(c *config.Config, home string) *rules.ProjectScan {
	chk := &endpoint.Checker{M: endpoint.Builtin(), C: c.Endpoint}
	return &rules.ProjectScan{Home: home, ApprovedHost: chk.Approved, Pinned: managedNames, Managed: managedSettingsPath(runtime.GOOS)}
}

// managedNames are the names that this machine's managed settings set. They
// win over a project's.
func managedNames() map[string]bool {
	out := map[string]bool{}
	b, err := os.ReadFile(managedSettingsPath(runtime.GOOS))
	var doc map[string]any
	if err != nil || json.Unmarshal(b, &doc) != nil {
		return out
	}
	for k := range doc {
		out[k] = true
	}
	env, _ := doc["env"].(map[string]any)
	for k := range env {
		out[k] = true
	}
	return out
}

func project(w io.Writer, s *knownprojects.Store, scan *rules.ProjectScan, args []string) error {
	cmd := "list"
	if len(args) > 0 {
		cmd, args = args[0], args[1:]
	}
	if cmd == "list" && len(args) == 0 {
		es, err := s.List()
		if err != nil {
			return err
		}
		if len(es) == 0 {
			fmt.Fprintln(w, "You have accepted no project settings yet.")
		}
		for _, e := range es {
			fmt.Fprintf(w, "%s  %s  accepted %s by %s\n", notice.Exact(rules.KindFile, e.Dir), notice.Printable(strings.Join(e.Names, ", "), 400),
				e.Approved.Local().Format("2006-01-02"), e.Source)
		}
		return nil
	}
	if len(args) == 0 {
		args = []string{"."}
	}
	if len(args) != 1 {
		return errors.New("project: use list, check [DIR], trust [DIR] or forget [DIR]")
	}
	dir, err := filepath.Abs(args[0])
	if err != nil {
		return err
	}
	if r, err := filepath.EvalSymlinks(dir); err == nil {
		dir = r
	}
	switch cmd {
	case "check", "trust":
		if i, err := os.Stat(dir); err != nil {
			return err
		} else if !i.IsDir() {
			return fmt.Errorf("project: %s is not a folder", dir)
		}
		found := scan.Find(dir)
		if len(found) == 0 {
			fmt.Fprintln(w, "Nothing to accept: no Claude Code settings here choose a program or a server, or loosen a sandbox that you use.")
			return nil
		}
		var es []knownprojects.Entry
		for _, p := range found {
			state := "not accepted"
			if s.Known(p.Dir, p.SHA256) {
				state = "accepted"
			}
			fmt.Fprintf(w, "%s (%s)\n", notice.Exact(rules.KindFile, p.Dir), state)
			for _, i := range p.Items {
				what := "chooses what runs"
				t := i.Name + "=" + rules.HideInSetting(i.Value)
				if i.Sandbox != "" {
					what = "loosens Claude Code's sandbox"
				} else if i.Server {
					what = "decides who can read the conversation"
				} else if i.Unread {
					what, t = "cannot be checked", i.Value
				}
				fmt.Fprintf(w, "  %s: %s\n    %s\n", filepath.Base(i.File), notice.Printable(rules.HidePasswords(t), 400), what)
			}
			es = append(es, p.Entry())
		}
		if cmd == "check" {
			return nil
		}
		added, err := s.Add(knownprojects.SourceCommand, es...)
		if err != nil {
			return err
		}
		if len(added) > 0 {
			fmt.Fprintln(w, "Accepted. AIAIOWE asks again if any of these change.")
		}
		return nil
	case "forget":
		gone, err := s.Forget(dir)
		if err != nil {
			return err
		}
		return report(w, "forgot", gone, "nothing to forget")
	}
	return errors.New("project: use list, check [DIR], trust [DIR] or forget [DIR]")
}
