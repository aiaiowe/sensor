// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"github.com/aiaiowe/sensor/internal/config"
	"github.com/aiaiowe/sensor/internal/count"
)

const countEnv = "AIAIOWE_COUNT"

// setCount turns the weekly count (docs/count.md) on or off: "on" fills in
// our address only where there is none, "again" also begins a new quiet day if
// there is one (after a removal, or a version without the count), "off" clears
// it, and anything else changes nothing.
func setCount(cfgPath, mode string) error {
	c, err := config.Load(cfgPath)
	if err != nil {
		return err
	}
	switch {
	case mode == "on" && c.Count.URL == "", mode == "again":
		if err := count.Start(filepath.Dir(cfgPath), time.Now()); err != nil {
			return err
		}
		if c.Count.URL == "" {
			c.Count.URL = count.DefaultURL
		}
		fmt.Printf("weekly count on: %s\n", c.Count.URL)
	case mode == "off" && c.Count.URL != "":
		c.Count.URL = ""
		fmt.Println("weekly count off")
	default:
		return nil
	}
	return saveConfig(cfgPath, c)
}

// newCounter returns nil if the count is off in the settings. The age of the
// install is that of its key file, which init writes once.
func newCounter(cfgPath string, c *config.Config, log *slog.Logger) (*count.Counter, error) {
	if c.Count.URL == "" {
		return nil, nil
	}
	fi, err := os.Stat(c.HMACKeyFile)
	if err != nil {
		return nil, err
	}
	return &count.Counter{URL: c.Count.URL, Dir: filepath.Dir(cfgPath), Install: fi.ModTime(),
		Version: semver(version), OffFile: count.OffFile, Log: log}, nil
}

// startCount runs only in the background sensor, so a build machine or a cloud
// session that starts the sensor for each call is never counted.
func startCount(ctx context.Context, cfgPath string, c *config.Config, log *slog.Logger) error {
	k, err := newCounter(cfgPath, c, log)
	if k == nil || err != nil {
		return err
	}
	go k.Run(ctx)
	log.Info("weekly count on", "url", c.Count.URL, "off_file", count.OffFile)
	return nil
}

// cmdCount shows what the weekly count sends, and sends nothing.
func cmdCount(args []string) error {
	fs := flag.NewFlagSet("count", flag.ExitOnError)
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
	k, err := newCounter(*cfg, c, nil)
	if err != nil {
		return err
	}
	return showCount(os.Stdout, k, time.Now())
}

func showCount(w io.Writer, k *count.Counter, now time.Time) error {
	if k == nil {
		fmt.Fprintln(w, "The weekly count is off. This sensor sends no count.")
		return nil
	}
	if k.Off() {
		fmt.Fprintf(w, "The weekly count is off on this machine, because of the file %s.\n", k.OffFile)
		return nil
	}
	s, err := count.Load(k.Dir)
	if err != nil {
		return fmt.Errorf("count: %w", err)
	}
	at := count.Next(s)
	if s.Due.IsZero() { // the sensor has not drawn it yet
		at = now.Add(24 * time.Hour)
	}
	last := "none yet"
	if s.Week != "" {
		last = s.Week
	}
	fmt.Fprintf(w, `The weekly count is on. This command sends nothing.

Once a week, while the sensor runs, it sends this, with no body, name or ID:
  POST %s
  User-Agent: %s

Last week counted:  %s
Next request:       %s, or soon after the sensor starts again
Every request made: %s

As with any request, our server sees your address on the internet.
To turn it off at once: sudo touch %s
`, k.Request(), count.UserAgent, last, at.Local().Format("2 January 2006, 15:04"), k.LogPath(), k.OffFile)
	return nil
}
