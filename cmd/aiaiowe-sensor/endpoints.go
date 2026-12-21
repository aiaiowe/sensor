// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"text/tabwriter"
	"time"

	"github.com/aiaiowe/sensor/internal/config"
	"github.com/aiaiowe/sensor/internal/endpoint"
	"github.com/aiaiowe/sensor/internal/rules"
	"github.com/aiaiowe/sensor/internal/server"
)

// errSpoofed makes `endpoints` exit non-zero for scripts and MDM checks.
var errSpoofed = errors.New("an Anthropic endpoint looks spoofed (see findings above)")

// cmdEndpoints runs one check and prints what it saw, including the CA
// pins to copy into endpoint.ca_pins.
func cmdEndpoints(args []string) error {
	fs := flag.NewFlagSet("endpoints", flag.ExitOnError)
	cfgPath := fs.String("config", "", "sensor config (optional: built-in defaults without it)")
	asJSON := fs.Bool("json", false, "print the report as JSON")
	fs.Parse(args)
	ec := endpoint.Config{}
	var state *endpoint.State
	if *cfgPath != "" {
		c, err := config.Load(*cfgPath)
		if err != nil {
			return err
		}
		ec = c.Endpoint
		if state, err = endpoint.LoadState(endpointStatePath(c)); err != nil {
			return err
		}
		// Read-only here: only the running sensor updates what it trusts.
		state.Path = ""
	}
	chk := &endpoint.Checker{M: endpoint.Builtin(), C: ec, State: state}
	r := chk.Run(context.Background())
	if *asJSON {
		b, _ := json.MarshalIndent(r, "", "  ")
		fmt.Println(string(b))
	} else {
		printReport(&r)
	}
	if r.Spoofed() {
		return errSpoofed
	}
	return nil
}

func printReport(r *endpoint.Report) {
	tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintf(tw, "HOST\tADDRESSES\tTLS VIA\tISSUER\n")
	for _, h := range r.Hosts {
		addrs := fmt.Sprint(h.Addrs)
		if h.Error != "" {
			addrs += " (" + h.Error + ")"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", h.Name, addrs, h.Via, h.Issuer)
	}
	tw.Flush()
	fmt.Println()
	for _, h := range r.Hosts {
		for _, p := range h.CAPins {
			fmt.Printf("ca pin  %-22s %s\n", h.Name, p)
		}
	}
	fmt.Printf("\nmanifest checked %s; %d finding(s)\n", r.Manifest, len(r.Findings))
	for _, f := range r.Findings {
		crit := ""
		if endpoint.Critical(f.Rule) {
			crit = " CRITICAL"
		}
		fmt.Printf("  [%s]%s host=%s addr=%s %s\n", f.Rule, crit, f.Host, f.Addr, f.Detail)
	}
}

func endpointStatePath(c *config.Config) string {
	return filepath.Join(filepath.Dir(c.EvidenceLog), "endpoint-state.json")
}

// runEndpointMonitor checks the endpoints at start-up and then every
// interval. New findings are reported once; the spoof alarm follows the
// latest check when on_spoof is "block".
func runEndpointMonitor(ctx context.Context, c *config.Config, eng *rules.Engine, s *server.Server, log *slog.Logger) {
	if c.Endpoint.Disabled {
		return
	}
	state, err := endpoint.LoadState(endpointStatePath(c))
	if err != nil {
		log.Warn("endpoint state unreadable; starting trust-on-first-use afresh", "err", err)
		state = &endpoint.State{Path: endpointStatePath(c), Pins: map[string][]string{}}
	}
	chk := &endpoint.Checker{M: endpoint.Builtin(), C: c.Endpoint, State: state}
	block := c.Endpoint.OnSpoof == "block"
	open := map[string]bool{}
	t := time.NewTicker(c.Endpoint.Interval())
	defer t.Stop()
	for {
		r := chk.Run(ctx)
		now := map[string]bool{}
		for _, f := range r.Findings {
			now[f.Key()] = true
			if !open[f.Key()] {
				s.EndpointFinding(f)
				log.Warn("endpoint finding", "rule", f.Rule, "host", f.Host, "critical", endpoint.Critical(f.Rule))
			}
		}
		for k := range open {
			if !now[k] {
				log.Info("endpoint finding cleared", "key", k)
			}
		}
		open = now
		if block && eng.SpoofAlarm() != r.Spoofed() {
			eng.SetSpoofAlarm(r.Spoofed())
			log.Warn("endpoint spoof alarm", "raised", r.Spoofed())
		}
		if err := state.Save(); err != nil {
			log.Error("endpoint state save", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
