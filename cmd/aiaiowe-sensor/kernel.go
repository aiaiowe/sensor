package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/aiaiowe/sensor/internal/config"
	"github.com/aiaiowe/sensor/internal/features"
	"github.com/aiaiowe/sensor/internal/kernel"
	"github.com/aiaiowe/sensor/internal/rules"
	"github.com/aiaiowe/sensor/internal/siem"
	"github.com/aiaiowe/sensor/internal/store"
)

// kernelEvidence is the local record of one kernel-layer finding. It never
// leaves the machine.
type kernelEvidence struct {
	Kind   string `json:"kind"`
	Rule   string `json:"rule"`
	At     string `json:"at"`
	Run    string `json:"run,omitempty"`
	Binary string `json:"binary,omitempty"`
	Detail string `json:"detail,omitempty"`
}

// cmdKernel reconciles Tetragon's export with the hook ledger. It runs as
// root beside Tetragon (the export file is 0600 root) and reads the user
// sensor's config and evidence log. Its own evidence and egress records go
// next to the user sensor's, in separate files.
func cmdKernel(args []string) error {
	fs := flag.NewFlagSet("kernel", flag.ExitOnError)
	cfgPath := fs.String("config", "", "the user sensor's config")
	tgLog := fs.String("tetragon-log", "/var/log/tetragon/tetragon.log", "Tetragon JSON export")
	launcher := fs.String("launcher", "/usr/local/libexec/aiaiowe/aiaiowe-run", "launcher path the policies name")
	once := fs.Bool("once", false, "read both logs from the beginning, report everything, exit (replay and tests)")
	fs.Parse(args)
	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))

	c, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}
	key, err := config.LoadKey(c.HMACKeyFile)
	if err != nil {
		return err
	}
	x, err := features.NewExtractor(c.TenantID, c.SensorID, semver(version), key)
	if err != nil {
		return err
	}
	dir := filepath.Dir(c.EvidenceLog)
	ev, err := store.Open(filepath.Join(dir, "kernel-evidence.jsonl"))
	if err != nil {
		return err
	}
	defer ev.Close()
	spool, err := os.OpenFile(filepath.Join(dir, "kernel-egress.jsonl"), os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	defer spool.Close()
	exp, err := siem.New(c.SIEM, version, log)
	if err != nil {
		return err
	}
	defer exp.Close()

	rec := kernel.New(kernel.Config{Launcher: *launcher, Allow: c.Rules.EgressAllow})
	tg := &kernel.Follower{Path: *tgLog, FromStart: *once}
	hooks := &kernel.Follower{Path: c.EvidenceLog, FromStart: *once}
	defer tg.Close()
	defer hooks.Close()

	report := func(f kernel.Finding) {
		now := time.Now()
		h, err := ev.Append(kernelEvidence{Kind: "kernel", Rule: f.Rule, At: f.Time.UTC().Format(time.RFC3339Nano),
			Run: f.Run, Binary: f.Binary, Detail: f.Detail}, now)
		if err != nil {
			log.Error("evidence append failed", "err", err)
		}
		e := x.KernelEvent(f.Rule, f.Run, f.Dest, "", h, now)
		if err := e.Validate(); err != nil {
			log.Error("egress record failed validation; dropped", "err", err)
			return
		}
		b, _ := json.Marshal(e)
		_, _ = spool.Write(append(b, '\n'))
		if exp.Wants(&e) {
			exp.Submit(&siem.Finding{Event: e, Reasons: []string{rules.Registry[f.Rule].Reason}})
		}
		log.Info("kernel finding", "rule", f.Rule, "run", f.Run)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	log.Info("kernel reconciler running", "tetragon_log", *tgLog, "evidence", c.EvidenceLog, "version", version)
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		// Hooks first: a hook and the shell it explains often land in the
		// same second.
		lines, err := hooks.Lines()
		if err != nil {
			log.Error("reading evidence log", "err", err)
		}
		for _, l := range lines {
			if h, err := kernel.ParseHook(l); err == nil {
				rec.AddHook(h)
			}
		}
		lines, err = tg.Lines()
		if err != nil {
			log.Error("reading Tetragon export", "err", err)
		}
		for _, l := range lines {
			e, err := kernel.Parse(l)
			if err != nil {
				if !errors.Is(err, kernel.ErrSkip) {
					log.Warn("unparsable Tetragon line", "err", err)
				}
				continue
			}
			for _, f := range rec.Add(e) {
				report(f)
			}
		}
		flushAt := time.Now()
		if *once {
			flushAt = flushAt.Add(time.Hour) // settle everything still waiting
		}
		for _, f := range rec.Flush(flushAt) {
			report(f)
		}
		if err := ev.Sync(); err != nil {
			log.Error("evidence sync", "err", err)
		}
		if *once {
			return nil
		}
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
	}
}
