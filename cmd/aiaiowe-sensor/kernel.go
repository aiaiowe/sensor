// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"syscall"
	"time"

	"github.com/aiaiowe/sensor/internal/config"
	"github.com/aiaiowe/sensor/internal/features"
	"github.com/aiaiowe/sensor/internal/kernel"
	"github.com/aiaiowe/sensor/internal/policy"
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

// cmdKernel reconciles the kernel's record with the hook ledger. On Linux
// the record is Tetragon's export: it runs as root beside Tetragon (the
// export file is 0600 root). On macOS it is Apple's eslogger, which this
// command starts and reads from a pipe (root and Full Disk Access needed).
// It reads the user sensor's config and evidence log. Its own evidence and
// egress records go next to the user sensor's, in separate files.
func cmdKernel(args []string) error {
	fs := flag.NewFlagSet("kernel", flag.ExitOnError)
	cfgPath := fs.String("config", "", "the user sensor's config")
	defSource := "tetragon"
	if runtime.GOOS == "darwin" {
		defSource = "eslogger"
	}
	source := fs.String("source", defSource, "kernel record: tetragon (Linux) or eslogger (macOS)")
	tgLog := fs.String("tetragon-log", "/var/log/tetragon/tetragon.log", "Tetragon JSON export")
	eslBin := fs.String("eslogger", "/usr/bin/eslogger", "eslogger binary (macOS 13+)")
	eslReplay := fs.String("eslogger-replay", "", "read recorded eslogger JSON from this file instead of running eslogger (with -once)")
	launcher := fs.String("launcher", "/usr/local/libexec/aiaiowe/aiaiowe-run", "launcher path the policies name")
	sensorPath := fs.String("sensor-path", policy.DefaultSensorPath, "installed sensor, which Claude Code starts for each hook (Linux)")
	once := fs.Bool("once", false, "read both logs from the beginning, report everything, exit (replay and tests)")
	fs.Parse(args)
	if *source != "tetragon" && *source != "eslogger" {
		return fmt.Errorf("kernel: unknown -source %q", *source)
	}
	if *source == "eslogger" && *once && *eslReplay == "" {
		return errors.New("kernel: -once with -source eslogger needs -eslogger-replay")
	}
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
	// World-readable on purpose: it holds only egress-contract records,
	// and the developer's own sensor uploads it (KernelSpool). Only root
	// can write it.
	spool, err := os.OpenFile(filepath.Join(dir, "kernel-egress.jsonl"), os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o644)
	if err != nil {
		return err
	}
	defer spool.Close()
	if err := spool.Chmod(0o644); err != nil {
		return err
	}
	exp, err := siem.New(c.SIEM, version, log)
	if err != nil {
		return err
	}
	defer exp.Close()

	rec := kernel.New(kernel.Config{Launcher: *launcher, Sensor: *sensorPath, Allow: c.Rules.EgressAllow})
	hooks := &kernel.Follower{Path: c.EvidenceLog, FromStart: *once}
	defer hooks.Close()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// next returns the kernel events read since the last call. done, if
	// set, closes when the source has delivered its last event after a
	// shutdown signal; stats logs the source's counters.
	var next func() []kernel.Event
	var done <-chan struct{}
	stats := func(string) {}
	var where string
	switch *source {
	case "tetragon":
		tg := &kernel.Follower{Path: *tgLog, FromStart: *once}
		defer tg.Close()
		where = *tgLog
		next = func() []kernel.Event {
			lines, err := tg.Lines()
			if err != nil {
				log.Error("reading Tetragon export", "err", err)
			}
			var out []kernel.Event
			for _, l := range lines {
				e, err := kernel.Parse(l)
				if err != nil {
					if !errors.Is(err, kernel.ErrSkip) {
						log.Warn("unparsable Tetragon line", "err", err)
					}
					continue
				}
				out = append(out, e)
			}
			return out
		}
	case "eslogger":
		esl := kernel.NewESLogger(*launcher, nil)
		var msgs <-chan []byte
		if *eslReplay != "" {
			f, err := os.Open(*eslReplay)
			if err != nil {
				return err
			}
			defer f.Close()
			ch := make(chan []byte, 1024)
			go func() { decodeStream(f, ch, log); close(ch) }()
			msgs, where = ch, *eslReplay
		} else {
			if ps, err := exec.Command("/bin/ps", "-axo", "pid=,ppid=,comm=").Output(); err == nil {
				esl.Seed(ps, time.Now())
			} else {
				log.Warn("could not list running processes; agents started earlier are unknown", "err", err)
			}
			msgs, done = runESLogger(ctx, *eslBin, log)
			where = *eslBin
		}
		stats = func(msg string) {
			log.Info(msg, "messages", esl.Seen, "decoded", esl.Decoded, "agent_events", esl.Emitted)
		}
		next = func() []kernel.Event {
			var out []kernel.Event
			add := func(b []byte) {
				e, err := esl.Parse(b)
				if err != nil {
					if !errors.Is(err, kernel.ErrSkip) {
						log.Warn("unparsable eslogger message", "err", err)
					}
					return
				}
				out = append(out, e)
			}
			if *once { // replay: the whole file
				for b := range msgs {
					add(b)
				}
				return out
			}
			// Live: what has arrived, bounded so hooks are read often.
			for i := 0; i < 50000; i++ {
				select {
				case b := <-msgs:
					add(b)
				default:
					return out
				}
			}
			return out
		}
	}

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

	log.Info("kernel reconciler running", "source", *source, "from", where, "evidence", c.EvidenceLog, "version", version)
	t := time.NewTicker(time.Second)
	defer t.Stop()
	lastStats := time.Now()
	stopping := false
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
		for _, e := range next() {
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
		if *once || stopping {
			stats("eslogger totals")
			return nil
		}
		if time.Since(lastStats) > 5*time.Minute {
			stats("eslogger stats")
			lastStats = time.Now()
		}
		select {
		case <-ctx.Done():
			// One last pass for what the source still holds.
			stopping = true
			if done != nil {
				select {
				case <-done:
				case <-time.After(3 * time.Second):
				}
			}
		case <-t.C:
		}
	}
}

// decodeStream splits a stream of JSON objects (eslogger writes one per
// line; recordings may be pretty-printed) and sends each, raw, to ch.
func decodeStream(r io.Reader, ch chan<- []byte, log *slog.Logger) {
	d := json.NewDecoder(bufio.NewReaderSize(r, 1<<20))
	for {
		var m json.RawMessage
		if err := d.Decode(&m); err != nil {
			if !errors.Is(err, io.EOF) {
				log.Error("eslogger stream ended", "err", err)
			}
			return
		}
		ch <- m
	}
}

// runESLogger runs eslogger for the events the reconciler needs and
// restarts it if it stops. Its output (which holds every process's
// arguments and environment) goes only through this pipe; nothing is
// written to disk. A stop is a coverage gap and is logged as an error. On
// shutdown eslogger gets SIGINT, so it can write out what it holds, and the
// returned channel closes once its output is read.
func runESLogger(ctx context.Context, bin string, log *slog.Logger) (<-chan []byte, <-chan struct{}) {
	ch := make(chan []byte, 65536)
	done := make(chan struct{})
	go func() {
		defer close(done)
		backoff := time.Second
		for ctx.Err() == nil {
			cmd := exec.CommandContext(ctx, bin, kernel.ESLoggerEvents...)
			// SIGINT, as Ctrl-C: eslogger then writes out what it holds.
			// The NotifyContext above catches SIGINT, so eslogger starts
			// with its default action even if ours was inherited ignored.
			cmd.Cancel = func() error { return cmd.Process.Signal(os.Interrupt) }
			cmd.WaitDelay = 2 * time.Second
			cmd.Stderr = os.Stderr
			out, err := cmd.StdoutPipe()
			if err == nil {
				err = cmd.Start()
			}
			if err != nil {
				log.Error("eslogger did not start; no kernel coverage", "err", err)
			} else {
				started := time.Now()
				decodeStream(out, ch, log)
				err = cmd.Wait()
				if ctx.Err() != nil {
					return
				}
				log.Error("eslogger stopped; kernel coverage gap until it restarts", "err", err)
				if time.Since(started) > time.Minute {
					backoff = time.Second
				}
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(backoff):
			}
			if backoff < time.Minute {
				backoff *= 2
			}
		}
	}()
	return ch, done
}
