// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

// Command aiaiowe-sensor is the AIAIOWE local sensor.
//
//	aiaiowe-sensor setup [-code CODE]     per-user install: init, user-settings,
//	                                      enroll, launchd/systemd service
//	aiaiowe-sensor check                  print the running version, block a harmless
//	                                      test command and list recent blocks and alerts
//	aiaiowe-sensor watch                  follow blocks, alerts and Claude sessions live
//	aiaiowe-sensor review                 mark logged questions and blocks as needed or not
//	aiaiowe-sensor replay                 judge the logged calls again with this version's rules
//	aiaiowe-sensor servers                count what went from one MCP server to another
//	aiaiowe-sensor hosts [list | trust HOST... | forget HOST... | forget -all]
//	                                      hosts you have approved
//	aiaiowe-sensor targets [list | trust TARGET... | forget TARGET... | forget -all]
//	                                      test accounts and clusters that you named
//	aiaiowe-sensor project [list | check [DIR] | trust [DIR] | forget [DIR]]
//	                                      project settings you have accepted
//	aiaiowe-sensor count                  show what the weekly count sends; sends nothing
//	aiaiowe-sensor init -dir DIR          create config, keys and token
//	aiaiowe-sensor serve -config FILE     run the hook endpoint
//	aiaiowe-sensor managed-settings -config FILE
//	                                      print Claude Code managed settings
//	aiaiowe-sensor enroll -config FILE -url URL -code CODE
//	                                      register with the metrics server
//	aiaiowe-sensor user-settings -config FILE
//	                                      put the token in ~/.claude/settings.json
//	aiaiowe-sensor otel-headers -env NAME print the OTLP auth header (helper)
//	aiaiowe-sensor hook-send URL          pass a hook call to the sensor (helper)
//	aiaiowe-sensor kernel -config FILE    reconcile Tetragon events with hooks
//	                                      (Linux, root; see docs/ebpf.md)
//	aiaiowe-sensor endpoints [-config FILE] [-json]
//	                                      check Anthropic endpoints for spoofing
//	aiaiowe-sensor verify-evidence FILE   check the evidence hash chain
//	aiaiowe-sensor intel-fetch -dir DIR   download the threat-intel feed once
//	aiaiowe-sensor verify-intel DIR       check a threat-intel feed directory
//	aiaiowe-sensor verify-receipts [-config FILE] [-key VKEY]
//	                                      check transparency-log receipts offline
//	aiaiowe-sensor version
package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/aiaiowe/sensor/internal/config"
	"github.com/aiaiowe/sensor/internal/features"
	"github.com/aiaiowe/sensor/internal/intel"
	"github.com/aiaiowe/sensor/internal/knownprojects"
	"github.com/aiaiowe/sensor/internal/knowntargets"
	"github.com/aiaiowe/sensor/internal/origin"
	"github.com/aiaiowe/sensor/internal/policy"
	"github.com/aiaiowe/sensor/internal/rules"
	"github.com/aiaiowe/sensor/internal/server"
	"github.com/aiaiowe/sensor/internal/siem"
	"github.com/aiaiowe/sensor/internal/store"
	"github.com/aiaiowe/sensor/internal/upload"
)

// version is set at build time: -ldflags "-X main.version=..."
var version = "0.0.0-dev"

func main() {
	if filepath.Base(os.Args[0]) == HelperName {
		if err := cmdPolicyHelper(os.Args[1:]); err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
		}
		return // always 0: Claude Code refuses to start on a failing helper
	}
	if len(os.Args) < 2 {
		usage()
	}
	var err error
	switch os.Args[1] {
	case "init":
		err = cmdInit(os.Args[2:])
	case "serve":
		err = cmdServe(os.Args[2:])
	case "managed-settings":
		err = cmdManagedSettings(os.Args[2:])
	case "user-settings":
		err = cmdUserSettings(os.Args[2:])
	case "enroll":
		err = cmdEnroll(os.Args[2:])
	case "check":
		err = cmdCheck(os.Args[2:])
	case "watch":
		err = cmdWatch(os.Args[2:])
	case "review":
		err = cmdReview(os.Args[2:])
	case "replay":
		err = cmdReplay(os.Args[2:])
	case "servers":
		err = cmdServers(os.Args[2:])
	case "hook-eval":
		err = cmdHookEval(os.Args[2:])
	case "project":
		err = cmdProject(os.Args[2:])
	case "hosts":
		err = cmdHosts(os.Args[2:])
	case "count":
		err = cmdCount(os.Args[2:])
	case "targets":
		err = cmdTargets(os.Args[2:])
	case "contact":
		err = cmdContact(os.Args[2:])
	case "ask":
		err = cmdAsk(os.Args[2:])
	case "answer":
		err = cmdAnswer(os.Args[2:])
	case "setup":
		err = cmdSetup(os.Args[2:])
	case "hook-send":
		err = cmdHookSend(os.Args[2:])
	case "otel-headers":
		err = cmdOTelHeaders(os.Args[2:])
	case "kernel":
		err = cmdKernel(os.Args[2:])
	case "endpoints":
		err = cmdEndpoints(os.Args[2:])
	case "verify-evidence":
		err = cmdVerify(os.Args[2:])
	case "verify-intel":
		err = cmdVerifyIntel(os.Args[2:])
	case "intel-fetch":
		err = cmdIntelFetch(os.Args[2:])
	case "verify-policy":
		err = cmdVerifyPolicy(os.Args[2:])
	case "policy-helper":
		err = cmdPolicyHelper(os.Args[2:])
	case "verify-receipts":
		err = cmdVerifyReceipts(os.Args[2:])
	case "version":
		fmt.Println(version)
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "aiaiowe-sensor:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: aiaiowe-sensor setup|check|watch|review|replay|servers|hook-eval|hook-send|hosts|targets|project|count|contact|ask|answer|init|serve|kernel|managed-settings|enroll|otel-headers|endpoints|policy-helper|intel-fetch|verify-evidence|verify-intel|verify-policy|verify-receipts|version")
	os.Exit(2)
}

func cmdInit(args []string) error {
	fs := flag.NewFlagSet("init", flag.ExitOnError)
	dir := fs.String("dir", "", "state directory (created 0700)")
	tenant := fs.String("tenant", "", "tenant id (t_ + 16 lowercase alnum); random if empty")
	hmacFrom := fs.String("hmac-key", "", "copy this tenant-wide HMAC key file instead of generating one, so hashes match across the tenant's sensors")
	fs.Parse(args)
	if *dir == "" {
		return errors.New("init: -dir is required")
	}
	if err := os.MkdirAll(*dir, 0o700); err != nil {
		return err
	}
	cfgPath := filepath.Join(*dir, "sensor.json")
	if _, err := os.Stat(cfgPath); err == nil {
		return fmt.Errorf("init: %s exists; refusing to overwrite keys", cfgPath)
	}
	c := config.Default()
	c.TenantID = *tenant
	if c.TenantID == "" {
		c.TenantID = "t_" + randID()
	}
	c.SensorID = "s_" + randID()
	c.HMACKeyFile = filepath.Join(*dir, "hmac.key")
	c.EvidenceLog = filepath.Join(*dir, "evidence.jsonl")
	c.HeartbeatFile = filepath.Join(*dir, "heartbeat")
	c.EgressSpool = filepath.Join(*dir, "egress.jsonl")
	c.Intel.Dir = filepath.Join(*dir, "intel")
	c.Policy.Dir = filepath.Join(*dir, "policy")
	c.Upload.KeyFile = filepath.Join(*dir, "upload.key")
	if err := c.Validate(); err != nil {
		return err
	}
	hmacKey := randHex(32)
	if *hmacFrom != "" {
		k, err := config.LoadKey(*hmacFrom)
		if err != nil {
			return err
		}
		hmacKey = hex.EncodeToString(k)
	}
	if err := os.WriteFile(c.HMACKeyFile, []byte(hmacKey+"\n"), 0o600); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(c, "", "  ")
	if err := os.WriteFile(cfgPath, append(b, '\n'), 0o600); err != nil {
		return err
	}
	tokenPath := filepath.Join(*dir, "token")
	if err := os.WriteFile(tokenPath, []byte(randHex(32)+"\n"), 0o600); err != nil {
		return err
	}
	fmt.Printf("wrote %s\nwrote %s (export as $%s for Claude Code and the sensor)\n", cfgPath, tokenPath, c.TokenEnv)
	return nil
}

func cmdManagedSettings(args []string) error {
	fs := flag.NewFlagSet("managed-settings", flag.ExitOnError)
	cfgPath := fs.String("config", "", "sensor config")
	sensorPath := fs.String("sensor-path", policy.DefaultSensorPath, "installed sensor binary, which Claude Code runs for every check (hook-send) and as otelHeadersHelper")
	helper := fs.String("policy-helper", "", "also name this installed copy of the sensor as Claude Code's policyHelper (e.g. /usr/local/bin/"+HelperName+")")
	other := fs.Bool("other-outside", false, "as if outside_text_off were the other way round; the installer uses this to tell our own file from an edited one")
	fs.Parse(args)
	b, err := managedSettingsJSON(*cfgPath, *sensorPath, *helper, *other)
	if err != nil {
		return err
	}
	if _, err := os.Stat(*sensorPath); err != nil {
		fmt.Fprintf(os.Stderr, "WARNING: there is no program at %s on this machine. Claude Code runs it for every check. Without it, commands are refused, and file reads and prompts pass unchecked. Put the sensor there first, or name its place with -sensor-path\n", *sensorPath)
	}
	fmt.Println(string(b))
	return nil
}

func managedSettingsJSON(cfgPath, sensorPath, helper string, otherOutside bool) ([]byte, error) {
	c, err := config.Load(cfgPath)
	if err != nil {
		return nil, err
	}
	return policy.ManagedSettings(policy.Options{Listen: c.Listen, TokenEnv: c.TokenEnv, PromptBlocking: c.PromptBlocking,
		Usage: !c.DisableUsage, ReplyCheck: !c.ReplyCheckOff, OutsideOff: outsideOff(c) != otherOutside, SensorPath: sensorPath, CertStore: c.Endpoint.CertStore, Pinned: c.PinnedEnv, Helper: helper})
}

// outsideOff: under an organisation policy the switch does not count.
func outsideOff(c *config.Config) bool { return c.Rules.OutsideTextOff && c.Policy.AdminPin == "" }

func cmdVerify(args []string) error {
	if len(args) != 1 {
		return errors.New("verify-evidence FILE")
	}
	f, err := os.Open(args[0])
	if err != nil {
		return err
	}
	defer f.Close()
	n, err := store.Verify(f)
	if err != nil {
		return fmt.Errorf("chain broken after %d good records: %w", n, err)
	}
	fmt.Printf("ok: %d records, chain intact\n", n)
	return nil
}

// cmdVerifyIntel checks a feed directory (the three signed documents) with
// the built-in root keys, ignoring any saved rollback state.
func cmdVerifyIntel(args []string) error {
	if len(args) != 1 {
		return errors.New("verify-intel DIR")
	}
	roots, err := intel.Roots()
	if err != nil {
		return err
	}
	v, err := intel.Verify(args[0], roots, intel.State{}, time.Now())
	if err != nil {
		return err
	}
	set := intel.NewSet(&v.Feed, time.Now())
	fmt.Printf("ok: feed serial %d (%s tier), delegation serial %d, %d indicators matched by this sensor, %d of newer types\n",
		v.Feed.Serial, v.Feed.Tier, v.Delegation.Serial, set.Active, set.Unmatched)
	if v.Stale {
		fmt.Printf("warning: timestamp expired at %s; this may not be the newest feed\n", v.Timestamp.Expires.Format(time.RFC3339))
	}
	return nil
}

// startIntel loads the verified feed on disk and, if a URL is set, keeps it
// fresh. A feed that fails verification is logged and not used; the sensor
// still runs on its built-in rules.
func startIntel(ctx context.Context, cfg *config.Config, eng *rules.Engine, log *slog.Logger) error {
	c := cfg.Intel
	if c.Dir == "" {
		return nil
	}
	roots, err := intel.Roots()
	if err != nil {
		return err
	}
	m := &intel.Manager{Dir: c.Dir, URL: c.URL, Roots: roots, Log: log,
		OnUpdate: func(s *intel.Set, v *intel.Verified) {
			eng.SetIntel(s)
			log.Info("intel feed loaded", "serial", s.Serial, "tier", s.Tier, "active", s.Active,
				"newer_types", s.Unmatched, "stale", v.Stale)
		}}
	if c.LiveURL != "" {
		key, err := upload.LoadKey(cfg.Upload.KeyFile)
		if err != nil {
			return fmt.Errorf("intel: live feed needs the upload key (run enroll first): %w", err)
		}
		m.LiveURL = c.LiveURL
		m.Pass = func(ctx context.Context) (string, time.Time, error) {
			p, exp, err := upload.FeedPass(ctx, nil, cfg.Upload.URL, cfg.SensorID, key, time.Now())
			if errors.Is(err, upload.ErrNoLiveFeed) {
				err = intel.ErrNoLiveFeed
			}
			return p, exp, err
		}
	}
	if _, err := m.Load(); err != nil {
		log.Warn("intel feed on disk failed verification; not used", "err", err)
	}
	if c.URL != "" {
		every := time.Duration(c.RefreshMinutes) * time.Minute
		if every == 0 {
			every = 15 * time.Minute
		}
		go m.Run(ctx, every)
	}
	return nil
}

func cmdServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	cfgPath := fs.String("config", "", "sensor config")
	fs.Parse(args)
	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))

	c, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}
	if err := server.CheckListen(c.Listen); err != nil {
		return err
	}
	token, err := loadToken(c.TokenEnv, filepath.Join(filepath.Dir(*cfgPath), "token"))
	if err != nil {
		return fmt.Errorf("serve: %w", err)
	}
	key, err := config.LoadKey(c.HMACKeyFile)
	if err != nil {
		return err
	}
	eng, err := rules.New(c.Rules)
	if err != nil {
		return err
	}
	known, err := c.KnownHosts.Open()
	if err != nil {
		log.Warn("approved hosts unreadable; asking about every unlisted host", "err", err)
	}
	eng.Known = known
	eng.Origin = origin.New()
	eng.Projects, err = knownprojects.Open(c.KnownProjects)
	if err != nil {
		log.Warn("accepted project settings unreadable; asking again", "err", err)
	}
	eng.Targets, err = knowntargets.Open(c.KnownTargets)
	if err != nil {
		log.Warn("test targets unreadable; asking about every live change", "err", err)
	}
	home, _ := os.UserHomeDir()
	eng.ProjectScan = *projectScan(c, home)
	if runtime.GOOS == "darwin" {
		eng.SkipScript = macGuarded(home)
		eng.ProjectScan.Skip = eng.SkipScript
	}
	x, err := features.NewExtractor(c.TenantID, c.SensorID, semver(version), key)
	if err != nil {
		return err
	}
	ev, err := store.Open(c.EvidenceLog)
	if err != nil {
		return err
	}
	defer ev.Close()
	spool, err := os.OpenFile(c.EgressSpool, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	defer spool.Close()
	exp, err := siem.New(c.SIEM, version, log)
	if err != nil {
		return err
	}
	defer exp.Close()

	s := &server.Server{Engine: eng, Extractor: x, Evidence: ev, SIEM: exp, Spool: spool,
		Token: []byte(token), PromptBlocking: c.PromptBlocking, Log: log, Version: version, Known: known, ReplyCheck: !c.ReplyCheckOff, PosingCheckOff: c.PosingCheckOff,
		AnswersFile: filepath.Join(filepath.Dir(c.EvidenceLog), "pending_answers.json")}
	if !c.DisableUsage {
		s.EnableUsage()
	}
	h := s.Handler()

	ln, err := net.Listen("tcp", c.Listen)
	if err != nil {
		return err
	}
	s.LoadAnswers() // after Listen: only one sensor takes them
	s.Startup(server.ReadHeartbeat(c.HeartbeatFile), 15*time.Second)
	_ = server.WriteHeartbeat(c.HeartbeatFile, time.Now())

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := startIntel(ctx, c, eng, log); err != nil {
		return err
	}
	if err := startPolicy(ctx, c, eng, s, log); err != nil {
		return err
	}
	if err := startCount(ctx, *cfgPath, c, log); err != nil {
		log.Warn("weekly count not started", "err", err)
	}
	usageDone := make(chan struct{})
	go func() {
		<-ctx.Done()
		close(usageDone)
	}()
	usageStopped := make(chan struct{})
	go func() {
		s.UsageLoop(usageDone, 10*time.Second)
		close(usageStopped)
	}()
	var up *upload.Uploader
	if c.Upload.URL != "" {
		key, err := upload.LoadKey(c.Upload.KeyFile)
		if err != nil {
			return fmt.Errorf("serve: upload key (run enroll first): %w", err)
		}
		// The kernel layer (root) writes its own spool beside the
		// evidence log; this sensor uploads both.
		kspool := filepath.Join(filepath.Dir(c.EvidenceLog), "kernel-egress.jsonl")
		up = &upload.Uploader{Cfg: c.Upload, Spools: []string{c.EgressSpool, kspool}, SensorID: c.SensorID, Key: key, Log: log}
		go up.Run(ctx)
		log.Info("uploading egress", "url", c.Upload.URL)
	}
	go runEndpointMonitor(ctx, c, eng, s, log)
	if c.Upload.URL != "" && !c.TLog.Disabled {
		w, err := newWitness(c, ev, s, log)
		if err != nil {
			return err
		}
		go w.Run(ctx, 5*time.Minute)
		log.Info("transparency log witness on", "origin", w.Origin)
	}
	go func() {
		// Questions asked of contacts are deleted after 7 days.
		for {
			if _, err := helpDir(*cfgPath).Asked(time.Now()); err != nil {
				log.Error("expired questions", "err", err)
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(time.Hour):
			}
		}
	}()
	go func() {
		t := time.NewTicker(time.Second)
		defer t.Stop()
		for i := 0; ; i++ {
			select {
			case <-ctx.Done():
				return
			case now := <-t.C:
				if err := ev.Sync(); err != nil {
					log.Error("evidence sync", "err", err)
				}
				eng.Origin.Sweep()
				if i%5 == 0 {
					_ = server.WriteHeartbeat(c.HeartbeatFile, now)
				}
			}
		}
	}()

	srv := &http.Server{Handler: h, ReadHeaderTimeout: 2 * time.Second, ReadTimeout: 10 * time.Second,
		WriteTimeout: 10 * time.Second, MaxHeaderBytes: 16 << 10}
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
	}()
	log.Info("sensor listening", "addr", c.Listen, "version", version, "prompt_blocking", c.PromptBlocking)
	if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	<-usageStopped
	s.SaveAnswers()
	_ = server.WriteHeartbeat(c.HeartbeatFile, time.Now())
	stats := s.Stats()
	if up != nil {
		for k, v := range up.Stats() {
			stats[k] = v
		}
	}
	log.Info("sensor stopped", "stats", stats)
	return nil
}

// cmdEnroll registers this sensor with the metrics server using a
// single-use code from the tenant's admin page, then records the tenant ID
// and URL in the config. The sensor's upload key is created if missing.
// saveConfig replaces the config file in one step.
func saveConfig(path string, c *config.Config) error {
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func cmdEnroll(args []string) error {
	fs := flag.NewFlagSet("enroll", flag.ExitOnError)
	cfgPath := fs.String("config", "", "sensor config")
	base := fs.String("url", "https://metrics.aiaiowe.uk", "metrics server")
	code := fs.String("code", "", "enrolment code from the admin page")
	fs.Parse(args)
	if *code == "" {
		return errors.New("enroll: -code is required")
	}
	c, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}
	if c.Upload.KeyFile == "" {
		c.Upload.KeyFile = filepath.Join(filepath.Dir(*cfgPath), "upload.key")
	}
	key, err := upload.LoadOrCreateKey(c.Upload.KeyFile)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	tenant, err := upload.Enroll(ctx, nil, *base, *code, c.SensorID, semver(version), key)
	if err != nil {
		return err
	}
	c.TenantID, c.Upload.URL = tenant, *base
	if err := c.Validate(); err != nil {
		return fmt.Errorf("enroll: server returned an unusable tenant: %w", err)
	}
	if err := saveConfig(*cfgPath, c); err != nil {
		return err
	}
	fmt.Printf("enrolled sensor %s in tenant %s; restart the sensor to start uploading\n", c.SensorID, tenant)
	return nil
}

// cmdOTelHeaders is Claude Code's otelHeadersHelper: it prints the bearer
// header for the sensor's OTLP receiver from the token in the environment,
// so the token is never written into managed settings.
func cmdOTelHeaders(args []string) error {
	fs := flag.NewFlagSet("otel-headers", flag.ExitOnError)
	env := fs.String("env", "AIAIOWE_SENSOR_TOKEN", "environment variable holding the sensor token")
	file := fs.String("token-file", "", "token file used when the variable is unset (default ~/.aiaiowe/token)")
	fs.Parse(args)
	if *file == "" {
		if home, err := os.UserHomeDir(); err == nil {
			*file = filepath.Join(home, ".aiaiowe", "token")
		}
	}
	token, err := loadToken(*env, *file)
	if err != nil {
		return fmt.Errorf("otel-headers: %w", err)
	}
	b, _ := json.Marshal(map[string]string{"Authorization": "Bearer " + token})
	fmt.Println(string(b))
	return nil
}

// loadToken returns the shared token from the environment, or from file
// when the variable is unset, so a sensor started by launchd or systemd and
// a Claude Code started from a GUI app or an old shell still have it.
func loadToken(envName, file string) (string, error) {
	if t := strings.TrimSpace(os.Getenv(envName)); t != "" {
		if len(t) < 32 {
			return "", fmt.Errorf("$%s must hold the shared token (>= 32 chars)", envName)
		}
		return t, nil
	}
	if file == "" {
		return "", fmt.Errorf("$%s is not set", envName)
	}
	b, err := os.ReadFile(file)
	if err != nil {
		return "", fmt.Errorf("$%s is not set and %w", envName, err)
	}
	t := strings.TrimSpace(string(b))
	if len(t) < 32 {
		return "", fmt.Errorf("%s must hold the shared token (>= 32 chars)", file)
	}
	return t, nil
}

// semver strips a leading "v" and any git suffix the egress schema rejects.
func semver(v string) string {
	v = strings.TrimPrefix(v, "v")
	if i := strings.IndexAny(v, "+"); i >= 0 {
		v = v[:i]
	}
	return v
}

func randHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

func randID() string {
	const alpha = "abcdefghijklmnopqrstuvwxyz0123456789"
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	for i := range b {
		b[i] = alpha[int(b[i])%len(alpha)]
	}
	return string(b)
}
