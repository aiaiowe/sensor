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
	"time"

	"github.com/aiaiowe/sensor/internal/config"
	"github.com/aiaiowe/sensor/internal/orgpolicy"
	"github.com/aiaiowe/sensor/internal/policy"
	"github.com/aiaiowe/sensor/internal/rules"
	"github.com/aiaiowe/sensor/internal/server"
	"github.com/aiaiowe/sensor/internal/upload"
)

// HelperName is the executable name Claude Code's policyHelper runs. The
// sensor binary installed (copied) under this name acts as the helper,
// because policyHelper takes a path and no arguments.
const HelperName = "aiaiowe-policy-helper"

func policyTrust(c *config.Config) (orgpolicy.Trust, error) {
	roots, err := orgpolicy.Roots()
	if err != nil {
		return orgpolicy.Trust{}, err
	}
	return orgpolicy.Trust{Roots: roots, Tenant: c.TenantID, Pin: c.Policy.AdminPin}, nil
}

// startPolicy loads the verified policy on disk into the engine and, when
// enrolled, keeps pulling newer ones. A policy that fails any check is
// logged and not used; the one in force stays.
func startPolicy(ctx context.Context, c *config.Config, eng *rules.Engine, s *server.Server, log *slog.Logger) error {
	trust, err := policyTrust(c)
	if err != nil {
		return err
	}
	m := &orgpolicy.Manager{Dir: c.Policy.Dir, URL: c.Upload.URL, SensorID: c.SensorID, Version: semver(version),
		Trust: trust, Log: log,
		Check: func(v *orgpolicy.Verified) error { return rules.CheckPolicy(&v.Policy) },
		OnUpdate: func(v *orgpolicy.Verified) {
			if err := eng.SetPolicy(orgpolicy.Compile(&v.Policy, time.Now())); err != nil {
				log.Error("organisation policy refused by the rules engine", "serial", v.Policy.Serial, "err", err)
				return
			}
			log.Info("organisation policy in force", "serial", v.Policy.Serial, "approved_by", len(v.ApprovedBy), "stale", v.Stale,
				"admin_set", v.Policy.Admins.Fingerprint()[:16])
			if v.Stale {
				s.PolicyFinding("aiw.policy.stale", fmt.Sprintf("serial %d expired %s", v.Policy.Serial, v.Policy.Expires.Format(time.RFC3339)))
			}
		}}
	if _, err := m.Load(); err != nil {
		log.Warn("organisation policy on disk failed verification; not used", "err", err)
		s.PolicyFinding("aiw.policy.invalid", err.Error())
	}
	if c.Upload.URL == "" || c.Policy.Disabled {
		return nil
	}
	key, err := upload.LoadKey(c.Upload.KeyFile)
	if err != nil {
		return fmt.Errorf("policy: upload key (run enroll first): %w", err)
	}
	m.Key = key
	every := time.Duration(c.Policy.RefreshMinutes) * time.Minute
	if every == 0 {
		every = 5 * time.Minute
	}
	go m.Run(ctx, every)
	return nil
}

// cmdPolicyHelper prints {"managedSettings": {...}} for Claude Code's
// policyHelper: the sensor's hooks plus the Claude Code part of the
// verified organisation policy. It always exits 0, because Claude Code
// refuses to start when its helper fails: with no verified policy it
// prints the baseline (hooks only) and says why on stderr.
func cmdPolicyHelper(args []string) error {
	fs := flag.NewFlagSet("policy-helper", flag.ExitOnError)
	home, _ := os.UserHomeDir()
	def := os.Getenv("AIAIOWE_CONFIG")
	if def == "" {
		def = filepath.Join(home, ".aiaiowe", "sensor.json")
	}
	cfgPath := fs.String("config", def, "sensor config")
	sensorPath := fs.String("sensor-path", policy.DefaultSensorPath, "installed sensor binary")
	fs.Parse(args)
	out, warn := policyHelperOutput(*cfgPath, *sensorPath, time.Now())
	if warn != nil {
		fmt.Fprintln(os.Stderr, "aiaiowe-policy-helper:", warn)
	}
	_, err := os.Stdout.Write(append(out, '\n'))
	return err
}

func policyHelperOutput(cfgPath, sensorPath string, now time.Time) ([]byte, error) {
	var warn error
	c, err := config.Load(cfgPath)
	if err != nil {
		warn = fmt.Errorf("config: %w; using defaults", err)
		c = config.Default()
	}
	o := policy.Options{Listen: c.Listen, TokenEnv: c.TokenEnv, PromptBlocking: c.PromptBlocking,
		Usage: !c.DisableUsage, SensorPath: sensorPath, CertStore: c.Endpoint.CertStore}
	if warn == nil {
		if v, err := loadVerifiedPolicy(c, now); err != nil {
			warn = fmt.Errorf("no verified organisation policy (%w); hooks only", err)
		} else if v != nil {
			o.Org = policy.OrgSettings(&v.Policy)
		}
	}
	doc, err := policy.ManagedSettingsDoc(o)
	if err != nil {
		warn = errors.Join(warn, err)
		o.Org = nil
		if doc, err = policy.ManagedSettingsDoc(o); err != nil {
			def := config.Default()
			doc, _ = policy.ManagedSettingsDoc(policy.Options{Listen: def.Listen, TokenEnv: def.TokenEnv})
		}
	}
	b, _ := json.Marshal(map[string]any{"managedSettings": doc})
	return b, warn
}

// loadVerifiedPolicy re-verifies the policy on disk; nil, nil if none.
func loadVerifiedPolicy(c *config.Config, now time.Time) (*orgpolicy.Verified, error) {
	cur, err := orgpolicy.CurrentDir(c.Policy.Dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	st, err := orgpolicy.ReadState(c.Policy.Dir)
	if err != nil {
		return nil, err
	}
	trust, err := policyTrust(c)
	if err != nil {
		return nil, err
	}
	v, err := orgpolicy.Verify(cur, trust, st, now)
	if err != nil {
		return nil, err
	}
	return v, rules.CheckPolicy(&v.Policy)
}

// cmdVerifyPolicy checks a policy directory by hand.
func cmdVerifyPolicy(args []string) error {
	fs := flag.NewFlagSet("verify-policy", flag.ExitOnError)
	tenant := fs.String("tenant", "", "tenant id the policy must name")
	pin := fs.String("admin-pin", "", "expected admin set fingerprint (optional)")
	fs.Parse(args)
	if fs.NArg() != 1 || *tenant == "" {
		return errors.New("verify-policy -tenant T [-admin-pin FP] DIR")
	}
	roots, err := orgpolicy.Roots()
	if err != nil {
		return err
	}
	v, err := orgpolicy.Verify(fs.Arg(0), orgpolicy.Trust{Roots: roots, Tenant: *tenant, Pin: *pin}, orgpolicy.State{}, time.Now())
	if err != nil {
		return err
	}
	if err := rules.CheckPolicy(&v.Policy); err != nil {
		return err
	}
	p := &v.Policy
	fmt.Printf("ok: policy serial %d for %s, expires %s, approved by %v, admin set %s (%d of %d), %d package rules, %d MCP servers\n",
		p.Serial, p.Tenant, p.Expires.Format(time.RFC3339), v.ApprovedBy, p.Admins.Fingerprint(),
		p.Admins.Threshold, len(p.Admins.Keys), len(p.Packages.Rules), len(p.MCP.Servers))
	return nil
}
