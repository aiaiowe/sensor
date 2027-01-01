// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aiaiowe/sensor/internal/config"
	"github.com/aiaiowe/sensor/internal/count"
)

func TestSetCount(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "sensor.json")
	if err := cmdInit([]string{"-dir", dir}); err != nil {
		t.Fatal(err)
	}
	// A new sensor counts nothing until the installer has said so.
	b, err := os.ReadFile(cfg)
	if err != nil || strings.Contains(string(b), `"count"`) {
		t.Fatalf("%v: init turned the count on\n%s", err, b)
	}
	const own = "http://127.0.0.1:1/c"
	for i, s := range []struct{ url, mode, want string }{
		{"", "", ""}, {"", "off", ""}, {"", "on", count.DefaultURL}, {own, "on", own}, {own, "", own}, {own, "again", own}, {"", "again", count.DefaultURL}, {own, "off", ""},
	} {
		os.Remove(filepath.Join(dir, "count.json"))
		c, err := config.Load(cfg)
		if err != nil {
			t.Fatal(err)
		}
		c.Count.URL = s.url
		if err := saveConfig(cfg, c); err != nil {
			t.Fatal(err)
		}
		if err := setCount(cfg, s.mode); err != nil {
			t.Fatal(err)
		}
		c, err = config.Load(cfg)
		if err != nil || c.Count.URL != s.want {
			t.Errorf("step %d: %v, url %q, want %q", i, err, c.Count.URL, s.want)
		}
		st, err := count.Load(dir)
		if turned := s.mode == "again" || s.url == "" && s.want != ""; err != nil || st.Since.IsZero() == turned {
			t.Errorf("step %d: state %+v, %v", i, st, err)
		}
	}
}

// What the command shows is what the sensor sends.
func TestShowCount(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "sensor.json")
	if err := cmdInit([]string{"-dir", dir}); err != nil {
		t.Fatal(err)
	}
	show := func(offFile string) string {
		c, err := config.Load(cfg)
		if err != nil {
			t.Fatal(err)
		}
		k, err := newCounter(cfg, c, slog.Default())
		if err != nil {
			t.Fatal(err)
		}
		if k != nil {
			k.OffFile = offFile
		}
		var b strings.Builder
		if err := showCount(&b, k, time.Now()); err != nil {
			t.Fatal(err)
		}
		return b.String()
	}
	off := filepath.Join(dir, "no-count")
	if got := show(off); !strings.Contains(got, "is off") {
		t.Error(got)
	}
	if err := setCount(cfg, "on"); err != nil {
		t.Fatal(err)
	}
	got := show(off)
	for _, want := range []string{"is on", "POST " + count.DefaultURL + "?v=other&os=", "&age=0-1w\n", "none yet", "sudo touch " + off} {
		if !strings.Contains(got, want) {
			t.Errorf("no %q in\n%s", want, got)
		}
	}
	c, _ := config.Load(cfg)
	for _, secret := range []string{c.SensorID, c.TenantID} {
		if strings.Contains(got, secret) {
			t.Errorf("names %s", secret)
		}
	}
	if err := os.WriteFile(off, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if got := show(off); !strings.Contains(got, "off on this machine") {
		t.Error(got)
	}
}
