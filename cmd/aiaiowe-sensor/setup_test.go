// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"encoding/json"
	"encoding/xml"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/aiaiowe/sensor/internal/config"
	"github.com/aiaiowe/sensor/internal/server"
)

// An upgrade is healthy only when the new version answers, not the old one.
func TestWaitHealthyWantsThisVersion(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		v := "1.0.0"
		if calls > 2 {
			v = "1.1.0"
		}
		w.Header().Set(server.VersionHeader, v)
	}))
	defer srv.Close()
	if err := waitHealthy(srv.URL, "1.1.0", 5*time.Second); err != nil || calls < 3 {
		t.Fatalf("err %v after %d calls", err, calls)
	}
	if err := waitHealthy(srv.URL, "1.2.0", 300*time.Millisecond); err == nil {
		t.Fatal("accepted another version")
	}
}

func TestSetFeed(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "sensor.json")
	if err := cmdInit([]string{"-dir", dir}); err != nil {
		t.Fatal(err)
	}
	const mirror = "https://mirror.example/feed/"
	for i, s := range []struct{ url, mode, want string }{
		{"", "", ""}, {"", "on", communityFeed}, {mirror, "on", mirror}, {mirror, "", mirror}, {communityFeed, "off", ""}, {mirror, "off", ""},
	} {
		c, err := config.Load(cfg)
		if err != nil {
			t.Fatal(err)
		}
		c.Intel.URL = s.url
		if err := saveConfig(cfg, c); err != nil {
			t.Fatal(err)
		}
		if err := setFeed(cfg, s.mode); err != nil {
			t.Fatal(err)
		}
		if c, err = config.Load(cfg); err != nil || c.Intel.URL != s.want {
			t.Errorf("step %d: %v, url %q, want %q", i, err, c.Intel.URL, s.want)
		}
	}
}

// A config from an early version has no intel section at all.
func TestSetFeedFillsMissingSection(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "sensor.json")
	if err := cmdInit([]string{"-dir", dir}); err != nil {
		t.Fatal(err)
	}
	read := func() map[string]any {
		b, err := os.ReadFile(cfg)
		if err != nil {
			t.Fatal(err)
		}
		m := map[string]any{}
		if err := json.Unmarshal(b, &m); err != nil {
			t.Fatal(err)
		}
		return m
	}
	// Any save writes default paths out in full, so start from a saved file.
	c, err := config.Load(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := saveConfig(cfg, c); err != nil {
		t.Fatal(err)
	}
	old := read()
	delete(old, "intel")
	b, _ := json.Marshal(old)
	if err := os.WriteFile(cfg, b, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := setFeed(cfg, "on"); err != nil {
		t.Fatal(err)
	}
	c, err = config.Load(cfg)
	if err != nil || c.Intel.URL != communityFeed || c.Intel.Dir != filepath.Join(dir, "intel") {
		t.Fatalf("%v, intel %+v", err, c.Intel)
	}
	now := read()
	for k, v := range old {
		if !reflect.DeepEqual(v, now[k]) {
			t.Errorf("%s changed from %v to %v", k, v, now[k])
		}
	}
	if st, err := os.Stat(cfg); err != nil || st.Mode().Perm() != 0o600 {
		t.Errorf("config mode %v, %v", st.Mode(), err)
	}
}

// After a setup there is nothing to put right; each thing that goes wrong is named.
func TestSetupDiffs(t *testing.T) {
	t.Setenv("AIAIOWE_SENSOR_TOKEN", "") // this machine's own
	home := t.TempDir()
	dir := filepath.Join(home, ".aiaiowe")
	cfg, settings := filepath.Join(dir, "sensor.json"), filepath.Join(home, ".claude", "settings.json")
	counted := ""
	diffs := func(code, feed string) string {
		return strings.Join(setupDiffs("linux", home, "/usr/local/bin/aiaiowe-sensor", cfg, code, "https://m.example", feed, counted, ""), "\n")
	}
	if got := diffs("", "on"); !strings.Contains(got, "settings are missing") {
		t.Fatal(got)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set(server.VersionHeader, version)
	}))
	defer srv.Close()
	if err := cmdInit([]string{"-dir", dir}); err != nil {
		t.Fatal(err)
	}
	c, err := config.Load(cfg)
	if err != nil {
		t.Fatal(err)
	}
	c.Listen = strings.TrimPrefix(srv.URL, "http://")
	if err := saveConfig(cfg, c); err != nil {
		t.Fatal(err)
	}
	if err := setFeed(cfg, "on"); err != nil {
		t.Fatal(err)
	}
	if err := cmdUserSettings([]string{"-config", cfg, "-settings", settings}); err != nil {
		t.Fatal(err)
	}
	if got := diffs("", "on"); !strings.Contains(got, "stop projects from putting") {
		t.Errorf("the pins are not announced: %q", got)
	}
	if err := setPins(cfg, settings); err != nil {
		t.Fatal(err)
	}
	unit, body, err := renderService("linux", home, "/usr/local/bin/aiaiowe-sensor", cfg, dir)
	if err != nil {
		t.Fatal(err)
	}
	if got := diffs("", "on"); !strings.Contains(got, "service") || strings.Contains(got, "\n") {
		t.Errorf("no service file: %q", got)
	}
	if err := os.MkdirAll(filepath.Dir(unit), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(unit, body, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, s := range []struct{ code, feed, want string }{{"", "on", ""}, {"", "", ""}, {"", "off", "stop downloading"}, {"X", "on", "usage figures to https://m.example"}} {
		if got := diffs(s.code, s.feed); s.want == "" && got != "" || !strings.Contains(got, s.want) || strings.Contains(got, "\n") {
			t.Errorf("%+v: got %q", s, got)
		}
	}
	for _, s := range []struct{ mode, want string }{{"off", ""}, {"on", "count this install once a week"}, {"", ""}} {
		if counted = s.mode; diffs("", "on") == "" != (s.want == "") || !strings.Contains(diffs("", "on"), s.want) {
			t.Errorf("count %q: got %q", s.mode, diffs("", "on"))
		}
	}
	if err := setCount(cfg, "on"); err != nil {
		t.Fatal(err)
	}
	for _, s := range []struct{ mode, want string }{{"on", ""}, {"off", "stop counting this install"}, {"", ""}} {
		if counted = s.mode; diffs("", "on") == "" != (s.want == "") || !strings.Contains(diffs("", "on"), s.want) {
			t.Errorf("counted, %q: got %q", s.mode, diffs("", "on"))
		}
	}
	if err := os.WriteFile(settings, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := diffs("", "on"); !strings.Contains(got, "token") {
		t.Errorf("no token: %q", got)
	}
	srv.Close()
	if got := diffs("", "on"); !strings.Contains(got, "not running") {
		t.Errorf("sensor down: %q", got)
	}
}

func TestRenderServiceDarwin(t *testing.T) {
	path, body, err := renderService("darwin", "/Users/you", "/usr/local/bin/aiaiowe-sensor", "/Users/you/.aiaiowe/sensor.json", "/Users/you/.aiaiowe")
	if err != nil {
		t.Fatal(err)
	}
	if path != "/Users/you/Library/LaunchAgents/uk.aiaiowe.sensor.plist" {
		t.Fatalf("path %s", path)
	}
	// Must be well-formed XML.
	d := xml.NewDecoder(strings.NewReader(string(body)))
	for {
		if _, err := d.Token(); err != nil {
			if err.Error() == "EOF" {
				break
			}
			t.Fatalf("plist not XML: %v", err)
		}
	}
	for _, want := range []string{"<string>serve</string>", "<string>/Users/you/.aiaiowe/sensor.json</string>", "/Users/you/.aiaiowe/sensor.log"} {
		if !strings.Contains(string(body), want) {
			t.Errorf("plist lacks %q", want)
		}
	}
}

func TestRenderServiceLinux(t *testing.T) {
	path, body, err := renderService("linux", "/home/you", "/usr/local/bin/aiaiowe-sensor", "/home/you/.aiaiowe/sensor.json", "/home/you/.aiaiowe")
	if err != nil {
		t.Fatal(err)
	}
	if path != "/home/you/.config/systemd/user/aiaiowe-sensor.service" {
		t.Fatalf("path %s", path)
	}
	if !strings.Contains(string(body), "ExecStart=/usr/local/bin/aiaiowe-sensor serve -config /home/you/.aiaiowe/sensor.json\n") {
		t.Errorf("unit:\n%s", body)
	}
}

func TestRenderServiceRefusesOddPaths(t *testing.T) {
	for _, bad := range []string{"/tmp/a b</string>", "/tmp/$(x)", "/tmp/a\nExecStartPre=/bin/sh", "/tmp/50%"} {
		if _, _, err := renderService("linux", "/home/you", bad, "/c", "/d"); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	if _, _, err := renderService("plan9", "/h", "/b", "/c", "/d"); err == nil {
		t.Error("accepted plan9")
	}
}

// The installer says what a person's settings make of the newer checks, so a
// switch in the wrong place must not look like one that works.
func TestChecksState(t *testing.T) {
	for in, want := range map[string]string{
		`{}`:                                  "on ask ask on ask ask ask ask on ask",
		`{"posing_check_off":true}`:           "off ask ask on ask ask ask ask on ask",
		`{"app_links_off":true}`:              "on ask ask on ask ask ask ask on ask",
		`{"rules":{"posing_check_off":true}}`: "on ask ask on ask ask ask ask on ask",
		`{"rules":{"app_links_off":true}}`:    "on ask off on ask ask ask ask on ask",
		`{"rules":{"scripts_off":true}}`:      "on off ask on ask ask ask ask off ask",
		`{"rules":{"overrides":{"aiw.egress.file_upload":"deny","aiw.bash.obfuscated_exec":"record"}}}`: "on record deny on ask ask ask ask on ask",
		`{"rules":{"app_links_off":true},"policy":{"admin_pin":"ab"}}`:                                  "on policy policy policy policy policy policy policy policy policy",
		`{"rules":{"old_images_off":true}}`:                                                             "on ask ask off ask ask ask ask on ask",
		`{"rules":{"overrides":{"aiw.sandbox.leave":"record"}}}`:                                        "on ask ask on record ask ask ask on ask",
		`{"rules":{"project_settings_off":true}}`:                                                       "on ask ask on ask off ask ask on ask",
		`{"rules":{"overrides":{"aiw.sandbox.project":"record"}}}`:                                      "on ask ask on ask record ask ask on ask",
		`{"rules":{"overrides":{"aiw.bash.live_change":"record"}}}`:                                     "on ask ask on ask ask record ask on ask",
		`{"rules":{"overrides":{"aiw.egress.git_owner":"deny"}}}`:                                       "on ask ask on ask ask ask deny on ask",
		`{"known_hosts":{"disabled":true}}`:                                                             "on ask ask on ask ask ask off on ask",
		`{"rules":{"overrides":{"aiw.secret.in_push":"record"}}}`:                                       "on ask ask on ask ask ask ask record ask",
		`{"rules":{"outside_text_off":true}}`:                                                           "on ask ask on ask ask ask ask on off",
		`{"rules":{"outside_text_off":true},"policy":{"admin_pin":"ab"}}`:                               "on policy policy policy policy policy policy policy policy policy",
		`{"rules":{"overrides":{"aiw.bash.command_origin":"deny"}}}`:                                    "on ask ask on ask ask ask ask on deny",
	} {
		c := config.Default()
		if err := json.Unmarshal([]byte(in), c); err != nil {
			t.Fatal(err)
		}
		if got := checksState(c); got != want {
			t.Errorf("%s: %q, want %q", in, got, want)
		}
	}
}

// The installer calls a file its own that the sensor wrote before the person
// set or took away outside_text_off.
func TestSettingsBeforeTheSwitch(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "sensor.json")
	write := func(rules string) {
		if err := os.WriteFile(cfg, []byte(`{"tenant_id":"t_0123456789abcdef","sensor_id":"s_0123456789abcdef","listen":"127.0.0.1:1","rules":{`+rules+`}}`), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	get := func(other bool) string {
		b, err := managedSettingsJSON(cfg, "/usr/local/bin/aiaiowe-sensor", "", other)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	write("")
	before := get(false)
	write(`"outside_text_off":true`)
	if get(false) == before || get(true) != before {
		t.Error("the switch changes nothing, or something else")
	}
	script, err := os.ReadFile("../../release/install.sh")
	if err != nil || strings.Count(string(script), "-other-outside") != 2 {
		t.Error("install.sh does not ask for both")
	}
}
