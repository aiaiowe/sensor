// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package config

import (
	"bytes"
	"encoding/hex"
	"errors"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

const (
	testTenant = "t_0123456789abcdef"
	testSensor = "s_0123456789abcdef"
	validIDs   = `"tenant_id":"` + testTenant + `","sensor_id":"` + testSensor + `"`
)

func writeFile(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestDefault(t *testing.T) {
	c := Default()
	host, _, err := net.SplitHostPort(c.Listen)
	if err != nil {
		t.Fatalf("Listen %q: %v", c.Listen, err)
	}
	if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
		t.Errorf("Listen %q is not loopback", c.Listen)
	}
	if c.PromptBlocking {
		t.Error("prompt blocking is on by default")
	}
	if Default().Validate() == nil {
		t.Error("unmodified Default passed Validate")
	}

	for _, ids := range [][2]string{{"", ""}, {testTenant, ""}, {"", testSensor}} {
		c.TenantID, c.SensorID = ids[0], ids[1]
		if c.Validate() == nil {
			t.Errorf("Validate passed with tenant %q, sensor %q", ids[0], ids[1])
		}
	}
	c.TenantID, c.SensorID = testTenant, testSensor
	if err := c.Validate(); err != nil {
		t.Errorf("Validate with both IDs set: %v", err)
	}
}

func TestLoadKeepsDefaults(t *testing.T) {
	path := writeFile(t, "{"+validIDs+"}")
	got, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	want := Default()
	want.TenantID, want.SensorID = testTenant, testSensor
	want.resolvePaths(filepath.Dir(path))
	if !reflect.DeepEqual(got, want) {
		t.Errorf("Load = %+v, want %+v", got, want)
	}
}

func TestLoadErrors(t *testing.T) {
	if _, err := Load(filepath.Join(t.TempDir(), "missing.json")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("missing file: err = %v", err)
	}

	// wantErr ensures each case fails for its own reason.
	for _, tc := range []struct{ name, json, wantErr string }{
		{"malformed JSON", "{" + validIDs, "unexpected end of JSON input"},
		{"bad tenant ID", `{"tenant_id":"bad","sensor_id":"` + testSensor + `"}`, "tenant_id and sensor_id"},
		{"bad sensor ID", `{"tenant_id":"` + testTenant + `","sensor_id":"bad"}`, "tenant_id and sensor_id"},
		{"empty token_env", "{" + validIDs + `,"token_env":""}`, "token_env is required"},
		{"unknown rule ID", "{" + validIDs + `,"rules":{"overrides":{"aiw.no.such_rule":"deny"}}}`, "unknown rule id"},
		{"invalid action", "{" + validIDs + `,"rules":{"overrides":{"aiw.bash.destructive":"allow"}}}`, "bad action"},
		{"intel url without dir", "{" + validIDs + `,"intel":{"url":"https://intel.example/"}}`, "intel.url needs intel.dir"},
		{"intel url not https", "{" + validIDs + `,"intel":{"dir":"i","url":"http://intel.example/"}}`, "must be https"},
		{"live url without upload", "{" + validIDs + `,"intel":{"dir":"i","url":"https://intel.example/c/","live_url":"https://intel.example/n/"}}`, "intel.live_url needs"},
		{"intel refresh too long", "{" + validIDs + `,"intel":{"dir":"i","refresh_minutes":5000}}`, "refresh_minutes"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Load(writeFile(t, tc.json))
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("err = %v, want it to contain %q", err, tc.wantErr)
			}
		})
	}
}

func TestLoadKey(t *testing.T) {
	want := bytes.Repeat([]byte{0xab}, 32)
	key := hex.EncodeToString(want)

	for _, ending := range []string{"", "\n", "\r\n", "\n\n", "\r\n\r\n"} {
		got, err := LoadKey(writeFile(t, key+ending))
		if err != nil || !bytes.Equal(got, want) {
			t.Errorf("ending %q: key = %x, err = %v", ending, got, err)
		}
	}

	for name, content := range map[string]string{
		"short key": key[:62] + "\n",
		// 32 good bytes first, so only the decode error can reject it.
		"non-hex": key + "zz\n",
	} {
		if _, err := LoadKey(writeFile(t, content)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}

	if _, err := LoadKey(filepath.Join(t.TempDir(), "missing.key")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("missing file: err = %v", err)
	}
}

func TestRelativePathsResolveAgainstConfigDir(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sensor.json")
	// A config written before the upload block existed: key_file falls
	// back to the default "upload.key", which must land beside the config.
	cfg := `{"listen":"127.0.0.1:47811","token_env":"AIAIOWE_SENSOR_TOKEN","tenant_id":"t_aaaaaaaaaaaaaaaa","sensor_id":"s_aaaaaaaaaaaaaaaa","hmac_key_file":"hmac.key","evidence_log":"/abs/evidence.jsonl","heartbeat_file":"heartbeat","egress_spool":"egress.jsonl"}`
	if err := os.WriteFile(path, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	wd, _ := os.Getwd()
	os.Chdir("/")
	defer os.Chdir(wd)
	c, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	for name, got := range map[string]string{
		"upload.key_file": c.Upload.KeyFile, "hmac_key_file": c.HMACKeyFile,
		"heartbeat_file": c.HeartbeatFile, "egress_spool": c.EgressSpool,
	} {
		if filepath.Dir(got) != dir {
			t.Errorf("%s = %q, want it in %s", name, got, dir)
		}
	}
	if c.EvidenceLog != "/abs/evidence.jsonl" {
		t.Errorf("absolute path changed: %q", c.EvidenceLog)
	}
}
