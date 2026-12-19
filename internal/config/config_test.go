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
	got, err := Load(writeFile(t, "{"+validIDs+"}"))
	if err != nil {
		t.Fatal(err)
	}
	want := Default()
	want.TenantID, want.SensorID = testTenant, testSensor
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
