// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"encoding/xml"
	"strings"
	"testing"
)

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
