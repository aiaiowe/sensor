// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package watch

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPumpSound(t *testing.T) {
	b := pumpSound(0)
	if got := int(binary.LittleEndian.Uint32(b[40:])); got != len(b)-44 || int(binary.LittleEndian.Uint32(b[4:])) != len(b)-8 {
		t.Errorf("the lengths in the header are wrong: %d", got)
	}
	peak := 0
	for i := 44; i < len(b); i += 2 {
		v := int(int16(binary.LittleEndian.Uint16(b[i:])))
		peak = max(peak, v, -v)
	}
	if limit := 32767 * 3 / 10; peak > limit || peak < limit-2 {
		t.Errorf("peak %d, want about %d", peak, limit)
	}
	if !bytes.Equal(b, pumpSound(0)) {
		t.Error("two different sounds")
	}
	for from, want := range map[time.Duration]int{0: 70, 60 * time.Second: 10, 70 * time.Second: 70, 215 * time.Second: 65} {
		if got := (len(pumpSound(from)) - 44) / 2 / rate; got != want {
			t.Errorf("from %v: %d seconds, want %d", from, got, want)
		}
	}
}

func TestPulseServerIsLocal(t *testing.T) {
	t.Setenv("XDG_RUNTIME_DIR", "/run/user/7")
	const local = "unix:/run/user/7/pulse/native"
	for set, want := range map[string]string{
		"": local, "tcp:far.example:4713": local, "far.example": local, "unix:/mnt/wslg/PulseServer": "unix:/mnt/wslg/PulseServer", "/tmp/p": "unix:/tmp/p",
		"unix:/tmp/p tcp:far.example": local, "{id}tcp:far.example": local,
	} {
		t.Setenv("PULSE_SERVER", set)
		if got := pulseServer(); got != want {
			t.Errorf("%q: %q, want %q", set, got, want)
		}
	}
}

func TestPulseServerIsNoList(t *testing.T) {
	t.Setenv("PULSE_SERVER", "")
	for _, dir := range []string{"", "x", "/a tcp:far.example"} {
		t.Setenv("XDG_RUNTIME_DIR", dir)
		if got := pulseServer(); !strings.HasPrefix(got, "unix:/run/user/") {
			t.Errorf("%q: %q", dir, got)
		}
	}
}

// A stand-in for the player notes what it got, and then waits.
func TestSoundStops(t *testing.T) {
	for _, how := range []string{"file", "pipe"} {
		t.Run(how, func(t *testing.T) {
			dir := t.TempDir()
			t.Setenv("TMPDIR", dir)
			t.Setenv("SSH_CONNECTION", "")
			t.Setenv("SSH_TTY", "")
			t.Setenv("SOME_TOKEN", "secret")
			bin, seen := filepath.Join(dir, "player"), filepath.Join(dir, "seen")
			p, from := []string{bin}, `"$1"`
			if how == "pipe" {
				p, from = []string{bin, "-"}, "/dev/stdin"
			}
			script := "#!/bin/sh\n(/usr/bin/head -c 4 " + from + "; echo; /usr/bin/env) > '" + seen + ".new'; /bin/mv '" + seen + ".new' '" + seen + "'\nexec /bin/sleep 60\n"
			if err := os.WriteFile(bin, []byte(script), 0o700); err != nil {
				t.Fatal(err)
			}
			old := players
			players = [][]string{p}
			defer func() { players = old }()
			var s Sound
			s.Stop() // never started
			s.Start(0)
			s.Stop() // at once
			s.Start(8 * time.Second)
			s.Start(8 * time.Second) // one is enough
			var got string
			for i := 0; got == ""; i++ {
				b, _ := os.ReadFile(seen)
				if got = string(b); i == 500 {
					t.Fatal("the player did not start")
				}
				time.Sleep(20 * time.Millisecond)
			}
			if !strings.HasPrefix(got, "RIFF") || strings.Contains(got, "TOKEN") {
				t.Errorf("the player got %q", got)
			}
			begin := time.Now()
			s.Stop()
			s.Stop()
			if d := time.Since(begin); d > 5*time.Second {
				t.Errorf("Stop took %v", d)
			}
			if left, _ := filepath.Glob(filepath.Join(dir, "aiaiowe-pump-*")); len(left) > 0 {
				t.Errorf("files left: %v", left)
			}
			for _, k := range []string{"SSH_CONNECTION", "SSH_TTY"} {
				t.Setenv(k, "x")
				if player() != nil {
					t.Errorf("%s: it would sound on the far machine", k)
				}
				t.Setenv(k, "")
			}
		})
	}
}
