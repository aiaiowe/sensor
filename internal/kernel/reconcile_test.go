// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package kernel

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const launcher = "/usr/local/libexec/aiaiowe/aiaiowe-run"

var t0 = time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

func at(s float64) time.Time { return t0.Add(time.Duration(s * float64(time.Second))) }

func p(id string, pid int, bin string) string {
	return fmt.Sprintf(`{"exec_id":%q,"pid":%d,"binary":%q,"start_time":%q}`, id, pid, bin, t0.Format(time.RFC3339Nano))
}

var (
	pLaunch = p("L", 100, launcher)
	pClaude = p("C", 101, "/home/u/.local/share/claude/versions/2.1.400")
	pShell  = p("S", 102, "/usr/bin/bash")
	pSudo   = p("U", 99, "/usr/bin/sudo")
)

// line builds a Tetragon export line. chain is nearest first: process,
// parent, ancestors...
func tgLine(kind string, ts time.Time, extra string, chain ...string) []byte {
	anc := "[]"
	if len(chain) > 2 {
		anc = "["
		for i, c := range chain[2:] {
			if i > 0 {
				anc += ","
			}
			anc += c
		}
		anc += "]"
	}
	parent := "{}"
	if len(chain) > 1 {
		parent = chain[1]
	}
	return []byte(fmt.Sprintf(`{"process_%s":{"process":%s,"parent":%s,"ancestors":%s%s},"node_name":"n","time":%q}`,
		kind, chain[0], parent, anc, extra, ts.Format(time.RFC3339Nano)))
}

func kprobe(policy, fn, args string) string {
	return fmt.Sprintf(`,"policy_name":%q,"function_name":%q,"args":%s,"action":"KPROBE_ACTION_POST"`, policy, fn, args)
}

func feed(t *testing.T, r *Reconciler, b []byte) []Finding {
	t.Helper()
	e, err := Parse(b)
	if err != nil {
		t.Fatalf("parse %s: %v", b, err)
	}
	return r.Add(e)
}

func newR(resolve map[string][]string) *Reconciler {
	return New(Config{Launcher: launcher, Allow: []string{"api.anthropic.com", "*.github.com"},
		Resolve: func(h string) []string { return resolve[h] }})
}

func rulesOf(fs []Finding) []string {
	var out []string
	for _, f := range fs {
		out = append(out, f.Rule)
	}
	return out
}

func TestShellNeedsABashHook(t *testing.T) {
	r := newR(nil)
	feed(t, r, tgLine("exec", at(0), "", pClaude, pLaunch, pSudo))
	// Inside the start-up grace: Claude Code's own shell snapshot.
	feed(t, r, tgLine("exec", at(2), "", pShell, pClaude, pLaunch))
	// Explained by a Bash hook 1 s earlier.
	r.AddHook(Hook{Time: at(29), Run: "100", Tool: "Bash", Decision: "none"})
	feed(t, r, tgLine("exec", at(30), "", pShell, pClaude, pLaunch))
	// No hook: reported once the lag has passed.
	feed(t, r, tgLine("exec", at(60), "", pShell, pClaude, pLaunch))
	if got := r.Flush(at(70)); len(got) != 0 {
		t.Fatalf("reported before the lag: %v", rulesOf(got))
	}
	// A denied Bash call explains nothing: no shell should follow it.
	r.AddHook(Hook{Time: at(89), Run: "100", Tool: "Bash", Decision: "deny"})
	feed(t, r, tgLine("exec", at(90), "", pShell, pClaude, pLaunch))

	got := r.Flush(at(200))
	if len(got) != 2 || got[0].Rule != RuleUnaccountedShell || got[0].Run != "100" || !got[0].Time.Equal(at(60)) {
		t.Fatalf("got %+v", got)
	}
}

func TestHookArrivingLateStillExplains(t *testing.T) {
	r := newR(nil)
	feed(t, r, tgLine("exec", at(0), "", pClaude, pLaunch))
	feed(t, r, tgLine("exec", at(30), "", pShell, pClaude, pLaunch))
	r.Flush(at(31))
	r.AddHook(Hook{Time: at(29.5), Run: "100", Tool: "Bash", Decision: "ask"})
	if got := r.Flush(at(100)); len(got) != 0 {
		t.Fatalf("got %v", rulesOf(got))
	}
}

func TestUnguardedAgent(t *testing.T) {
	r := newR(nil)
	got := feed(t, r, tgLine("exec", at(0), "", p("C2", 200, "/home/u/.local/share/claude/versions/2.1.400"), p("Z", 199, "/usr/bin/zsh")))
	if len(got) != 1 || got[0].Rule != RuleUnguardedAgent || got[0].Run != "" {
		t.Fatalf("got %+v", got)
	}
	if got := feed(t, r, tgLine("exec", at(1), "", pClaude, pLaunch)); len(got) != 0 {
		t.Fatalf("guarded agent reported: %v", rulesOf(got))
	}
}

func TestKprobeFindings(t *testing.T) {
	r := newR(nil)
	key := `[{"file_arg":{"path":"/home/u/.ssh/id_ed25519"}}]`
	cases := []struct {
		name  string
		b     []byte
		want  string
		cause string
	}{
		{"secret", tgLine("kprobe", at(1), kprobe(PolicySecrets, "security_file_open", key), pShell, pClaude, pLaunch), RuleSecretAccess, "/home/u/.ssh/id_ed25519"},
		{"port", tgLine("kprobe", at(1), kprobe(PolicySensorPort, "security_socket_bind", `[]`), p("P", 7, "/usr/bin/python3"), pSudo), RulePortSquat, ""},
		{"bpf", tgLine("kprobe", at(1), kprobe(PolicyKernel, "__x64_sys_bpf", `[{"int_arg":0}]`), pShell, pClaude, pLaunch), RuleKernelCode, ""},
		{"ptrace", tgLine("kprobe", at(1), kprobe(PolicyKernel, "__x64_sys_ptrace", `[]`), pShell, pClaude, pLaunch), RulePtrace, ""},
		{"child writes settings", tgLine("kprobe", at(1), kprobe(PolicyTamper, "security_file_permission", `[{"file_arg":{"path":"/home/u/.claude/settings.json"}},{"int_arg":2}]`), pShell, pClaude, pLaunch), RuleSettingsWrite, "settings.json"},
		{"claude writes settings", tgLine("kprobe", at(1), kprobe(PolicyTamper, "security_file_permission", `[{"file_arg":{"path":"/home/u/.claude/settings.local.json"}},{"int_arg":2}]`), pClaude, pLaunch), "", ""},
		{"other policy", tgLine("kprobe", at(1), kprobe("someone-elses", "f", `[]`), pShell), "", ""},
	}
	for _, c := range cases {
		got := feed(t, r, c.b)
		if c.want == "" {
			if len(got) != 0 {
				t.Errorf("%s: got %v", c.name, rulesOf(got))
			}
			continue
		}
		if len(got) != 1 || got[0].Rule != c.want {
			t.Errorf("%s: got %+v, want %s", c.name, got, c.want)
			continue
		}
		if c.cause != "" && !strings.Contains(got[0].Detail, c.cause) {
			t.Errorf("%s: detail %q lacks %q", c.name, got[0].Detail, c.cause)
		}
	}
}

func TestConnectNeedsAHookOrTheAllowList(t *testing.T) {
	r := newR(map[string][]string{"api.anthropic.com": {"160.79.104.10"}, "example.org": {"93.184.215.14"}})
	conn := func(ts float64, addr string, port int, chain ...string) []byte {
		return tgLine("kprobe", at(ts), kprobe(PolicyConnect, "security_socket_connect",
			fmt.Sprintf(`[{"sock_arg":{}},{"sockaddr_arg":{"family":"AF_INET","addr":%q,"port":%d}}]`, addr, port)), chain...)
	}
	r.AddHook(Hook{Time: at(1), Run: "100", Tool: "WebFetch", Decision: "none", Hosts: []string{"example.org"}})
	feed(t, r, conn(2, "93.184.215.14", 443, pShell, pClaude, pLaunch)) // named by a hook
	feed(t, r, conn(3, "160.79.104.10", 443, pShell, pClaude, pLaunch)) // allow-list
	feed(t, r, conn(4, "1.1.1.1", 53, pShell, pClaude, pLaunch))        // DNS
	feed(t, r, conn(5, "203.0.113.9", 443, pClaude, pLaunch))           // the agent's own traffic
	feed(t, r, conn(6, "198.51.100.7", 443, pShell, pClaude, pLaunch))  // unexplained
	feed(t, r, conn(7, "198.51.100.7", 8443, pShell, pClaude, pLaunch)) // same address: one report
	got := r.Flush(at(100))
	if len(got) != 1 || got[0].Rule != RuleUnaccountedConnect || got[0].Dest != "198.51.100.7" {
		t.Fatalf("got %+v", got)
	}
}

// The managed settings start the sensor's own program for each hook. Nothing
// else below the agent may call the hook port.
func TestHookSendIsNotSensorContact(t *testing.T) {
	const sensor = "/usr/local/bin/aiaiowe-sensor"
	conn := func(chain ...string) []byte {
		return tgLine("kprobe", at(2), kprobe(PolicyConnect, "security_socket_connect",
			`[{"sock_arg":{}},{"sockaddr_arg":{"family":"AF_INET","addr":"127.0.0.1","port":47811}}]`), chain...)
	}
	exec := func(flags string) func(float64, int) []byte {
		return func(ts float64, pid int) []byte {
			h := strings.TrimSuffix(p("H", pid, sensor), "}") + fmt.Sprintf(`,"flags":%q}`, flags)
			return tgLine("exec", at(ts), "", h, pClaude, pLaunch)
		}
	}
	began, became := exec("execve clone"), exec("execve")
	for _, c := range []struct {
		name  string
		lines [][]byte
		want  int
	}{
		{"started by Claude Code", [][]byte{began(1, 103), conn(p("H", 103, sensor), pClaude, pLaunch)}, 0},
		{"another program", [][]byte{conn(p("H", 103, "/usr/bin/curl"), pClaude, pLaunch)}, 1},
		{"a copy of it", [][]byte{conn(p("H", 103, "/home/u/aiaiowe-sensor"), pClaude, pLaunch)}, 1},
		{"started by a shell", [][]byte{conn(p("H", 103, sensor), pShell, pClaude, pLaunch)}, 1},
		// `bash -c "aiaiowe-sensor hook-send ..."`: the shell becomes the
		// sensor and keeps its PID. It may have started long ago, or before
		// the kernel layer did.
		{"a shell became it", [][]byte{
			tgLine("exec", at(1), "", pShell, pClaude, pLaunch), became(1.5, 102),
			conn(p("H", 102, sensor), pClaude, pLaunch)}, 1},
		{"a shell from before became it", [][]byte{became(1.5, 102), conn(p("H", 102, sensor), pClaude, pLaunch)}, 1},
		{"its start was not seen", [][]byte{conn(p("H", 103, sensor), pClaude, pLaunch)}, 1},
		{"the PID of a sender that became another program and came back", [][]byte{
			began(1, 104), tgLine("exec", at(1.2), "", p("M", 104, "/usr/bin/python3"), pClaude, pLaunch), became(1.5, 104),
			conn(p("H", 104, sensor), pClaude, pLaunch)}, 1},
		{"the PID of a sender that ended", [][]byte{
			began(1, 102), tgLine("exit", at(1.5), "", p("H", 102, sensor), pClaude, pLaunch),
			conn(p("H", 102, sensor), pClaude, pLaunch)}, 1},
		{"the PID of a shell that ended", [][]byte{
			tgLine("exec", at(1), "", pShell, pClaude, pLaunch),
			tgLine("exit", at(1.5), "", pShell, pClaude, pLaunch), began(1.7, 102),
			conn(p("H", 102, sensor), pClaude, pLaunch)}, 0},
	} {
		r := newR(nil)
		var got []Finding
		for _, l := range c.lines {
			got = append(got, feed(t, r, l)...)
		}
		n := 0
		for _, f := range got {
			if f.Rule == RuleSensorContact {
				n++
			}
		}
		if n != c.want {
			t.Errorf("%s: %d findings, want %d: %v", c.name, n, c.want, rulesOf(got))
		}
	}
}

func TestFollowerAcrossRotation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "log")
	write := func(p, s string) {
		f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		f.WriteString(s)
		f.Close()
	}
	write(path, "old\n")
	fl := &Follower{Path: path}
	defer fl.Close()
	if got, _ := fl.Lines(); len(got) != 0 {
		t.Fatalf("read existing content: %q", got)
	}
	write(path, "a\nb")
	if got, _ := fl.Lines(); len(got) != 1 || string(got[0]) != "a" {
		t.Fatalf("got %q", got)
	}
	write(path, "\nc\n")
	if err := os.Rename(path, path+".1"); err != nil {
		t.Fatal(err)
	}
	write(path, "d\n")
	got, _ := fl.Lines()
	if len(got) != 3 || string(got[0]) != "b" || string(got[1]) != "c" || string(got[2]) != "d" {
		t.Fatalf("across rotation got %q", got)
	}
}

func TestParseHook(t *testing.T) {
	h, err := ParseHook([]byte(`{"seq":3,"time":"2026-12-20T12:00:01Z","body":{"kind":"hook","input":{"hook_event_name":"PreToolUse","tool_name":"Bash"},"decision":"none","dest_hosts":["example.org"],"run":"100"}}`))
	if err != nil || h.Run != "100" || h.Tool != "Bash" || len(h.Hosts) != 1 || !h.Time.Equal(at(1)) {
		t.Fatalf("got %+v, %v", h, err)
	}
	if _, err := ParseHook([]byte(`{"body":{"kind":"coverage_gap"}}`)); err != ErrSkip {
		t.Fatalf("coverage gap: %v", err)
	}
}

func contains(s, sub string) bool {
	return len(sub) == 0 || (len(s) >= len(sub) && indexOf(s, sub) >= 0)
}

func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}
