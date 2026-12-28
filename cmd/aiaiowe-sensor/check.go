// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/aiaiowe/sensor/internal/config"
	"github.com/aiaiowe/sensor/internal/hook"
	"github.com/aiaiowe/sensor/internal/notice"
	"github.com/aiaiowe/sensor/internal/rules"
	"github.com/aiaiowe/sensor/internal/server"
	"github.com/aiaiowe/sensor/internal/tlog"
	"github.com/aiaiowe/sensor/internal/watch"
)

const (
	checkSession = "aiaiowe-sensor-check"
	// checkCommand trips the destructive rule but would only print text.
	// check never executes it: it only asks the sensor for a verdict.
	checkCommand = "echo rm -rf ~"
	hookPath     = "/v0/hook/pre-tool-use"
)

// cmdCheck asks the running sensor for a verdict on a harmless command that
// trips a rule, prints the block, and lists recent real blocks and alerts. It fails if
// the sensor is down or does not block.
func cmdCheck(args []string) error {
	fs := flag.NewFlagSet("check", flag.ExitOnError)
	cfg := fs.String("config", "", "config file (default ~/.aiaiowe/sensor.json)")
	managed := fs.String("managed-settings", managedSettingsPath(runtime.GOOS), "Claude Code managed settings file")
	recent := fs.Int("recent", 5, "how many recent blocks, and how many other alerts, to list")
	fs.Parse(args)
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	if *cfg == "" {
		*cfg = filepath.Join(home, ".aiaiowe", "sensor.json")
	}
	c, err := config.Load(*cfg)
	if err != nil {
		return err
	}
	token, err := loadToken(c.TokenEnv, filepath.Join(filepath.Dir(*cfg), "token"))
	if err != nil {
		return err
	}
	if err := check(os.Stdout, notice.Style{Colour: terminal(os.Stdout)}, "http://"+c.Listen, token, *managed, installRecord, brewPrefix, c.EvidenceLog, readAnchors(c), *recent, isTerminal(os.Stdout)); err != nil {
		return err
	}
	if cwd, err := os.Getwd(); err == nil {
		scan := projectScan(c, home)
		scan.Managed = *managed
		_, sb := scan.Scan(cwd)
		sandboxReport(os.Stdout, notice.Style{Colour: terminal(os.Stdout)}, sb, cwd, home, strings.Fields(checksState(c))[4])
	}
	return nil
}

// sandboxReport says whether Claude Code's own sandbox is on in the folder dir,
// and what loosens it. leave is what the sensor does about a command that asks to
// run outside it, as in checksState.
func sandboxReport(w io.Writer, st notice.Style, sb rules.Sandbox, dir, home, leave string) {
	short := func(p string) string {
		if r, err := filepath.Rel(home, p); err == nil && !strings.HasPrefix(r, "..") {
			p = filepath.Join("~", r)
		}
		return notice.Printable(p, 200)
	}
	fmt.Fprintf(w, "\nClaude Code's own sandbox, in %s:\n", short(dir))
	switch sb.State {
	case rules.SandboxOn:
		fmt.Fprintf(w, "%s       set in %s\n", st.Good("ON"), short(sb.From))
	case rules.SandboxCannotStart:
		fmt.Fprintf(w, "%s  %s turns it on, but it cannot start here, so commands run without it.\n"+
			"         On Linux it needs bubblewrap and socat. /sandbox shows what is missing.\n", st.Warn("WARNING"), short(sb.From))
	case rules.SandboxOff:
		if sb.From == "" {
			fmt.Fprintf(w, "OFF      Nothing turns it on, which is Claude Code's default. To turn it on: /sandbox\n")
		} else {
			fmt.Fprintf(w, "OFF      turned off in %s\n", short(sb.From))
		}
	default:
		if sb.Unread != "" {
			fmt.Fprintf(w, "UNKNOWN  cannot read %s\n", short(sb.Unread))
		} else {
			fmt.Fprintf(w, "UNKNOWN  %s says something else than the other settings.\n         It counts only for a session that began in its folder\n", short(sb.Above))
		}
	}
	// An "off" is said above.
	loose := slices.DeleteFunc(slices.Clone(sb.Loose), func(l rules.Loosening) bool { return l.Name == "sandbox.enabled" })
	if len(loose) > 0 {
		fmt.Fprintln(w, "         Loosened by:")
	}
	for _, l := range loose {
		who := "your settings"
		if l.Project {
			who = "this project"
		}
		fmt.Fprintf(w, "         -  %s: %s\n            %s, by %s (%s)\n", l.Name, notice.Printable(rules.HideInSetting(l.Value), 160),
			looseMeans[l.Kind], who, short(l.File))
	}
	if sb.State == rules.SandboxOn && !sb.Strict {
		does := map[string]string{"deny": "then refuses", "record": "only records that", "policy": "then does what your organisation's policy says"}[leave]
		if does == "" {
			does = "then asks you"
		}
		fmt.Fprintf(w, "         A command may ask to run outside it, and AIAIOWE %s.\n         To forbid that: /sandbox, Overrides, Strict sandbox mode\n", does)
	}
}

var looseMeans = map[string]string{
	rules.LooseCommands: "these commands run outside it",
	rules.LooseWrites:   "commands may write there",
	rules.LooseNetwork:  "commands may connect there",
	rules.LooseMode:     "it protects less",
}

// terminal reports whether f is a terminal that wants colour. Piped output
// stays plain unless CLICOLOR_FORCE is set: install.sh captures the output and
// sets it when its own output is a terminal.
func terminal(f *os.File) bool {
	if os.Getenv("NO_COLOR") != "" || os.Getenv("TERM") == "dumb" || os.Getenv("TERM") == "" {
		return false
	}
	if v := os.Getenv("CLICOLOR_FORCE"); v != "" && v != "0" {
		return true
	}
	fi, err := f.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

// block pads a label into a solid block of colour. Plain text gets no padding.
func block(st notice.Style, tag func(string) string, label string) string {
	if st.Colour {
		label = " " + label + " "
	}
	return tag(label)
}

// installRecord is where install.sh writes down what it changed.
const installRecord = "/var/log/aiaiowe-changes.log"

// brewPrefix holds Homebrew's folder, if install.sh got the sensor from there.
const brewPrefix = "/usr/local/libexec/aiaiowe/brew"

// brewGone reports whether the sensor came from Homebrew and Homebrew's copy
// has since been removed. "brew uninstall" cannot run code of ours.
func brewGone(marker string) bool {
	b, err := os.ReadFile(marker)
	prefix := strings.TrimSpace(string(b))
	if err != nil || !filepath.IsAbs(prefix) {
		return false
	}
	_, err = os.Stat(filepath.Join(prefix, "bin", "aiaiowe-install"))
	return errors.Is(err, os.ErrNotExist)
}

// shellPath quotes a path that holds a space or the like, so that it can be
// pasted into a shell.
func shellPath(p string) string {
	if strings.Contains(p, `\`) {
		return `"` + p + `"` // Windows
	}
	if !strings.ContainsFunc(p, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("/._~-", r))
	}) {
		return p
	}
	return "'" + strings.ReplaceAll(p, "'", `'\''`) + "'"
}

func managedSettingsPath(goos string) string {
	switch goos {
	case "darwin":
		return "/Library/Application Support/ClaudeCode/managed-settings.json"
	case "windows":
		return `C:\Program Files\ClaudeCode\managed-settings.json`
	}
	return "/etc/claude-code/managed-settings.json"
}

func check(w io.Writer, st notice.Style, base, token, managed, record, brew, evidence string, anchors []tlog.Anchor, recent int, full bool) error {
	// No proxy: the token must only ever go to the loopback sensor.
	cl := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{}}

	resp, err := cl.Get(base + "/v0/healthz")
	if err != nil {
		fmt.Fprintf(w, "%s     no sensor answers on %s\n", st.Bad("FAIL"), base)
		return errors.New("check: the sensor is not running")
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		fmt.Fprintf(w, "%s     %s answered with status %d\n", st.Bad("FAIL"), base, resp.StatusCode)
		return errors.New("check: the sensor is not healthy")
	}
	ver := notice.Printable(resp.Header.Get(server.VersionHeader), 40)
	if ver == "" {
		ver = "(version not reported)"
	}
	fmt.Fprintf(w, "%s  aiaiowe-sensor %s on %s\n", st.Good("RUNNING"), ver, base)

	// Say it is a test before the word BLOCKED appears, so nobody takes it for
	// a real alert.
	fmt.Fprintf(w, "\n%s  Asking the sensor about a harmless command. Nothing is run.\n", block(st, st.WarnTag, "CANARY TEST"))
	reason, err := probe(cl, base, token)
	if err != nil {
		fmt.Fprintf(w, "%s     not blocked: %s\n%s\n\n", st.Bad("FAIL"), checkCommand, block(st, st.BadTag, "CANARY TEST FAILED"))
		return fmt.Errorf("check: %w", err)
	}
	fmt.Fprintf(w, "%s  %s\n         %s\n%s  The sensor refused it, as it should.\n\n", st.Bad("BLOCKED"), checkCommand, notice.Printable(reason, 200), block(st, st.GoodTag, "CANARY TEST PASSED"))

	b, err := os.ReadFile(managed)
	switch {
	case err != nil:
		fmt.Fprintf(w, "%s  Claude Code is not covered: cannot read %s\n", st.Warn("WARNING"), shellPath(managed))
	case !bytes.Contains(b, []byte(base+hookPath)):
		fmt.Fprintf(w, "%s  Claude Code is not covered: %s does not send tool calls to this sensor\n", st.Warn("WARNING"), shellPath(managed))
	default:
		fmt.Fprintf(w, "%s    Claude Code sends tool calls to this sensor. The setting is in this file:\n         %s\n", st.Good("WIRED"), shellPath(managed))
	}
	if _, err := os.Stat(record); err == nil {
		fmt.Fprintf(w, "%s   What the installer changed on this machine, and why, is written down here:\n         %s\n", st.Good("RECORD"), shellPath(record))
	}
	if brewGone(brew) {
		fmt.Fprintf(w, "%s     Homebrew's copy is gone, so there will be no upgrades. The sensor still runs.\n"+
			"         To remove it:    sh /usr/local/libexec/aiaiowe/uninstall.sh\n"+
			"         To get upgrades: brew install aiaiowe/tap/aiaiowe-sensor\n", st.Warn("NOTE"))
	}

	if recent <= 0 {
		return nil
	}
	log, chain, err := readLog(evidence, recent)
	if err != nil {
		return fmt.Errorf("check: evidence log: %w", err)
	}
	chain.Anchors(anchors)
	printChain(w, st, chain.Status(), evidence)
	printRecent(w, st, log, recent, time.Now(), full)
	return nil
}

// readLog reads the whole evidence log, without check's own test calls.
func readLog(path string, keep int) (*watch.State, *watch.Chain, error) {
	s, c := &watch.State{Skip: checkSession, Keep: keep}, &watch.Chain{}
	return s, c, (&watch.Tail{Path: path}).Poll(func(line []byte) {
		c.Add(line)
		s.Add(line)
	})
}

// printChain says whether the evidence log is as the sensor wrote it.
func printChain(w io.Writer, st notice.Style, l watch.Status, path string) {
	switch {
	case l.Broken > 0:
		fmt.Fprintf(w, "%s     The record of what was checked is not intact. Faults found: %d. The first:\n         %s\n         The file: %s\n",
			st.Bad("LOG"), l.Broken, l.First, notice.Printable(noHome(path), 200))
	case l.Matched > 0:
		fmt.Fprintf(w, "%s     The record of what was checked is intact: %d records. It fits what the transparency log has signed for, %d times.\n", st.Good("LOG"), l.Records, l.Matched)
	case l.Records > 0:
		fmt.Fprintf(w, "%s     The record of what was checked is intact: %d records. None is anchored, so a file that was rewritten as a whole would not show.\n", st.Good("LOG"), l.Records)
	}
}

// printRecent lists the last n blocked calls, and then the last n that drew an
// alert and were not blocked. Each list ends with the newest. An agent may run
// check, and what it prints then goes to the model provider. An agent mostly
// reads from a pipe, so without full, which means a terminal, only the commands
// of blocked calls are shown.
func printRecent(w io.Writer, st notice.Style, s *watch.State, n int, now time.Time, full bool) {
	c := s.Total(now)
	fmt.Fprintf(w, "\nLast 24 hours: %d calls checked, %d blocked, %d asked, %d of them allowed by you.\n", c.Checked, c.Blocked, c.Asked, c.Allowed)
	last := func(l []*watch.Event) []*watch.Event { return l[max(0, len(l)-n):] }
	if len(s.Blocked) == 0 {
		fmt.Fprintln(w, "\nNo tool calls blocked so far.")
	} else {
		fmt.Fprintf(w, "\n%s  the last tool calls that did not run:\n", st.Bad("BLOCKED"))
	}
	for _, e := range last(s.Blocked) {
		fmt.Fprintln(w, "  "+describe(e, full))
	}
	if !full && len(s.Alerts) > 0 {
		fmt.Fprintln(w, "\nThere are other alerts, for calls that were not blocked. To see them, run aiaiowe-sensor check in your own terminal, without a pipe.")
		return
	}
	if len(s.Alerts) == 0 {
		fmt.Fprintln(w, "\nNo other alerts so far.")
	} else {
		fmt.Fprintf(w, "\n%s  the last alerts that were not blocked:\n", st.Warn("ALERTED"))
	}
	for _, e := range last(s.Alerts) {
		// "asked" alone would leave open what became of it.
		l := map[watch.Outcome]string{watch.Allowed: "you said yes", watch.Asked: "no yes seen"}[e.Outcome]
		fmt.Fprintf(w, "  %-12s  %s\n", cmp.Or(l, "not stopped"), describe(e, full))
	}
	fmt.Fprintln(w, "\nTo follow all of this live: aiaiowe-sensor watch")
}

// describe puts a call in one line. It may be pasted into a ticket, so it
// hides the secrets that we recognise and the name of the home folder.
func describe(e *watch.Event, full bool) string {
	s := fmt.Sprintf("%s  %s  %s", e.Time.Local().Format("2006-01-02 15:04:05"),
		notice.Printable(e.Tool, 60), notice.Printable(strings.Join(e.Rules, ", "), 200))
	switch {
	case e.Secret:
		s += "  (command hidden: it holds a secret)"
	case e.Tool == "endpoint" || e.Tool == "tlog" || e.Tool == "policy":
		// What the sensor found about its own surroundings can name an
		// employer, in a certificate for example.
	case !full && e.Tool != "Bash" && e.Tool != "PowerShell":
	case e.Text() != "":
		s += "  " + notice.Printable(noHome(e.Text()), 80)
	}
	return s
}

// noHome puts ~ for the home folder, whose name is often the person's.
func noHome(s string) string {
	home, err := os.UserHomeDir()
	if home = strings.TrimRight(home, `/\`); err != nil || len(home) < 2 {
		return s
	}
	return regexp.MustCompile(regexp.QuoteMeta(home)+`([^\w.-]|$)`).ReplaceAllString(s, "~$1")
}

// probe returns the sensor's reason for denying checkCommand.
func probe(cl *http.Client, base, token string) (string, error) {
	input, _ := json.Marshal(map[string]string{"command": checkCommand})
	body, _ := json.Marshal(hook.Input{
		SessionID: checkSession, HookEventName: hook.EventPreToolUse, ToolName: "Bash", ToolInput: input,
	})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+hookPath, bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := cl.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNoContent {
		return "", fmt.Errorf("the sensor refused the request with status %d", resp.StatusCode)
	}
	var out hook.PreToolUseOutput
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&out); err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	d := out.HookSpecificOutput
	if d.PermissionDecision != "deny" || !strings.Contains(d.PermissionDecisionReason, rules.BashDestructive) {
		return "", fmt.Errorf("the sensor did not deny it with %s (is the rule overridden in the config?)", rules.BashDestructive)
	}
	reason := strings.TrimSuffix(d.PermissionDecisionReason, notice.NoRetry)
	if _, r, ok := strings.Cut(reason, "\n"); ok {
		reason = r // the first line repeats the command
	}
	return reason, nil
}
