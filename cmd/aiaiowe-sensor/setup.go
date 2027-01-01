// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"text/template"
	"time"

	"github.com/aiaiowe/sensor/internal/config"
	"github.com/aiaiowe/sensor/internal/policy"
	"github.com/aiaiowe/sensor/internal/rules"
	"github.com/aiaiowe/sensor/internal/server"
)

// cmdSetup is the per-user half of a one-command install (install.sh runs it
// as the developer, never as root). It is safe to run again: each step keeps
// what is already there.
//
//  1. init the state directory, unless sensor.json exists
//     then turn the community feed, the weekly count and project chat on or
//     off, if install.sh says so
//  2. put the hook token in ~/.claude/settings.json (user-settings)
//  3. enrol with the metrics server, if -code is given
//  4. install and start a per-user service (launchd agent or systemd --user)
//  5. write managed-settings.json beside the config, for an admin to install
func cmdSetup(args []string) error {
	fs := flag.NewFlagSet("setup", flag.ExitOnError)
	home, _ := os.UserHomeDir()
	dir := fs.String("dir", filepath.Join(home, ".aiaiowe"), "state directory")
	code := fs.String("code", "", "enrolment code from your dashboard (optional)")
	url := fs.String("url", "https://metrics.aiaiowe.uk", "metrics server")
	sensorPath := fs.String("sensor-path", "", "installed sensor binary (default: this binary)")
	noService := fs.Bool("no-service", false, "do not install a launchd/systemd service")
	checkOnly := fs.Bool("check", false, "change nothing; print what setup would put right, one item per line")
	chat := fs.Bool("project-chat-state", false, "change nothing; print app, name or no")
	checks := fs.Bool("checks-state", false, "change nothing; print what the checks that installs name do with these settings")
	chatOnly := fs.Bool("project-chat-only", false, "change only what "+chatEnv+" says")
	countNow := fs.Bool("count-state", false, "change nothing; print on or off: the weekly count")
	countOnly := fs.Bool("count-only", false, "change only what "+countEnv+" says")
	fs.Parse(args)
	if os.Geteuid() == 0 {
		return errors.New("setup: run as the developer, not root (install.sh does the root steps)")
	}
	bin := *sensorPath
	if bin == "" {
		exe, err := os.Executable()
		if err != nil {
			return err
		}
		if bin, err = filepath.EvalSymlinks(exe); err != nil {
			return err
		}
	}
	cfg := filepath.Join(*dir, "sensor.json")
	if *chatOnly {
		return setChat(cfg, os.Getenv(chatEnv))
	}
	if *countOnly {
		return setCount(cfg, os.Getenv(countEnv))
	}
	if *countNow {
		state := "off"
		if c, err := config.Load(cfg); err == nil && c.Count.URL != "" {
			state = "on"
		} else if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		fmt.Println(state)
		return nil
	}
	if *chat {
		state := "no"
		if c, err := config.Load(cfg); err == nil && chatState(c) != "" {
			state = chatState(c)
		} else if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		fmt.Println(state)
		return nil
	}
	if *checks {
		c, err := config.Load(cfg)
		if err != nil { // none yet, or one that serve will report
			c = &config.Config{}
		}
		fmt.Println(checksState(c))
		return nil
	}
	if *checkOnly {
		for _, l := range setupDiffs(runtime.GOOS, home, bin, cfg, *code, *url, os.Getenv(feedEnv), os.Getenv(countEnv), os.Getenv(chatEnv)) {
			fmt.Println(l)
		}
		return nil
	}

	if _, err := os.Stat(cfg); errors.Is(err, os.ErrNotExist) {
		if err := cmdInit([]string{"-dir", *dir}); err != nil {
			return err
		}
	} else if err != nil {
		return err
	} else {
		fmt.Printf("kept %s\n", cfg)
	}
	// In the environment, not a flag: -rollback runs an older setup, which
	// would refuse a flag it does not know.
	if err := setFeed(cfg, os.Getenv(feedEnv)); err != nil {
		return err
	}
	if err := setCount(cfg, os.Getenv(countEnv)); err != nil {
		return err
	}
	if err := setChat(cfg, os.Getenv(chatEnv)); err != nil {
		return err
	}
	if err := setPins(cfg, filepath.Join(home, ".claude", "settings.json")); err != nil {
		return err
	}
	if err := cmdUserSettings([]string{"-config", cfg}); err != nil {
		return err
	}
	if *code != "" {
		if c, err := config.Load(cfg); err == nil && c.Upload.URL != "" {
			fmt.Printf("already enrolled with %s; ignoring -code\n", c.Upload.URL)
		} else if err := cmdEnroll([]string{"-config", cfg, "-url", *url, "-code", *code}); err != nil {
			return err
		}
	}
	ms := filepath.Join(*dir, "managed-settings.json")
	if err := writeManagedSettings(cfg, bin, ms); err != nil {
		return err
	}
	fmt.Printf("wrote %s (an admin installs it; install.sh does)\n", ms)
	if *noService {
		fmt.Printf("no service installed; run: %s serve -config %s\n", bin, cfg)
		return nil
	}
	if err := installService(runtime.GOOS, home, bin, cfg, *dir); err != nil {
		return err
	}
	c, err := config.Load(cfg)
	if err != nil {
		return err
	}
	return waitHealthy("http://"+c.Listen+"/v0/healthz", version, 15*time.Second)
}

const (
	feedEnv       = "AIAIOWE_FEED"
	communityFeed = "https://feed.aiaiowe.uk/community/"
)

// setFeed turns the download of the signed threat feed on or off. "on" fills
// in the folder (configs made by early versions have none) and the community
// address only where they are blank, so a mirror or a live feed stays; "off"
// clears the addresses; anything else changes nothing.
func setFeed(cfgPath, mode string) error {
	c, err := config.Load(cfgPath)
	if err != nil {
		return err
	}
	switch {
	case mode == "on" && (c.Intel.URL == "" || c.Intel.Dir == ""):
		if c.Intel.Dir == "" {
			c.Intel.Dir = filepath.Join(filepath.Dir(cfgPath), "intel")
		}
		if c.Intel.URL == "" {
			c.Intel.URL = communityFeed
		}
		fmt.Printf("threat feed on: %s\n", c.Intel.URL)
	case mode == "off" && c.Intel.URL+c.Intel.LiveURL != "":
		c.Intel.URL, c.Intel.LiveURL = "", ""
		fmt.Println("threat feed off: nothing more is downloaded")
	default:
		return nil
	}
	return saveConfig(cfgPath, c)
}

// setupDiffs lists, in words for the person at the keyboard, what setup would
// change. Nothing listed means that a second setup would change nothing.
func setupDiffs(goos, home, bin, cfg, code, url, feed, counted, chat string) []string {
	c, err := config.Load(cfg)
	if errors.Is(err, os.ErrNotExist) {
		return []string{"the sensor's settings are missing: " + shellPath(cfg)}
	} else if err != nil {
		return []string{fmt.Sprintf("the sensor's settings do not load: %v", err)}
	}
	var out []string
	switch {
	case feed == "on" && (c.Intel.URL == "" || c.Intel.Dir == ""):
		out = append(out, "download a signed list of known-bad hosts every 15 minutes, from "+communityFeed)
	case feed == "off" && c.Intel.URL+c.Intel.LiveURL != "":
		out = append(out, "stop downloading the list of known-bad hosts")
	}
	switch {
	case (counted == "on" || counted == "again") && c.Count.URL == "":
		out = append(out, "count this install once a week: version, system, processor and rough age, no name or ID")
	case counted == "off" && c.Count.URL != "":
		out = append(out, "stop counting this install")
	}
	switch was := chatState(c); {
	case chat == "on" && was == "":
		out = append(out, "allow project chat, as "+chatServer)
	case chat == "on" && was == "name":
		out = append(out, "allow project chat only as "+chatServer+", no longer any tool server named "+chatName)
	case chat == "off" && was != "":
		out = append(out, "stop allowing project chat")
	}
	if code != "" && c.Upload.URL == "" {
		out = append(out, "send usage figures to "+url+", never your prompts or code")
	}
	settings := filepath.Join(home, ".claude", "settings.json")
	if pins, dropped := newPins(c, settings); len(pins) > 0 {
		l := "stop projects from putting a program of their own under every command, or from stopping the checks with a variable"
		for _, k := range policy.PinnedVars {
			if v := pins[k]; v != "" {
				l += "; your own " + k + "=" + v + " stays"
			}
		}
		for _, k := range dropped {
			l += "; your own " + k + " is not kept: " + whyDropped(k)
		}
		out = append(out, l)
	}
	if token, err := loadToken(c.TokenEnv, filepath.Join(filepath.Dir(cfg), "token")); err != nil || token != userSetting(settings, c.TokenEnv) {
		out = append(out, "the sensor's token is missing or different in "+shellPath(settings))
	}
	path, want, err := renderService(goos, home, bin, cfg, filepath.Dir(cfg))
	if err != nil {
		out = append(out, err.Error())
	} else if have, err := os.ReadFile(path); err != nil || !bytes.Equal(have, want) {
		out = append(out, "the background service is missing or different: "+shellPath(path))
	}
	cl := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{}}
	resp, err := cl.Get("http://" + c.Listen + "/v0/healthz")
	if err == nil {
		resp.Body.Close()
	}
	if err != nil || resp.StatusCode != http.StatusOK || resp.Header.Get(server.VersionHeader) != version {
		out = append(out, "the sensor is not running, or it is another version")
	}
	return out
}

// waitHealthy polls the sensor until version want answers, so that install.sh
// never installs fail-closed managed settings in front of a sensor that is
// down, and never calls an upgrade done while the old process still answers.
func waitHealthy(url, want string, limit time.Duration) error {
	cl := &http.Client{Timeout: time.Second}
	deadline := time.Now().Add(limit)
	last := "no answer"
	for {
		resp, err := cl.Get(url)
		if err == nil {
			resp.Body.Close()
			got := resp.Header.Get(server.VersionHeader)
			if resp.StatusCode == http.StatusOK && got == want {
				fmt.Printf("sensor %s answering on %s\n", want, url)
				return nil
			}
			last = fmt.Sprintf("status %d from version %q", resp.StatusCode, got)
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("setup: sensor %s not answering on %s after %s (%s); check the service log", want, url, limit, last)
		}
		time.Sleep(250 * time.Millisecond)
	}
}

func writeManagedSettings(cfg, bin, out string) error {
	b, err := managedSettingsJSON(cfg, bin, "", false)
	if err != nil {
		return err
	}
	return os.WriteFile(out, append(b, '\n'), 0o644)
}

const launchdLabel = "uk.aiaiowe.sensor"

var launchdPlist = template.Must(template.New("plist").Parse(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>{{.Label}}</string>
  <key>ProgramArguments</key>
  <array>
    <string>{{.Bin}}</string>
    <string>serve</string>
    <string>-config</string>
    <string>{{.Config}}</string>
  </array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>ProcessType</key><string>Background</string>
  <key>StandardOutPath</key><string>{{.Log}}</string>
  <key>StandardErrorPath</key><string>{{.Log}}</string>
</dict>
</plist>
`))

var systemdUnit = template.Must(template.New("unit").Parse(`[Unit]
Description=AIAIOWE sensor (Claude Code hooks)
After=network-online.target

[Service]
ExecStart={{.Bin}} serve -config {{.Config}}
Restart=always
RestartSec=2
NoNewPrivileges=yes
PrivateTmp=yes

[Install]
WantedBy=default.target
`))

type unitData struct{ Label, Bin, Config, Log string }

// renderService returns the service file path and contents for goos.
func renderService(goos, home, bin, cfg, dir string) (string, []byte, error) {
	for _, s := range []string{bin, cfg, dir} {
		// Paths go into XML and a unit file unescaped; refuse anything odd.
		if strings.ContainsAny(s, "<>&\"'\n%$`\\") {
			return "", nil, fmt.Errorf("setup: unsupported character in path %q", s)
		}
	}
	d := unitData{Label: launchdLabel, Bin: bin, Config: cfg, Log: filepath.Join(dir, "sensor.log")}
	var buf bytes.Buffer
	switch goos {
	case "darwin":
		if err := launchdPlist.Execute(&buf, d); err != nil {
			return "", nil, err
		}
		return filepath.Join(home, "Library", "LaunchAgents", launchdLabel+".plist"), buf.Bytes(), nil
	case "linux":
		if strings.ContainsAny(bin+cfg, " \t") {
			return "", nil, errors.New("setup: systemd unit paths cannot contain spaces; use -dir and -sensor-path without spaces")
		}
		if err := systemdUnit.Execute(&buf, d); err != nil {
			return "", nil, err
		}
		return filepath.Join(home, ".config", "systemd", "user", "aiaiowe-sensor.service"), buf.Bytes(), nil
	}
	return "", nil, fmt.Errorf("setup: no service support for %s; run the sensor yourself", goos)
}

// reloadAgent stops the launchd agent if it is loaded and loads it again from
// path. bootout sends SIGTERM and returns before the job is gone; bootstrap
// fails with "Input/output error" until it is, so wait and retry. The plist
// has RunAtLoad, so loading it starts the sensor.
func reloadAgent(dom, path string, limit time.Duration) error {
	job := dom + "/" + launchdLabel
	deadline := time.Now().Add(limit)
	_ = exec.Command("launchctl", "bootout", job).Run() // not loaded yet is fine
	for exec.Command("launchctl", "print", job).Run() == nil && time.Now().Before(deadline) {
		time.Sleep(200 * time.Millisecond)
	}
	for {
		out, err := exec.Command("launchctl", "bootstrap", dom, path).CombinedOutput()
		if err == nil {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("setup: launchctl bootstrap %s %s: %v: %s", dom, path, err, bytes.TrimSpace(out))
		}
		time.Sleep(500 * time.Millisecond)
	}
}

func installService(goos, home, bin, cfg, dir string) error {
	path, body, err := renderService(goos, home, bin, cfg, dir)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(path, body, 0o644); err != nil {
		return err
	}
	fmt.Printf("wrote %s\n", path)
	var cmds [][]string
	switch goos {
	case "darwin":
		dom := fmt.Sprintf("gui/%d", os.Getuid())
		if err := reloadAgent(dom, path, 15*time.Second); err != nil {
			return err
		}
	case "linux":
		if err := exec.Command("systemctl", "--user", "show-environment").Run(); err != nil {
			return fmt.Errorf("setup: no systemd user session (WSL2: set [boot] systemd=true in /etc/wsl.conf and restart WSL); or run %s serve -config %s yourself", bin, cfg)
		}
		cmds = [][]string{{"systemctl", "--user", "daemon-reload"}, {"systemctl", "--user", "enable", "--now", "aiaiowe-sensor.service"}, {"systemctl", "--user", "restart", "aiaiowe-sensor.service"}}
	}
	for _, c := range cmds {
		out, err := exec.Command(c[0], c[1:]...).CombinedOutput()
		if err != nil {
			return fmt.Errorf("setup: %s: %v: %s", strings.Join(c, " "), err, bytes.TrimSpace(out))
		}
	}
	fmt.Println("sensor service running")
	return nil
}

// checksState says for install.sh what these settings make of the checks on
// imitated notices, packed scripts, mails and links for other apps, old base
// images, commands that leave Claude Code's sandbox, projects that loosen it,
// commands that change something live, code that goes to a new owner, keys in a
// push, where on is to refuse if it is sure and to ask if not, and downloads
// that only text from outside named:
// off, on, record, ask, deny, or policy if an organisation decides.
func checksState(c *config.Config) string {
	poses, packed, links, images, leave, loosen, live, owner, pushed, outside := "on", "ask", "ask", "on", "ask", "ask", "ask", "ask", "on", "ask"
	if o := c.Rules.Overrides[rules.BashObfuscated]; o != "" {
		packed = o
	}
	if o := c.Rules.Overrides[rules.EgressUpload]; o != "" {
		links = o
	}
	if o := c.Rules.Overrides[rules.SandboxLeave]; o != "" {
		leave = o
	}
	if o := c.Rules.Overrides[rules.BashLiveChange]; o != "" {
		live = o
	}
	if o := c.Rules.Overrides[rules.EgressGitOwner]; o != "" {
		owner = o
	}
	if o := c.Rules.Overrides[rules.SecretInPush]; o != "" {
		pushed = o
	}
	if o := c.Rules.Overrides[rules.BashCommandOrigin]; o != "" {
		outside = o
	}
	if c.Rules.OutsideTextOff {
		outside = "off"
	}
	if c.Rules.Overrides[rules.SandboxProject] == "record" { // it never refuses
		loosen = "record"
	}
	if c.Rules.ProjectSettingsOff {
		loosen = "off"
	}
	if c.Rules.ScriptsOff {
		packed, pushed = "off", "off"
	}
	if c.Rules.AppLinksOff {
		links = "off"
	}
	if c.Rules.OldImagesOff {
		images = "off"
	}
	if c.Policy.AdminPin != "" {
		packed, links, images, leave, loosen, live, owner, pushed, outside = "policy", "policy", "policy", "policy", "policy", "policy", "policy", "policy", "policy"
	}
	if c.KnownHosts.Disabled && owner != "deny" { // it would ask at every push
		owner = "off"
	}
	if c.PosingCheckOff {
		poses = "off"
	}
	return strings.Join([]string{poses, packed, links, images, leave, loosen, live, owner, pushed, outside}, " ")
}
