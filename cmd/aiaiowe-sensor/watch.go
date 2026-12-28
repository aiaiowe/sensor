// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/aiaiowe/sensor/internal/config"
	"github.com/aiaiowe/sensor/internal/server"
	"github.com/aiaiowe/sensor/internal/tlog"
	"github.com/aiaiowe/sensor/internal/watch"
)

// watchBytes is how much of the evidence log watch reads when it starts.
const watchBytes = 64 << 20

// cmdWatch shows the evidence log, the Claude sessions and their processes in
// the terminal, live. It only reads: nothing in it can answer a question or
// change a setting.
func cmdWatch(args []string) (err error) {
	fs := flag.NewFlagSet("watch", flag.ExitOnError)
	cfg := fs.String("config", "", "config file (default ~/.aiaiowe/sensor.json)")
	light := fs.Bool("light", false, "Solarized light instead of dark")
	fs.Parse(args)
	if runtime.GOOS == "windows" {
		return errors.New("watch: this works in a Mac or Linux terminal only so far. For a list: aiaiowe-sensor check")
	}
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
	if err := server.CheckListen(c.Listen); err != nil {
		return err
	}
	// The terminal itself and not stdout: what it shows is for a person, and
	// not for a program that runs this command.
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return errors.New("watch: run this yourself, in your own terminal. For a list: aiaiowe-sensor check")
	}
	defer tty.Close()
	if t := os.Getenv("TERM"); t == "" || t == "dumb" {
		return errors.New("watch: this terminal cannot draw a screen. For a list: aiaiowe-sensor check")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()

	saved, err := stty(tty, "-g")
	if err != nil {
		return fmt.Errorf("watch: %w", err)
	}
	defer func() {
		// Autowrap and the cursor back on, and back to the screen before.
		fmt.Fprint(tty, "\x1b[0m\x1b[?7h\x1b[?25h\x1b[?1049l")
		if _, e := stty(tty, strings.TrimSpace(saved)); err == nil && e != nil {
			err = fmt.Errorf("watch: the terminal is not as it was. To repair it: stty sane (%w)", e)
		}
	}()
	// Control-C still ends it. Control-Z is off: it would leave a shell in a
	// terminal that does not show what is typed.
	if _, err := stty(tty, "-echo", "-icanon", "-ixon", "min", "1", "time", "0", "susp", "undef"); err != nil {
		return fmt.Errorf("watch: %w", err)
	}
	fmt.Fprint(tty, "\x1b[?1049h\x1b[?25l\x1b[?7l\x1b[2J\x1b[H Reading the log ...")

	ui := &watch.UI{Home: home, Theme: watch.Theme{Light: *light, Plain: os.Getenv("NO_COLOR") != "",
		True: os.Getenv("COLORTERM") == "truecolor" || os.Getenv("COLORTERM") == "24bit"}}
	return watchLoop(ctx, tty, ui, c)
}

func watchLoop(ctx context.Context, tty *os.File, ui *watch.UI, c *config.Config) error {
	evidence, base := c.EvidenceLog, "http://"+c.Listen
	keys := make(chan []string)
	go func() {
		defer close(keys)
		b := make([]byte, 256)
		for {
			n, err := tty.Read(b)
			if n > 0 {
				select {
				case keys <- readKeys(b[:n]):
				case <-ctx.Done():
					return
				}
			}
			if err != nil {
				return
			}
		}
	}()
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	sensor := make(chan string)
	go every(ctx, 3*time.Second, sensor, func() string { return sensorVersion(ctx, base) })
	chain := make(chan whole)
	go followChain(ctx, c, chain)
	type found struct {
		procs []watch.Proc
		err   error
	}
	procs, look := make(chan found, 1), make(chan struct{}, 1)
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-look:
				p, err := watch.FindProcs(ctx)
				procs <- found{p, err}
			}
		}
	}()
	resized := make(chan os.Signal, 1)
	notifyResize(resized)
	tick := time.NewTicker(time.Second)
	defer tick.Stop()

	state := &watch.State{Skip: checkSession}
	tail := &watch.Tail{Path: evidence, Last: watchBytes}
	poll := func() {
		ui.Note = ""
		if err := tail.Poll(state.Add); err != nil {
			ui.Note = "cannot read the log: " + err.Error()
		}
		state.Forget(time.Now())
	}
	poll()
	w, h := screenSize(tty)
	var old []string
	var procNote string
	var asked time.Time
	frozen := time.Time{}
	frames := time.NewTicker(25 * time.Millisecond)
	defer frames.Stop()
	var sound watch.Sound
	defer sound.Stop()
	for {
		var frame <-chan time.Time
		if ui.Moving() {
			frame = frames.C
		}
		pause := 5 * time.Second // enough to see whether a command still runs
		if ui.View == watch.Processes {
			pause = 2 * time.Second
		}
		if !ui.Paused && time.Since(asked) >= pause {
			select {
			case look <- struct{}{}:
				asked = time.Now()
			default: // the last look is not done yet
			}
		}
		if ui.View == watch.Processes && procNote != "" {
			ui.Note = procNote
		}
		now := time.Now()
		if ui.Paused {
			if frozen.IsZero() {
				frozen = now
			}
			now = frozen
		} else {
			frozen = time.Time{}
		}
		lines := ui.Frame(state, now, w, h)
		var out strings.Builder
		for i, l := range lines {
			if i >= len(old) || old[i] != l {
				fmt.Fprintf(&out, "\x1b[%d;1H%s", i+1, l)
			}
		}
		old = lines
		if at, on := ui.Playing(now); on {
			sound.Start(at) // does nothing if it plays already
		} else {
			sound.Stop()
		}
		if _, err := tty.WriteString(out.String()); err != nil {
			return nil // the terminal is gone
		}

		select {
		case <-ctx.Done():
			return nil
		case ks, ok := <-keys:
			if !ok {
				return nil
			}
			for _, k := range ks {
				if ui.Key(k) {
					return nil
				}
			}
		case <-resized:
			w, h = screenSize(tty)
			old = nil
			fmt.Fprint(tty, "\x1b[2J")
		case v := <-sensor:
			ui.Sensor, ui.Asked = v, true
		case l := <-chain:
			ui.Log = &l.status
			if l.spend != nil {
				ui.Spend = l.spend
			}
		case p := <-procs:
			if ui.Paused {
				break
			}
			ui.Procs, procNote = p.procs, ""
			state.See(p.procs, time.Now())
			if p.err != nil {
				procNote = "cannot list processes: " + p.err.Error()
			}
		case <-frame:
		case <-tick.C:
			if !ui.Paused {
				poll()
			}
		}
	}
}

// whole is what only the whole log can tell. spend is nil if it did not change.
type whole struct {
	status watch.Status
	spend  *watch.Spend
}

// followChain checks the whole log, however long, and then each new record. It
// adds up what the requests cost on the way. It
// reads the file a second time, so that the screen need not wait for it.
func followChain(ctx context.Context, c *config.Config, to chan<- whole) {
	chain, tail := &watch.Chain{}, &watch.Tail{Path: c.EvidenceLog}
	_, receipts := tlogPaths(c)
	var anchors []tlog.Anchor
	var last time.Time
	spend, changed := &watch.Spend{}, true
	every(ctx, time.Second, to, func() whole {
		// The receipts come first: the log holds all that they speak of.
		if fi, err := os.Stat(receipts); err == nil && !fi.ModTime().Equal(last) {
			anchors, last = readAnchors(c), fi.ModTime()
		}
		if err := tail.Poll(func(line []byte) {
			chain.Add(line)
			changed = spend.Add(line) || changed
		}); err == nil {
			chain.Anchors(anchors)
		}
		out := whole{status: chain.Status()}
		if changed {
			out.spend, changed = spend.Copy(time.Now()), false
		}
		return out
	})
}

// every sends what f returns, now and then after each pause.
func every[T any](ctx context.Context, pause time.Duration, to chan<- T, f func() T) {
	for {
		select {
		case to <- f():
		case <-ctx.Done():
			return
		}
		select {
		case <-time.After(pause):
		case <-ctx.Done():
			return
		}
	}
}

// sensorVersion is "" if no sensor answers.
func sensorVersion(ctx context.Context, base string) string {
	ctx, stop := context.WithTimeout(ctx, 2*time.Second)
	defer stop()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/v0/healthz", nil)
	if err != nil {
		return ""
	}
	// No proxy, and no redirect: this never leaves the machine.
	cl := &http.Client{Transport: &http.Transport{DisableKeepAlives: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := cl.Do(req)
	if err != nil {
		return ""
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return ""
	}
	if v := resp.Header.Get(server.VersionHeader); v != "" {
		return v
	}
	return "(version not reported)"
}

// stty reads and sets the terminal. The program is asked for by its place: one
// that a project put on PATH must not run.
func stty(tty *os.File, args ...string) (string, error) {
	path := "/bin/stty"
	if _, err := os.Stat(path); err != nil {
		path = "/usr/bin/stty"
	}
	c := exec.Command(path, args...)
	var out, msg bytes.Buffer
	c.Stdin, c.Stdout, c.Stderr = tty, &out, &msg
	if err := c.Run(); err != nil {
		return "", fmt.Errorf("stty: %w %s", err, bytes.TrimSpace(msg.Bytes()))
	}
	return out.String(), nil
}

func screenSize(tty *os.File) (w, h int) {
	s, err := stty(tty, "size")
	if err == nil {
		_, err = fmt.Sscan(s, &h, &w)
	}
	if err != nil || w < 1 || h < 1 {
		return 80, 24
	}
	return min(w, 500), min(h, 200)
}

var escKeys = map[string]string{"A": "up", "B": "down", "C": "right", "D": "left", "H": "home", "F": "end", "Z": "backtab",
	"1~": "home", "4~": "end", "5~": "pgup", "6~": "pgdn", "7~": "home", "8~": "end"}

// readKeys names the keys in what the terminal sent.
func readKeys(b []byte) (out []string) {
	for len(b) > 0 {
		if b[0] == 0x1b {
			if len(b) > 1 && (b[1] == '[' || b[1] == 'O') {
				n := 2
				for n < len(b) && (b[n] < 0x40 || b[n] > 0x7e) {
					n++
				}
				n = min(n+1, len(b))
				if k := escKeys[string(b[2:n])]; k != "" {
					out = append(out, k)
				}
				b = b[n:]
				continue
			}
			out = append(out, "esc")
			b = b[1:]
			continue
		}
		r, n := utf8.DecodeRune(b)
		switch {
		case r == '\r' || r == '\n':
			out = append(out, "enter")
		case r == '\t':
			out = append(out, "tab")
		case r == 0x7f || r == 8:
			out = append(out, "backspace")
		case r >= ' ' && r != utf8.RuneError:
			out = append(out, string(r))
		}
		b = b[n:]
	}
	return out
}
