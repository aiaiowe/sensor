// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	neturl "net/url"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"time"

	"github.com/aiaiowe/sensor/internal/hook"
	"github.com/aiaiowe/sensor/internal/notice"
	"github.com/aiaiowe/sensor/internal/policy"
	"github.com/aiaiowe/sensor/internal/server"
)

// cmdHookSend hands one Claude Code hook call to the running sensor and prints
// its answer. The managed settings run it as a command hook.
//
// Claude Code could post to the sensor itself, and did until v0.13.0. But with
// its Bash sandbox on it sends its own HTTP hooks through the sandbox's
// network proxy, which refuses 127.0.0.1, and a project's settings can turn
// the sandbox on or name another proxy. A command hook runs outside all that.
//
// Any failure exits with status 1, never 2: 2 means "block" to Claude Code,
// and onFailure in the managed settings decides that.
func cmdHookSend(args []string) error {
	fs := flag.NewFlagSet("hook-send", flag.ContinueOnError)
	env := fs.String("env", "AIAIOWE_SENSOR_TOKEN", "environment variable holding the sensor token")
	runEnv := fs.String("run-env", "AIAIOWE_RUN", "environment variable holding the launcher's run ID")
	wait := fs.Duration("timeout", 5*time.Second, "how long to wait for the sensor")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("hook-send [-env NAME] URL")
	}
	// Some Claude Code versions give hooks the variables of a project's
	// settings, so the environment may hold a wrong token, or a wrong HOME.
	// The token file is the sensor's own copy. It is read only when the
	// sensor refuses the other: the kernel layer reports an agent's child
	// that opens it, and refuses the open in enforce mode.
	fromEnv, _ := loadToken(*env, "")
	if short(fromEnv, maxToken) != fromEnv {
		fromEnv = ""
	}
	fromFile := func() string {
		u, err := user.Current()
		if err != nil {
			return ""
		}
		t, _ := loadToken("", filepath.Join(u.HomeDir, ".aiaiowe", "token"))
		return t
	}
	h := http.Header{}
	h.Set(policy.RunHeader, short(os.Getenv(*runEnv), 64))
	h.Set(notice.Header, os.Expand(notice.TermValue, func(k string) string { return short(os.Getenv(k), 64) }))
	h.Set(hook.EnvHeader, targetEnv(os.Getenv))
	return hookSend(os.Stdin, os.Stdout, fs.Arg(0), []func() string{func() string { return fromEnv }, fromFile}, h, *wait)
}

// maxToken is far above the 64 characters of the token that setup makes.
const maxToken = 1024

// short makes a value safe for a header: printable ASCII, at most n bytes. A
// line break or a very long value would make the request fail, and hooks that
// may fail would then let the call pass unchecked.
func short(s string, n int) string {
	s = strings.Map(func(r rune) rune {
		if r < ' ' || r > '~' {
			return -1
		}
		return r
	}, s[:min(len(s), 2*n)])
	return s[:min(len(s), n)]
}

// targetEnv is hook.EnvHeader, or "" (not known) if a value would not arrive as
// it is: a shortened name could be that of a harmless account.
func targetEnv(getenv func(string) string) string {
	ok := true
	v := os.Expand(hook.EnvValue, func(k string) string {
		v := getenv(k)
		ok = ok && v == short(v, 1024) && !strings.Contains(v, "|")
		return v
	})
	if !ok {
		return ""
	}
	return v
}

// dialHere looks no name up: localhost is this machine, whatever a resolver
// says.
func dialHere(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	hosts := []string{host}
	if host == "localhost" {
		hosts = []string{"127.0.0.1", "::1"}
	}
	var c net.Conn
	for _, h := range hosts {
		if ip := net.ParseIP(h); ip == nil || !ip.IsLoopback() {
			return nil, fmt.Errorf("%s is not this machine", host)
		}
		if c, err = new(net.Dialer).DialContext(ctx, network, net.JoinHostPort(h, port)); err == nil {
			return c, nil
		}
	}
	return nil, err
}

// hookSend tries each token until the sensor takes one.
func hookSend(in io.Reader, out io.Writer, url string, tokens []func() string, h http.Header, wait time.Duration) error {
	// One byte more than the sensor takes, so that it refuses what is too
	// long and never judges the first part of it.
	body, err := io.ReadAll(io.LimitReader(in, server.MaxBody+1))
	if err != nil {
		return fmt.Errorf("hook-send: %w", err)
	}
	u, err := neturl.Parse(url)
	if err != nil || u.Scheme != "http" || !server.LoopbackHost(u.Host) {
		return errors.New("hook-send: the sensor must be on this machine")
	}
	h.Set("Content-Type", "application/json")
	ctx, cancel := context.WithTimeout(context.Background(), wait)
	defer cancel()
	cl := &http.Client{
		// No proxy, whatever the environment says.
		Transport:     &http.Transport{DialContext: dialHere},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	var status int
	var b []byte
	for _, token := range tokens {
		t := token()
		if t == "" {
			continue
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
		if err != nil {
			return fmt.Errorf("hook-send: %w", err)
		}
		req.Header = h.Clone()
		req.Header.Set("Authorization", "Bearer "+t)
		resp, err := cl.Do(req)
		if err != nil {
			return fmt.Errorf("hook-send: the sensor does not answer: %w", err)
		}
		status = resp.StatusCode
		b, err = io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		resp.Body.Close()
		if err != nil {
			return fmt.Errorf("hook-send: %w", err)
		}
		if status != http.StatusUnauthorized {
			break
		}
	}
	if status == 0 {
		return errors.New("hook-send: no sensor token in the environment or in ~/.aiaiowe/token")
	}
	if status != http.StatusOK {
		return fmt.Errorf("hook-send: the sensor answered with status %d: %s", status, notice.Printable(string(b), 300))
	}
	_, err = out.Write(b)
	return err
}
