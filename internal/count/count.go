// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

// Package count tells AIAIOWE once a week that one more sensor is running
// (docs/count.md). The request carries the version, the system and a rough
// age, and no name or ID. It is off unless the configuration names an address.
package count

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"time"
)

const (
	// DefaultURL is where the installer points the count.
	DefaultURL = "https://metrics.aiaiowe.uk/v1/count"
	// OffFile stops the count on a machine, whatever the settings say. Only
	// root can write there, so a company can set it for its developers.
	OffFile = "/usr/local/libexec/aiaiowe/no-count"
	// UserAgent is the same for every sensor.
	UserAgent = "aiaiowe-count"

	stateFile = "count.json"
	logFile   = "count.log"

	quiet   = 24 * time.Hour // nothing is sent this soon after it is turned on
	retry   = 6 * time.Hour  // after a request that was not counted
	tries   = 3              // then it waits for the next week
	minWait = 10 * time.Minute
	maxWait = 2 * time.Hour
)

// State is what the sensor remembers between requests.
type State struct {
	Since time.Time `json:"since"`          // when the count was turned on
	Week  string    `json:"week,omitempty"` // last week counted, as in 2027-W01
	Due   time.Time `json:"due,omitzero"`   // the random moment drawn for the next request
	Tried time.Time `json:"tried,omitzero"` // last request that was not counted
	Fails int       `json:"fails,omitzero"` // requests in a row that were not counted
}

// Counter sends the weekly request.
type Counter struct {
	URL     string
	Dir     string    // holds the state and the log
	Install time.Time // when this sensor was first set up
	Version string
	OffFile string
	Client  *http.Client
	Log     *slog.Logger
	Now     func() time.Time
}

// Config is the "count" section of sensor.json. An empty URL is off.
type Config struct {
	URL string `json:"url,omitempty"`
}

// Validate checks the address.
func (c Config) Validate() error {
	if c.URL == "" {
		return nil
	}
	return checkURL(c.URL)
}

// checkURL lets the count go only to the address that the installer names, so
// that its list is always true. Tests may use this machine itself.
func checkURL(s string) error {
	if s == DefaultURL {
		return nil
	}
	u, err := url.Parse(s)
	if err == nil && u.Scheme == "http" && u.User == nil && u.RawQuery == "" && u.Fragment == "" {
		if ip := net.ParseIP(u.Hostname()); ip != nil && ip.IsLoopback() {
			return nil
		}
	}
	return errors.New("count.url can only be " + DefaultURL + ", or empty for no count")
}

var reVersion = regexp.MustCompile(`^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}$`)

// Query is all that the request says. Every value comes from a short list, or
// is a release number; anything unusual is "other".
func Query(version, goos, goarch string, age time.Duration) string {
	if !reVersion.MatchString(version) {
		version = "other"
	}
	if goos != "darwin" && goos != "linux" {
		goos = "other"
	}
	if goarch != "amd64" && goarch != "arm64" {
		goarch = "other"
	}
	return "v=" + version + "&os=" + goos + "&arch=" + goarch + "&age=" + ageStep(age)
}

func ageStep(age time.Duration) string {
	const week = 7 * 24 * time.Hour
	switch {
	case age < week:
		return "0-1w"
	case age < 4*week:
		return "2-4w"
	case age < 26*week:
		return "5-26w"
	}
	return "27w+"
}

// Week names the UTC week that t is in.
func Week(t time.Time) string {
	y, w := t.UTC().ISOWeek()
	return fmt.Sprintf("%04d-W%02d", y, w)
}

func (c *Counter) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

func (c *Counter) log() *slog.Logger {
	if c.Log != nil {
		return c.Log
	}
	return slog.Default()
}

// Request is the address that would be asked now, word for word.
func (c *Counter) Request() string {
	return c.URL + "?" + Query(c.Version, runtime.GOOS, runtime.GOARCH, c.now().Sub(c.Install))
}

// Off reports whether root turned the count off for this machine. If it
// cannot tell, the answer is yes.
func (c *Counter) Off() bool {
	if c.OffFile == "" {
		return false
	}
	_, err := os.Stat(c.OffFile)
	return !errors.Is(err, os.ErrNotExist)
}

// LogPath is the file with every request that was made.
func (c *Counter) LogPath() string { return filepath.Join(c.Dir, logFile) }

// Load reads the state. No state yet is not an error.
func Load(dir string) (State, error) {
	var s State
	b, err := os.ReadFile(filepath.Join(dir, stateFile))
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return s, err
	}
	return s, json.Unmarshal(b, &s)
}

func save(dir string, s State) error {
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".count-") // 0600
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(append(b, '\n'))
	if err2 := f.Close(); err == nil {
		err = err2
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), filepath.Join(dir, stateFile))
}

// Start notes that the count was turned on now, so that the first request is
// at least a day away. A week that was counted already stays counted.
func Start(dir string, now time.Time) error {
	s, err := Load(dir)
	if err != nil {
		s = State{}
	}
	return save(dir, restart(s.Week, now))
}

// restart begins a new quiet day. The first request comes in the day after it,
// or next week if this week was counted already.
func restart(week string, now time.Time) State {
	now = now.UTC().Truncate(time.Second)
	s := State{Since: now, Week: week, Due: now.Add(quiet + rand.N(24*time.Hour)).Truncate(time.Second)}
	if Week(s.Due) == week {
		s.Due = nextWeek(s.Due)
	}
	return s
}

// nextWeek draws a moment from Monday to Thursday of the week after t. A
// computer that is off then still has Friday to be counted in that week.
func nextWeek(t time.Time) time.Time {
	t = t.UTC().Truncate(24 * time.Hour)
	monday := t.AddDate(0, 0, 7-(int(t.Weekday())+6)%7)
	return monday.Add(rand.N(4 * 24 * time.Hour)).Truncate(time.Second)
}

// Next is the earliest time for the next request.
func Next(s State) time.Time {
	if at := s.Tried.Add(retry); !s.Tried.IsZero() && at.After(s.Due) {
		return at
	}
	return s.Due
}

// Run makes the request once a week until ctx ends. If the sensor was not
// running at the moment that was drawn, it follows within maxWait of a start.
func (c *Counter) Run(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(minWait + rand.N(maxWait-minWait)):
		}
		if err := c.Tick(ctx); err != nil && ctx.Err() == nil {
			c.log().Warn("weekly count not made", "err", err)
		}
	}
}

// Tick makes the request if it is due.
func (c *Counter) Tick(ctx context.Context) error {
	if c.Off() {
		return nil
	}
	s, err := Load(c.Dir)
	if err != nil {
		// Unreadable: start again, with a day of silence.
		return errors.Join(err, save(c.Dir, restart("", c.now())))
	}
	now := c.now()
	// New, or the clock was set back.
	if s.Since.IsZero() || s.Since.After(now) || s.Tried.After(now) ||
		s.Due.Before(s.Since.Add(quiet)) || s.Due.After(now.AddDate(0, 0, 14)) {
		return save(c.Dir, restart(s.Week, now))
	}
	if Next(s).After(now) || Week(now) == s.Week {
		return nil
	}
	// Before the request, so that a sensor that stops half-way does not ask
	// again and again, and one that cannot write here never asks.
	s.Tried, s.Fails = now.UTC(), s.Fails+1
	if s.Fails >= tries {
		s.Due, s.Tried, s.Fails = nextWeek(now), time.Time{}, 0
	}
	if err := save(c.Dir, s); err != nil {
		return err
	}
	address := c.Request()
	if err := c.write(now.UTC().Format(time.RFC3339) + "  POST " + address + "\n"); err != nil {
		return err
	}
	if err := c.send(ctx, address); err != nil {
		return errors.Join(err, c.write("  not counted: "+err.Error()+"\n"))
	}
	s = State{Since: s.Since, Week: Week(now), Due: nextWeek(now)}
	return errors.Join(save(c.Dir, s), c.write("  counted\n"))
}

func (c *Counter) write(line string) error {
	f, err := os.OpenFile(c.LogPath(), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, err = f.WriteString(line)
	return errors.Join(err, f.Close())
}

// send uses a connection of its own, which nothing else shares and which is
// not kept, and follows no redirect.
func (c *Counter) send(ctx context.Context, address string) error {
	if err := checkURL(c.URL); err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, address, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", UserAgent)
	cl := c.Client
	if cl == nil {
		cl = &http.Client{
			Timeout:   30 * time.Second,
			Transport: &http.Transport{Proxy: http.ProxyFromEnvironment, DisableKeepAlives: true, DisableCompression: true, ForceAttemptHTTP2: true},
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}
	resp, err := cl.Do(req)
	if err != nil {
		// Not the error itself: it can name a proxy, or hold its password.
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			return errors.New("timed out")
		}
		return errors.New("no connection")
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode != http.StatusNoContent {
		return fmt.Errorf("the server answered %d", resp.StatusCode)
	}
	return nil
}
