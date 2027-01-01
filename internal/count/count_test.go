// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package count

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

const day = 24 * time.Hour

type rig struct {
	c      *Counter
	now    time.Time
	status int
	got    []*http.Request
	bodies []string
}

func newRig(t *testing.T) *rig {
	t.Helper()
	r := &rig{now: time.Date(2027, 1, 6, 12, 0, 0, 0, time.UTC), status: http.StatusNoContent} // a Wednesday
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		b, _ := io.ReadAll(q.Body)
		r.got, r.bodies = append(r.got, q), append(r.bodies, string(b))
		if r.status == http.StatusFound {
			w.Header().Set("Location", "/elsewhere")
		}
		w.WriteHeader(r.status)
	}))
	t.Cleanup(srv.Close)
	dir := t.TempDir()
	r.c = &Counter{URL: srv.URL + "/v1/count", Dir: dir, Install: r.now, Version: "0.20.0",
		OffFile: filepath.Join(dir, "no-count"), Now: func() time.Time { return r.now }}
	if err := Start(dir, r.now); err != nil {
		t.Fatal(err)
	}
	return r
}

func (r *rig) tick(t *testing.T, want int) {
	t.Helper()
	err := r.c.Tick(context.Background())
	if err != nil && r.status == http.StatusNoContent {
		t.Fatalf("tick: %v", err)
	}
	if len(r.got) != want {
		t.Fatalf("%s: %d requests, want %d", r.now, len(r.got), want)
	}
}

func (r *rig) state(t *testing.T) State {
	t.Helper()
	s, err := Load(r.c.Dir)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// due moves the clock to the next request.
func (r *rig) due(t *testing.T) { t.Helper(); r.now = Next(r.state(t)) }

func TestOncePerWeek(t *testing.T) {
	r := newRig(t)
	start := r.now
	r.tick(t, 0)
	r.now = start.Add(day - time.Minute)
	r.tick(t, 0) // still in the quiet day
	seen := map[string]int{}
	for r.now.Before(start.AddDate(0, 0, 52*7+4)) {
		r.now = r.now.Add(time.Hour)
		if n := len(r.got); r.c.Tick(context.Background()) != nil || len(r.got) > n {
			seen[Week(r.now)]++
		}
	}
	for w, n := range seen {
		if n != 1 {
			t.Errorf("%s: %d requests", w, n)
		}
	}
	if len(seen) != 53 {
		t.Errorf("%d weeks counted, want 53", len(seen))
	}
}

// The moment is drawn, so that it does not follow the person's working day.
func TestMomentIsDrawn(t *testing.T) {
	now := time.Date(2027, 1, 6, 8, 30, 0, 0, time.UTC)
	days, hours := map[time.Weekday]int{}, map[int]int{}
	for range 2000 {
		if s := restart("", now); s.Due.Before(now.Add(quiet)) || s.Due.After(now.Add(quiet+day)) {
			t.Fatalf("first request at %s", s.Due)
		}
		at := nextWeek(now)
		if Week(at) != "2027-W02" {
			t.Fatalf("next request at %s", at)
		}
		days[at.Weekday()]++
		hours[at.Hour()]++
	}
	if len(days) != 4 || len(hours) != 24 || days[time.Monday] > 700 || days[time.Thursday] < 300 {
		t.Errorf("days %v, hours %v", days, hours)
	}
	for _, d := range []int{4, 10} { // a Monday and a Sunday
		if at := nextWeek(time.Date(2027, 1, d, 23, 59, 0, 0, time.UTC)); Week(at) != "2027-W02" {
			t.Errorf("from 2027-01-%02d: %s", d, at)
		}
	}
}

// The whole request, so that a new header or field is a decision.
func TestWhatIsSent(t *testing.T) {
	r := newRig(t)
	r.due(t)
	r.tick(t, 1)
	q := r.got[0]
	want := "/v1/count?" + Query("0.20.0", runtime.GOOS, runtime.GOARCH, day)
	if q.Method != "POST" || q.RequestURI != want || r.bodies[0] != "" {
		t.Errorf("%s %s body %q, want POST %s", q.Method, q.RequestURI, r.bodies[0], want)
	}
	var names []string
	for k := range q.Header {
		names = append(names, k)
	}
	slices.Sort(names)
	if got := strings.Join(names, " "); got != "Connection Content-Length User-Agent" || q.UserAgent() != UserAgent || q.ContentLength != 0 {
		t.Errorf("headers %s, %q", got, q.UserAgent())
	}
	b, err := os.ReadFile(r.c.LogPath())
	if err != nil || string(b) != r.now.Format(time.RFC3339)+"  POST "+r.c.URL+strings.TrimPrefix(want, "/v1/count")+"\n  counted\n" {
		t.Errorf("log: %v\n%s", err, b)
	}
}

func TestQuery(t *testing.T) {
	for _, c := range []struct {
		v, os, arch string
		age         time.Duration
		want        string
	}{
		{"0.20.0", "darwin", "arm64", 0, "v=0.20.0&os=darwin&arch=arm64&age=0-1w"},
		{"0.20.0", "linux", "amd64", 7 * day, "v=0.20.0&os=linux&arch=amd64&age=2-4w"},
		{"0.20.0", "linux", "amd64", 28 * day, "v=0.20.0&os=linux&arch=amd64&age=5-26w"},
		{"1.2.3", "linux", "amd64", 182 * day, "v=1.2.3&os=linux&arch=amd64&age=27w+"},
		{"0.20.0-alice.laptop", "plan9", "riscv64", -day, "v=other&os=other&arch=other&age=0-1w"},
		{"0.0.0-dev", "linux", "amd64", 27 * day, "v=other&os=linux&arch=amd64&age=2-4w"},
		{"1.2.3\n", "linux&x=y", "", 181 * day, "v=other&os=other&arch=other&age=5-26w"},
	} {
		if got := Query(c.v, c.os, c.arch, c.age); got != c.want {
			t.Errorf("Query(%q, %q, %q, %s) = %s, want %s", c.v, c.os, c.arch, c.age, got, c.want)
		}
	}
}

func TestOffFile(t *testing.T) {
	r := newRig(t)
	os.WriteFile(r.c.OffFile, nil, 0o600)
	r.now = r.now.Add(8 * day)
	r.tick(t, 0)
	os.Remove(r.c.OffFile)
	r.tick(t, 1)
	// A path that cannot be looked at counts as off.
	r.c.OffFile = filepath.Join(r.c.LogPath(), "x")
	if !r.c.Off() {
		t.Error("not off, though the file cannot be looked at")
	}
}

func TestFailures(t *testing.T) {
	for _, status := range []int{200, 302, 404, 429, 500} {
		r := newRig(t)
		r.status = status
		r.due(t)
		r.tick(t, 1)
		r.now = r.now.Add(retry - time.Minute)
		r.tick(t, 1)
		r.now = r.now.Add(time.Minute)
		r.tick(t, 2)
		r.status = http.StatusNoContent
		r.now = r.now.Add(retry)
		r.tick(t, 3)
		r.now = r.now.Add(retry)
		r.tick(t, 3)
		for _, q := range r.got {
			if q.URL.Path != "/v1/count" {
				t.Errorf("%d: followed a redirect to %s", status, q.URL)
			}
		}
		b, _ := os.ReadFile(r.c.LogPath())
		if n := strings.Count(string(b), "not counted: the server answered"); n != 2 {
			t.Errorf("%d: log\n%s", status, b)
		}
	}
}

func TestGivesUpForTheWeek(t *testing.T) {
	r := newRig(t)
	r.status = http.StatusServiceUnavailable
	seen := map[string]int{}
	for end := r.now.AddDate(0, 0, 28+4); r.now.Before(end); r.now = r.now.Add(time.Hour) {
		if n := len(r.got); r.c.Tick(context.Background()) != nil && len(r.got) > n {
			seen[Week(r.now)]++
		}
	}
	for w, n := range seen {
		if n > tries {
			t.Errorf("%s: %d requests", w, n)
		}
	}
	if len(seen) != 5 || len(r.got) != 5*tries {
		t.Errorf("%v", seen)
	}
}

// Without a place to remember what was sent, nothing is.
func TestNoStateNoRequest(t *testing.T) {
	r := newRig(t)
	r.due(t)
	if err := os.Mkdir(r.c.LogPath(), 0o700); err != nil {
		t.Fatal(err)
	}
	if r.c.Tick(context.Background()) == nil || len(r.got) != 0 {
		t.Errorf("%d requests without a log", len(r.got))
	}
}

func TestOddState(t *testing.T) {
	for name, s := range map[string]string{
		"broken":           `{"since":`,
		"empty":            `{}`,
		"clock went back":  `{"since":"2031-01-01T00:00:00Z"}`,
		"tried in future":  `{"since":"2026-01-01T00:00:00Z","tried":"2031-01-01T00:00:00Z"}`,
		"due too far off":  `{"since":"2026-01-01T00:00:00Z","due":"2031-01-01T00:00:00Z"}`,
		"due too early":    `{"since":"2027-01-06T12:00:00Z","due":"2027-01-06T12:00:00Z"}`,
		"none, by hand on": "",
	} {
		r := newRig(t)
		p := filepath.Join(r.c.Dir, stateFile)
		os.Remove(p)
		if s != "" {
			os.WriteFile(p, []byte(s), 0o600)
		}
		r.c.Tick(context.Background())
		r.now = r.now.Add(day - time.Minute)
		r.c.Tick(context.Background())
		if len(r.got) != 0 {
			t.Errorf("%s: a request within the first day", name)
		}
		r.now = r.now.Add(time.Minute + day)
		if r.c.Tick(context.Background()); len(r.got) != 1 {
			t.Errorf("%s: %d requests after two days, want 1", name, len(r.got))
		}
	}
}

// Off and on again in the same week is still one request, and a new quiet day.
func TestStartAgain(t *testing.T) {
	r := newRig(t)
	r.due(t)
	r.tick(t, 1)
	if err := Start(r.c.Dir, r.now); err != nil {
		t.Fatal(err)
	}
	if s := r.state(t); s.Due.Before(r.now.Add(quiet)) || Week(s.Due) == Week(r.now) {
		t.Errorf("%+v", s)
	}
	r.due(t)
	r.now = r.now.Add(-time.Second)
	r.tick(t, 1)
	r.due(t)
	r.tick(t, 2)
}

// The error of a failed connection can name a proxy, or hold its password.
func TestLogHoldsNoProxy(t *testing.T) {
	r := newRig(t)
	r.status = 0
	r.c.Client = &http.Client{Transport: failing{}}
	r.due(t)
	err := r.c.Tick(context.Background())
	b, _ := os.ReadFile(r.c.LogPath())
	if err == nil || strings.Contains(err.Error()+string(b), "S3cret") || !strings.Contains(string(b), "not counted: no connection") {
		t.Errorf("%v\n%s", err, b)
	}
}

type failing struct{}

func (failing) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("proxy alice:S3cret@proxy.example refused")
}

func TestConfig(t *testing.T) {
	for u, ok := range map[string]bool{"": true, DefaultURL: true, "http://127.0.0.1:1/c": true, "http://example.com/c": false, "https://count.example/c": false, DefaultURL + "?id=7": false,
		"https://a/c?id=7": false, "https://me@a/c": false, "https:///c": false, "ftp://a/c": false, "https://a/c#x": false} {
		if err := (Config{URL: u}).Validate(); (err == nil) != ok {
			t.Errorf("%q: %v", u, err)
		}
	}
}

// Nothing here may reach for what names a machine or a person.
func TestNoNames(t *testing.T) {
	b, err := os.ReadFile("count.go")
	if err != nil {
		t.Fatal(err)
	}
	if m := regexp.MustCompile(`os\.Hostname|os/user|SensorID|TenantID|os\.Getenv|HMAC`).Find(b); m != nil {
		t.Errorf("count.go uses %s", m)
	}
}
