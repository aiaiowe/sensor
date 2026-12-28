// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package watch

import (
	"encoding/json"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/aiaiowe/sensor/internal/store"
)

func spendOf(t *testing.T, at time.Time, bodies ...m) *Spend {
	t.Helper()
	s := &Spend{}
	for i, b := range bodies {
		raw, _ := json.Marshal(b)
		l, _ := json.Marshal(store.Record{Seq: uint64(i + 1), Time: at, Body: raw})
		s.Add(l)
	}
	s.Add([]byte(`{"seq":`))
	return s
}

func used(session, model, who string, at time.Time, n, in, out, read, write, micros int64) m {
	return m{"kind": "usage", "usage": m{"minute": at, "session_id": session, "model": model, "query_source": who, "requests": n,
		"tokens_in": in, "tokens_out": out, "tokens_cache_read": read, "tokens_cache_write": write, "cost_usd_micros": micros}}
}

func spent(t *testing.T) *Spend {
	return spendOf(t, t0,
		call("app", "1", "Bash", "none", m{"command": "x"}),
		used("app", "claude-opus-5-6[1m]", "repl_main_thread", t0, 10, 1000, 2000, 4_000_000, 10_000, 1_000_000),
		used("app", "claude-opus-5-6", "agent:custom", t0.Add(time.Minute), 2, 0, 1000, 0, 0, 20_000),
		used("web", "us.anthropic.claude-sonnet-4-5-20250929-v1:0", "sdk", t0, 5, 100, 9000, 1000, 0, 137_000),
		used("own", "my-model \x1b[2J", "compact", t0, 1, 10, 10, 10, 10, 500_000),
		used("old", "claude-opus-5-6", "main", t0.Add(-8*day), 1, 10, 10, 10, 10, 9_000_000),
		m{"kind": "usage", "usage": m{"minute": t0, "session_id": "app", "lines_added": 7, "commits": 1}})
}

func TestCost(t *testing.T) {
	now := t0.Add(5 * time.Minute)
	u := &UI{View: Cost, Home: "/h"}
	if f := frame(t, u, &State{}, now, 130, 27); !strings.Contains(f, "Reading the whole log") {
		t.Error(f)
	}
	u.Key("enter")
	u.Spend = (&Spend{}).Copy(now)
	if f := frame(t, u, &State{}, now, 130, 27); !strings.Contains(f, "No requests yet") {
		t.Error(f)
	}
	u.Spend = spent(t).Copy(now)
	f := frame(t, u, &State{}, now, 130, 27)
	for _, want := range []string{"Not a bill", "by session, last 7 days, since", "app app", "$1.02    62%", "334k", "reading the conversation again",
		"own", "sonnet 4.5", "opus 5.6", "my-model", "$0.14", "what Claude wrote"} {
		if !strings.Contains(f, want) {
			t.Errorf("no %q in\n%s", want, f)
		}
	}
	if strings.Contains(f, " old ") || strings.Index(f, "app app") > strings.Index(f, "  own ") {
		t.Error(f)
	}
	u.Key("enter")
	f = frame(t, u, &State{}, now, 130, 40)
	for _, want := range []string{"Folder      ~/src/app", "$1.02 for 12 requests", "7 lines added, 0 removed, 1 commits", "/clear", "main agent", "subagents"} {
		if !strings.Contains(f, want) {
			t.Errorf("no %q in\n%s", want, f)
		}
	}
	u.Key("esc")
	u.Filter = "my-model"
	frame(t, u, &State{}, now, 130, 27)
	u.Key("enter")
	if f := frame(t, u, &State{}, now, 130, 40); !strings.Contains(f, "no prices for this model") || strings.Contains(f, "In short") {
		t.Error(f)
	}
	for _, w := range []int{1, 20, 79, 80, 100, 200} {
		for _, h := range []int{1, 5, 24, 60} {
			u := &UI{View: Cost, Spend: u.Spend}
			for range 3 {
				frame(t, u, &State{}, now, w, h)
				u.Key("down")
			}
			u.Key("enter")
			frame(t, u, &State{}, now, w, h)
		}
	}
}

// The parts of an estimate add up to it, and stand in the right proportion.
func TestSplit(t *testing.T) {
	// Opus 5.6: $4 in, $20 out, $0.20 read, and $6.40 for a write between its two prices.
	u := &Use{In: 1000, Out: 1000, CacheRead: 100_000, CacheWrite: 1000, Micros: 4000 + 20000 + 20000 + 6400}
	u.split("opus 5.6")
	for i, got := range []float64{u.costIn, u.costOut, u.costRead, u.costWrite} {
		if want := []float64{4000, 20000, 20000, 6400}[i]; math.Abs(got-want) > 0.01 {
			t.Errorf("%d: %f, want %f", i, got, want)
		}
	}
	for in, want := range map[string]string{"claude-opus-4-20250514": "opus 4", "claude-opus-4-1-20250805": "opus 4.1", "claude-haiku-4-5@20251001": "haiku 4.5",
		"claude-fable-5-2": "fable 5.2", "claude-opus-5": "opus 5", "gpt": "gpt", "": "(not named)", "claude-opus-9-9": "opus 9.9"} {
		if got := modelName(in); got != want {
			t.Errorf("%s: %s, want %s", in, got, want)
		}
	}
	for m := range readPrice {
		if got := modelName("claude-" + strings.NewReplacer(" ", "-", ".", "-").Replace(m)); got != m {
			t.Errorf("%s: %s", m, got)
		}
	}
}

func TestPump(t *testing.T) {
	s, u := sample(), &UI{View: Log, Spend: spent(t).Copy(t0)}
	keys := func(k string) {
		for _, r := range k {
			u.Key(string(r))
		}
	}
	frame(t, u, s, t0, 130, 27)
	keys("/fuel")
	if u.pump != nil {
		t.Error("the filter opened it")
	}
	u.Key("esc")
	keys("fue")
	if u.pump != nil || u.View != Log || u.Help || u.opened() {
		t.Error("a letter did something")
	}
	keys("l")
	if u.pump == nil || !u.Moving() {
		t.Fatal("not open")
	}
	now := t0
	frame(t, u, s, now, 130, 27)
	want := u.pump.target // rounded as everywhere else
	if want != [2]float64{166, 4_024_140} {
		t.Error(want)
	}
	last := [2]float64{}
	for range 160 {
		now = now.Add(25 * time.Millisecond)
		f := frame(t, u, s, now, 130, 27)
		if !strings.Contains(f, "estimate") || !strings.Contains(strings.NewReplacer("▀", " ", "▄", " ").Replace(f), "Not a bill") {
			t.Fatal(f)
		}
		got := u.pump.at(now)
		for i := range got {
			if got[i] < last[i] || got[i] > want[i] {
				t.Fatalf("%v after %v, of %v", got, last, want)
			}
		}
		last = got
	}
	if last != want {
		t.Errorf("stops at %v, not %v", last, want)
	}
	// It stands still until there is more to show.
	if got := u.pump.at(now.Add(time.Hour)); got != want {
		t.Error(got)
	}
	if at, on := u.Playing(now); !on || at != now.Sub(t0) {
		t.Error("no sound", at)
	}
	u.Key("m")
	if _, on := u.Playing(now); on || u.pump == nil {
		t.Error("m does not mute")
	}
	u.Key("m")
	u.Key(" ")
	if _, on := u.Playing(now); on || u.Moving() {
		t.Error("space does not stop it")
	}
	for _, w := range []int{1, 10, 71, 72, 80, 105, 106, 200} {
		for _, h := range []int{1, 3, 23, 24, 25, 60} {
			frame(t, u, s, now, w, h)
		}
	}
	u.Theme.Light = true
	u.Key("x")
	if _, on := u.Playing(now); on || u.pump != nil || u.View != Log {
		t.Error("still open")
	}
	u.Spend = nil // the log is not read yet
	keys("fuel")
	frame(t, u, s, now, 100, 30)
	if !u.Key("q") {
		t.Error("q does not quit")
	}
}

func TestWheels(t *testing.T) {
	read := func(v float64) (out string) {
		w := wheels(v, 3, 0, Red)
		for i := range 3 {
			for d, g := range digits {
				ok := true
				for r := range 5 {
					ok = ok && w[r][2*i].Text == g[r]
				}
				if ok {
					out += string(rune('0' + d))
					break
				}
			}
		}
		return out
	}
	for v, want := range map[float64]string{0: "000", 7: "007", 42: "042", 999: "999", 100: "100"} {
		if got := read(v); got != want {
			t.Errorf("%v: %q", v, got)
		}
	}
}

// An AWS profile is named with the account number in it.
func TestModelNameHidesTheAccount(t *testing.T) {
	for id, want := range map[string]string{
		"arn:aws:bedrock:eu-west-1:123456789012:application-inference-profile/abc": "(AWS profile)",
		"arn:aws:bedrock:eu-west-1:123456789012:x/eu.anthropic.claude-opus-5-6-v1": "opus 5.6", "my-model": "my-model",
	} {
		if got := modelName(id); got != want {
			t.Errorf("%s: %q", id, got)
		}
	}
}

// Some people get a seizure from a screen that flashes, so the picture as a
// whole, and each quarter of it, may not jump between bright and dark.
func TestScenes(t *testing.T) {
	const w, h, fps = 100, 30, 20
	turns := make([][4][]float64, len(scenes)) // when the brightness turned, for each part
	var mark, last [4]float64
	var up [4]bool
	for i := range int(sceneTime * fps * float64(len(scenes))) {
		at := float64(i) / fps
		s, credit := perform(at, w, h)
		n := int(at / sceneTime)
		if credit != scenes[n].credit {
			t.Fatal(credit)
		}
		var sum [4]float64
		for j, l := range s.lum {
			if l < 0 || l > 2 || math.IsNaN(l) || math.IsNaN(s.hue[j]) {
				t.Fatalf("%s at %v: brightness %v, hue %v", credit, at, l, s.hue[j])
			}
			sum[j/w/h*2+j%w/(w/2)] += min(1, l) / (w * h / 2)
		}
		for q, v := range sum {
			if i > 0 && math.Abs(v-last[q]) > .1 {
				t.Errorf("%s at %v: from %.2f to %.2f at once", credit, at, last[q], v)
			}
			// A turn counts once the brightness has moved by a tenth.
			if up[q] && v < mark[q]-.1 || !up[q] && v > mark[q]+.1 {
				up[q], mark[q] = !up[q], v
				turns[n][q] = append(turns[n][q], at)
			} else if up[q] == (v > mark[q]) {
				mark[q] = v
			}
		}
		last = sum
	}
	for n, parts := range turns {
		for _, p := range parts {
			for i := 6; i < len(p); i++ {
				if p[i]-p[i-6] < 1 {
					t.Errorf("%s flashes more than three times in the second after %v", scenes[n].credit, p[i-6])
				}
			}
		}
	}
	for _, th := range []Theme{{}, {Plain: true}, {True: true}, {True: true, Light: true}} {
		u := &UI{Theme: th, Spend: spent(t).Copy(t0), pump: &pump{}}
		for i := range 2 * len(scenes) {
			f := frame(t, u, sample(), t0.Add(time.Duration(i*5)*time.Second), 130, 27)
			if !strings.Contains(strings.NewReplacer("▀", " ", "▄", " ").Replace(f), "Not a bill") {
				t.Fatal(f)
			}
		}
	}
	for _, r := range greetings {
		if r < ' ' || r > '~' {
			t.Errorf("the scroller cuts %q", r)
		}
	}
}
