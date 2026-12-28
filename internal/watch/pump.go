// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package watch

import (
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/aiaiowe/sensor/internal/notice"
)

// pump is an easter egg: type fuel, and the spending of the last 7 days runs
// up like at a petrol station. It shows the same estimate as the view Cost and
// never more than that. Nothing flashes, and space stops everything.
type pump struct {
	opened  time.Time
	from    [2]float64 // what the wheels showed when the target last changed
	target  [2]float64 // cents and tokens
	changed time.Time
	run     time.Duration
}

const (
	pumpWidth  = 72
	pumpHeight = 24
)

// The hose, to the right of the pump. ~ is where a drop may be.
var hose = []string{
	"",
	"━━━━━━━━━━━━━┓",
	"             ┃",
	"             ┃",
	"             ┃",
	"             ┃",
	"             ┃",
	"        ┏━━━━┻┓",
	"  ┏━━━━━┫ ▒▒▒ ┃",
	"  ┃     ┗━┓ ┏━┛",
	"  ~       ┗━┛",
	"  ~",
	"  ~",
	"  ~",
	"  ~",
}

// Digits, 5 wide and 5 high.
var digits = [10][5]string{
	{"█▀▀▀█", "█   █", "█   █", "█   █", "█▄▄▄█"},
	{"  ▄█ ", "   █ ", "   █ ", "   █ ", "  ▄█▄"},
	{"▀▀▀▀█", "    █", "█▀▀▀▀", "█    ", "█▄▄▄▄"},
	{"▀▀▀▀█", "    █", " ▀▀▀█", "    █", "▄▄▄▄█"},
	{"█   █", "█   █", "▀▀▀▀█", "    █", "    █"},
	{"█▀▀▀▀", "█    ", "▀▀▀▀█", "    █", "▄▄▄▄█"},
	{"█▀▀▀▀", "█    ", "█▀▀▀█", "█   █", "█▄▄▄█"},
	{"▀▀▀▀█", "    █", "   █ ", "  █  ", "  █  "},
	{"█▀▀▀█", "█   █", "█▀▀▀█", "█   █", "█▄▄▄█"},
	{"█▀▀▀█", "█   █", "▀▀▀▀█", "    █", "▄▄▄▄█"},
}

// aim sets where the wheels should end. They start from where they stand.
func (p *pump) aim(cents, tokens float64, now time.Time) {
	if p.target == [2]float64{cents, tokens} {
		return
	}
	p.from, p.run = p.at(now), 2*time.Second
	if p.target == [2]float64{} {
		p.run = 3 * time.Second // filling up
	}
	p.target, p.changed = [2]float64{cents, tokens}, now
}

func (p *pump) at(now time.Time) (out [2]float64) {
	if p.run == 0 {
		return p.target
	}
	x := min(1, max(0, float64(now.Sub(p.changed))/float64(p.run)))
	x = 1 - math.Pow(1-x, 3) // quick at first, and slow at the end
	for i := range out {
		out[i] = p.from[i] + (p.target[i]-p.from[i])*x
		if x == 1 {
			out[i] = p.target[i]
		}
	}
	return out
}

// wheels draws v on n wheels, as five lines. The last wheel turns all the
// time, and each other one while the one after it goes from 9 to 0. dot is the
// number of wheels after a point.
func wheels(v float64, n, dot int, c Colour) (out [5][]Span) {
	seen := false
	for i := n - 1; i >= 0; i-- {
		unit := math.Pow(10, float64(i))
		x := v / unit
		d := int(math.Mod(math.Floor(x), 10))
		turn := x - math.Floor(x)
		if i > 0 {
			turn = max(0, (turn-(1-1/unit))*unit)
		}
		seen = seen || d > 0 || i <= dot
		col := c
		if !seen {
			col = raised // a zero in front is barely there
		}
		off := min(5, int(turn*6))
		for r := range 5 {
			g := "     "
			if k := r + off; k < 5 {
				g = digits[d][k]
			} else if k > 5 {
				g = digits[(d+1)%10][k-6]
			}
			sep := " "
			if i == dot && dot > 0 {
				sep = "   "
				if r == 4 {
					sep = " ▄ "
				}
			}
			out[r] = append(out[r], Span{Colour: col, Text: g, Bold: seen}, Span{Colour: c, Text: sep, Bold: true})
		}
	}
	return out
}

var rainbow = []Colour{Red, Orange, Yellow, Green, Cyan, Blue, Violet, Blue, Cyan, Green, Yellow, Orange}

// raster is a bar of colours that drifts by.
func raster(t float64, w int, dir float64) Row {
	var r Row
	for x := range w {
		r.Spans = append(r.Spans, Span{Colour: rainbow[turning(float64(x)/6+dir*t*4)], Text: "▀"})
	}
	return r
}

func turning(x float64) int {
	n := len(rainbow)
	return (int(math.Floor(x))%n + n) % n
}

// The years and names were checked on 27 December 2026.
const greetings = "WELCOME TO THE LAST TOKEN STATION BEFORE THE DEADLINE ...  THIS IS AN ESTIMATE AND NOT A BILL ...  " +
	"PLEASE DO NOT SMOKE NEAR THE CONTEXT WINDOW ...      RESPECT TO THE PEOPLE WHO DID MORE WITH LESS:   " +
	"RED SECTOR INC. FOR THE MEGADEMO, 1989 ...  CRIONICS AND THE SILENTS FOR HARDWIRED, 1991 ...  " +
	"SPACEBALLS FOR STATE OF THE ART, 1992 ...  KEFRENS FOR DESERT DREAM, 1993 ...  " +
	"FUTURE CREW FOR SECOND REALITY, 1993 ...  AA-GROUP FOR BB, 1997, A WHOLE DEMO IN A TEXT TERMINAL ...  " +
	"FARBRAUSCH FOR .THE .PRODUCT, 2000, IN 64 KILOBYTES ...  RGBA AND TBC FOR ELEVATED, 2009, MOUNTAINS IN 4096 BYTES ...      " +
	"FINLAND PUT THE DEMO SCENE ON ITS LIST OF LIVING HERITAGE IN 2020, AND QUITE RIGHT TOO ...  " +
	"YOU HAD 7 MEGAHERTZ. WE HAVE A CLOUD, AND STILL ASK WHERE THE TOKENS WENT ...  " +
	"GREETINGS TO EVERYBODY WHO EVER TYPED 10 PRINT AND 20 GOTO 10 ...          "

// scrollSpeed is one character for each frame, so that nothing jumps.
const scrollSpeed = 40

// scroller is a text that races by on one line.
func scroller(t float64, w int) Row {
	var r Row
	for x := range w {
		ch := " "
		if at := x + int(t*scrollSpeed) - w; at >= 0 {
			ch = greetings[at%len(greetings):][:1]
		}
		r.Spans = append(r.Spans, Span{Colour: rainbow[turning(float64(x)/9-t*2)], Text: ch, Bold: true})
	}
	return r
}

// Moving is whether the screen has to be drawn more often than once a second.
func (u *UI) Moving() bool { return u.pump != nil && !u.Paused }

// Playing is whether there should be sound now, and from where in the show.
func (u *UI) Playing(now time.Time) (at time.Duration, on bool) {
	if u.pump == nil || u.Paused || u.quiet || u.pump.opened.IsZero() {
		return 0, false
	}
	return max(0, now.Sub(u.pump.opened)), true
}

// pumpFrame is the whole screen.
func (u *UI) pumpFrame(s *State, now time.Time, w, h int) []string {
	p := u.pump
	if p.opened.IsZero() {
		p.opened = now
	}
	t := max(0, now.Sub(p.opened).Seconds())
	_, all := u.Spend.sum(now, func(k spendKey) string {
		if k.model == "" || u.Session != "" && k.session != u.Session {
			return ""
		}
		return "x"
	})
	x := all["x"]
	if x == nil {
		x = &Use{}
	}
	total := x.In + x.Out + x.CacheRead + x.CacheWrite
	p.aim(math.Round(float64(x.Micros)/1e4), float64(total), now)
	v := p.at(now)
	price := "-"
	if total > 0 {
		price = fmt.Sprintf("$%.2f", float64(x.Micros)/float64(total))
	}

	var waiting string
	for _, y := range s.Sessions {
		if y.Doing(now) == "ASKED YOU" {
			waiting = "  A session is waiting for you. "
		}
	}
	if u.Log != nil && u.Log.Broken > 0 {
		waiting = "  THE LOG IS NOT INTACT. "
	}
	foot := Row{Raised: true, Spans: []Span{{Colour: Text, Text: " any key back   space stop   m sound   t light or dark   q quit"}, {Colour: Yellow, Text: waiting, Bold: true}}}
	middle := func(n int, spans ...Span) Row {
		return Row{Spans: append([]Span{{Text: strings.Repeat(" ", max(0, (w-n)/2))}}, spans...)}
	}
	const est = "Claude Code's estimate for the last 7 days. Not a bill."
	if w < pumpWidth || h < pumpHeight {
		out := []Row{{}, row(Span{Colour: Yellow, Text: fmt.Sprintf(" $%.2f", math.Floor(v[0])/100), Bold: true}), row(Span{Colour: Green, Text: fmt.Sprintf(" %.0f tokens", math.Floor(v[1])), Bold: true}),
			row(Span{Text: " " + price + " for a million"}), row(Span{Colour: Dim, Text: " Estimate, not a bill"})}
		for len(out) < h-1 {
			out = append(out, Row{})
		}
		return u.painted(append(out[:max(0, h-1)], foot), w, h)
	}

	// The display, with a frame around it.
	const in = pumpWidth - 4
	boxed := func(spans ...Span) Row {
		n := 0
		for _, x := range spans {
			n += width(x.Text)
		}
		all := append([]Span{{Colour: Text, Text: "┃ "}}, spans...)
		return middle(pumpWidth, append(all, Span{Text: strings.Repeat(" ", max(0, in-n))}, Span{Colour: Text, Text: " ┃"})...)
	}
	edge := func(l, r string) Row {
		return middle(pumpWidth, Span{Colour: Text, Text: l + strings.Repeat("━", pumpWidth-2) + r})
	}
	show := func(label, unit string, d [5][]Span, dw int, c Colour) (out []Row) {
		for r, l := range d {
			name := ""
			switch r {
			case 0:
				name = label
			case 4:
				name = unit
			}
			lead := in - dw
			out = append(out, boxed(append([]Span{{Colour: c, Text: pad(name, lead), Bold: r == 0}}, l...)...))
		}
		return out
	}
	title := " A I A I O W E   F U E L "
	out := []Row{{}, middle(width(title), Span{Colour: Cyan, Text: title, Tag: true}), edge("┏", "┓")}
	out = append(out, show("ESTIMATED COST", "$", wheels(v[0], 7, 2, Yellow), 7*6+2, Yellow)...)
	out = append(out, boxed())
	n := 9
	if p.target[1] >= 1e9 {
		n = 11 // more than that does not fit, and is a great deal
	}
	out = append(out, show("TOKENS", "", wheels(min(v[1], math.Pow(10, float64(n))-1), n, 0, Green), n*6, Green)...)
	out = append(out, boxed(), boxed(Span{Text: "PRICE PER MILLION TOKENS "}, Span{Colour: Orange, Text: price, Bold: true}))
	// The models stand in for the grades of petrol.
	names, by := u.Spend.sum(now, func(k spendKey) string {
		if u.Session != "" && k.session != u.Session {
			return ""
		}
		return k.model
	})
	var grades []Span
	left := in
	for i, m := range names {
		text := " " + strings.ToUpper(notice.Printable(m, 16)) + " " + percent(float64(by[m].Micros), float64(x.Micros)) + " "
		if left -= width(text) + 2; left < 0 || i == 4 {
			break
		}
		grades = append(grades, Span{Colour: []Colour{Green, Blue, Violet, Cyan}[i], Text: text, Tag: true}, Span{Text: "  "})
	}
	out = append(out, boxed(grades...), edge("┗", "┛"), middle(width(est), Span{Colour: Text, Text: est}))
	if w >= pumpWidth+2*17 {
		flows := now.Sub(p.changed) < p.run
		for i, l := range hose {
			before, after, ok := strings.Cut(l, "~")
			drop := ""
			if ok {
				if drop = " "; flows && (int(t*8)-i)%5 == 0 {
					drop = "●"
				}
			}
			out[2+i].Spans = append(out[2+i].Spans, Span{Colour: Dim, Text: before, Bold: true}, Span{Colour: Yellow, Text: drop, Bold: true}, Span{Colour: Dim, Text: after, Bold: true})
		}
	}
	// The picture changes 20 times a second, and the text 40 times: a terminal
	// that has to repaint every character each time falls behind.
	picture, credit := perform(math.Floor(t*20)/20, w, h)
	credit = " RESPECT  *  " + credit + " "
	out = append(out, middle(width(credit), Span{Colour: Violet, Text: credit, Tag: true}))
	for len(out) < h-4 {
		out = append(out, Row{})
	}
	out = append(out, raster(t, w, 1), scroller(t, w), raster(t, w, -1), foot)
	side := (w - pumpWidth) / 2
	return u.Theme.over(picture, out, func(x, y int) bool {
		return x >= side && x < side+pumpWidth && y >= 2 && y < 17 || y == h-3 || y == 18 && x >= (w-width(est))/2 && x < (w+width(est))/2
	})
}
