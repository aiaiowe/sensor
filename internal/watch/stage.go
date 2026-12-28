// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package watch

import (
	"math"
	"slices"
	"strconv"
	"strings"
)

// The background of the pump: seven effects in the manner of the demo scene,
// each with a credit to people who did more with less. With 24-bit colour
// every character is two pixels. With 256 colours it is a shade block, and
// without colour a letter, as BB did it in 1997.

// stage is a picture of w by h pixels, two of them on top of each other in
// each character. A pixel is a place on the ring of accents and how bright it
// is: 0 is the ground, 1 the full accent, and 2 nearly white.
type stage struct {
	w, h int
	hue  []float64
	lum  []float64
}

func (s *stage) set(x, y int, hue, lum float64) {
	s.hue[y*s.w+x], s.lum[y*s.w+x] = hue, lum
}

// ring is the accents in the order of the rainbow. A hue is a place on it.
var ring = []Colour{Red, Orange, Yellow, Green, Cyan, Blue, Violet}

const (
	sceneTime = 10.0
	fadeTime  = 1.0
)

// scenes is what is shown, one after the other.
var scenes = []struct {
	credit string
	draw   func(s *stage, t float64)
}{
	{"AA-GROUP  *  BB, 1997", fire},
	{"KEFRENS  *  DESERT DREAM, 1993", bars},
	{"FUTURE CREW  *  SECOND REALITY, 1993", moire},
	{"RED SECTOR INC.  *  MEGADEMO, 1989", balls},
	{"FARBRAUSCH  *  .THE .PRODUCT, 2000", tunnel},
	{"CRIONICS + THE SILENTS  *  HARDWIRED, 1991", plasma},
	{"RGBA + TBC  *  ELEVATED, 2009", mountains},
}

// perform draws what is on at t seconds, and gives the credit for it.
func perform(t float64, w, h int) (*stage, string) {
	s := &stage{w: w, h: 2 * h, hue: make([]float64, 2*w*h), lum: make([]float64, 2*w*h)}
	n := int(t / sceneTime)
	at := t - float64(n)*sceneTime
	scene := scenes[n%len(scenes)]
	scene.draw(s, t)
	fade := min(1, at/fadeTime, (sceneTime-at)/fadeTime)
	for i := range s.lum {
		s.lum[i] = min(2, max(0, s.lum[i])) * fade
	}
	return s, scene.credit
}

// noise is smooth and random, from 0 to 1, and the same every time.
func noise(x, y float64) float64 {
	at := func(x, y int) float64 {
		n := uint32(x)*374761393 + uint32(y)*668265263
		n = (n ^ n>>13) * 1274126177
		return float64((n^n>>16)&0xffff) / 0xffff
	}
	fx, fy := math.Floor(x), math.Floor(y)
	ix, iy := int(fx), int(fy)
	x, y = x-fx, y-fy
	x, y = x*x*(3-2*x), y*y*(3-2*y)
	top := at(ix, iy) + (at(ix+1, iy)-at(ix, iy))*x
	low := at(ix, iy+1) + (at(ix+1, iy+1)-at(ix, iy+1))*x
	return top + (low-top)*y
}

func fire(s *stage, t float64) {
	for y := range s.h {
		up := float64(s.h-y) / float64(s.h) // 0 at the bottom
		for x := range s.w {
			fx, fy := float64(x)+4*math.Sin(t+up*5), float64(y)
			n := .55*noise(fx/9, fy/8+t*3.2) + .3*noise(fx/4+50, fy/4+t*5) + .15*noise(fx/2, fy/2+t*8)
			heat := 2.3*n + .25 - 1.35*up
			s.set(x, y, min(2, max(0, heat*1.6-.3)), min(1.35, heat*1.15))
		}
	}
}

// bars are drawn from the top down on one line that is never cleared, so that
// each line keeps what the lines above it left.
func bars(s *stage, t float64) {
	const wide = 11
	for y := range s.h {
		if y > 0 {
			copy(s.hue[y*s.w:(y+1)*s.w], s.hue[(y-1)*s.w:y*s.w])
			copy(s.lum[y*s.w:(y+1)*s.w], s.lum[(y-1)*s.w:y*s.w])
		}
		for b := range 3 {
			f, k := float64(y), float64(b)
			x := .5 + .27*math.Sin(f*.043+t*1.3+k*2.1) + .2*math.Sin(f*.071-t*1.9+k*1.3)
			left := int(x*float64(s.w)) - wide/2
			for i := range wide {
				if at := left + i; at >= 0 && at < s.w {
					round := 1 - math.Abs(float64(i)-wide/2)/(wide/2+1)
					s.set(at, y, f*.05+k*2.3+t*.5, .15+1.25*round*round)
				}
			}
		}
	}
}

func moire(s *stage, t float64) {
	w, h := float64(s.w), float64(s.h)
	ax, ay := w*(.5+.42*math.Sin(t*.4)), h*(.5+.4*math.Cos(t*.5))
	bx, by := w*(.5-.42*math.Sin(t*.35+1)), h*(.5+.4*math.Sin(t*.45))
	for y := range s.h {
		for x := range s.w {
			a := math.Hypot(float64(x)-ax, float64(y)-ay)
			b := math.Hypot(float64(x)-bx, float64(y)-by)
			v := math.Sin(a*.62) * math.Sin(b*.62)
			s.set(x, y, 4+1.2*math.Sin((a-b)*.03+t), .12+max(0, v*1.6))
		}
	}
}

// balls fly in a formation that turns, and that changes from a ring to a wave.
func balls(s *stage, t float64) {
	type ball struct{ x, y, z, hue float64 }
	const n = 48
	all := make([]ball, n)
	turn := .5 - .5*math.Cos(t*.6)
	for i := range all {
		a := 2 * math.Pi * float64(i) / n
		r := 1 + .28*math.Cos(7*a)
		x, y, z := r*math.Cos(a), .5*math.Sin(3*a+t*2)*turn, r*math.Sin(a)
		sin, cos := math.Sincos(t * .9)
		x, z = x*cos-z*sin, x*sin+z*cos
		sin, cos = math.Sincos(.55 + .4*math.Sin(t*.5))
		y, z = y*cos-z*sin, y*sin+z*cos
		all[i] = ball{x, y, z, float64(i%len(ring)) + .5}
	}
	slices.SortFunc(all, func(a, b ball) int {
		if a.z > b.z {
			return -1
		}
		return 1
	})
	for i := range s.lum { // stars behind them
		x, y := i%s.w, i/s.w
		at := x + int(t*float64(4+y%3*5))
		if noise(float64(at)*7.3, float64(y)*9.1) > .955 {
			s.hue[i], s.lum[i] = 5, .3+.25*float64(y%3)
		}
	}
	for _, b := range all {
		near := 1 / (2.6 + b.z)
		cx, cy := float64(s.w)*(.5+.78*b.x*near), float64(s.h)*(.5+1.05*b.y*near)
		r := 8.5 * near
		for y := max(0, int(cy-r)); y <= min(s.h-1, int(cy+r)); y++ {
			for x := max(0, int(cx-r)); x <= min(s.w-1, int(cx+r)); x++ {
				dx, dy := (float64(x)-cx)/r, (float64(y)-cy)/r
				if d := dx*dx + dy*dy; d < 1 {
					shine := math.Max(0, 1-math.Hypot(dx+.35, dy+.35))
					s.set(x, y, b.hue, (.45+1.3*shine*shine+.4*(1-d))*min(1, near*2.2))
				}
			}
		}
	}
}

func tunnel(s *stage, t float64) {
	cx, cy := float64(s.w)*(.5+.3*math.Sin(t*.8)), float64(s.h)*(.5+.22*math.Cos(t*1.1))
	for y := range s.h {
		for x := range s.w {
			dx, dy := float64(x)-cx, float64(y)-cy
			r := math.Hypot(dx, dy) + .1
			deep := 130/r + t*2.2
			round := math.Atan2(dy, dx)/math.Pi*10 + t*.5 + math.Sin(deep*.25)
			lum := .4
			if (int(math.Floor(deep))+int(math.Floor(round)))&1 == 0 {
				lum = 1
			}
			s.set(x, y, math.Floor(deep)*.8+math.Floor(round)*.25, lum*min(1, r/22))
		}
	}
}

func plasma(s *stage, t float64) {
	for y := range s.h {
		for x := range s.w {
			fx, fy := float64(x)/11, float64(y)/9
			v := math.Sin(fx+t*1.1) + math.Sin(fy*1.2-t*.9) + math.Sin((fx+fy)*.7+t*.7) +
				math.Sin(math.Hypot(fx-6-3*math.Sin(t*.5), fy-3-2*math.Cos(t*.7))*1.3-t*1.6)
			s.set(x, y, 3.5+v*1.5+t*.4, .62+.42*math.Sin(v*2.4))
		}
	}
}

// mountains are flown over from the front to the back, one column at a time,
// and a hill hides what is behind it.
func mountains(s *stage, t float64) {
	w, h := float64(s.w), float64(s.h)
	sky := h * .42
	ground := func(x, z float64) float64 {
		ridge := 1 - math.Abs(2*noise(x/6, z/6)-1)
		side := min(1, .15+math.Abs(x-7*math.Sin(z*.055))/9) // a valley to fly through
		return side * (5.2*ridge*ridge + 1.5*noise(x/2+9, z/2) + .4*noise(x*1.6, z*1.6))
	}
	for y := range s.h {
		for x := range s.w {
			sun := math.Hypot(float64(x)-w*.84, float64(y)-sky*.55)
			hue, lum := 5.6, .1+.35*float64(y)/sky
			if sun < h*.13 {
				hue, lum = 2, 1.3
			} else if glow := .8 - sun/(h*.7); glow > lum {
				hue, lum = 1, glow
			}
			s.set(x, y, hue, lum)
		}
	}
	for x := range s.w {
		low := s.h
		side := (float64(x) - w/2) / w * 1.9
		for z := 1.0; z < 42 && low > 0; z += .12 + z*.022 {
			pz := z + t*4.5
			px := side*z + 7*math.Sin(t*4.5*.055)
			high := ground(px, pz)
			top := int(sky + (3.1-high)/z*h*.7)
			if top >= low {
				continue
			}
			// The side that faces the sun is brighter, and the distance is dim.
			lit := high - ground(px+.5, pz)
			hue, lum := 3+.3*high, .5+.55*lit
			if high > 4.1 {
				hue, lum = 4.8, 1.35+.6*lit // snow
			}
			lum = max(.1, lum) * (1 - z/52)
			for y := max(0, top); y < low; y++ {
				s.set(x, y, hue, lum)
			}
			low = max(0, top)
		}
	}
}

// ramp has 16 colours for each accent, in 33 steps from the ground to white.
type ramp [][33]int

func (t Theme) ramp() ramp {
	mix := func(a, b int, f float64) (out int) {
		for _, by := range []int{16, 8, 0} {
			x, y := float64(a>>by&255), float64(b>>by&255)
			out |= int(x+(y-x)*f+.5) << by
		}
		return out
	}
	from, to, white := dark[ground][0], light[ground][0], .85
	if t.Light {
		from, to, white = to, from, .3
	}
	out := make(ramp, 16*len(ring))
	for i := range out {
		a := mix(accents[ring[i/16]][0], accents[ring[(i/16+1)%len(ring)]][0], float64(i%16)/16)
		for l := range out[i] {
			if f := float64(l) / 16; f <= 1 {
				out[i][l] = mix(from, a, f)
			} else {
				out[i][l] = mix(a, to, (f-1)*white)
			}
		}
	}
	return out
}

func (r ramp) at(hue, lum float64) int {
	n := len(ring)
	h := math.Mod(hue, float64(n))
	if h < 0 {
		h += float64(n)
	}
	return r[int(h*16)%(16*n)][int(lum*16+.5)]
}

// glass is how much of the picture is left behind text, and behind the pump.
const glass = .2

// over paints rows on top of the picture. clear says where the glass is.
func (t Theme) over(s *stage, rows []Row, inside func(x, y int) bool) []string {
	colours := t.ramp()
	out := make([]string, len(rows))
	for y, r := range rows {
		if r.Raised {
			out[y] = t.paint(r, s.w)
			continue
		}
		var b strings.Builder
		// Only what changes is sent, because colours are most of the bytes.
		attr, fg, bg := "-", "", ""
		put := func(a, f, g string, ch rune) {
			if ch == ' ' {
				f = fg // it does not show
			}
			switch {
			case a != attr:
				b.WriteString("\x1b[0" + a + f + g + "m")
			case f != fg && g != bg:
				b.WriteString("\x1b[" + (f + g)[1:] + "m")
			case f != fg:
				b.WriteString("\x1b[" + f[1:] + "m")
			case g != bg:
				b.WriteString("\x1b[" + g[1:] + "m")
			}
			attr, fg, bg = a, f, g
			b.WriteRune(ch)
		}
		x := 0
		cell := func(sp Span, ch rune) {
			if t.Plain && sp.Colour == raised {
				ch = ' ' // a zero in front, which without colour looks like the others
			}
			top, low := 2*y*s.w+x, (2*y+1)*s.w+x
			text, in := ch != ' ' || sp.Tag, inside(x, y)
			x++
			sgr := ""
			if sp.Bold || sp.Tag {
				sgr = ";1"
			}
			switch {
			case sp.Tag && t.Plain:
				put(sgr+";7", "", "", ch)
			case sp.Tag:
				put(sgr, ";"+t.code(38, ground), ";"+t.code(48, sp.Colour), ch)
			case t.Plain && text:
				put(sgr, "", "", ch)
			case t.Plain && in:
				put("", "", "", ' ')
			case t.Plain:
				const letters = " .:-=+*#%@"
				put("", "", "", rune(letters[min(9, int((s.lum[top]+s.lum[low])*4))]))
			case !t.True && text:
				put(sgr, ";"+t.code(38, sp.Colour), ";"+t.code(48, ground), ch)
			case !t.True:
				shade := []rune(" ░▒▓█")[min(4, int((s.lum[top]+s.lum[low])*2.2))]
				if in {
					shade = ' '
				}
				hue := int(math.Floor(s.hue[top]+.5)) % len(ring)
				put("", ";"+t.code(38, ring[(hue+len(ring))%len(ring)]), ";"+t.code(48, ground), shade)
			case text:
				under := colours.at(s.hue[low], glass*(s.lum[top]+s.lum[low])/2)
				put(sgr, ";"+t.code(38, sp.Colour), true24(48, under), ch)
			default:
				dim := 1.0
				if in {
					dim = glass
				}
				up, down := colours.at(s.hue[top], dim*s.lum[top]), colours.at(s.hue[low], dim*s.lum[low])
				if up == down {
					put("", "", true24(48, down), ' ')
				} else if true24(48, up) == bg || true24(38, down) == fg {
					put("", true24(38, down), true24(48, up), '▄')
				} else {
					put("", true24(38, up), true24(48, down), '▀')
				}
			}
		}
		for _, sp := range r.Spans {
			for _, ch := range sp.Text {
				if x < s.w {
					cell(sp, ch)
				}
			}
		}
		for x < s.w {
			cell(Span{}, ' ')
		}
		b.WriteString("\x1b[0m")
		out[y] = b.String()
	}
	return out
}

func true24(layer, c int) string {
	return ";" + strconv.Itoa(layer) + ";2;" + strconv.Itoa(c>>16) + ";" + strconv.Itoa(c>>8&255) + ";" + strconv.Itoa(c&255)
}
