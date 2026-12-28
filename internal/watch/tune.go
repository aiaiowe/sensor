// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package watch

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"math"
	"math/rand/v2"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

// The sound of the pump: a motor and clicks while the wheels run, a bell when
// they stand still, then a tune in square waves. We wrote the tune ourselves.
// It is kept as notes and worked out here, so there is no recording to license.

const (
	rate     = 22050
	lap      = 70 * rate // one lap of the tune, as long as one lap of the pictures
	step     = lap / 640 // a sixteenth note, at about 137 beats a minute
	wheels3s = 3 * rate  // how long the wheels run
	lead     = lap / 20  // the tune comes in after 3.5 seconds, two bars
	loud     = 0.3       // the highest peak, of 1: a pump is not an alarm
)

// Four bars of 16 steps each, as MIDI note numbers. 0 is a rest.
var (
	chords = [4][4]int{{45, 57, 60, 64}, {41, 57, 60, 65}, {48, 55, 60, 64}, {43, 55, 59, 62}} // bass, then the chord
	tuneA  = [64]int{
		76, 0, 79, 76, 81, 0, 79, 76, 74, 76, 0, 72, 74, 0, 71, 0,
		72, 0, 76, 72, 77, 0, 76, 72, 71, 72, 0, 74, 76, 0, 79, 83,
		84, 0, 83, 79, 76, 0, 79, 0, 72, 74, 76, 0, 79, 0, 76, 0,
		74, 0, 71, 74, 79, 0, 78, 79, 83, 0, 79, 0, 74, 0, 71, 0}
	tuneB = [64]int{
		81, 0, 0, 0, 84, 0, 0, 83, 0, 0, 81, 0, 79, 0, 76, 0,
		77, 0, 0, 0, 81, 0, 0, 79, 0, 0, 77, 0, 76, 0, 72, 0,
		79, 0, 0, 0, 84, 0, 0, 83, 0, 0, 79, 0, 76, 0, 79, 0,
		74, 0, 0, 79, 0, 0, 83, 0, 86, 0, 83, 0, 79, 0, 74, 0}
	// nil = no melody. One part is four bars, 7 seconds.
	parts = [10]*[64]int{&tuneA, &tuneA, &tuneB, &tuneA, nil, &tuneB, &tuneB, &tuneA, nil, &tuneA}
)

type tone struct {
	key, steps10 int     // the note, and its length in tenths of a step
	duty, decay  float64 // how thin it sounds, and how fast it fades
}

// render is one note of a pulse wave, without the partials that would alias.
func (t tone) render() []float64 {
	out := make([]float64, t.steps10*step/10)
	f := 440 * math.Pow(2, float64(t.key-69)/12)
	for h := 1.0; h < 16 && h*f < 9000; h++ {
		a := math.Sin(math.Pi*h*t.duty) / h
		for i := range out {
			out[i] += a * math.Cos(2*math.Pi*f*h*float64(i)/rate)
		}
	}
	for i := range out {
		x := float64(i) / rate
		out[i] *= math.Exp(-x*t.decay) * min(1, x/.002) * min(1, float64(len(out)-i)/(.01*rate))
	}
	return out
}

func mix(to []float64, at int, what []float64, gain float64) {
	for i, v := range what {
		if at+i < len(to) {
			to[at+i] += v * gain
		}
	}
}

// tune is all the parts, 70 seconds. What rings on at the end goes on at the start.
func tune() []float64 {
	out := make([]float64, lap+rate)
	made := map[tone][]float64{}
	play := func(at int, t tone, gain float64) {
		if made[t] == nil {
			made[t] = t.render()
		}
		mix(out, at, made[t], gain)
	}
	kick, snare := make([]float64, rate/5), make([]float64, rate/8)
	noise := rand.New(rand.NewPCG(4, 20))
	for i := range kick {
		x := float64(i) / rate
		kick[i] = math.Sin(2*math.Pi*(48*x+5.5*(1-math.Exp(-x*28)))) * math.Exp(-x*17) * float64(len(kick)-i) / float64(len(kick))
	}
	for i := range snare {
		snare[i] = noise.NormFloat64() * math.Exp(-float64(i)/rate*53)
	}
	for p, melody := range parts {
		for i := range 64 {
			at, c, up := (p*64+i)*lap/640, chords[i/16], 12*(i/2%2)
			play(at, tone{c[1+i%3] + up, 9, .25, 9}, .3)
			if i%2 == 0 {
				play(at, tone{c[0] - 12 + up, 17, .5, 5}, .55)
			}
			if i%4 == 0 {
				mix(out, at, kick, .8)
			}
			if i%8 == 4 {
				mix(out, at, snare, .2)
			}
			if melody != nil && melody[i] != 0 {
				play(at, tone{melody[i], 18, .125, 4}, .55)
			}
		}
	}
	mix(out, 0, out[lap:], 1)
	return out[:lap]
}

// filling is the motor, the clicks of the wheels and the bell.
func filling() []float64 {
	out := make([]float64, wheels3s+rate/40)
	turn, noise := 0.0, rand.New(rand.NewPCG(1, 6))
	for i := range wheels3s {
		x := float64(i) / rate
		speed := min(1, x/.35) * min(1, (3-x)/.25)
		turn += 2 * math.Pi * (38 + 20*math.Sqrt(speed)) / rate
		v := .06 * noise.NormFloat64()
		for _, h := range [][2]float64{{1, 1}, {2, .6}, {3, .35}, {6, .3}, {9, .2}, {14, .12}} {
			v += h[1] * math.Sin(h[0]*turn+h[0])
		}
		out[i] = .5 * v * speed
	}
	click := make([]float64, rate/40)
	for i := range click {
		x := float64(i) / rate
		click[i] = (math.Sin(2*math.Pi*650*x) + .5*noise.NormFloat64()) * math.Exp(-x*200)
	}
	for i := range 70 { // as the wheels: quick at first, and slow at the end
		mix(out, int(wheels3s*(1-math.Cbrt(1-(float64(i)+.5)/70))), click, .5)
	}
	return out
}

func bell() []float64 {
	out := make([]float64, rate*8/5)
	for i := range out {
		x := float64(i) / rate
		for _, p := range [][3]float64{{2093, 1, 4}, {5274, .4, 8}, {3951, .3, 6}} {
			out[i] += p[1] * math.Sin(2*math.Pi*p[0]*x) * math.Exp(-x*p[2]) * min(1, x/.001)
		}
	}
	return out
}

// pumpSound is a WAV file with the sound of the show from the given moment to
// the end of that lap. Only the first lap has the wheels.
func pumpSound(from time.Duration) []byte {
	at := int(max(0, from).Seconds() * rate)
	song, all := tune(), make([]float64, lap)
	mix(all, lead, song, 1)
	if at >= lap {
		copy(all, song[lap-lead:]) // the end of the lap before
	} else {
		mix(all, 0, filling(), 1)
		mix(all, wheels3s, bell(), .5)
		mix(all, wheels3s+rate*4/25, bell(), .5)
	}
	peak := 0.0
	for _, v := range all {
		peak = max(peak, math.Abs(v))
	}
	all = all[at%lap:]
	b := []byte("RIFF\x00\x00\x00\x00WAVEfmt ")
	le := binary.LittleEndian
	b = le.AppendUint32(b, 16)
	b = le.AppendUint16(b, 1) // PCM
	b = le.AppendUint16(b, 1) // one channel
	b = le.AppendUint32(b, rate)
	b = le.AppendUint32(b, rate*2)
	b = le.AppendUint16(b, 2)
	b = le.AppendUint16(b, 16)
	b = append(b, "data"...)
	b = le.AppendUint32(b, uint32(2*len(all)))
	for i, v := range all {
		soft := min(1, float64(i)/(.05*rate)) // no click when it starts in the middle
		b = le.AppendUint16(b, uint16(int16(v*soft/peak*loud*math.MaxInt16)))
	}
	le.PutUint32(b[4:], uint32(len(b)-8))
	return b
}

// players are the programs that come with macOS and with the usual Linux
// desktops. Fixed paths: a folder in PATH must not choose what runs. "-" means
// that it reads the sound from its standard input, the others need a file.
var players = [][]string{{"/usr/bin/afplay"}, {"/usr/bin/pw-play"}, {"/usr/bin/paplay"}, {"/usr/bin/aplay", "-q", "-"}}

func player() []string {
	if os.Getenv("SSH_CONNECTION") != "" || os.Getenv("SSH_TTY") != "" {
		return nil // it would sound in another room
	}
	for _, p := range players {
		if i, err := os.Stat(p[0]); err == nil && i.Mode().IsRegular() && i.Mode()&0o111 != 0 {
			return p
		}
	}
	return nil
}

// Sound plays the pump. Without a player, or after any fault, it is silent: an
// easter egg has no errors. It is not safe for use by several goroutines.
type Sound struct {
	stop context.CancelFunc
	done chan struct{}
}

// Start plays from that moment of the show, until Stop. It returns at once.
func (s *Sound) Start(from time.Duration) {
	p := player()
	if s.stop != nil || p == nil {
		return
	}
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan struct{})
	s.stop, s.done = stop, done
	go func() {
		defer close(done)
		for begin := time.Now().Add(-from); ctx.Err() == nil; {
			at := time.Since(begin)
			if at > from && at%(70*time.Second) > 65*time.Second {
				at = at.Truncate(70*time.Second) + 70*time.Second // the player ended a moment early
			}
			now := time.Now()
			if play(ctx, p, pumpSound(at)) != nil || time.Since(now) < 100*time.Millisecond {
				return // no sound here, so do not try again and again
			}
		}
	}()
}

// Stop ends the sound, and waits until the player and its file are gone.
func (s *Sound) Stop() {
	if s.stop != nil {
		s.stop()
		<-s.done
		s.stop = nil
	}
}

// pulseServer is a sound server on this machine, whatever the person's settings
// say: a player tells the server the names of the user and of the computer, and
// the view sends nothing to another one.
func pulseServer() string {
	s := os.Getenv("PULSE_SERVER") // this is how WSL finds the sound of Windows
	if p := strings.TrimPrefix(s, "unix:"); strings.HasPrefix(p, "/") && !strings.ContainsAny(p, " \t\n") {
		return "unix:" + p
	}
	dir := os.Getenv("XDG_RUNTIME_DIR")
	if !strings.HasPrefix(dir, "/") || strings.ContainsAny(dir, " \t\r\n") { // it would be a list
		dir = "/run/user/" + strconv.Itoa(os.Getuid())
	}
	return "unix:" + dir + "/pulse/native"
}

func play(ctx context.Context, p []string, sound []byte) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	args, pipe := p[1:len(p):len(p)], p[len(p)-1] == "-"
	if !pipe {
		f, err := os.CreateTemp("", "aiaiowe-pump-*.wav") // only this user can read it
		if err != nil {
			return err
		}
		defer os.Remove(f.Name())
		_, err = f.Write(sound)
		if e := f.Close(); err != nil || e != nil {
			return errors.Join(err, e)
		}
		// The player has it open by then. If the view is killed later, no file
		// is left.
		gone := time.AfterFunc(3*time.Second, func() { os.Remove(f.Name()) })
		defer gone.Stop()
		args = append(args, f.Name())
	}
	c := exec.CommandContext(ctx, p[0], args...)
	c.WaitDelay = time.Second
	if pipe {
		c.Stdin = bytes.NewReader(sound)
	}
	c.Env = []string{"PULSE_SERVER=" + pulseServer()} // ours can hold tokens
	for _, k := range []string{"HOME", "TMPDIR", "XDG_RUNTIME_DIR"} {
		if v := os.Getenv(k); v != "" {
			c.Env = append(c.Env, k+"="+v)
		}
	}
	return c.Run()
}
