// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package origin

import (
	"cmp"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"hash"
	"hash/maphash"
	"strings"
	"sync"
	"time"
)

const (
	maxSessions = 256
	maxNames    = 2048 // in commands of a session, or used by the agent
	maxLinks    = 8192 // repositories that text links to
	maxTyped    = 2048 // words of the person; twice, see typed
	maxSources  = 256  // labels in a session
	// keep is how long a session without a call is remembered.
	keep = 24 * time.Hour
	// MaxWait bounds how long a call waits until the text before it is read.
	MaxWait = 2 * time.Second
)

// Memory holds what each session has read, typed and used, as fingerprints
// under a key that is new at every start. It is never written to disk.
type Memory struct {
	// Now and Wait are for tests.
	Now  func() time.Time
	Wait time.Duration

	mu       sync.Mutex
	mac      hash.Hash
	seed     maphash.Seed // for runs of words, see passed.go
	sessions map[string]*session
}

type print uint64

type session struct {
	last    time.Time
	command map[print]seen // named in a command that text shows
	link    map[print]seen // repositories that text links to
	fine    map[print]bool // used before, or a Yes
	// typed are the words of the person. If the first set is full, it takes the
	// place of the second, so that the newest words always count.
	typed   [2]map[print]bool
	sources []string
	// full: there was more than is kept, so a name that is not known here
	// may have been in it.
	fullCommand, fullLink *seen
	reading               int
	read                  chan struct{} // closed when reading is 0 again
	passed                *passed       // what goes between MCP servers
}

type seen struct {
	source uint16
	at     time.Time
}

// Found is a name that the session knows only from outside.
type Found struct {
	Name   string
	Source string // where it was read
	Ago    time.Duration
	// Unsure: more names came from outside than are kept, or the text is not
	// read yet, so this one may have been among them.
	Unsure bool
}

// New returns an empty memory.
func New() *Memory {
	key := make([]byte, 32)
	_, _ = rand.Read(key) // never fails
	return &Memory{Now: time.Now, Wait: MaxWait, mac: hmac.New(sha256.New, key), seed: maphash.MakeSeed(), sessions: map[string]*session{}}
}

// print is the fingerprint of a name in one session. The caller holds mu.
func (m *Memory) print(id, name string) print {
	m.mac.Reset()
	m.mac.Write([]byte(id))
	m.mac.Write([]byte{0})
	m.mac.Write([]byte(name))
	return print(binary.BigEndian.Uint64(m.mac.Sum(nil)))
}

// of returns a session, and drops the ones that nobody uses any more. The
// caller holds mu.
func (m *Memory) of(id string) *session {
	now := m.Now()
	s := m.sessions[id]
	if s != nil && now.Sub(s.last) <= keep {
		s.last = now
		return s
	}
	m.sweep()
	oldest := ""
	for k, o := range m.sessions {
		if oldest == "" || o.last.Before(m.sessions[oldest].last) {
			oldest = k
		}
	}
	if len(m.sessions) >= maxSessions {
		delete(m.sessions, oldest)
	}
	s = &session{last: now, command: map[print]seen{}, link: map[print]seen{}, fine: map[print]bool{}, typed: [2]map[print]bool{{}, {}}}
	m.sessions[id] = s
	return s
}

// Sweep forgets the sessions that had no call for a day.
func (m *Memory) Sweep() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sweep()
}

func (m *Memory) sweep() {
	for k, s := range m.sessions {
		if m.Now().Sub(s.last) > keep {
			delete(m.sessions, k)
		}
	}
}

// Unread says that a text came in that could not be read. Without an id the
// session is not known, so it may be any.
func (m *Memory) Unread(id string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if id != "" {
		at := seen{at: m.Now()}
		s := m.of(id)
		s.fullCommand, s.fullLink = &at, &at
		s.pass().full = true
		return
	}
	for _, s := range m.sessions {
		at := seen{at: m.Now()}
		s.fullCommand, s.fullLink = &at, &at
		s.pass().full = true
	}
}

func (s *session) label(source string) uint16 {
	for i, x := range s.sources {
		if x == source {
			return uint16(i)
		}
	}
	if len(s.sources) == maxSources {
		return maxSources - 1
	}
	if len(s.sources) == maxSources-1 {
		source = "text from outside"
	}
	s.sources = append(s.sources, source)
	return uint16(len(s.sources) - 1)
}

// Reading says that text from outside has arrived in a session. Calls of the
// session wait until the function that it returns has been called with it. all is
// false if there was more.
func (m *Memory) Reading(id string) func(source string, all bool, texts ...string) {
	m.mu.Lock()
	s := m.of(id)
	if s.reading++; s.reading == 1 {
		s.read = make(chan struct{})
	}
	m.mu.Unlock()
	return func(source string, all bool, texts ...string) {
		type name struct {
			name    string
			command bool
		}
		var names []name
		dup := map[name]bool{}
		for _, t := range texts {
			all = InText(t, func(n string, command bool) {
				x := name{n, command}
				if len(names) < 2*maxLinks && !dup[x] {
					dup[x] = true
					names = append(names, x)
				}
			}) && all && len(names) < 2*maxLinks
		}
		m.mu.Lock()
		defer m.mu.Unlock()
		if s.reading--; s.reading == 0 {
			close(s.read)
		}
		if len(names) == 0 && all {
			return
		}
		at := seen{s.label(source), m.Now()}
		if !all {
			s.fullCommand, s.fullLink = &at, &at
		}
		for _, n := range names {
			p := m.print(id, n.name)
			kind, full, most := s.link, &s.fullLink, maxLinks
			if n.command {
				kind, full, most = s.command, &s.fullCommand, maxNames
			}
			if _, ok := kind[p]; ok {
				continue // the first place counts
			}
			if len(kind) >= most {
				*full = &at
				continue
			}
			kind[p] = at
		}
	}
}

// Use counts names as the agent's own, unless it knows them from outside
// already: a package that it looks up itself, a repository that it has made.
func (m *Memory) Use(id string, names ...string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s := m.of(id)
	for _, n := range names {
		p := m.print(id, n)
		_, a := s.command[p]
		_, b := s.link[p]
		if !a && !b && s.fullCommand == nil && len(s.fine) < maxNames {
			s.fine[p] = true
		}
	}
}

// Typed remembers the words of the person.
func (m *Memory) Typed(id, prompt string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s := m.of(id)
	add := func(n string) {
		p := m.print(id, n)
		if s.typed[0][p] {
			return
		}
		if len(s.typed[0]) >= maxTyped {
			s.typed[1], s.typed[0] = s.typed[0], map[print]bool{}
		}
		s.typed[0][p] = true
	}
	// The end of a long prompt is where people write what they want.
	if len(prompt) > maxPrompt {
		prompt = prompt[len(prompt)-maxPrompt:]
		s.pass().full = true
	}
	m.typedText(id, prompt)
	InText(prompt, func(n string, _ bool) { add(n) })
	// Japanese and Chinese have no spaces, so a name ends where its letters do.
	for w := range strings.FieldsFuncSeq(prompt, func(r rune) bool { return r <= ' ' || r == ',' || r >= 0x80 }) {
		w = strings.TrimSuffix(w, "'s")
		if a, b, ok := strings.Cut(w, "+"); ok && !strings.Contains(w, "/") { // fastapi+uvicorn
			add(normal(a))
			add(normal(b))
		}
		if w = strings.Trim(w, around+"."); w == "" || len(w) > 2048 {
			continue
		}
		// Written as a package, as a repository, or as a link to either.
		for _, p := range []string{"npm", "conda", "go"} {
			for _, n := range target(p, w) {
				add(n)
			}
		}
		if _, v, ok := strings.Cut(w, "="); ok { // --package=name
			for _, n := range target("npm", v) {
				add(n)
			}
		}
		if !strings.Contains(w, "/") {
			continue
		}
		if i := strings.IndexAny(w, "?#"); i > 0 {
			w = w[:i]
		}
		if strings.Count(w, "/") == 2 && !strings.Contains(w, "//") { // github.com/acme/tool
			for _, n := range target("gh", w) {
				add(n)
			}
		}
		add(normal(w))
		_, page, link := strings.Cut(w, "://")
		parts := strings.Split(strings.Trim(cmp.Or(page, w), "/"), "/")
		for i, x := range parts {
			switch {
			case link && i == 0: // the host
			case strings.HasPrefix(x, "@") && i+1 < len(parts): // npmjs.com/package/@acme/tool
				add(normal(x + "/" + parts[i+1]))
			default: // react/zod, pypi.org/project/polars
				add(normal(x))
			}
		}
	}
}

// maxPrompt is how much of a prompt is read for names.
const maxPrompt = 256 << 10

// settle waits, at most as long as limit, until what the session has received
// is read. The caller holds mu, which is free in between.
func (m *Memory) settle(s *session, limit time.Duration) (late bool, waited time.Duration) {
	if s.reading == 0 {
		return false, 0
	}
	done := s.read
	m.mu.Unlock()
	start := time.Now()
	t := time.NewTimer(limit)
	select {
	case <-done:
	case <-t.C:
		late = true
	}
	t.Stop()
	waited = time.Since(start)
	m.mu.Lock()
	return late && s.reading > 0, waited
}

// Check returns the names that the session knows only from outside. The others
// count as the agent's own from now on, except those that may be the value of
// an option. all is false if the command names more: then one Found without a
// name stands for the rest, if anything came from outside.
//
// waited is how long it stood still for text that was being read.
func (m *Memory) Check(id string, names []Name, all bool) (out []Found, _ time.Duration) {
	if id == "" || len(names) == 0 && all {
		return nil, 0
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	s := m.of(id)
	late, waited := m.settle(s, m.Wait)
	now := m.Now()
	for _, n := range names {
		p := m.print(id, n.Name)
		if s.fine[p] || s.typed[0][p] || s.typed[1][p] {
			continue
		}
		// Who types "vite" wants "npm create vite" too.
		if of := strings.Replace(n.Name, "create-", "", 1); of != n.Name {
			if q := m.print(id, of); s.typed[0][q] || s.typed[1][q] {
				continue
			}
		}
		at, ok := s.command[p]
		if !ok {
			at, ok = s.link[p]
		}
		switch {
		case ok:
			out = append(out, Found{Name: n.Name, Source: s.sources[at.source], Ago: now.Sub(at.at)})
		case late, s.fullCommand != nil, s.fullLink != nil && strings.Contains(n.Name, "."): // an address
			out = append(out, Found{Name: n.Name, Unsure: true})
		case !n.Maybe && len(s.fine) < maxNames:
			s.fine[p] = true
		}
	}
	if !all && (len(s.command)+len(s.link) > 0 || late || s.fullCommand != nil || s.fullLink != nil) {
		out = append(out, Found{Unsure: true})
	}
	return out, waited
}

// Approve remembers a person's Yes for the rest of the session.
func (m *Memory) Approve(id string, names []string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s := m.of(id)
	for _, n := range names {
		if n != "" && len(s.fine) < 2*maxNames {
			s.fine[m.print(id, n)] = true
		}
	}
}
