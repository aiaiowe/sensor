// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package origin

import (
	"encoding/json"
	"hash/maphash"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// This file follows what goes from one MCP server to another through the agent
// (docs/mcp-servers.md). It only takes notes: nothing here asks or refuses.

const (
	maxPlaces  = 128
	maxAddress = 254  // bytes, as in a mail
	maxRuns    = 8192 // of a session
	runWords   = 5
	runEvery   = 4 // one run in so many is kept
	maxPassed  = 32
	// PassedWait is shorter than MaxWait, because a note is not worth a pause,
	// and Claude Code waits for it. An answer of a megabyte is read in time.
	PassedWait = 50 * time.Millisecond
)

// Place is where a text came from.
type Place struct {
	Name   string // the label of an MCP server, or words for another place
	Source string // where Claude Code found the server's definition, if it says so
	MCP    bool
}

func (p Place) String() string {
	if p.Source != "" {
		return p.Source + ":" + p.Name
	}
	return p.Name
}

// same: one of the two events may not say where the server was defined.
func (p Place) same(q Place) bool {
	return p.MCP == q.MCP && p.Name == q.Name && (p.Source == q.Source || p.Source == "" || q.Source == "")
}

// Kinds of a Passed.
const (
	FromServer  = "other_server" // first met in an answer of another MCP server
	FromOutside = "outside"      // first met in other text from outside
	FromNowhere = "unknown"      // met nowhere that the sensor reads
)

// Passed is an address in a call to an MCP server that the person did not type
// and that the server itself did not bring up.
type Passed struct {
	Address string `json:"address"`
	Kind    string `json:"kind"`
	From    string `json:"from,omitempty"`
	// Alone: the field holds nothing but addresses.
	Alone bool `json:"alone,omitempty"`
}

// Note is what one call hands to an MCP server. An empty one says that the
// call was looked at.
type Note struct {
	To        string   `json:"to"`
	Addresses []Passed `json:"addresses,omitempty"`
	// TextFrom are other servers whose text stands in the call.
	TextFrom []string `json:"text_from,omitempty"`
	// Unsure: there was more than is kept or read.
	Unsure bool `json:"unsure,omitempty"`
}

// Question reports whether the call would have drawn a question, if this check
// asked any.
func (n *Note) Question() bool {
	return slices.ContainsFunc(n.Addresses, func(p Passed) bool {
		return p.Alone && p.Kind == FromServer && !strings.HasPrefix(p.Address, webPrefix)
	})
}

// webPrefix marks the host of a web address.
const webPrefix = "//"

type passed struct {
	places []Place
	met    map[print]seen // addresses, by where they were met first
	typed  map[print]bool
	noted  map[print]bool
	runs   map[uint64]uint16 // runs of words, by server
	own    map[uint64]bool   // runs of words that the person typed
	full   bool
}

func (s *session) pass() *passed {
	if s.passed == nil {
		s.passed = &passed{met: map[print]seen{}, typed: map[print]bool{}, noted: map[print]bool{}, runs: map[uint64]uint16{}, own: map[uint64]bool{}}
	}
	return s.passed
}

func (p *passed) place(q Place) (uint16, bool) {
	if i := slices.Index(p.places, q); i >= 0 {
		return uint16(i), true
	}
	if len(p.places) >= maxPlaces {
		p.full = true
		return 0, false
	}
	p.places = append(p.places, q)
	return uint16(len(p.places) - 1), true
}

// Met remembers the addresses in texts from a place and, if it is an MCP
// server, some of the runs of words. all is false if there was more.
func (m *Memory) Met(id string, from Place, all bool, texts ...string) {
	var as []string
	var rs []uint64
	dup := map[string]bool{}
	for _, t := range texts {
		t = plain(t)
		addresses(t, func(a string) {
			if !dup[a] && len(as) <= maxLinks {
				dup[a] = true
				as = append(as, a)
			}
		})
		if from.MCP {
			rs = m.runs(rs, t)
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	p := m.of(id).pass()
	if !all || len(rs) > maxRuns {
		p.full = true
	}
	if len(as) == 0 && len(rs) == 0 {
		return
	}
	at, ok := p.place(from)
	if !ok {
		return
	}
	for _, a := range as {
		k := m.print(id, "address\x00"+a)
		if _, ok := p.met[k]; ok {
			continue // the first place counts
		}
		if len(p.met) >= maxLinks {
			p.full = true
			break
		}
		p.met[k] = seen{at, m.Now()}
	}
	for _, r := range rs {
		if _, ok := p.runs[r]; !ok && len(p.runs) < maxRuns {
			p.runs[r] = at
		} else if !ok {
			p.full = true
			break
		}
	}
}

// typedText remembers the addresses and runs of words that the person typed.
// The caller holds mu.
func (m *Memory) typedText(id, text string) {
	p := m.of(id).pass()
	addresses(text, func(a string) {
		k := m.print(id, "address\x00"+a)
		if len(p.typed) < maxTyped {
			p.typed[k] = true
		} else if !p.typed[k] {
			p.full = true
		}
	})
	rs := m.runs(nil, text)
	if len(rs) > maxRuns {
		p.full = true // the rest of the text was not looked at
	}
	for _, r := range rs {
		if len(p.own) < maxRuns {
			p.own[r] = true
		} else if !p.own[r] {
			p.full = true
			break
		}
	}
}

// Pass looks at the input of a call to an MCP server. Each address, and each
// pair of servers, is noted once in a session, as a Yes would settle it.
func (m *Memory) Pass(id string, to Place, input json.RawMessage) *Note {
	n := &Note{To: to.String()}
	var v any
	if json.Unmarshal(input, &v) != nil {
		n.Unsure = true
		return n
	}
	// An address counts as alone if it is alone in any field.
	alone, order := map[string]bool{}, []string{}
	var rs []uint64
	eachText(v, func(t string) {
		a := aloneIn(t)
		addresses(t, func(x string) {
			if _, ok := alone[x]; !ok {
				order = append(order, x)
			}
			alone[x] = alone[x] || a
		})
		if d := digits(t); d != "" {
			if _, ok := alone["+"+d]; !ok {
				order = append(order, "+"+d)
			}
			alone["+"+d] = true
		}
		rs = m.runs(rs, t)
	})
	if id == "" {
		n.Unsure = true
		return n
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	s := m.of(id)
	late, _ := m.settle(s, min(m.Wait, PassedWait))
	p := s.pass()
	n.Unsure = late || p.full
	for _, a := range order {
		k := m.print(id, "address\x00"+a)
		if p.typed[k] || p.noted[k] {
			continue
		}
		at, ok := p.met[k]
		if ok && p.places[at.source].same(to) {
			continue
		}
		x := Passed{Address: a, Kind: FromNowhere, Alone: alone[a]}
		if ok {
			x.Kind, x.From = FromOutside, p.places[at.source].String()
			if p.places[at.source].MCP {
				x.Kind = FromServer
			}
		} else if strings.HasPrefix(a, webPrefix) || bare(v, a) {
			continue // an agent knows many sites, and a bare number may be any ID
		}
		if len(n.Addresses) >= maxPassed || len(p.noted) >= maxNames {
			n.Unsure = true
			break
		}
		p.noted[k] = true
		n.Addresses = append(n.Addresses, x)
	}
	for _, r := range rs {
		at, ok := p.runs[r]
		if !ok || p.own[r] || p.places[at].same(to) {
			continue
		}
		from := p.places[at].String()
		k := m.print(id, "text\x00"+from+"\x00"+n.To)
		if !p.noted[k] && len(p.noted) < maxNames {
			p.noted[k] = true
			n.TextFrom = append(n.TextFrom, from)
		}
	}
	return n
}

// bare: the number stands in the call only without its plus sign.
func bare(v any, a string) (is bool) {
	if a[0] != '+' {
		return false
	}
	is = true
	eachText(v, func(t string) {
		addresses(t, func(x string) { is = is && x != a })
	})
	return is
}

// eachText walks through the texts of an input, the names of fields included:
// {"to": {"jo@acme.example": "Jo"}}.
func eachText(v any, f func(string)) {
	switch v := v.(type) {
	case string:
		f(v)
	case []any:
		for _, x := range v {
			eachText(x, f)
		}
	case map[string]any:
		for k, x := range v {
			if strings.Contains(k, "@") {
				f(k)
			}
			eachText(x, f)
		}
	}
}

// digits is a phone number that a field holds without its plus sign.
func digits(t string) string {
	t = strings.TrimSpace(t)
	if len(t) < 10 || len(t) > 15 || strings.Trim(t, "0123456789") != "" {
		return ""
	}
	return t
}

// addresses finds mail addresses, phone numbers with a country code, and the
// hosts of web addresses, each in one spelling.
func addresses(t string, found func(string)) {
	for i := 0; i < len(t); i++ {
		switch t[i] {
		case '@':
			a, b := i, i+1
			for a > 0 && i-a < maxAddress && (mailByte(t[a-1]) || strings.IndexByte("+%'!#$&*=?^`{|}~", t[a-1]) >= 0) {
				a--
			}
			for b < len(t) && b-i < maxAddress && mailByte(t[b]) {
				b++
			}
			name, host := strings.TrimLeft(t[a:i], "'`*{|=&?.%"), strings.TrimRight(t[i+1:b], ".-_")
			if _, x, ok := strings.Cut(name, "="); ok { // ?to=jo@acme.example
				name = x
			}
			dot := strings.LastIndexByte(host, '.')
			if name == "" || name == "git" || dot <= 0 || len(host)-dot < 3 || strings.ContainsAny(host[dot+1:], "0123456789") && !strings.HasPrefix(host[dot+1:], "xn--") {
				continue
			}
			if login(t[:a], len(name) < i-a) {
				continue
			}
			found(strings.ToLower(name + "@" + host))
		case ':':
			if !strings.HasPrefix(t[i:], "://") {
				continue
			}
			h := t[i+3:]
			if j := strings.IndexFunc(h[:min(len(h), 512)], func(r rune) bool { return r <= ' ' || strings.ContainsRune("/\\?#\"'<>()[]{},;`|", r) }); j >= 0 {
				h = h[:j]
			}
			i += 2 + len(h) // a name and password in it are no mail address
			h = h[strings.LastIndexByte(h, '@')+1:]
			h, _, _ = strings.Cut(h, ":")
			if h = strings.ToLower(strings.TrimRight(h, ".*_")); strings.Contains(h, ".") && len(h) <= maxAddress && utf8.ValidString(h) {
				found(webPrefix + h)
			}
		case '+':
			if i > 0 && (mailByte(t[i-1]) || t[i-1] == '+') {
				continue
			}
			n := []byte{'+'}
			for j := i + 1; j < len(t) && j-i < 32; j++ {
				if strings.HasPrefix(t[j:], "(0)") { // +44 (0)20
					j += 2
				} else if c := t[j]; c >= '0' && c <= '9' {
					n = append(n, c)
				} else if strings.IndexByte(" -.()", c) < 0 {
					break
				}
			}
			if len(n) >= 9 && len(n) <= 16 && n[1] != '0' {
				found(string(n))
			}
		}
	}
}

// login reports whether what stands before the name of an address makes it the
// password of a login, as in user:password@host or db://user:pass/word@host.
// cut: the name was the value in name=value.
func login(before string, cut bool) bool {
	before = before[max(0, len(before)-512):]
	before = before[strings.LastIndexAny(before, " \t\r\n\"'`<>()[]{},;|")+1:]
	label, _, ok := strings.Cut(before, ":")
	if !ok || cut || label == "" {
		return false
	}
	return !slices.Contains([]string{"mailto", "mail", "email", "e-mail", "to", "cc", "bcc", "from", "reply-to", "sender", "recipient", "contact", "sip", "xmpp"}, strings.ToLower(label))
}

// mailByte is a byte of a mail address, other alphabets included.
func mailByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '-' || c == '_' || c >= 0x80
}

// aloneIn reports whether a text is nothing but addresses, with or without the
// names of people: "Doe, Jo" <jo@acme.example>, +44 20 7946 0000.
func aloneIn(t string) bool {
	if len(t) > 64<<10 {
		return false
	}
	some := false
	waiting := false // for the address of a name
	for part := range strings.FieldsFuncSeq(t, func(r rune) bool { return r == ',' || r == ';' || r == '\n' }) {
		if part = strings.TrimSpace(part); part == "" {
			continue
		}
		if a, b, ok := strings.Cut(part, "<"); ok && strings.HasSuffix(b, ">") && len(a) <= 100 {
			part = strings.TrimSuffix(b, ">")
			waiting = false
		} else if waiting {
			return false
		}
		n := 0
		addresses(part, func(string) { n++ })
		switch {
		case n == 0 && len(part) <= 60 && !strings.ContainsAny(part, ".!?"):
			waiting = true
		case n != 1, strings.ContainsFunc(part, unicode.IsSpace) && !strings.HasPrefix(part, "+"):
			return false
		default:
			some = true
		}
	}
	return some && !waiting
}

// runs adds the fingerprints of some of the runs of five words in a text. Which
// ones depends only on the words, so the same run is picked on both sides.
func (m *Memory) runs(to []uint64, t string) []uint64 {
	var last [runWords]uint64
	n, long := 0, 0
	for i := 0; i < len(t) && len(to) <= maxRuns; {
		r, size := utf8.DecodeRuneInString(t[i:])
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) {
			i += size
			continue
		}
		j := i
		for j < len(t) {
			if r, size = utf8.DecodeRuneInString(t[j:]); !unicode.IsLetter(r) && !unicode.IsDigit(r) {
				break
			}
			j += size
		}
		w := maphash.String(m.seed, strings.ToLower(t[i:j]))
		if long++; j-i < 3 || w == last[runWords-1] {
			long = 0 // short words and repeats say little
		}
		i = j
		copy(last[:], last[1:])
		last[runWords-1] = w
		if n++; n < runWords || long == 0 {
			continue
		}
		h := uint64(0)
		for _, x := range last {
			h = (h<<7 | h>>57) * 0x9e3779b97f4a7c15
			h ^= x
		}
		if h%runEvery == 0 {
			to = append(to, h)
		}
	}
	return to
}
