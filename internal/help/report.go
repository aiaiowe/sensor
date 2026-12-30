// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package help

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/aiaiowe/sensor/internal/hook"
	"github.com/aiaiowe/sensor/internal/intel"
	"github.com/aiaiowe/sensor/internal/rules"
)

const (
	reportV = "aiaiowe.help.v0"
	answerV = "aiaiowe.help-answer.v0"
	// Life is how long a report can be answered, and how long the asker's
	// own copy is kept.
	Life = 7 * 24 * time.Hour
	// skew allows for a sender whose clock is a little ahead.
	skew = time.Hour

	MaxText    = 280
	maxCommand = 2048
	maxField   = 300
	maxList    = 32
)

// Rule is one rule that fired.
type Rule struct {
	ID       string `json:"id"`
	Severity int    `json:"severity"`
}

// Report is everything a contact is told about one blocked call. There is no
// field for a prompt, file contents, the working folder, or the name of the
// session, user, company or computer.
type Report struct {
	V        string    `json:"v"`
	ID       string    `json:"id"`
	Created  time.Time `json:"created"`
	Expires  time.Time `json:"expires"`
	Decision string    `json:"decision"`
	Rules    []Rule    `json:"rules"`
	Tool     string    `json:"tool"`
	Hosts    []string  `json:"hosts,omitempty"`
	Packages []string  `json:"packages,omitempty"`
	Sensor   string    `json:"sensor"`
	OS       string    `json:"os"`
	Question string    `json:"question,omitempty"`
	Command  string    `json:"command,omitempty"`
	File     string    `json:"file,omitempty"`
}

// Block is a denied call as the local evidence log holds it.
type Block struct {
	Time     time.Time
	Input    hook.Input
	Hits     []rules.Hit
	Hosts    []string
	Decision string
}

func (b Block) inputText(key string) string {
	var in map[string]any
	_ = json.Unmarshal(b.Input.ToolInput, &in)
	s, _ := in[key].(string)
	return s
}

// NewReport takes from a block only what may leave without being asked for.
func NewReport(b Block, l Local, version, goos string, now time.Time) *Report {
	now = now.UTC().Truncate(time.Minute)
	var id [16]byte
	rand.Read(id[:])
	r := &Report{V: reportV, ID: hex.EncodeToString(id[:]), Created: now, Expires: now.Add(Life),
		Decision: b.Decision, Tool: cut(l.Redact(b.Input.ToolName, nil), maxField), Sensor: version, OS: goos}
	for _, h := range b.Hits {
		if len(r.Rules) < maxList && !slices.ContainsFunc(r.Rules, func(x Rule) bool { return x.ID == h.RuleID }) {
			r.Rules = append(r.Rules, Rule{h.RuleID, h.Severity})
		}
	}
	for _, h := range b.Hosts {
		if h = cut(rules.RedactSecrets(Host(h), gone), maxField); len(r.Hosts) < maxList && !slices.Contains(r.Hosts, h) {
			r.Hosts = append(r.Hosts, h)
		}
	}
	cmd := b.inputText("command")
	for _, p := range append(intel.PackagesInCommand(cmd), intel.ExtensionsInCommand(cmd)...) {
		s := p.Ecosystem + ":" + p.Name
		if p.Version != "" {
			s += "@" + p.Version
		}
		if s = cut(rules.RedactSecrets(s, gone), maxField); len(r.Packages) < maxList && !slices.Contains(r.Packages, s) {
			r.Packages = append(r.Packages, s)
		}
	}
	return r
}

// Optional returns the redacted command and file path of a block, for the
// person to add if they choose. refused says why a command may not be added.
func (b Block) Optional(l Local) (command, file, refused string) {
	file = b.inputText("file_path")
	if file == "" {
		file = b.inputText("notebook_path")
	}
	file = cut(l.Redact(file, nil), maxField)
	raw := b.inputText("command")
	if raw != "" && slices.ContainsFunc(b.Hits, func(h rules.Hit) bool { return h.RuleID == rules.SecretInToolInput }) {
		return "", file, "it holds a secret"
	}
	hosts := b.Hosts
	if len(hosts) == 0 {
		// The record of a call to an MCP server leaves them out.
		hosts = rules.HostsInCommand(raw)
	}
	return cut(l.Redact(raw, hosts), maxCommand), file, ""
}

func cut(s string, limit int) string {
	r := []rune(strings.ToValidUTF8(s, "?"))
	if len(r) <= limit {
		return string(r)
	}
	const mark = " [cut]"
	return string(r[:limit-len(mark)]) + mark
}

// CheckText refuses a question or an answer that is too long.
func CheckText(s string) error {
	if utf8.RuneCountInString(s) > MaxText {
		return fmt.Errorf("that is %d characters, and the limit is %d", utf8.RuneCountInString(s), MaxText)
	}
	return nil
}

func marshal(v any) ([]byte, error) {
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	err := e.Encode(v)
	return b.Bytes(), err
}

func unmarshal(b []byte, v any) error {
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		return err
	}
	if _, err := d.Token(); !errors.Is(err, io.EOF) {
		return errors.New("text after the message")
	}
	return nil
}

// Body is the exact bytes that are signed and sealed.
func (r *Report) Body() ([]byte, error) { return marshal(r) }

var reID = regexp.MustCompile(`^[0-9a-f]{32}$`)

func (r *Report) check(now time.Time) error {
	if r.V != reportV || !reID.MatchString(r.ID) || r.Tool == "" || len(r.Rules) == 0 || len(r.Rules) > maxList || len(r.Hosts) > maxList || len(r.Packages) > maxList {
		return errors.New("this report is not in a form this version understands")
	}
	if err := CheckText(r.Question); err != nil {
		return err
	}
	return checkDates(r.Created, r.Expires, now)
}

func checkDates(created, expires, now time.Time) error {
	if created.After(now.Add(skew)) || expires.Sub(created) > Life {
		return errors.New("this file has an impossible date")
	}
	if !now.Before(expires) {
		return errors.New("this file is more than 7 days old and can no longer be opened")
	}
	return nil
}

// OpenReport opens a question from a contact.
func (k *Key) OpenReport(file []byte, contacts []Contact, now time.Time) (Contact, *Report, []byte, error) {
	from, body, err := k.Open(file, contacts)
	if err != nil {
		return Contact{}, nil, nil, err
	}
	var r Report
	if err := unmarshal(body, &r); err != nil {
		if unmarshal(body, new(Answer)) == nil {
			return Contact{}, nil, nil, errors.New("this is an answer to a question you asked. Read it with: aiaiowe-sensor ask reply FILE")
		}
		return Contact{}, nil, nil, errors.New("this report is not in a form this version understands")
	}
	return from, &r, body, r.check(now)
}

// Opinions a contact can give.
const (
	Fine    = "looks fine"
	Bad     = "looks bad"
	NotSure = "not sure"
)

// Answer is a contact's opinion on one exact report.
type Answer struct {
	V       string    `json:"v"`
	Report  string    `json:"report"`
	Hash    string    `json:"hash"`
	Created time.Time `json:"created"`
	Opinion string    `json:"opinion"`
	Text    string    `json:"text,omitempty"`
}

// NewAnswer answers the report whose signed bytes are body.
func NewAnswer(r *Report, body []byte, opinion, text string, now time.Time) ([]byte, error) {
	if err := CheckText(text); err != nil {
		return nil, err
	}
	h := sha256.Sum256(body)
	return marshal(Answer{V: answerV, Report: r.ID, Hash: hex.EncodeToString(h[:]), Created: now.UTC().Truncate(time.Minute), Opinion: opinion, Text: text})
}

// Asked is the asker's own record of a question, so that an answer can be
// matched to it.
type Asked struct {
	Report  Report    `json:"report"`
	Hash    string    `json:"hash"`
	Blocked time.Time `json:"blocked"`
	To      [][]byte  `json:"to"` // signing keys
}

// Asked lists questions that can still be answered, and deletes the rest.
func (d Dir) Asked(now time.Time) ([]Asked, error) {
	var as []Asked
	if err := d.load("asked.json", &as); err != nil {
		return nil, err
	}
	n := len(as)
	as = slices.DeleteFunc(as, func(a Asked) bool { return !now.Before(a.Report.Expires) })
	if len(as) == n {
		return as, nil
	}
	return as, d.save("asked.json", as)
}

// Ask seals r for each person and records it. files matches to by position.
func (d Dir) Ask(r *Report, blocked time.Time, to []Contact, now time.Time) (files [][]byte, err error) {
	k, err := d.Key()
	if err != nil {
		return nil, err
	}
	body, err := r.Body()
	if err != nil {
		return nil, err
	}
	h := sha256.Sum256(body)
	a := Asked{Report: *r, Hash: hex.EncodeToString(h[:]), Blocked: blocked}
	for _, c := range to {
		f, err := k.Seal(c.Card, body)
		if err != nil {
			return nil, err
		}
		files = append(files, f)
		a.To = append(a.To, c.Sign)
	}
	as, err := d.Asked(now)
	if err != nil {
		return nil, err
	}
	return files, d.save("asked.json", append(as, a))
}

// OpenAnswer opens a contact's answer and finds the question it belongs to.
func (d Dir) OpenAnswer(file []byte, now time.Time) (Contact, *Answer, *Asked, error) {
	fail := func(err error) (Contact, *Answer, *Asked, error) { return Contact{}, nil, nil, err }
	k, err := d.Key()
	if err != nil {
		return fail(err)
	}
	cs, err := d.Contacts()
	if err != nil {
		return fail(err)
	}
	from, body, err := k.Open(file, cs)
	if err != nil {
		return fail(err)
	}
	var a Answer
	if err := unmarshal(body, &a); err != nil {
		if unmarshal(body, new(Report)) == nil {
			return fail(errors.New("this is a question from a contact. Open it with: aiaiowe-sensor answer FILE"))
		}
		return fail(errors.New("this answer is not in a form this version understands"))
	}
	if a.V != answerV || !slices.Contains([]string{Fine, Bad, NotSure}, a.Opinion) || CheckText(a.Text) != nil {
		return fail(errors.New("this answer is not in a form this version understands"))
	}
	as, err := d.Asked(now)
	if err != nil {
		return fail(err)
	}
	for i := range as {
		q := &as[i]
		if q.Report.ID == a.Report && q.Hash == a.Hash && slices.ContainsFunc(q.To, func(s []byte) bool { return bytes.Equal(s, from.Sign) }) {
			return from, &a, q, nil
		}
	}
	return fail(fmt.Errorf("%s answered a question you did not ask them in the last 7 days, so nothing is shown", from.Name))
}
