// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/aiaiowe/sensor/internal/config"
	"github.com/aiaiowe/sensor/internal/help"
	"github.com/aiaiowe/sensor/internal/hook"
	"github.com/aiaiowe/sensor/internal/notice"
	"github.com/aiaiowe/sensor/internal/rules"
	"github.com/aiaiowe/sensor/internal/store"
)

const (
	contactUsage = "contact: use card, list, add NAME CARDFILE or remove NAME"
	askUsage     = "ask: use last, or reply FILE"
)

var errStopped = errors.New("stopped: nothing was written")

// person is whoever sits at the terminal. It is the terminal itself and not
// stdin and stdout, so that a program which runs these commands can neither
// answer the questions nor read what a contact wrote.
type person struct {
	in  *bufio.Reader
	out io.Writer
	st  notice.Style
}

func openPerson() (*person, func() error, error) {
	in, out := "/dev/tty", "/dev/tty"
	if runtime.GOOS == "windows" {
		in, out = "CONIN$", "CONOUT$"
	}
	r, err := os.OpenFile(in, os.O_RDWR, 0)
	if err != nil {
		return nil, nil, errors.New("run this yourself, in your own terminal: it asks questions that only a person may answer")
	}
	w, err := os.OpenFile(out, os.O_RDWR, 0)
	if err != nil {
		r.Close()
		return nil, nil, err
	}
	return &person{bufio.NewReader(r), w, notice.Style{Colour: terminal(w)}}, func() error { return errors.Join(r.Close(), w.Close()) }, nil
}

func (p *person) say(format string, a ...any) { fmt.Fprintf(p.out, format+"\n", a...) }

func (p *person) quote(s string) {
	for _, l := range notice.Quote(s) {
		p.say("  %s", l)
	}
}

func (p *person) question(prompt string) (string, error) {
	fmt.Fprint(p.out, prompt+" ")
	s, err := p.in.ReadString('\n')
	if err != nil {
		return "", errStopped
	}
	return strings.TrimSpace(s), nil
}

func (p *person) yes(prompt string) (bool, error) {
	s, err := p.question(prompt + " [y/N]")
	s = strings.ToLower(s)
	return s == "y" || s == "yes", err
}

// text asks for an optional short message.
func (p *person) text(prompt string) (string, error) {
	for {
		s, err := p.question(fmt.Sprintf("%s (up to %d characters, Enter for none):", prompt, help.MaxText))
		if err != nil {
			return "", err
		}
		if err := help.CheckText(s); err != nil {
			p.say("%v.", err)
			continue
		}
		return s, nil
	}
}

// helpSetup reads the shared flags and finds the state folder.
func helpSetup(name string, args []string) (*config.Config, help.Dir, []string, error) {
	fs := flag.NewFlagSet(name, flag.ExitOnError)
	cfg := fs.String("config", "", "config file (default ~/.aiaiowe/sensor.json)")
	fs.Parse(args)
	if *cfg == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return nil, "", nil, err
		}
		*cfg = filepath.Join(home, ".aiaiowe", "sensor.json")
	}
	c, err := config.Load(*cfg)
	return c, helpDir(*cfg), fs.Args(), err
}

func helpDir(cfgPath string) help.Dir { return help.Dir(filepath.Join(filepath.Dir(cfgPath), "help")) }

func cmdContact(args []string) error {
	_, dir, args, err := helpSetup("contact", args)
	if err != nil {
		return err
	}
	if len(args) == 1 && args[0] == "card" {
		k, err := dir.Key()
		if err != nil {
			return err
		}
		fmt.Print(k.Card().Armor())
		fmt.Fprintf(os.Stderr, "\nSend that card to your contact. Then, on a call, read them these four words:\n\n  %s\n\n", cardWords(k.Card()))
		return nil
	}
	p, done, err := openPerson()
	if err != nil {
		return err
	}
	defer done()
	return contact(p, dir, args)
}

func contact(p *person, dir help.Dir, args []string) error {
	switch {
	case len(args) == 0 || len(args) == 1 && args[0] == "list":
		cs, err := dir.Contacts()
		if err != nil {
			return err
		}
		if len(cs) == 0 {
			p.say("No contacts yet. Swap cards with someone you trust: aiaiowe-sensor contact card")
		}
		for _, c := range cs {
			p.say("%-32s  added %s", c.Name, c.Added.Local().Format("2006-01-02"))
		}
		return nil
	case len(args) == 3 && args[0] == "add":
		return addContact(p, dir, args[1], args[2])
	case len(args) == 2 && args[0] == "remove":
		ok, err := dir.Remove(args[1])
		if err != nil {
			return err
		}
		if !ok {
			return fmt.Errorf("contact: no contact called %s", notice.Printable(args[1], 40))
		}
		p.say("Removed. Files they already hold stay with them.")
		return nil
	}
	return errors.New(contactUsage)
}

// cardWords takes about a second and 256 MB on purpose. Tests replace it.
var cardWords = help.Card.Words

// addContact has the person type the words the contact reads out. Showing
// them first would invite a yes from someone who never made the call.
func addContact(p *person, dir help.Dir, name, path string) error {
	b, err := readSmall(path)
	if err != nil {
		return err
	}
	card, err := help.ParseCard(b)
	if err != nil {
		return err
	}
	if err := dir.CheckNew(name, card); err != nil {
		return err
	}
	p.say("Call %s, on a number you already had or in person. Ask them to run:\n\n  aiaiowe-sensor contact card\n\nand to read out the four words at the end, such as \"%s\".\n", name, help.ExampleWords)
	typed, err := p.question("Type the four words:")
	if err != nil {
		return err
	}
	if help.IsExample(typed) {
		return errors.New("contact: that is the example. Type the four words your contact reads out")
	}
	if !help.SameWords(typed, cardWords(card)) {
		return errors.New("contact: those words do not match this card. Try again. If they still differ, someone may have swapped the card on its way to you, so do not use it")
	}
	if err := dir.Add(name, card); err != nil {
		return err
	}
	p.say("%s  %s is a contact. They must add your card too.", p.st.Good("ADDED"), name)
	return nil
}

func readSmall(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, help.MaxFile+1))
	if err == nil && len(b) > help.MaxFile {
		err = errors.New("that file is too big to be a card or a help file")
	}
	return b, err
}

func cmdAsk(args []string) error {
	c, dir, args, err := helpSetup("ask", args)
	if err != nil {
		return err
	}
	if len(args) == 0 {
		return errors.New(askUsage)
	}
	p, done, err := openPerson()
	if err != nil {
		return err
	}
	defer done()
	switch {
	case len(args) == 1 && args[0] == "last":
		var l help.Local
		if u, err := user.Current(); err == nil {
			l.User = filepath.Base(strings.ReplaceAll(u.Username, `\`, "/"))
		}
		l.Computer, _ = os.Hostname()
		return askLast(p, dir, c.EvidenceLog, ".", l, time.Now())
	case len(args) == 2 && args[0] == "reply":
		return readReply(p, dir, args[1], time.Now())
	}
	return errors.New(askUsage)
}

// lastBlock is the newest denied tool call that check did not make.
func lastBlock(path string) (*help.Block, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var last *help.Block
	r := bufio.NewReader(f)
	for {
		line, err := r.ReadBytes('\n')
		if errors.Is(err, io.EOF) {
			break // a partial last line is a write in progress
		}
		if err != nil {
			return nil, err
		}
		var rec store.Record
		var body struct {
			Input    *hook.Input `json:"input"`
			Hits     []rules.Hit `json:"hits"`
			Decision string      `json:"decision"`
			Hosts    []string    `json:"dest_hosts"`
		}
		if json.Unmarshal(line, &rec) != nil || json.Unmarshal(rec.Body, &body) != nil ||
			body.Decision != "deny" || body.Input == nil || body.Input.ToolName == "" || body.Input.SessionID == checkSession {
			continue
		}
		last = &help.Block{Time: rec.Time, Input: *body.Input, Hits: body.Hits, Hosts: body.Hosts, Decision: body.Decision}
	}
	if last == nil {
		return nil, errors.New("ask: nothing has been blocked yet")
	}
	return last, nil
}

func askLast(p *person, dir help.Dir, evidence, outDir string, l help.Local, now time.Time) error {
	cs, err := dir.Contacts()
	if err != nil {
		return err
	}
	if len(cs) == 0 {
		return errors.New("ask: you have no contacts yet. Swap cards first: aiaiowe-sensor contact card")
	}
	b, err := lastBlock(evidence)
	if err != nil {
		return err
	}
	r := help.NewReport(*b, l, version, runtime.GOOS, now)
	command, file, refused := b.Optional(l)

	p.say("Last blocked call, %s:", b.Time.Local().Format("2006-01-02 15:04:05"))
	showReport(p, r, false)

	p.say("\nWho do you want to ask? Two people are better than one.")
	for i, c := range cs {
		p.say("  %d  %s", i+1, c.Name)
	}
	to, err := choose(p, cs)
	if err != nil {
		return err
	}
	if r.Question, err = p.text("\nYour question"); err != nil {
		return err
	}
	r.Question = l.Redact(r.Question, nil)
	if err := help.CheckText(r.Question); err != nil {
		return err
	}
	switch {
	case refused != "":
		p.say("\nThe command stays here: %s.", refused)
	case command != "":
		p.say("\nThe command is left out unless you add it. This is how it would be sent:")
		p.quote(command)
		if ok, err := p.yes("Add it? Check it for anything private first."); err != nil {
			return err
		} else if ok {
			r.Command = command
		}
	}
	if file != "" {
		p.say("\nThe file path is left out unless you add it. This is how it would be sent:")
		p.quote(file)
		if ok, err := p.yes("Add it?"); err != nil {
			return err
		} else if ok {
			r.File = file
		}
	}

	names := make([]string, len(to))
	for i, c := range to {
		names[i] = c.Name
	}
	p.say("\nThis is everything %s will see. Once sent, you cannot take it back.", strings.Join(names, ", "))
	showReport(p, r, true)
	s, err := p.question("\nType yes to write the files:")
	if err != nil {
		return err
	}
	if !strings.EqualFold(s, "yes") {
		return errStopped
	}
	files, err := dir.Ask(r, b.Time, to, now)
	if err != nil {
		return err
	}
	p.say("")
	for i, f := range files {
		path := filepath.Join(outDir, fmt.Sprintf("ask-%s-%s.aiaiowe", r.ID[:8], names[i]))
		if err := help.WriteNew(path, f); err != nil {
			return err
		}
		p.say("%s  %s  only %s can open it", p.st.Good("WROTE"), path, names[i])
	}
	p.say("\nSend each file by mail or chat. They open it with: aiaiowe-sensor answer FILE\nThe call stays blocked, whatever they say.")
	return nil
}

func choose(p *person, cs []help.Contact) ([]help.Contact, error) {
	for {
		s, err := p.question("Numbers, such as 1 2:")
		if err != nil {
			return nil, err
		}
		var to []help.Contact
		var seen []int
		ok := true
		for _, w := range strings.FieldsFunc(s, func(r rune) bool { return r == ' ' || r == ',' }) {
			n, err := strconv.Atoi(w)
			if err != nil || n < 1 || n > len(cs) {
				ok = false
				break
			}
			if !slices.Contains(seen, n) {
				seen = append(seen, n)
				to = append(to, cs[n-1])
			}
		}
		if ok && len(to) > 0 {
			return to, nil
		}
		p.say("Type one or more numbers from the list.")
	}
}

// showReport prints every field, for the person who sends a report and the
// one who receives it. Everything in it is quoted as someone else's text.
func showReport(p *person, r *help.Report, all bool) {
	line := func(label, s string) {
		if s != "" {
			for i, l := range notice.Quote(s) {
				if i > 0 {
					label = ""
				}
				p.say("  %-9s %s", label, l)
			}
		}
	}
	line("Decision", r.Decision)
	for _, x := range r.Rules {
		line("Rule", fmt.Sprintf("%s (severity %d)", x.ID, x.Severity))
		if d, ok := rules.Registry[x.ID]; ok {
			p.say("  %-9s %s", "", d.Reason) // our own text, from this binary
		}
	}
	line("Tool", r.Tool)
	line("Host", strings.Join(r.Hosts, "\n"))
	line("Package", strings.Join(r.Packages, "\n"))
	line("Command", r.Command)
	line("File", r.File)
	if all {
		line("Question", r.Question)
		line("Sensor", r.Sensor+" on "+r.OS)
		line("Report", r.ID+" ("+r.V+")")
		p.say("  %-9s %s to %s", "Valid", r.Created.Local().Format("2006-01-02 15:04"), r.Expires.Local().Format("2006-01-02 15:04"))
	}
}

func cmdAnswer(args []string) error {
	_, dir, args, err := helpSetup("answer", args)
	if err != nil {
		return err
	}
	if len(args) != 1 {
		return errors.New("answer: use answer FILE")
	}
	p, done, err := openPerson()
	if err != nil {
		return err
	}
	defer done()
	return answer(p, dir, args[0], ".", time.Now())
}

func answer(p *person, dir help.Dir, path, outDir string, now time.Time) error {
	b, err := readSmall(path)
	if err != nil {
		return err
	}
	k, err := dir.Key()
	if err != nil {
		return err
	}
	cs, err := dir.Contacts()
	if err != nil {
		return err
	}
	from, r, body, err := k.OpenReport(b, cs, now)
	if err != nil {
		return err
	}
	p.say("%s asks about a call their sensor stopped. Lines with a bar are text from\ntheir machine. Do not run any of it, and do not paste it into an AI agent.\n", from.Name)
	showReport(p, r, true)
	p.say("\nWhat do you think?\n  1  %s\n  2  %s\n  3  %s", help.Fine, help.Bad, help.NotSure)
	opinion := ""
	for opinion == "" {
		s, err := p.question("1, 2 or 3:")
		if err != nil {
			return err
		}
		opinion = map[string]string{"1": help.Fine, "2": help.Bad, "3": help.NotSure}[s]
	}
	text, err := p.text("\nWhy?")
	if err != nil {
		return err
	}
	reply, err := help.NewAnswer(r, body, opinion, text, now)
	if err != nil {
		return err
	}
	sealed, err := k.Seal(from.Card, reply)
	if err != nil {
		return err
	}
	out := filepath.Join(outDir, fmt.Sprintf("answer-%s.aiaiowe", r.ID[:8]))
	if err := help.WriteNew(out, sealed); err != nil {
		return err
	}
	p.say("\n%s  %s  only %s can open it\n\nSend it back to them. They read it with: aiaiowe-sensor ask reply FILE", p.st.Good("WROTE"), out, from.Name)
	return nil
}

func readReply(p *person, dir help.Dir, path string, now time.Time) error {
	b, err := readSmall(path)
	if err != nil {
		return err
	}
	from, a, q, err := dir.OpenAnswer(b, now)
	if err != nil {
		return err
	}
	p.say("You asked about this call, blocked %s:", q.Blocked.Local().Format("2006-01-02 15:04:05"))
	showReport(p, &q.Report, true)
	word := p.st.Warn(strings.ToUpper(a.Opinion))
	switch a.Opinion {
	case help.Fine:
		word = p.st.Good(strings.ToUpper(a.Opinion))
	case help.Bad:
		word = p.st.Bad(strings.ToUpper(a.Opinion))
	}
	p.say("\n%s says: %s", from.Name, word)
	if a.Text != "" {
		p.quote(a.Text)
	}
	p.say("\nThis is an opinion. The call is still blocked, and nothing on this machine changed.")
	return nil
}
