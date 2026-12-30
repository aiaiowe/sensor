// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"

	"github.com/aiaiowe/sensor/internal/notice"
	"github.com/aiaiowe/sensor/internal/origin"
	"github.com/aiaiowe/sensor/internal/tuning"
)

// cmdServers counts the notes about what went from one MCP server to another
// (docs/mcp-servers.md).
func cmdServers(args []string) error {
	fs := flag.NewFlagSet("servers", flag.ExitOnError)
	cfg := fs.String("config", "", "config file (default ~/.aiaiowe/sensor.json)")
	show := fs.Bool("show", false, "also list the addresses and servers, newest last")
	usageText(fs, `aiaiowe-sensor servers: count what the agent handed from one MCP server to another.
It reads the evidence log, changes nothing and sends nothing. It prints only
numbers. With -show it prints addresses from your work, so run that in your own
terminal: if an agent runs it, they go to its model provider.
`)
	var s span
	fs.Func("since", "only calls from this day or time on, such as 2026-12-26 or 2026-12-26T16:54", when(&s.since))
	fs.Func("until", "only calls before this day or time", when(&s.until))
	fs.Parse(args)
	if fs.NArg() > 0 {
		return fmt.Errorf("servers: unexpected %q", fs.Arg(0))
	}
	c, err := loadConfig(*cfg)
	if err != nil {
		return err
	}
	return servers(os.Stdout, c.EvidenceLog, *show, s)
}

func servers(w io.Writer, log string, show bool, s span) error {
	var calls, asks, unsure, texts int
	kinds := map[string]int{}
	used := map[string][]string{} // servers by session
	days := map[string]int{}      // questions by day
	var lines []string
	err := readCalls(log, func(c *tuning.Call) {
		n := c.Passed
		if n == nil || !s.holds(c, nil) {
			return
		}
		calls++
		day := c.Time.Local().Format("2006-01-02")
		days[day] += 0
		if u := used[c.Input.SessionID]; !slices.Contains(u, n.To) {
			used[c.Input.SessionID] = append(u, n.To)
		}
		if n.Unsure {
			unsure++
		}
		if n.Question() {
			asks++
			days[day]++
		}
		if len(n.TextFrom) > 0 {
			texts++
		}
		for _, a := range n.Addresses {
			k := a.Kind
			if strings.HasPrefix(a.Address, "//") {
				k = "web"
			}
			kinds[k]++
			from := a.From
			if from == "" {
				from = "nowhere that the sensor reads"
			}
			lines = append(lines, fmt.Sprintf("%s  %s  to %s, from %s", c.Time.Local().Format("2006-01-02 15:04"), notice.Printable(a.Address, 120), notice.Printable(n.To, 60), notice.Printable(from, 80)))
		}
	})
	if err != nil {
		return err
	}
	if calls == 0 {
		if !s.since.IsZero() || !s.until.IsZero() {
			fmt.Fprintln(w, "No call to an MCP server was looked at in that time.")
			return nil
		}
		fmt.Fprintln(w, "No call to an MCP server has been looked at yet. That starts with the version that has this command, needs a server that you approved, and is off if outside_text_off is set.")
		return nil
	}
	two, most := 0, 0
	for _, u := range used {
		if len(u) > 1 {
			two++
		}
	}
	for _, n := range days {
		most = max(most, n)
	}
	fmt.Fprintf(w, "Days with calls to MCP servers:          %d\n", len(days))
	fmt.Fprintf(w, "Calls looked at:                         %d\n", calls)
	fmt.Fprintf(w, "Sessions, and those with two or more:    %d, %d\n", len(used), two)
	fmt.Fprintf(w, "QUESTIONS IT WOULD HAVE ASKED:           %d (at most %d in a day)\n", asks, most)
	fmt.Fprintln(w, "What it noted:")
	fmt.Fprintf(w, "  mail or phone, from another server:    %d (questions included)\n", kinds[origin.FromServer])
	fmt.Fprintf(w, "  mail or phone, from a page or command: %d\n", kinds[origin.FromOutside])
	fmt.Fprintf(w, "  mail or phone, seen nowhere:           %d\n", kinds[origin.FromNowhere])
	fmt.Fprintf(w, "  web address from elsewhere:            %d\n", kinds["web"])
	fmt.Fprintf(w, "  calls with text of another server:     %d\n", texts)
	fmt.Fprintf(w, "Calls where more came in than is kept:   %d\n", unsure)
	if show {
		fmt.Fprintln(w)
		for _, l := range lines {
			fmt.Fprintln(w, l)
		}
	}
	return nil
}
