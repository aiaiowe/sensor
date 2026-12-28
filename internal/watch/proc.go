// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package watch

import (
	"bufio"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/aiaiowe/sensor/internal/rules"
)

// Proc is a Claude process, or one that it started.
type Proc struct {
	PID, Parent int
	CPU         float64
	KB          int
	Up          time.Duration
	Command     string // with prompts and the passwords we recognise hidden
	Folder      string // of a Claude process
	Depth       int
	raw         string // the command line as ps gives it. Never shown
	root        int    // the Claude process at the top
}

// FindProcs asks ps for them. Fixed paths: a "ps" that a project put on PATH
// must not run.
func FindProcs(ctx context.Context) ([]Proc, error) {
	ctx, stop := context.WithTimeout(ctx, 3*time.Second)
	defer stop()
	names, err := output(ctx, "/bin/ps", "-axo", "pid=,comm=")
	if err != nil {
		return nil, err
	}
	all, err := output(ctx, "/bin/ps", "-axwwo", "uid=,pid=,ppid=,pcpu=,rss=,etime=,args=")
	if err != nil {
		return nil, err
	}
	ps := tree(names, all, os.Getpid(), os.Getuid())
	folders(ctx, ps)
	return ps, nil
}

func output(ctx context.Context, name string, args ...string) (string, error) {
	c := exec.CommandContext(ctx, name, args...)
	c.Env = []string{"LC_ALL=C"} // a decimal point, whatever the language
	b, err := c.Output()
	return string(b), err
}

// isClaude: name is the program as ps gives it, args the whole command line.
func isClaude(name, args string) bool {
	if filepath.Base(name) == "claude" || strings.Contains(name, "/claude/versions/") {
		return true
	}
	f := strings.Fields(args)
	return len(f) > 1 && filepath.Base(f[0]) == "node" && (filepath.Base(f[1]) == "claude" || strings.Contains(f[1], "/@anthropic-ai/claude-code/"))
}

var (
	reClaude = regexp.MustCompile(`(?:^|[^\w.-])(?:claude(?:\.exe)?|claude/versions/\S+|claude-code(?:[@/]\S*)?)["')]*\s`)
	// What may stay of its arguments: they can hold a prompt, and ps does not
	// say where one begins or ends.
	reArg   = regexp.MustCompile(`^(?:-[cprw]|--(?:add-dir|agent|agents|allowed-?[tT]ools|bg|continue|dangerously-skip-permissions|debug|disallowed-?[tT]ools|effort|fallback-model|fork-session|ide|input-format|max-turns|mcp-config|model|output-format|permission-mode|plugin-dir|print|resume|sdk-url|session-id|setting-sources|settings|system-prompt|append-system-prompt|tools|verbose|worktree))$`)
	reShell = regexp.MustCompile(`^\S*sh(?: -[a-z]+)* -[a-z]*c $`)
	reSub   = regexp.MustCompile(`^(?:agents|auth|doctor|install|mcp|plugin|remote-control|setup-token|update)$`)
)

// command is a command line as we show it. After the name of Claude Code only
// words that we know are left.
func command(s string) string {
	s = rules.HideInCommand(short(s))
	// ps drops the quotes, so what a shell runs has to be read on its own.
	if i := strings.Index(s, "c "); i > 0 && reShell.MatchString(s[:i+2]) {
		// Claude Code wraps a command in some lines of its own.
		if _, run, ok := strings.Cut(s, "eval '"); ok {
			s = s[:i+2] + "... " + rules.HideInCommand(run)
		} else {
			s = s[:i+2] + rules.HideInCommand(s[i+2:])
		}
	}
	at := reClaude.FindStringIndex(s)
	if at == nil {
		return s
	}
	out, gone := strings.TrimSpace(s[:at[1]]), false
	for i, w := range strings.Fields(s[at[1]:]) {
		name, _, value := strings.Cut(w, "=")
		if reArg.MatchString(name) || i == 0 && reSub.MatchString(w) {
			out, gone = out+" "+name, false
			if !value {
				continue
			}
		}
		if !gone {
			out, gone = out+" (text hidden)", true
		}
	}
	return out
}

// tree lists each Claude process of the user uid with everything below it. Our
// own process, and the ps that it runs, are left out.
func tree(names, all string, self, uid int) (out []Proc) {
	name := map[int]string{}
	for l := range strings.Lines(names) {
		pid, n, _ := strings.Cut(strings.TrimSpace(l), " ")
		if p, err := strconv.Atoi(pid); err == nil {
			name[p] = strings.TrimSpace(n)
		}
	}
	procs, kids := map[int]Proc{}, map[int][]int{}
	var order []int
	mine := map[int]bool{}
	for l := range strings.Lines(all) {
		var f [6]string
		rest := l
		for i := range f {
			f[i], rest, _ = strings.Cut(strings.TrimLeft(rest, " "), " ")
		}
		pid, err1 := strconv.Atoi(f[1])
		parent, err2 := strconv.Atoi(f[2])
		if err1 != nil || err2 != nil || pid == self || parent == self {
			continue
		}
		p := Proc{PID: pid, Parent: parent, Up: elapsed(f[5]), Command: strings.TrimSpace(rest)}
		p.CPU, _ = strconv.ParseFloat(f[3], 64)
		p.KB, _ = strconv.Atoi(f[4])
		mine[pid] = f[0] == strconv.Itoa(uid)
		procs[pid] = p
		kids[parent] = append(kids[parent], pid)
		order = append(order, pid)
	}
	seen := map[int]bool{}
	var walk func(pid, depth, root int)
	walk = func(pid, depth, root int) {
		if seen[pid] {
			return
		}
		seen[pid] = true
		p := procs[pid]
		p.Depth, p.root, p.raw, p.Command = depth, root, p.Command, command(p.Command)
		out = append(out, p)
		slices.Sort(kids[pid])
		for _, k := range kids[pid] {
			walk(k, depth+1, root)
		}
	}
	slices.Sort(order)
	for _, pid := range order {
		if mine[pid] && isClaude(name[pid], procs[pid].Command) && !below(pid, procs, name) {
			walk(pid, 0, pid)
		}
	}
	return out
}

// below reports whether another Claude process is above pid.
func below(pid int, procs map[int]Proc, name map[int]string) bool {
	for range 64 {
		p, ok := procs[procs[pid].Parent]
		if !ok || p.PID == pid {
			return false
		}
		if isClaude(name[p.PID], p.Command) {
			return true
		}
		pid = p.PID
	}
	return false
}

// elapsed reads [[days-]hours:]minutes:seconds.
func elapsed(s string) time.Duration {
	days, rest, ok := strings.Cut(s, "-")
	if !ok {
		days, rest = "0", s
	}
	n, _ := strconv.Atoi(days)
	t := 0
	for x := range strings.SplitSeq(rest, ":") {
		v, _ := strconv.Atoi(x)
		t = t*60 + v
	}
	return time.Duration(n)*day + time.Duration(t)*time.Second
}

// folders looks up where the Claude processes run. It is an extra: a failure
// leaves the column empty.
func folders(ctx context.Context, ps []Proc) {
	at := map[int]int{}
	var pids []string
	for i, p := range ps {
		if p.Depth > 0 {
			continue
		}
		if runtime.GOOS == "linux" {
			ps[i].Folder, _ = os.Readlink("/proc/" + strconv.Itoa(p.PID) + "/cwd")
			continue
		}
		at[p.PID] = i
		pids = append(pids, strconv.Itoa(p.PID))
	}
	if len(pids) == 0 {
		return
	}
	b, _ := output(ctx, "/usr/sbin/lsof", "-n", "-P", "-w", "-a", "-d", "cwd", "-Fn", "-p", strings.Join(pids, ","))
	pid := 0
	for sc := bufio.NewScanner(strings.NewReader(b)); sc.Scan(); {
		l := sc.Text()
		if v, ok := strings.CutPrefix(l, "p"); ok {
			pid, _ = strconv.Atoi(v)
		} else if v, ok := strings.CutPrefix(l, "n"); ok {
			if i, ok := at[pid]; ok {
				ps[i].Folder = v
			}
		}
	}
}

// See notes which sessions have a command running. The log cannot tell: a Yes
// reaches it only after the command has ended.
func (s *State) See(ps []Proc, now time.Time) {
	folder := map[int]string{}
	for _, p := range ps {
		if p.Depth == 0 {
			folder[p.PID] = p.Folder
		}
	}
	runs := func(e *Event) bool {
		part := telling(e.text)
		return e.Tool == "Bash" && part != "" && slices.ContainsFunc(ps, func(p Proc) bool {
			// ps counts whole seconds, so allow for two.
			return p.Depth > 0 && !now.Add(2*time.Second-p.Up).Before(e.Time) && strings.Contains(p.raw, part) &&
				(folder[p.root] == "" || e.Folder == "" || within(folder[p.root], e.Folder) || within(e.Folder, folder[p.root]))
		})
	}
	for _, x := range s.Sessions {
		x.running = false
		for a, e := range x.open {
			if runs(e) {
				delete(x.open, a)
				x.running = true
			}
		}
		if e := x.LastEvent; e != nil && !x.running && e.Outcome != Blocked {
			x.running = runs(e)
		}
	}
}

func within(dir, p string) bool { return p == dir || strings.HasPrefix(p, dir+"/") }

// telling is the longest part of a command that a shell's own command line
// holds unchanged, whatever quotes stand around it. "" if none is long enough
// to tell two commands apart.
func telling(cmd string) (best string) {
	for part := range strings.FieldsFuncSeq(cmd, func(r rune) bool { return strings.ContainsRune("'\"\\\n\r\t", r) || r >= 0x7f }) {
		if len(part) > len(best) {
			best = part
		}
	}
	if len(best) < 8 {
		return ""
	}
	return best
}
