// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

// Command rulescompare shows which decisions a rule change alters. It builds
// the sensor from a base commit and from the working tree, and hands both the
// same calls: the attack and ordinary commands of the audit tests (of both
// versions, so that a deleted test still counts) and, with -scripts, every
// script below a folder.
//
//	go run ./cmd/rulescompare -base origin/main
//	go run ./cmd/rulescompare -base origin/main -scripts ~/corpus
//
// The base judges each call twice, before and after the new version. Where it
// disagrees with itself, a difference says nothing about the change, so the
// call is counted as noise. The calls are only read, never run. It exits 1 if
// any decision changed, so that somebody reads the list.
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
)

// The rank of each decision, weakest first. No output is an allow.
var rank = map[string]int{"allow": 0, "ask": 1, "deny": 2}

type call struct{ kind, cwd, command string }

type answer struct{ base, next, again string }

func main() {
	base := flag.String("base", "origin/main", "the commit to compare with")
	scripts := flag.String("scripts", "", "also judge every script below this folder")
	every := flag.Int("every", 1, "with -scripts, take one script in this many")
	flag.Parse()
	if *every < 1 {
		fail(fmt.Errorf("-every must be at least 1"))
	}
	changed, err := run(os.Stdout, *base, *scripts, *every)
	if err != nil {
		fail(err)
	}
	if changed {
		os.Exit(1)
	}
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "rulescompare:", err)
	os.Exit(2)
}

func run(w io.Writer, base, scripts string, every int) (bool, error) {
	top, err := output("", "git", "rev-parse", "--show-toplevel")
	if err != nil {
		return false, err
	}
	commit, err := output(top, "git", "rev-parse", "--verify", "--end-of-options", base+"^{commit}")
	if err != nil {
		return false, err
	}
	tmp, err := os.MkdirTemp("", "rulescompare-")
	if err != nil {
		return false, err
	}
	defer os.RemoveAll(tmp)
	old := filepath.Join(tmp, "base")
	if _, err := output(top, "git", "worktree", "add", "--detach", old, commit); err != nil {
		return false, err
	}
	defer output(top, "git", "worktree", "remove", "--force", old)

	bins := [2]string{filepath.Join(tmp, "sensor-base"), filepath.Join(tmp, "sensor-new")}
	for i, dir := range []string{old, top} {
		if _, err := output(dir, "go", "build", "-buildvcs=false", "-o", bins[i], "./cmd/aiaiowe-sensor"); err != nil {
			return false, err
		}
	}
	// If the base cannot judge at all, every difference below is meaningless.
	for _, b := range bins {
		if d, err := judge(b, call{cwd: auditCWD, command: "rm -rf ~"}); err != nil || d != "deny" {
			return false, fmt.Errorf("a build does not deny a plain rm -rf of the home folder (answer %q, %v): hook-eval is missing or broken", d, err)
		}
	}
	calls, err := auditCalls(old, top)
	if err != nil {
		return false, err
	}
	if scripts != "" {
		more, err := scriptCalls(scripts, every)
		if err != nil {
			return false, err
		}
		calls = append(calls, more...)
	}
	answers, err := judgeAll(bins, calls)
	if err != nil {
		return false, err
	}
	return report(w, commit, calls, answers), nil
}

// auditCWD is the working folder that the audit tests use.
const auditCWD = "/Users/dev/src/app"

// auditCalls reads the lists of the audit tests in each source tree.
func auditCalls(trees ...string) ([]call, error) {
	var out []call
	for _, dir := range trees {
		path := filepath.Join(dir, "internal/rules/audit_test.go")
		src, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		calls, err := auditLists(path, src)
		if err != nil {
			return nil, err
		}
		for _, c := range calls {
			if !slices.Contains(out, c) {
				out = append(out, c)
			}
		}
	}
	return out, nil
}

func auditLists(path string, src []byte) ([]call, error) {
	f, err := parser.ParseFile(token.NewFileSet(), path, src, 0)
	if err != nil {
		return nil, err
	}
	var out []call
	for _, name := range []string{"attacks", "ordinary"} {
		n := len(out)
		for _, d := range f.Decls {
			g, ok := d.(*ast.GenDecl)
			if !ok {
				continue
			}
			for _, s := range g.Specs {
				v, ok := s.(*ast.ValueSpec)
				if !ok || v.Names[0].Name != name || len(v.Values) != 1 {
					continue
				}
				ast.Inspect(v.Values[0], func(n ast.Node) bool {
					if b, ok := n.(*ast.BasicLit); ok && b.Kind == token.STRING {
						if text, e := strconv.Unquote(b.Value); e == nil {
							out = append(out, call{name, auditCWD, text})
						}
					}
					return true
				})
			}
		}
		if len(out) == n {
			return nil, fmt.Errorf("%s: no commands found in the list %q", path, name)
		}
	}
	return out, nil
}

// interpreters by file ending; package.json is handled apart.
var interpreters = map[string]string{".sh": "bash", ".bash": "bash", ".zsh": "zsh", ".py": "python3", ".js": "node", ".mjs": "node", ".cjs": "node", ".rb": "ruby", ".pl": "perl", ".php": "php"}

func scriptCalls(root string, every int) ([]call, error) {
	root, err := filepath.Abs(root)
	if err != nil {
		return nil, err
	}
	if root, err = filepath.EvalSymlinks(root); err != nil {
		return nil, err
	}
	// The rules let an agent delete whole folders there, which hides alarms.
	for _, t := range []string{"/tmp/", "/private/tmp/", "/var/folders/", "/private/var/folders/"} {
		if strings.HasPrefix(root+"/", t) {
			return nil, fmt.Errorf("%s is a temporary folder, where the rules go easy on deletes: move the scripts below your home folder", root)
		}
	}
	var out []call
	seen := 0
	err = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && d.Name() == ".git" {
			return filepath.SkipDir
		}
		if !d.Type().IsRegular() {
			return nil
		}
		command := scriptCommand(p)
		if command == "" {
			return nil
		}
		if seen++; seen%every == 0 {
			out = append(out, call{"scripts", filepath.Dir(p), command})
		}
		return nil
	})
	if err == nil && len(out) == 0 {
		err = fmt.Errorf("no scripts found below %s", root)
	}
	return out, err
}

// scriptCommand is the command that runs the file, or "" if it is no script.
func scriptCommand(p string) string {
	quoted := "'" + strings.ReplaceAll(p, "'", `'\''`) + "'"
	if filepath.Base(p) == "package.json" {
		return "npm install && npm test && npm run build"
	}
	if tool := interpreters[filepath.Ext(p)]; tool != "" {
		return tool + " " + quoted
	}
	f, err := os.Open(p)
	if err != nil {
		return ""
	}
	defer f.Close()
	var head [2]byte
	if _, err := io.ReadFull(f, head[:]); err != nil || string(head[:]) != "#!" {
		return ""
	}
	return "sh " + quoted
}

func judgeAll(bins [2]string, calls []call) ([]answer, error) {
	out := make([]answer, len(calls))
	errs := make([]error, len(calls))
	next := make(chan int)
	var wg sync.WaitGroup
	for range max(1, runtime.NumCPU()) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range next {
				a := &out[i]
				for _, step := range []struct {
					bin string
					to  *string
				}{{bins[0], &a.base}, {bins[1], &a.next}, {bins[0], &a.again}} {
					if *step.to, errs[i] = judge(step.bin, calls[i]); errs[i] != nil {
						break
					}
				}
			}
		}()
	}
	for i := range calls {
		next <- i
	}
	close(next)
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			return nil, fmt.Errorf("%s: %w", short(calls[i].command), err)
		}
	}
	return out, nil
}

func judge(bin string, c call) (string, error) {
	in, err := json.Marshal(map[string]any{
		"hook_event_name": "PreToolUse", "tool_name": "Bash", "session_id": "rulescompare", "tool_use_id": "1",
		"cwd": c.cwd, "tool_input": map[string]string{"command": c.command},
	})
	if err != nil {
		return "", err
	}
	cmd := exec.Command(bin, "hook-eval", "-no-color")
	cmd.Stdin = bytes.NewReader(in)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("%w: %s", err, stderr.String())
	}
	return decision(out)
}

func decision(out []byte) (string, error) {
	if len(bytes.TrimSpace(out)) == 0 {
		return "allow", nil
	}
	var o struct {
		HookSpecificOutput struct {
			PermissionDecision string `json:"permissionDecision"`
		} `json:"hookSpecificOutput"`
	}
	if err := json.Unmarshal(out, &o); err != nil {
		return "", err
	}
	d := o.HookSpecificOutput.PermissionDecision
	if _, ok := rank[d]; !ok {
		return "", fmt.Errorf("unknown decision %q", d)
	}
	return d, nil
}

// report writes the comparison and tells whether a decision changed.
func report(w io.Writer, commit string, calls []call, answers []answer) bool {
	type count struct{ calls, noise, weaker, stricter int }
	counts := map[string]*count{}
	var weaker, stricter, noise []string
	for i, c := range calls {
		n := counts[c.kind]
		if n == nil {
			n = &count{}
			counts[c.kind] = n
		}
		n.calls++
		a := answers[i]
		line := fmt.Sprintf("  %s -> %s  %s: %s", a.base, a.next, c.kind, short(c.command))
		switch {
		case a.base != a.again:
			n.noise++
			noise = append(noise, fmt.Sprintf("  %s, then %s  %s: %s", a.base, a.again, c.kind, short(c.command)))
		case rank[a.next] < rank[a.base]:
			n.weaker++
			weaker = append(weaker, line)
		case rank[a.next] > rank[a.base]:
			n.stricter++
			stricter = append(stricter, line)
		}
	}
	fmt.Fprintf(w, "base %s against the working tree\n", commit)
	kinds := make([]string, 0, len(counts))
	for k := range counts {
		kinds = append(kinds, k)
	}
	sort.Strings(kinds)
	for _, k := range kinds {
		n := counts[k]
		fmt.Fprintf(w, "%-9s %6d calls: %d weaker, %d stricter, %d noise (the base disagreed with itself)\n", k, n.calls, n.weaker, n.stricter, n.noise)
	}
	for _, part := range []struct {
		title string
		lines []string
	}{{"WEAKER: the base stopped or asked, the new version does less", weaker}, {"STRICTER: a possible false alarm", stricter}, {"NOISE: no conclusion possible, run these alone", noise}} {
		if len(part.lines) > 0 {
			fmt.Fprintf(w, "\n%s\n%s\n", part.title, strings.Join(part.lines, "\n"))
		}
	}
	return len(weaker)+len(stricter) > 0
}

func short(s string) string {
	r := []rune(s)
	if len(r) > 200 {
		return strconv.Quote(string(r[:200])) + "..."
	}
	return strconv.Quote(s)
}

func output(dir, name string, args ...string) (string, error) {
	cmd := exec.Command(name, args...)
	cmd.Dir = dir
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return strings.TrimSpace(string(out)), nil
}
