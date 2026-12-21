//go:build unix

// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

// Command aiaiowe-run starts a coding agent as its own child, so the kernel
// layer can tell the agent's processes from everything else on the host.
//
// Tetragon's matchBinaries with followChildren follows a process tree from a
// binary at a fixed path. Claude Code's native installer puts every release at
// a new path (~/.local/share/claude/versions/X.Y.Z), so a policy cannot name
// it. This launcher is that fixed path: install it root-owned at
// /usr/local/libexec/aiaiowe/aiaiowe-run and every process the agent starts
// descends from it. See docs/ebpf.md.
//
//	aiaiowe-run claude [args...]   start claude under the launcher
//	claude [args...]               the same, when invoked through a symlink
//	                               named after the agent
//
// The launcher forks rather than execs: after an exec the anchor binary would
// be gone from the tree. It stays in the foreground process group, leaves
// terminal signals to the agent and forwards SIGTERM and SIGHUP.
//
// It is not a security boundary on its own. A user can start the agent
// without it; the sensor reports such agents as unguarded (docs/ebpf.md).
package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

const self = "aiaiowe-run"

// RunEnv names the environment variable that carries the run ID.
const RunEnv = "AIAIOWE_RUN"

func main() {
	exe, err := os.Executable()
	if err == nil {
		exe, err = filepath.EvalSymlinks(exe)
	}
	if err != nil {
		fatal(fmt.Errorf("cannot find own executable: %w", err))
	}
	agent, args, err := splitArgs(os.Args)
	if err != nil {
		fatal(err)
	}
	target, err := resolve(agent, os.Getenv("PATH"), exe)
	if err != nil {
		fatal(err)
	}
	os.Exit(run(target, agent, args))
}

func fatal(err error) {
	fmt.Fprintf(os.Stderr, "%s: %v\n", self, err)
	os.Exit(127)
}

// splitArgs returns the agent name and its arguments. Invoked as aiaiowe-run,
// the first argument names the agent; invoked through a symlink, the link's
// name does.
func splitArgs(argv []string) (string, []string, error) {
	if len(argv) == 0 {
		return "", nil, errors.New("empty argument list")
	}
	if name := filepath.Base(argv[0]); name != self {
		return name, argv[1:], nil
	}
	if len(argv) < 2 || argv[1] == "" || strings.HasPrefix(argv[1], "-") {
		return "", nil, fmt.Errorf("usage: %s AGENT [ARGS...]", self)
	}
	if strings.ContainsRune(argv[1], '/') {
		return "", nil, errors.New("AGENT must be a command name, not a path")
	}
	return argv[1], argv[2:], nil
}

// resolve finds agent on PATH, skipping any entry that is this launcher (a
// symlink named claude ahead of the real claude on PATH would otherwise loop).
func resolve(agent, path, exe string) (string, error) {
	for _, dir := range filepath.SplitList(path) {
		if dir == "" || !filepath.IsAbs(dir) {
			continue // relative PATH entries depend on the working directory
		}
		cand := filepath.Join(dir, agent)
		fi, err := os.Stat(cand)
		if err != nil || fi.IsDir() || fi.Mode()&0o111 == 0 {
			continue
		}
		real, err := filepath.EvalSymlinks(cand)
		if err != nil || real == exe {
			continue
		}
		return cand, nil
	}
	return "", fmt.Errorf("%s: not found on PATH (other than this launcher)", agent)
}

// run starts target as a child in the same process group and returns the
// exit status to use.
func run(target, agent string, args []string) int {
	cmd := exec.Command(target, args...)
	cmd.Args[0] = agent
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	// The run ID is this launcher's PID. Claude Code sends it to the sensor
	// in a hook header, and the kernel layer sees the same PID as the
	// ancestor of every agent process: that is how the two ledgers meet.
	cmd.Env = append(os.Environ(), RunEnv+"="+strconv.Itoa(os.Getpid()))

	// Catch, do not ignore: ignored dispositions survive exec and would reach
	// the agent. Caught ones are reset to default in the child.
	sigs := make(chan os.Signal, 8)
	signal.Notify(sigs, syscall.SIGINT, syscall.SIGQUIT, syscall.SIGTERM, syscall.SIGHUP)
	defer signal.Stop(sigs)

	if err := cmd.Start(); err != nil {
		fmt.Fprintf(os.Stderr, "%s: %v\n", self, err)
		return 126
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	for {
		select {
		case s := <-sigs:
			// The terminal delivers SIGINT and SIGQUIT to the whole foreground
			// group, so the agent already has them.
			if s == syscall.SIGTERM || s == syscall.SIGHUP {
				_ = cmd.Process.Signal(s)
			}
		case err := <-done:
			return exitStatus(cmd, err)
		}
	}
}

func exitStatus(cmd *exec.Cmd, err error) int {
	if cmd.ProcessState == nil {
		fmt.Fprintf(os.Stderr, "%s: %v\n", self, err)
		return 126
	}
	if ws, ok := cmd.ProcessState.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
		return 128 + int(ws.Signal())
	}
	return cmd.ProcessState.ExitCode()
}
