// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

// Package kernel reconciles what Claude Code's hooks said an agent would do
// with what the kernel saw its processes do, and reports the difference.
// The kernel record comes from Tetragon on Linux and from Apple's eslogger
// (Endpoint Security) on macOS.
//
// Two ledgers meet on the run ID: the aiaiowe-run launcher puts its own PID
// in the agent's environment, Claude Code sends it with every hook call, and
// in the kernel the same PID is the launcher ancestor of every agent process.
// See docs/ebpf.md.
//
// Everything in this package stays on the machine. Findings carry paths,
// addresses and command names to the local evidence log; only their rule ID,
// a class and HMACs reach the egress record.
package kernel

import (
	"encoding/json"
	"errors"
	"time"
)

// Proc is the part of a Tetragon process record the reconciler uses. The
// eslogger source (macOS) fills the same fields, plus the code signature.
type Proc struct {
	ExecID    string    `json:"exec_id"`
	PID       int       `json:"pid"`
	Binary    string    `json:"binary"`
	StartTime time.Time `json:"start_time"`
	// Flags holds "clone" in the first exec of a new process, and not when a
	// running process becomes another program (Tetragon only).
	Flags string `json:"flags"`
	// macOS only: Endpoint Security reports who signed the binary.
	SigningID string `json:"-"`
	TeamID    string `json:"-"`
}

// Arg is one kprobe argument; at most one field is set.
type Arg struct {
	File     *struct{ Path string } `json:"file_arg,omitempty"`
	Path     *struct{ Path string } `json:"path_arg,omitempty"`
	Sockaddr *struct {
		Family string `json:"family"`
		Addr   string `json:"addr"`
		Port   int    `json:"port"`
	} `json:"sockaddr_arg,omitempty"`
	Int *int `json:"int_arg,omitempty"`
}

// Event kinds.
const (
	Exec   = "exec"
	Exit   = "exit"
	Kprobe = "kprobe"
)

// Event is one Tetragon export line, flattened.
type Event struct {
	Kind   string
	Time   time.Time
	Proc   Proc
	Parent Proc
	// Ancestors beyond the parent, nearest first.
	Ancestors []Proc
	Policy    string
	Function  string
	Args      []Arg
}

type body struct {
	Process   Proc   `json:"process"`
	Parent    Proc   `json:"parent"`
	Ancestors []Proc `json:"ancestors"`
	Function  string `json:"function_name"`
	Args      []Arg  `json:"args"`
	Policy    string `json:"policy_name"`
}

type line struct {
	Exec   *body     `json:"process_exec"`
	Exit   *body     `json:"process_exit"`
	Kprobe *body     `json:"process_kprobe"`
	Time   time.Time `json:"time"`
}

// ErrSkip marks a line of a kind the reconciler does not use.
var ErrSkip = errors.New("kernel: event kind not used")

// Parse decodes one line of Tetragon's JSON export.
func Parse(b []byte) (Event, error) {
	var l line
	if err := json.Unmarshal(b, &l); err != nil {
		return Event{}, err
	}
	var e Event
	var bd *body
	switch {
	case l.Exec != nil:
		e.Kind, bd = Exec, l.Exec
	case l.Exit != nil:
		e.Kind, bd = Exit, l.Exit
	case l.Kprobe != nil:
		e.Kind, bd = Kprobe, l.Kprobe
	default:
		return Event{}, ErrSkip
	}
	e.Time = l.Time
	e.Proc, e.Parent, e.Ancestors = bd.Process, bd.Parent, bd.Ancestors
	e.Policy, e.Function, e.Args = bd.Policy, bd.Function, bd.Args
	return e, nil
}

// chain returns the process and its ancestry, nearest first.
func (e *Event) chain() []Proc {
	c := make([]Proc, 0, 2+len(e.Ancestors))
	c = append(c, e.Proc)
	if e.Parent.ExecID != "" || e.Parent.Binary != "" {
		c = append(c, e.Parent)
	}
	return append(c, e.Ancestors...)
}

// path returns the first file or path argument.
func (e *Event) path() string {
	for _, a := range e.Args {
		switch {
		case a.File != nil:
			return a.File.Path
		case a.Path != nil:
			return a.Path.Path
		}
	}
	return ""
}
