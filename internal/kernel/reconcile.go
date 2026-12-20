package kernel

import (
	"net"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/aiaiowe/sensor/internal/rules"
)

// Rule IDs, one per finding class (registered in package rules). They are
// report-only: by the time the reconciler sees an event the kernel has
// already allowed or refused it.
const (
	RuleSecretAccess       = rules.KernelSecretAccess
	RulePortSquat          = rules.KernelPortSquat
	RuleKernelCode         = rules.KernelKernelCode
	RulePtrace             = rules.KernelPtrace
	RuleSettingsWrite      = rules.KernelSettingsWrite
	RuleUnguardedAgent     = rules.KernelUnguardedAgent
	RuleUnaccountedShell   = rules.KernelUnaccountedShell
	RuleUnaccountedConnect = rules.KernelUnaccountedConnect
	RuleSensorContact      = rules.KernelSensorContact
)

// Policy names from deploy/tetragon/policies.
const (
	PolicySensorPort = "aiaiowe-sensor-port"
	PolicySecrets    = "aiaiowe-agent-secrets"
	PolicyTamper     = "aiaiowe-agent-tamper"
	PolicyKernel     = "aiaiowe-agent-kernel"
	PolicyConnect    = "aiaiowe-agent-connect"
)

// Finding is one discrepancy. Detail and Dest stay local.
type Finding struct {
	Rule   string
	Time   time.Time
	Run    string // launcher PID, "" outside any run
	Binary string // the process that acted
	Detail string // path, command or address: local evidence only
	Dest   string // IP for connect findings, hashed before egress
}

// Hook is one PreToolUse record from the sensor's evidence log.
type Hook struct {
	Time     time.Time
	Run      string
	Tool     string
	Decision string
	Hosts    []string
}

// Config tunes the reconciler.
type Config struct {
	// Launcher is the anchor binary's path.
	Launcher string
	// Agent matches Claude Code binaries, for unguarded-agent detection.
	Agent *regexp.Regexp
	// Allow lists hosts any run may reach without a hook naming them:
	// the sensor's egress allow-list. "*.suffix" entries cannot be
	// resolved and so are not used here.
	Allow []string
	// Resolve maps a host to its addresses. Defaults to net.LookupHost.
	Resolve func(host string) []string
	// Lag is how long a shell or connect waits for the hook record that
	// explains it before it is reported. Hook records reach the evidence
	// log after the response, and the two logs are read independently.
	Lag time.Duration
	// ShellWindow is how long before a shell starts its Bash hook may be.
	ShellWindow time.Duration
	// SensorPort is the hook port. Only Claude Code itself should connect
	// to it; a child that does can hold the token from the environment
	// and post forged hook records to explain away its own actions.
	SensorPort int
	// Grace ignores shells in the first moments of an agent, when Claude
	// Code takes its own shell snapshot.
	Grace time.Duration
}

// DefaultAgent matches native, npm and package-manager installs.
var DefaultAgent = regexp.MustCompile(`(/claude/versions/[^/]+|/bin/claude)$`)

var shells = map[string]bool{"sh": true, "bash": true, "zsh": true, "dash": true, "fish": true, "ksh": true}

type run struct {
	agentStart time.Time
	hooks      []Hook // Bash calls not yet matched to a shell
	addrs      map[string]bool
	reported   map[string]bool // dest IPs already reported
	last       time.Time
}

type pending struct {
	f   Finding
	due time.Time
	// shell or connect
	shell bool
}

// Reconciler is not safe for concurrent use; feed it from one goroutine.
type Reconciler struct {
	cfg     Config
	runs    map[string]*run
	pending []pending
	allow   map[string]bool
	allowAt time.Time
	now     time.Time
}

// New builds a reconciler.
func New(cfg Config) *Reconciler {
	if cfg.Launcher == "" {
		cfg.Launcher = "/usr/local/libexec/aiaiowe/aiaiowe-run"
	}
	if cfg.Agent == nil {
		cfg.Agent = DefaultAgent
	}
	if cfg.Resolve == nil {
		cfg.Resolve = func(h string) []string { a, _ := net.LookupHost(h); return a }
	}
	if cfg.Lag == 0 {
		cfg.Lag = 15 * time.Second
	}
	if cfg.ShellWindow == 0 {
		cfg.ShellWindow = 10 * time.Second
	}
	if cfg.SensorPort == 0 {
		cfg.SensorPort = 47811
	}
	if cfg.Grace == 0 {
		cfg.Grace = 10 * time.Second
	}
	return &Reconciler{cfg: cfg, runs: map[string]*run{}}
}

func (r *Reconciler) run(id string) *run {
	x := r.runs[id]
	if x == nil {
		x = &run{addrs: map[string]bool{}, reported: map[string]bool{}}
		r.runs[id] = x
	}
	return x
}

func (r *Reconciler) tick(t time.Time) {
	if t.After(r.now) {
		r.now = t
	}
}

// AddHook records one hook call. Records without a run ID come from an
// agent started outside the launcher and are reported once per session by
// the kernel side, not here.
func (r *Reconciler) AddHook(h Hook) {
	r.tick(h.Time)
	if h.Run == "" || h.Decision == "deny" {
		return
	}
	x := r.run(h.Run)
	x.last = h.Time
	if h.Tool == "Bash" {
		x.hooks = append(x.hooks, h)
	}
	for _, host := range h.Hosts {
		for _, a := range r.cfg.Resolve(host) {
			x.addrs[a] = true
		}
	}
}

// Add feeds one kernel event and returns findings that need no waiting.
func (r *Reconciler) Add(e Event) []Finding {
	r.tick(e.Time)
	c := e.chain()
	li := -1
	for i, p := range c {
		if i > 0 && p.Binary == r.cfg.Launcher {
			li = i
			break
		}
	}
	runID := ""
	if li > 0 {
		runID = strconv.Itoa(c[li].PID)
	}
	f := Finding{Time: e.Time, Run: runID, Binary: e.Proc.Binary}
	switch e.Kind {
	case Exec:
		if li < 0 && r.cfg.Agent.MatchString(e.Proc.Binary) && e.Proc.Binary != r.cfg.Launcher {
			f.Rule, f.Detail = RuleUnguardedAgent, e.Proc.Binary
			return []Finding{f}
		}
		if li == 1 { // the agent itself
			x := r.run(runID)
			x.agentStart, x.last = e.Proc.StartTime, e.Time
			if x.agentStart.IsZero() {
				x.agentStart = e.Time
			}
		}
		if li == 2 && shells[filepath.Base(e.Proc.Binary)] {
			x := r.run(runID)
			if !x.agentStart.IsZero() && e.Time.Sub(x.agentStart) < r.cfg.Grace {
				return nil
			}
			f.Rule, f.Detail = RuleUnaccountedShell, e.Proc.Binary
			r.pending = append(r.pending, pending{f: f, due: e.Time.Add(r.cfg.Lag), shell: true})
		}
		return nil
	case Exit:
		return nil
	}
	switch e.Policy {
	case PolicySensorPort:
		f.Rule, f.Detail = RulePortSquat, e.Function
	case PolicySecrets:
		f.Rule, f.Detail = RuleSecretAccess, e.Function+" "+e.path()
	case PolicyKernel:
		f.Rule, f.Detail = RuleKernelCode, e.Function
		if strings.Contains(e.Function, "ptrace") || strings.Contains(e.Function, "process_vm") {
			f.Rule = RulePtrace
		}
	case PolicyTamper:
		if li == 1 { // Claude Code writing its own settings is expected
			return nil
		}
		f.Rule, f.Detail = RuleSettingsWrite, e.path()
	case PolicyConnect:
		if li <= 1 { // the agent's own traffic and hook calls, or outside any run
			return nil
		}
		for _, a := range e.Args {
			s := a.Sockaddr
			if s == nil {
				continue
			}
			f.Detail = net.JoinHostPort(s.Addr, strconv.Itoa(s.Port))
			if ip := net.ParseIP(s.Addr); ip != nil && ip.IsLoopback() {
				if s.Port == r.cfg.SensorPort {
					f.Rule = RuleSensorContact
					return []Finding{f}
				}
				return nil
			}
			if s.Port != 53 {
				f.Rule, f.Dest = RuleUnaccountedConnect, s.Addr
			}
		}
		if f.Rule == "" {
			return nil
		}
		r.pending = append(r.pending, pending{f: f, due: e.Time.Add(r.cfg.Lag)})
		return nil
	default:
		return nil
	}
	return []Finding{f}
}

// Flush settles pending shells and connects whose wait is over, as of the
// latest time seen in either ledger (or now, if later). Call it after each
// batch of input and on a timer.
func (r *Reconciler) Flush(now time.Time) []Finding {
	r.tick(now)
	var out []Finding
	keep := r.pending[:0]
	sort.SliceStable(r.pending, func(i, j int) bool { return r.pending[i].f.Time.Before(r.pending[j].f.Time) })
	for _, p := range r.pending {
		if p.due.After(r.now) {
			keep = append(keep, p)
			continue
		}
		if r.explained(p) {
			continue
		}
		out = append(out, p.f)
	}
	r.pending = keep
	r.gc()
	return out
}

func (r *Reconciler) explained(p pending) bool {
	x := r.run(p.f.Run)
	if p.shell {
		for i, h := range x.hooks {
			d := p.f.Time.Sub(h.Time)
			if d >= -2*time.Second && d <= r.cfg.ShellWindow {
				x.hooks = append(x.hooks[:i], x.hooks[i+1:]...)
				return true
			}
		}
		return false
	}
	if x.addrs[p.f.Dest] || r.allowed()[p.f.Dest] || x.reported[p.f.Dest] {
		return true
	}
	x.reported[p.f.Dest] = true
	return false
}

// allowed resolves the allow-list, refreshed every five minutes.
func (r *Reconciler) allowed() map[string]bool {
	if r.allow != nil && r.now.Sub(r.allowAt) < 5*time.Minute {
		return r.allow
	}
	m := map[string]bool{}
	for _, h := range r.cfg.Allow {
		if strings.HasPrefix(h, "*.") {
			continue
		}
		for _, a := range r.cfg.Resolve(h) {
			m[a] = true
		}
	}
	r.allow, r.allowAt = m, r.now
	return m
}

// gc drops hooks older than the shell window and runs idle for an hour.
func (r *Reconciler) gc() {
	for id, x := range r.runs {
		h := x.hooks[:0]
		for _, k := range x.hooks {
			if r.now.Sub(k.Time) <= r.cfg.ShellWindow+r.cfg.Lag {
				h = append(h, k)
			}
		}
		x.hooks = h
		if r.now.Sub(x.last) > time.Hour {
			delete(r.runs, id)
		}
	}
}
