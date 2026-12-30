// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

// Package server is the sensor's loopback HTTP endpoint for Claude Code
// managed hooks.
package server

import (
	"cmp"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/user"
	"path"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/aiaiowe/sensor/internal/endpoint"
	"github.com/aiaiowe/sensor/internal/features"
	"github.com/aiaiowe/sensor/internal/hook"
	"github.com/aiaiowe/sensor/internal/knownhosts"
	"github.com/aiaiowe/sensor/internal/loop"
	"github.com/aiaiowe/sensor/internal/notice"
	"github.com/aiaiowe/sensor/internal/origin"
	"github.com/aiaiowe/sensor/internal/policy"
	"github.com/aiaiowe/sensor/internal/posing"
	"github.com/aiaiowe/sensor/internal/rules"
	"github.com/aiaiowe/sensor/internal/siem"
	"github.com/aiaiowe/sensor/internal/store"
)

// MaxBody caps a hook request. Write/Edit inputs carry file content, so
// this is generous; anything larger is refused (and, for fail-closed
// tools, therefore blocked).
const MaxBody = 16 << 20

// VersionHeader names the running sensor's version on /v0/healthz.
const VersionHeader = "X-Aiaiowe-Version"

// Server handles hook calls.
type Server struct {
	Engine         *rules.Engine
	Extractor      *features.Extractor
	Evidence       *store.Log
	SIEM           *siem.Exporter
	Spool          io.Writer
	Token          []byte
	PromptBlocking bool
	Log            *slog.Logger
	Now            func() time.Time
	Version        string // reported on /v0/healthz
	// ReplyCheck sends back a reply that a person cannot read.
	ReplyCheck bool
	// PosingCheckOff stops refusing questions and descriptions that pose as
	// the sensor. Replies follow ReplyCheck.
	PosingCheckOff bool
	// Known keeps the hosts a person approves; nil keeps none.
	Known *knownhosts.Store
	// AnswersFile keeps what a person said yes to while the sensor is off.
	AnswersFile string

	spoolMu      sync.Mutex
	actor        string
	egressDrops  atomic.Uint64
	evidenceErrs atomic.Uint64
	usage        *otlpState
	asks         asks
	posts        posts
	tipped       posts // tips that the person has seen in a session
	challenged   posts // challenges that went back to the agent
	settled      settled
	answers      answers
	policyNotice atomic.Pointer[string]
	loops        loop.Counter
}

// sandboxState names the kinds of settings, not their values: those are in
// the files.
type sandboxState struct {
	State    string   `json:"state"`
	From     string   `json:"from,omitempty"`
	Left     bool     `json:"left,omitempty"`
	Loosened []string `json:"loosened,omitempty"`
}

func sandboxOf(r *rules.Result) *sandboxState {
	if r.Sandbox == nil {
		return nil
	}
	return &sandboxState{r.Sandbox.State, r.Sandbox.From, r.LeavesSandbox, r.Sandbox.Kinds()}
}

// evidenceBody is the full local record. It never leaves the machine.
type evidenceBody struct {
	Kind      string      `json:"kind"`
	Input     *hook.Input `json:"input,omitempty"`
	Hits      []rules.Hit `json:"hits,omitempty"`
	Decision  string      `json:"decision"`
	DestHosts []string    `json:"dest_hosts,omitempty"`
	// KnownHosts passed because a person approved them earlier.
	KnownHosts []string `json:"known_hosts,omitempty"`
	// Outside are names that only text from outside had given, and where.
	Outside []outsideName `json:"outside,omitempty"`
	// Passed is what a call hands to an MCP server, and where it came from.
	Passed *origin.Note `json:"passed,omitempty"`
	// Scripts are the files the command ran, by path and hash.
	Scripts []rules.Script `json:"scripts,omitempty"`
	// Projects are project settings that the person has not accepted, by
	// name and hash.
	Projects []rules.ProjectSettings `json:"project_settings,omitempty"`
	// Sandbox is what the settings say about Claude Code's own sandbox.
	Sandbox *sandboxState `json:"sandbox,omitempty"`
	// Challenges are what the agent had to explain or put right.
	Challenges []rules.Challenge `json:"challenges,omitempty"`
	// Answers are the questions of earlier calls that a person said Yes to.
	Answers []approval `json:"answers,omitempty"`
	// Approval is a person's Yes to new hosts (kind "host_approval") or to a
	// project's settings (kind "project_approval").
	Approval  *approval `json:"approval,omitempty"`
	LatencyUS int64     `json:"latency_us"`
	Actor     string    `json:"actor,omitempty"`
	Run       string    `json:"run,omitempty"`
	// Version is the sensor that decided (kind "hook").
	Version string `json:"sensor_version,omitempty"`
	// Entrypoint is how Claude Code was started, in its own words. Cowork
	// marks a Cowork task of the desktop app on this computer.
	Entrypoint string       `json:"entrypoint,omitempty"`
	Cowork     bool         `json:"cowork,omitempty"`
	Gap        *gapEvidence `json:"gap,omitempty"`
	// Endpoint is an Anthropic endpoint finding (kind "endpoint").
	Endpoint *endpoint.Finding `json:"endpoint,omitempty"`
	// Tlog is a transparency-log finding (kind "tlog").
	Tlog   *tlogFinding `json:"tlog,omitempty"`
	Policy *tlogFinding `json:"policy,omitempty"`
	// Reply says why a person could not read a reply (kind "reply").
	Reply *replyFinding `json:"reply,omitempty"`
	// Loop holds signs that an agent repeats itself. The alarm is silent for
	// now: nobody is told or asked. They are part of the call's own record,
	// because the number of records leaves the machine (transparency-log.md)
	// and must not tell of a loop.
	Loop []loop.Finding `json:"loop,omitempty"`
}

// outsideName is a name that the command itself or a script of it holds. The
// text that it was read in is not kept.
type outsideName struct {
	Name   string `json:"name"`
	Source string `json:"source,omitempty"`
	// Unsure: the name may have been in text that was not read.
	Unsure bool `json:"unsure,omitempty"`
}

func outsideNames(res *rules.Result) (out []outsideName) {
	for _, f := range res.Outside {
		out = append(out, outsideName{rules.HideSecrets(f.Name), f.Source, f.Unsure})
	}
	return out
}

type tlogFinding struct {
	Rule   string `json:"rule"`
	Detail string `json:"detail"`
}

// TlogFinding records a transparency-log witness finding (split view,
// rollback, key change, missing inclusion) in the local evidence log.
// It does not go to egress: the contract has no field for it yet.
func (s *Server) TlogFinding(rule, detail string) {
	if s.Now == nil {
		s.Now = time.Now
	}
	if _, err := s.Evidence.Append(evidenceBody{Kind: "tlog", Decision: "none", Tlog: &tlogFinding{Rule: rule, Detail: detail}}, s.Now()); err != nil {
		s.evidenceErrs.Add(1)
		s.Log.Error("evidence append failed", "err", err)
	}
	s.Log.Error("transparency log finding", "rule", rule, "detail", detail)
}

// PolicyFinding records an organisation policy problem (aiw.policy.stale,
// aiw.policy.invalid) in local evidence and the log. Like TlogFinding it
// does not go to egress yet: the contract has no kind for it.
func (s *Server) PolicyFinding(rule, detail string) {
	if s.Now == nil {
		s.Now = time.Now
	}
	if _, err := s.Evidence.Append(evidenceBody{Kind: "policy", Decision: "none", Policy: &tlogFinding{Rule: rule, Detail: detail}}, s.Now()); err != nil {
		s.evidenceErrs.Add(1)
		s.Log.Error("evidence append failed", "err", err)
	}
	s.Log.Warn("organisation policy finding", "rule", rule, "detail", detail)
}

// PolicyNotice queues text for the person at this machine; it goes out
// with their next prompt, once. A newer notice replaces an unsent one.
func (s *Server) PolicyNotice(text string) { s.policyNotice.Store(&text) }

type gapEvidence struct {
	LastHeartbeat time.Time `json:"last_heartbeat"`
	Restarted     time.Time `json:"restarted"`
}

// Handler returns the HTTP mux.
func (s *Server) Handler() http.Handler {
	if s.Now == nil {
		s.Now = time.Now
	}
	if u, err := user.Current(); err == nil {
		s.actor = u.Username
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v0/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		if s.Version != "" {
			// setup compares this with its own version, so an upgrade is
			// "healthy" only once the new binary is the one answering.
			w.Header().Set(VersionHeader, s.Version)
		}
		io.WriteString(w, "ok\n")
	})
	mux.HandleFunc("POST /v0/hook/pre-tool-use", s.guard(s.handleHook(hook.EventPreToolUse)))
	mux.HandleFunc("POST /v0/hook/user-prompt-submit", s.guard(s.handleHook(hook.EventUserPromptSubmit)))
	mux.HandleFunc("POST /v0/hook/permission-request", s.guard(s.handleAnswer(hook.EventPermissionRequest)))
	mux.HandleFunc("POST /v0/hook/post-tool-use", s.guard(s.handleAnswer(hook.EventPostToolUse, hook.EventPostToolUseFailure)))
	mux.HandleFunc("POST /v0/hook/stop", s.guard(s.handleStop))
	if s.usage != nil {
		// OTLP/HTTP paths: Claude Code appends them to the managed
		// OTEL_EXPORTER_OTLP_ENDPOINT. Same guard as the hooks; the token
		// comes from the otelHeadersHelper (policy.ManagedSettings).
		mux.HandleFunc("POST /v1/logs", s.guard(s.handleOTLP(false)))
		mux.HandleFunc("POST /v1/metrics", s.guard(s.handleOTLP(true)))
	}
	return plainPath(mux)
}

// plainPath refuses a request whose path is not written as it is meant, before
// the mux decodes or tidies it. Claude Code and hook-send never send one.
func plainPath(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if p := r.URL.EscapedPath(); p != r.URL.Path || p != path.Clean(p) {
			http.Error(w, "bad path", http.StatusBadRequest)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// guard rejects anything that is not Claude Code on this machine: wrong
// token, a browser (Origin header: CSRF), or a non-loopback Host header
// (DNS rebinding).
func (s *Server) guard(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Origin") != "" || !LoopbackHost(r.Host) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		got := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if len(s.Token) == 0 || subtle.ConstantTimeCompare([]byte(got), s.Token) != 1 {
			// Non-2xx: Claude Code treats it as a hook failure, so
			// fail-closed hooks block and fail-open hooks continue.
			if got == "" || strings.TrimSpace(got) == "Bearer" {
				http.Error(w, "unauthorized: Claude Code sent no sensor token. Run `aiaiowe-sensor user-settings -config ~/.aiaiowe/sensor.json`, then restart Claude Code", http.StatusUnauthorized)
				return
			}
			http.Error(w, "unauthorized: Claude Code sent a token that is not this sensor's. Run `aiaiowe-sensor user-settings -config ~/.aiaiowe/sensor.json`, then restart Claude Code", http.StatusUnauthorized)
			return
		}
		next(w, r)
	}
}

func (s *Server) handleHook(event string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		var in hook.Input
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, MaxBody))
		if err := dec.Decode(&in); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		if in.HookEventName != event {
			http.Error(w, "event mismatch", http.StatusBadRequest)
			return
		}
		in.Env = hook.EnvFrom(r.Header.Get(hook.EnvHeader))
		if event == hook.EventUserPromptSubmit && s.Engine.OutsideOn() && in.Typed() {
			s.Engine.Origin.Typed(in.SessionID, in.Prompt)
		}
		res := s.Engine.Evaluate(&in)
		if _, person := personAt(r.Header.Get(notice.Header)); !person && res.Remember {
			res.Remember, res.Unattended = false, true // approve would not keep it
		}
		if _, person := personAt(r.Header.Get(notice.Header)); !person {
			res.KeepOutside = false
		}
		decision, kept := "none", ""
		style := notice.Style{Colour: notice.ColourFor(r.Header.Get(notice.Header))}
		var out any
		switch event {
		case hook.EventPreToolUse:
			if pose := posing.Call(&in); pose != "" && !s.PosingCheckOff && res.Action < rules.ActionDeny {
				// Comes before a question of our own: the dialog would show
				// the agent's words right above ours.
				kept = "deny"
				if res.Action == rules.ActionAsk {
					decision = "deny"
				}
				out = hook.PreToolUseOutput{HookSpecificOutput: hook.PreToolUseDecision{HookEventName: hook.EventPreToolUse,
					PermissionDecision: "deny", PermissionDecisionReason: notice.OwnWords(pose)},
					SystemMessage: notice.Refused(in.ToolName, pose, style, notice.PosingOff)}
				s.replyEvidence(&in, "deny", []string{posing.Kind}, len(pose), time.Since(start))
			} else if res.Action >= rules.ActionAsk {
				decision = res.Action.String()
				var also []rules.Challenge
				var shown json.RawMessage
				if decision == "ask" {
					also = s.settled.open(&in, res.Challenges)
				}
				reason := notice.Model(&in, res, decision) + notice.ChallengeAlso(also)
				if decision == "ask" {
					call := in
					if res.LeavesSandbox {
						if shown = in.Described(reason); shown != nil {
							call.ToolInput = shown // what PermissionRequest will hold
						}
					}
					s.asks.add(&call, askFor(&res, also), s.Now())
				}
				out = hook.PreToolUseOutput{HookSpecificOutput: hook.PreToolUseDecision{
					HookEventName:            hook.EventPreToolUse,
					PermissionDecision:       decision,
					PermissionDecisionReason: reason,
					UpdatedInput:             shown,
				},
					// The reason goes to the model, which may paraphrase
					// it; this goes to the person as written.
					SystemMessage: notice.Person(&in, res, decision, style) + s.warnPost(&in, decision, style) + notice.ChallengeAlso(also)}
			} else if o, d := s.challenge(&in, res, style, r.Header.Get(notice.Header)); d != "" {
				// Not a rule, so egress shows an ordinary call. Local
				// evidence keeps what was decided.
				out, kept = o, d
			} else if s.ReplyCheck {
				// Not a rule, so egress shows an ordinary call. Local
				// evidence keeps what was decided.
				if o, d, kinds := s.checkPost(&in, style); o != nil {
					out, kept = o, d
					s.replyEvidence(&in, d, kinds, len(in.ToolInput), time.Since(start))
				}
			}
			// Once in a session. A question or a block holds its tips itself.
			if out == nil && len(res.Tips) > 0 && s.tipped.first(in.SessionID+"\x00"+strings.Join(res.Tips, "\n")) {
				out = hook.NoticeOutput{SystemMessage: notice.Tip(res.Tips, style)}
			}
		case hook.EventUserPromptSubmit:
			// The spoof alarm blocks prompts whatever the prompt-blocking
			// opt-in says: the admin opted in with endpoint.on_spoof. So does
			// a project that would send the prompt to a server nobody has
			// approved: once it has left, no later question brings it back.
			if s.PromptBlocking && len(res.Hits) > 0 || res.Denies(rules.EndpointSpoofActive) || res.Hold {
				decision = "block"
				out = hook.BlockOutput{Decision: "block", Reason: notice.Person(&in, res, decision, style)}
			} else if len(res.Hits) > 0 {
				// Not stopped, but the person should know a secret just
				// went into the transcript.
				out = hook.NoticeOutput{SystemMessage: notice.Person(&in, res, decision, style)}
			}
			if pn := s.policyNotice.Swap(nil); pn != nil {
				switch o := out.(type) {
				case nil:
					out = hook.NoticeOutput{SystemMessage: *pn}
				case hook.NoticeOutput:
					o.SystemMessage = *pn + "\n\n" + o.SystemMessage
					out = o
				default:
					s.policyNotice.CompareAndSwap(nil, pn) // keep it for the next prompt
				}
			}
		}
		latency := time.Since(start) - res.Waited
		now := s.Now()

		// Write the response first; evidence and egress follow off the
		// client's critical path but before the handler returns.
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		if out != nil {
			_ = json.NewEncoder(w).Encode(out)
		}
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}

		var loops []loop.Finding
		if event == hook.EventPreToolUse {
			loops = s.loops.Call(&in, cmp.Or(kept, decision) == "deny", now)
		} else if event == hook.EventUserPromptSubmit && in.Typed() {
			s.loops.Message(in.SessionID)
		}
		var passed *origin.Note
		if event == hook.EventPreToolUse && decision != "deny" && kept != "deny" {
			passed = s.passes(&in)
		}
		answered := s.answers.take()
		evHash, err := s.Evidence.Append(evidenceBody{
			Kind: "hook", Answers: answered, Input: &in, Hits: res.Hits, Decision: cmp.Or(kept, decision),
			DestHosts: res.DestHosts, KnownHosts: res.KnownHosts, Outside: outsideNames(&res), Passed: passed, Scripts: res.Scripts, Projects: res.Projects, Sandbox: sandboxOf(&res), Challenges: res.Challenges, LatencyUS: latency.Microseconds(), Actor: s.actor, Version: s.Version,
			Run: runID(r.Header.Get(policy.RunHeader)), Entrypoint: entrypoint(r.Header.Get(notice.Header)), Cowork: in.Cowork(),
			Loop: loops,
		}, now)
		if err != nil {
			s.answers.add(answered...)
			s.evidenceErrs.Add(1)
			s.Log.Error("evidence append failed", "err", err)
		}
		ev := s.Extractor.FromHook(&in, res, decision, s.actor, s.PromptBlocking, latency, evHash, now)
		s.emit(&ev, res)
	}
}

// emit validates the egress record, spools it, and exports to the SIEM.
func (s *Server) emit(ev *features.Event, res rules.Result) {
	if err := ev.Validate(); err != nil {
		s.egressDrops.Add(1)
		s.Log.Error("egress record failed validation; dropped", "err", err)
		return
	}
	if s.Spool != nil {
		b, _ := json.Marshal(ev)
		s.spoolMu.Lock()
		_, _ = s.Spool.Write(append(b, '\n'))
		s.spoolMu.Unlock()
	}
	if s.SIEM != nil && s.SIEM.Wants(ev) {
		f := &siem.Finding{Event: *ev, DestHosts: res.DestHosts, Actor: s.actor}
		for _, h := range res.Hits {
			f.Reasons = append(f.Reasons, h.Reason)
		}
		s.SIEM.Submit(f)
	}
}

// EndpointFinding records one Anthropic endpoint finding: full detail in
// local evidence, rule ID and a host HMAC in egress, reason to the SIEM.
func (s *Server) EndpointFinding(f endpoint.Finding) {
	if s.Now == nil {
		s.Now = time.Now
	}
	now := s.Now()
	h, err := s.Evidence.Append(evidenceBody{Kind: "endpoint", Decision: "none", Endpoint: &f}, now)
	if err != nil {
		s.evidenceErrs.Add(1)
		s.Log.Error("evidence append failed", "err", err)
	}
	ev := s.Extractor.EndpointCheck(f.Rule, f.Host, h, now)
	d := rules.Registry[f.Rule]
	res := rules.Result{Hits: []rules.Hit{{RuleID: f.Rule, Severity: d.Severity, Reason: d.Reason}}, Score: d.Severity}
	if f.Host != "" {
		res.DestHosts = []string{f.Host}
	}
	s.emit(&ev, res)
}

// Startup records sensor start and any coverage gap since the last
// heartbeat. Call once before serving.
func (s *Server) Startup(lastHeartbeat time.Time, threshold time.Duration) {
	if s.Now == nil {
		s.Now = time.Now
	}
	now := s.Now()
	start := s.Extractor.SensorStart(now)
	s.emit(&start, rules.Result{})
	if lastHeartbeat.IsZero() {
		return
	}
	gap := now.Sub(lastHeartbeat)
	if gap < threshold {
		return
	}
	h, _ := s.Evidence.Append(evidenceBody{Kind: "coverage_gap", Decision: "none",
		Gap: &gapEvidence{LastHeartbeat: lastHeartbeat.UTC(), Restarted: now.UTC()}}, now)
	ev := s.Extractor.CoverageGap(gap, now)
	ev.EvidenceHash = h
	s.emit(&ev, rules.Result{})
	s.Log.Warn("coverage gap detected", "seconds", int(gap.Seconds()))
}

// Stats for the status endpoint and logs.
func (s *Server) Stats() map[string]uint64 {
	m := map[string]uint64{"egress_drops": s.egressDrops.Load(), "evidence_errors": s.evidenceErrs.Load()}
	if s.SIEM != nil {
		m["siem_drops"] = s.SIEM.Dropped()
	}
	s.usageStats(m)
	return m
}

// runID returns the launcher run ID from the hook header, or "" if it is
// absent or malformed. It is a PID: decimal, at most 10 digits.
func runID(v string) string {
	if v == "" || len(v) > 10 {
		return ""
	}
	for _, c := range v {
		if c < '0' || c > '9' {
			return ""
		}
	}
	return v
}

// LoopbackHost reports whether host[:port] names this machine.
func LoopbackHost(hostport string) bool {
	h := hostport
	if host, _, err := net.SplitHostPort(hostport); err == nil {
		h = host
	}
	h = strings.Trim(h, "[]")
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// ReadHeartbeat returns the time stored in the heartbeat file.
func ReadHeartbeat(path string) time.Time {
	b, err := os.ReadFile(path)
	if err != nil {
		return time.Time{}
	}
	n, err := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
	if err != nil {
		return time.Time{}
	}
	return time.Unix(n, 0)
}

// WriteHeartbeat atomically stores now in the heartbeat file.
func WriteHeartbeat(path string, now time.Time) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(strconv.FormatInt(now.Unix(), 10)+"\n"), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// ErrNotLoopback is returned when asked to listen on a routable address.
var ErrNotLoopback = errors.New("server: listen address must be loopback")

// CheckListen refuses non-loopback listen addresses.
func CheckListen(addr string) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return err
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	if ip == nil || !ip.IsLoopback() {
		return ErrNotLoopback
	}
	return nil
}
