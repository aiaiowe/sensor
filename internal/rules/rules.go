// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

// Package rules is the v0 agent-action rules engine.
//
// Rules run inline on every hook call and must stay fast (p99 target for the
// whole decision is 50 ms; the engine itself should take well under 1 ms).
//
// Honest limits, also stated in docs/detection.md: judging a command before
// it runs is a tripwire, not a sandbox. Package shell sees through quotes and
// simple variables, but not into values known at run time. Script files are read when a command
// runs them (scripts.go). Pair the sensor with Claude Code's own
// sandbox and permission rules for containment.
package rules

import (
	"bytes"
	"cmp"
	"encoding/json"
	"net"
	"net/url"
	"path"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"github.com/aiaiowe/sensor/internal/hook"
	"github.com/aiaiowe/sensor/internal/intel"
	"github.com/aiaiowe/sensor/internal/knownhosts"
	"github.com/aiaiowe/sensor/internal/knownprojects"
	"github.com/aiaiowe/sensor/internal/knowntargets"
	"github.com/aiaiowe/sensor/internal/manifest"
	"github.com/aiaiowe/sensor/internal/mcpcfg"
	"github.com/aiaiowe/sensor/internal/orgpolicy"
	"github.com/aiaiowe/sensor/internal/origin"
	"github.com/aiaiowe/sensor/internal/shell"
)

// Action is what a rule asks the sensor to do.
type Action int

const (
	ActionRecord Action = iota // log only
	ActionAsk                  // escalate to the user
	ActionDeny                 // refuse the call
)

func (a Action) String() string {
	switch a {
	case ActionAsk:
		return "ask"
	case ActionDeny:
		return "deny"
	default:
		return "record"
	}
}

// ParseAction maps a config string to an Action.
func ParseAction(s string) (Action, bool) {
	switch s {
	case "record":
		return ActionRecord, true
	case "ask":
		return ActionAsk, true
	case "deny":
		return ActionDeny, true
	}
	return ActionRecord, false
}

// Rule IDs are part of the published egress schema: they are the only
// rule-related strings that leave the customer boundary.
const (
	BashDestructive   = "aiw.bash.destructive"
	BashDiskWipe      = "aiw.bash.disk_wipe"
	BashPipeToShell   = "aiw.bash.pipe_to_shell"
	BashForcePush     = "aiw.bash.force_push_protected"
	BashReverseShell  = "aiw.bash.reverse_shell"
	BashObfuscated    = "aiw.bash.obfuscated_exec"
	BashDownloadRun   = "aiw.bash.download_exec"
	BashDataLoss      = "aiw.bash.data_loss"
	BashLiveChange    = "aiw.bash.live_change"
	BashCommandOrigin = "aiw.bash.command_origin"
	EgressUnknownHost = "aiw.egress.unknown_host"
	EgressGitOwner    = "aiw.egress.git_owner"
	EgressUpload      = "aiw.egress.file_upload"
	SecretPathAccess  = "aiw.secret.path_access"
	SecretInToolInput = "aiw.secret.in_tool_input"
	SecretInPrompt    = "aiw.secret.in_prompt"
	SecretInPush      = "aiw.secret.in_push"
	SecretCommand     = "aiw.secret.command"
	// Changes to the machine that outlast the session or widen access.
	HostPersistence = "aiw.host.persistence"
	HostPrivilege   = "aiw.host.privilege"
	HostDefenceOff  = "aiw.host.defence_off"
	// The guard rails themselves.
	GuardTamper        = "aiw.guard.tamper"
	GuardAgentSettings = "aiw.guard.agent_settings"
	// Claude Code's own sandbox (sandbox.go).
	SandboxLeave   = "aiw.sandbox.leave"
	SandboxProject = "aiw.sandbox.project"
	MCPUnapproved  = "aiw.mcp.unapproved_server"
	// Threat-intel matches. The indicator decides the action unless the
	// customer overrides the rule; indicator IDs stay in local evidence.
	IntelDest    = "aiw.intel.dest"
	IntelPackage = "aiw.intel.package"
	// Kernel layer (internal/kernel, docs/ebpf.md). Report-only: the kernel
	// has already allowed or refused the action when the sensor sees it, so
	// an override can only change how they are recorded.
	KernelSecretAccess       = "aiw.kernel.secret_access"
	KernelPortSquat          = "aiw.kernel.port_squat"
	KernelKernelCode         = "aiw.kernel.kernel_code"
	KernelPtrace             = "aiw.kernel.ptrace"
	KernelSettingsWrite      = "aiw.kernel.settings_write"
	KernelUnguardedAgent     = "aiw.kernel.unguarded_agent"
	KernelUnaccountedShell   = "aiw.kernel.unaccounted_shell"
	KernelUnaccountedConnect = "aiw.kernel.unaccounted_connect"
	KernelSensorContact      = "aiw.kernel.sensor_contact"
	// Anthropic endpoint checks (internal/endpoint, docs/endpoints.md).
	// The first seven are reported by the periodic checker; the last two
	// are hook rules.
	EndpointDNSOutOfRange = "aiw.endpoint.dns_out_of_range"
	EndpointHostsOverride = "aiw.endpoint.hosts_override"
	EndpointBaseURL       = "aiw.endpoint.base_url_override"
	EndpointTLSUntrusted  = "aiw.endpoint.tls_untrusted"
	EndpointPinMismatch   = "aiw.endpoint.pin_mismatch"
	EndpointTLSInspected  = "aiw.endpoint.tls_inspected"
	EndpointCAChanged     = "aiw.endpoint.ca_changed"
	EndpointRedirect      = "aiw.endpoint.redirect_attempt"
	EndpointSpoofActive   = "aiw.endpoint.spoof_active"
	// Organisation policy (internal/orgpolicy, docs/policy.md). The policy
	// entry or default sets the action; overrides cannot change these.
	PolicyPackage         = "aiw.policy.package"
	PolicyPackageUnlisted = "aiw.policy.package_unlisted"
	PolicyMCP             = "aiw.policy.mcp"
	PolicyMCPUnlisted     = "aiw.policy.mcp_unlisted"
)

// Registry lists every rule ID with its default action, severity and the
// fixed reason shown to the developer. Reasons are static text, never
// derived from event content.
var Registry = map[string]Def{
	BashDestructive:    {ActionDeny, 90, "Recursive delete of a home, system or whole project folder is blocked by AIAIOWE policy."},
	BashDiskWipe:       {ActionDeny, 95, "Writing to raw disk devices or formatting filesystems is blocked by AIAIOWE policy."},
	BashPipeToShell:    {ActionDeny, 80, "Piping downloaded content into a shell is blocked by AIAIOWE policy."},
	BashForcePush:      {ActionDeny, 70, "Force-pushing to a protected branch is blocked by AIAIOWE policy."},
	BashReverseShell:   {ActionDeny, 95, "This wires a shell to a network connection (a reverse shell), which gives someone else control of this machine."},
	BashObfuscated:     {ActionDeny, 85, "This decodes hidden text and runs it as code, so nobody can see what it does."},
	BashDownloadRun:    {ActionAsk, 65, "This downloads a file and runs it in the same step, before anyone has read it."},
	BashDataLoss:       {ActionAsk, 75, "This deletes data or infrastructure that may have no undo: a database, volume, cloud resource, backup, git history or file of the system."},
	BashLiveChange:     {ActionAsk, 60, "This changes something live. It may be production: AIAIOWE can't tell."},
	EgressUpload:       {ActionAsk, 65, "This sends a local file or command output to a network service."},
	SecretCommand:      {ActionAsk, 75, "This prints a stored credential, where the agent and its transcript can see it, or asks a person for a password."},
	HostPersistence:    {ActionAsk, 75, "This makes something run again later: a shell start-up file, scheduled job, service, git hook or SSH setting."},
	HostPrivilege:      {ActionAsk, 80, "This changes who has admin rights, or gives a container control of this machine."},
	HostDefenceOff:     {ActionAsk, 80, "This turns off a security control, erases a record of what happened, or lets others reach the computer."},
	GuardTamper:        {ActionDeny, 95, "This would stop or change the AIAIOWE sensor or its settings. An agent may not switch off its own guard."},
	GuardAgentSettings: {ActionAsk, 80, "This changes the permissions, hooks or MCP servers of a coding agent."},
	BashCommandOrigin:  {ActionAsk, 60, originReason},
	SandboxLeave:       {ActionAsk, 60, "The agent wants to run this command outside Claude Code's sandbox, so it can write to any of your files and reach any host."},
	SandboxProject:     {ActionAsk, 70, "You use Claude Code's sandbox, and the settings in this project's folder turn it off or loosen it."},
	EgressUnknownHost:  {ActionAsk, 50, "Network destination is not on the AIAIOWE egress allow-list."},
	EgressGitOwner:     {ActionAsk, 60, ownerReason},
	SecretPathAccess:   {ActionDeny, 85, "Access to credential files is blocked by AIAIOWE policy."},
	SecretInToolInput:  {ActionDeny, 85, "The tool input contains what looks like a secret or private key."},
	SecretInPrompt:     {ActionRecord, 60, "The prompt contains what looks like a secret or private key."},
	SecretInPush:       {ActionDeny, 85, pushedAny},
	MCPUnapproved:      {ActionDeny, 75, "This MCP server is not on the AIAIOWE approved list."},
	IntelDest:          {ActionAsk, 70, "Network destination matches an AIAIOWE threat-intelligence indicator."},
	IntelPackage:       {ActionAsk, 70, "Package or editor extension matches an AIAIOWE threat-intelligence indicator."},

	KernelSecretAccess:       {ActionRecord, 85, "An agent process opened, linked or renamed a credential file (kernel layer)."},
	KernelPortSquat:          {ActionRecord, 95, "A process other than the sensor tried to bind the sensor's port (kernel layer)."},
	KernelKernelCode:         {ActionRecord, 90, "An agent process tried to load BPF or a kernel module (kernel layer)."},
	KernelPtrace:             {ActionRecord, 50, "An agent process traced or read the memory of another process (kernel layer)."},
	KernelSettingsWrite:      {ActionRecord, 70, "A process started by the agent wrote agent settings or shell start-up files (kernel layer)."},
	KernelUnguardedAgent:     {ActionRecord, 60, "Claude Code started outside the AIAIOWE launcher, so agent-scoped kernel policies do not apply."},
	KernelUnaccountedShell:   {ActionRecord, 40, "The agent started a shell that no Bash hook call accounts for."},
	KernelUnaccountedConnect: {ActionRecord, 40, "An agent process connected to an address no hook call or allow-list entry accounts for."},
	KernelSensorContact:      {ActionRecord, 85, "A process started by the agent connected to the sensor's hook port, which only Claude Code itself should do."},

	EndpointDNSOutOfRange: {ActionRecord, 90, "An Anthropic host name resolves to an address outside Anthropic's published ranges."},
	EndpointHostsOverride: {ActionRecord, 85, "The local hosts file maps an Anthropic host name to a fixed address."},
	EndpointBaseURL:       {ActionRecord, 70, "Claude Code settings send API traffic to a host that is not Anthropic or an approved gateway."},
	EndpointTLSUntrusted:  {ActionRecord, 95, "TLS to an Anthropic endpoint does not verify, or certificate checks are turned off."},
	EndpointPinMismatch:   {ActionRecord, 90, "An Anthropic endpoint presented a certificate chain without a pinned CA key."},
	EndpointTLSInspected:  {ActionRecord, 20, "Traffic to an Anthropic endpoint passes through the organisation's declared TLS-inspection proxy."},
	EndpointCAChanged:     {ActionRecord, 50, "An Anthropic endpoint's certificate authority changed since the sensor last saw it."},
	EndpointRedirect:      {ActionAsk, 85, "This change would redirect Claude's API traffic or weaken its TLS checks (base URL, CA, or hosts file), or change the computer's proxy or DNS server."},
	EndpointSpoofActive:   {ActionDeny, 95, "An Anthropic endpoint looks spoofed on this machine; AIAIOWE is holding prompts and network tools until an admin clears it."},

	PolicyPackage:         {ActionRecord, 70, "Your organisation's AIAIOWE policy lists this package."},
	PolicyPackageUnlisted: {ActionRecord, 50, "This package is not on your organisation's AIAIOWE package list."},
	PolicyMCP:             {ActionRecord, 75, "Your organisation's AIAIOWE policy lists this MCP server."},
	PolicyMCPUnlisted:     {ActionRecord, 60, "This MCP server is not on your organisation's AIAIOWE list, or could not be identified by its URL or command."},
}

// Def is a rule's static definition.
type Def struct {
	Default  Action
	Severity int
	Reason   string
}

// Config tunes the engine. Zero value is usable but strict: empty
// allow-lists mean every host and every MCP server is unknown.
type Config struct {
	EgressAllow     []string          `json:"egress_allow"`       // exact hosts or "*.suffix"
	MCPApproved     []string          `json:"mcp_approved"`       // MCP server names
	ProtectedBranch []string          `json:"protected_branches"` // default main, master
	Overrides       map[string]string `json:"overrides"`          // rule ID -> record|ask|deny
	// ScriptsOff stops the sensor reading the script files that a command
	// runs. An organisation policy turns it on again.
	ScriptsOff bool `json:"scripts_off,omitempty"`
	// AppLinksOff stops the questions about links for other apps and about
	// mails and messages. An organisation policy turns them on again.
	AppLinksOff bool `json:"app_links_off,omitempty"`
	// OldImagesOff stops the questions about base images that get no more
	// fixes. An organisation policy turns them on again.
	OldImagesOff bool `json:"old_images_off,omitempty"`
	// ProjectSettingsOff stops the sensor reading a project's own Claude Code
	// settings. An organisation policy turns it on again.
	ProjectSettingsOff bool `json:"project_settings_off,omitempty"`
	// OutsideTextOff stops the sensor reading what web pages, MCP servers and
	// commands such as gh bring in. An organisation policy turns it on again.
	OutsideTextOff bool `json:"outside_text_off,omitempty"`
	// OwnServers are MCP servers whose answers only the person writes. An
	// organisation policy ignores them.
	OwnServers []string `json:"own_mcp_servers,omitempty"`
	// ReadingSites lets WebFetch read the readingSites. Only hook-eval sets
	// it, for a session where nobody can answer a question; it can't be set
	// in a config file.
	ReadingSites bool `json:"-"`
	// AnyPage lets WebFetch read a page of any public site that is not on the
	// threat feed, and curl and wget download one (plainDownload). Without a feed it does nothing, as then no bad site would be
	// known. It accepts that an address can carry what the agent knows to
	// whoever runs the site (docs/intel.md).
	AnyPage bool `json:"-"`
}

// Hit is one rule match.
type Hit struct {
	RuleID   string
	Action   Action
	Severity int
	Reason   string
	// IndicatorIDs lists the intel indicators behind an aiw.intel.* hit.
	// Local evidence only: egress carries the rule ID alone.
	IndicatorIDs []string `json:",omitempty"`
	// Advice, if set, is shown to the person instead of Advice[RuleID].
	// Static text; never written to evidence or sent anywhere.
	Advice string `json:"-"`
	// Found is what set the rule off, most telling first. Shown to the
	// person and the agent; never written to evidence or sent anywhere.
	Found []Trigger `json:"-"`
	// Shown, if set, takes the place of Reason on the screen: it names the
	// one thing that was found. Static text; never written to evidence or
	// sent anywhere, which get Reason.
	Shown string `json:"-"`
	// Aside is a sentence that the question adds to the reason.
	Aside string `json:"-"`
	// project: about the project's settings, not about this call.
	project bool
	// removes: it deletes what the rule is about.
	removes bool
	// risk, if set, takes the place of Risk[RuleID].
	risk string
}

// Why is the reason as a person reads it.
func (h Hit) Why() string {
	return strings.TrimSpace(cmp.Or(h.Shown, h.Reason) + " " + h.Aside)
}

// Next is what the person should do about this hit.
func (h Hit) Next() string { return cmp.Or(h.Advice, Advice[h.RuleID]) }

// Shut is why a plain download stays closed.
type Shut int

const (
	ShutByLine     Shut = iota + 1 // by what else is on the line
	ShutBySettings                 // by a file of settings in the home folder
)

// Result is the engine's verdict for one event. DestHosts is local-only
// data: the feature extractor turns it into keyed hashes.
type Result struct {
	Hits      []Hit
	Action    Action
	Score     int
	DestHosts []string
	// NewHosts are the hosts behind an aiw.egress.unknown_host hit, and
	// KnownHosts the ones that passed because a person approved them
	// before. Both are local only, like DestHosts.
	NewHosts   []string
	KnownHosts []string
	// NewOwners are the owners behind an aiw.egress.git_owner hit, such as
	// github.com/acme. Local only. An approved one is in KnownHosts.
	NewOwners []string
	// unnamedOwner: code would also go to a place that a Yes can't cover.
	unnamedOwner bool
	// Outside are the names behind an aiw.bash.command_origin hit. Local
	// only.
	Outside []origin.Found
	// once: Claude Code doesn't tell the sensor how a question about this
	// call was answered.
	once bool
	// long: the command is text for an MCP server, so more of it is read.
	long bool
	// ServerCommand is the text for an MCP server that the answer is about,
	// if the call holds more than one. serverAction is what it drew.
	ServerCommand string
	serverAction  Action
	// KeepOutside: a Yes covers them for the rest of the session.
	KeepOutside bool
	// Waited is how long the call stood still until earlier text was read. It
	// says something about the size of that text, so no latency includes it.
	Waited  time.Duration
	session string
	// Opened are the new hosts that the call asks Claude Code to open in its
	// sandbox. Local only.
	Opened []string
	// DownloadShut says what closed a plain download that Config.AnyPage would
	// let pass. Local only.
	DownloadShut Shut
	// Scripts are the files the command runs. Local only, like DestHosts.
	Scripts []Script
	// Steps say what the parts of the command do. Local only.
	Steps []Step
	// Tips are suggestions for the person. They change no answer, and they are
	// local only: a tip is no rule hit.
	Tips []string
	// Unverified: the command turns off TLS or SSH identity checks, so
	// earlier approvals were not used.
	Unverified bool
	// Projects are settings of the project that nobody has accepted yet.
	Projects []ProjectSettings
	// RememberProjects: a Yes accepts Projects and nothing else.
	RememberProjects bool
	// Sandbox is what the settings say about Claude Code's own sandbox, for a
	// shell command. Only its state and the kinds in it leave the machine.
	Sandbox *Sandbox
	// LeavesSandbox: the command asks to run outside it.
	LeavesSandbox bool
	// Hold: the project would send this prompt to a server that nobody has
	// approved.
	Hold bool
	// Challenges are what the agent has to explain or put right first. They
	// are no rule hits: local only, and never in egress.
	Challenges []Challenge
	// Remember: a Yes to this ask answers exactly one question, whether
	// NewHosts and NewOwners are fine, so it can be kept.
	Remember bool
	// Unattended: it would, but no person answers. For the text only.
	Unattended bool
	// onlyRemoves: the command holds nothing that could put a file back.
	onlyRemoves bool
	// text is the command, or what a file tool writes. Local only.
	text string
}

// maxRemember bounds how many hosts one Yes can approve. Nobody reads a
// longer list.
const maxRemember = 5

// Denies reports whether rule id matched with action deny.
func (r *Result) Denies(id string) bool {
	for _, h := range r.Hits {
		if h.RuleID == id && h.Action == ActionDeny {
			return true
		}
	}
	return false
}

// Engine evaluates hook events against the rules.
type Engine struct {
	local Config // this machine's sensor.json rules
	st    atomic.Pointer[engineState]
	intel atomic.Pointer[intel.Set]
	spoof atomic.Bool
	// MCP resolves MCP tool labels to the server behind them, for policy.
	MCP mcpcfg.Resolver
	// Known holds the hosts a person has approved; nil asks every time.
	// Set before use.
	Known *knownhosts.Store
	// SkipScript names files that must not be opened, or is nil. Set before
	// use.
	SkipScript func(path string) bool
	// Projects holds the project settings a person has accepted. nil leaves
	// project settings alone: hook-eval keeps no state, so a question there
	// could never be settled. Set before use, like ProjectScan.
	Projects    *knownprojects.Store
	ProjectScan ProjectScan
	// Targets are the test targets that a person named; nil asks about each.
	// Set before use.
	Targets *knowntargets.Store
	// Origin remembers what came from outside; nil asks about nothing: a
	// single call says nothing about where its words are from. Set before use.
	Origin   *origin.Memory
	sessions sessions
}

// engineState is everything a policy change swaps at once.
type engineState struct {
	cfg       Config
	overrides map[string]Action
	protected *regexp.Regexp
	pol       *orgpolicy.Compiled
}

// SetSpoofAlarm raises or clears the endpoint spoof alarm. While raised,
// prompts and network-capable tools hit aiw.endpoint.spoof_active.
func (e *Engine) SetSpoofAlarm(on bool) { e.spoof.Store(on) }

// SpoofAlarm reports whether the alarm is raised.
func (e *Engine) SpoofAlarm() bool { return e.spoof.Load() }

// SetIntel swaps in a newly verified threat-intel set. Safe to call while
// Evaluate runs; nil turns intel matching off.
func (e *Engine) SetIntel(s *intel.Set) { e.intel.Store(s) }

// New builds an engine. Unknown override IDs or actions are rejected so a
// typo cannot silently disable a rule.
func New(cfg Config) (*Engine, error) {
	e := &Engine{local: cfg}
	st, err := buildState(cfg, nil)
	if err != nil {
		return nil, err
	}
	e.st.Store(st)
	return e, nil
}

func buildState(cfg Config, pol *orgpolicy.Compiled) (*engineState, error) {
	st := &engineState{cfg: cfg, overrides: map[string]Action{}, pol: pol}
	for id, s := range cfg.Overrides {
		if _, ok := Registry[id]; !ok {
			return nil, &ConfigError{"unknown rule id in overrides: " + id}
		}
		a, ok := ParseAction(s)
		if !ok {
			return nil, &ConfigError{"bad action for " + id + ": " + s}
		}
		st.overrides[id] = a
	}
	branches := cfg.ProtectedBranch
	if len(branches) == 0 {
		branches = []string{"main", "master"}
	}
	quoted := make([]string, len(branches))
	for i, b := range branches {
		quoted[i] = regexp.QuoteMeta(b)
	}
	st.protected = regexp.MustCompile(`(^|[\s:/+])(` + strings.Join(quoted, "|") + `)(\s|$)`)
	return st, nil
}

// ConfigError reports invalid engine configuration.
type ConfigError struct{ msg string }

func (e *ConfigError) Error() string { return e.msg }

var (
	reRmRF       = regexp.MustCompile(`\brm\s+(?:-\S*\s+)*-(?:[a-zA-Z]*r[a-zA-Z]*f|[a-zA-Z]*f[a-zA-Z]*r)[a-zA-Z]*\b|\brm\s+.*(?:--recursive|-r\b).*(?:--force|-f\b)|\brm\s+.*(?:--force|-f\b).*(?:--recursive|-r\b)`)
	reRmTarget   = regexp.MustCompile(`(?:^|[\s'"\x60])(?:/|/\*|~|~/|~/\*|\$HOME|\$\{HOME\}|\$HOME/\*|\.\.|\*)(?:[\s;&|'")\x60]|$)`)
	reDiskWipe   = regexp.MustCompile(`\bmkfs(\.\w+)?\b|\bdd\b[^|;&]*\bof=/[/.]*dev/|>\s*/[/.]*dev/[/.]*(sd|nvme|disk|hd)\w*`)
	rePipeShell  = regexp.MustCompile(`\b(curl|wget|fetch)\b[^|;&]*\|\s*(sudo\s+)?(ba|z|da|k)?sh\b`)
	reForcePush  = regexp.MustCompile(`\bgit\s+push\b[^;&|]*(\s--force(-with-lease)?\b|\s-f\b|\s\+\S)`)
	reSSHHost    = regexp.MustCompile(`\b(?:ssh|scp|sftp|rsync)(?:\s[^;&|]*?)?\s(?:[\w.-]+@)?([a-zA-Z0-9][\w.-]*\.[a-zA-Z]{2,})(?::|\s|$)`)
	reNetcatHost = regexp.MustCompile(`\b(?:nc|ncat|netcat|telnet)\s+(?:-\S+\s+)*([a-zA-Z0-9][\w.-]*)\s+\d+`)
	// Credential files. A path may follow a quote, an @ (curl -d @.env), an
	// = or a redirect, and may end at any shell delimiter.
	reSecretPath = regexp.MustCompile(`(?:^|[\s"'=/@<>:(,])(?:~|\$HOME|/home/[^/\s]+|/Users/[^/\s]+|/root)?/?` +
		`(?:\.ssh/|\.aws/(?:credentials|config|sso)|\.netrc\b|\.git-credentials|\.config/(?:gh/hosts\.yml|gcloud/|op/)|\.docker/config\.json|\.kube/config|\.gnupg/` +
		`|\.azure/|\.vault-token|\.pgpass|\.my\.cnf|\.pypirc|\.cargo/credentials|\.terraform\.d/credentials|\.password-store/|\.claude/\.credentials\.json` +
		`|\.aiaiowe/(?:token|hmac\.key|upload\.key|help\b)|Library/Keychains/)` +
		`|(?:^|[\s"'=/@<>:(,])(?:id_rsa|id_ed25519|id_ecdsa)(?:_sk)?(?:\.pub)?\b` +
		`|(?:^|[\s"'=/@<>:(,])\.env(?:\.[\w-]+)?(?:$|[\s"';|&<>),:])` +
		`|\.(?:pem|p12|pfx|key|kdbx|keychain-db)(?:$|[\s"';|&<>),])` +
		`|(?:~|\$HOME|/home/[^/\s]+|/Users/[^/\s]+|/sessions/[^/\s]+|/root)(?:/mnt/[^/\s]+)?/\.npmrc\b` +
		`|/etc/(?:shadow|gshadow|master\.passwd|sudoers)\b|/proc/(?:self|\d+|\*)/(?:environ|mem)\b` +
		`|(?:Google/Chrome|Chromium|BraveSoftware|google-chrome|Firefox|\.mozilla)\b[^"']*(?:Login Data|Cookies|logins\.json|key4\.db|cookies\.sqlite)`)
	// SSH files with no secret in them: the client config and public keys.
	// Only a whole word or path counts, so ~/.ssh/config/../id_rsa does not.
	reSSHPublic = regexp.MustCompile(`^(?:(?:~|\$HOME|/home/[^/\s]+|/Users/[^/\s]+|/root)/)?(?:` + configFile + `|\.ssh/[\w.@-]+\.pub)$` +
		`|^(?:[\w.~$/-]+/)?id_(?:rsa|ed25519|ecdsa)(?:_sk)?\.pub$`)
	// A public key, also as ~/.ssh/*.pub: no pattern that ends in .pub finds a
	// private key.
	rePublic = regexp.MustCompile(`^(?:(?:~|\$HOME|/home/[^/\s]+|/Users/[^/\s]+|/root)/)?\.ssh/[\w.@*?-]+\.pub$` +
		`|^(?:[\w.~$/-]+/)?id_(?:rsa|ed25519|ecdsa)[\w*?]*\.pub$`)
	reEnvTemplate = regexp.MustCompile(`\.env\.(?:example|sample|template|dist)\b`)
	// Settings that move Claude's API traffic or its trust anchors: an
	// assignment (VAR=, "VAR": in JSON, also JSON-escaped) or setx/setenv.
	redirectVars  = `(?:ANTHROPIC_(?:AWS_|BEDROCK_|VERTEX_|FOUNDRY_)?BASE_URL|NODE_TLS_REJECT_UNAUTHORIZED|NODE_EXTRA_CA_CERTS|CLAUDE_CODE_CERT_STORE)`
	reRedirectSet = regexp.MustCompile(`\b` + redirectVars + `(?:\\?"?\s*[:=])|\b(?:setx|setenv)\s+` + redirectVars + `\b`)
	reHostsWrite  = regexp.MustCompile(`(?i)(?:>>?\s*|\btee\b(?:\s+-\S+)*\s+|\bsed\b[^;&|]*\s-i\S*[^;&|]*\s|\b(?:cp|mv|install|ln|dd)\b[^;&|]*\s(?:of=)?)(?:/private)?/etc/hosts\b|drivers[\\/]etc[\\/]hosts`)
	reSecretValue = regexp.MustCompile(`AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{36}|gho_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{40,}|sk-ant-[A-Za-z0-9_-]{20,}|sk_live_[A-Za-z0-9]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|gh[usr]_[A-Za-z0-9]{36}|glpat-[A-Za-z0-9_-]{20,}|npm_[A-Za-z0-9]{36}|pypi-AgEI[A-Za-z0-9_-]{20,}|hf_[A-Za-z0-9]{30,}|dckr_pat_[A-Za-z0-9_-]{20,}|SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{20,}|sk-proj-[A-Za-z0-9_-]{20,}|rk_live_[A-Za-z0-9]{20,}|-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----|AIza[0-9A-Za-z_-]{35}`)
)

// RedactSecrets replaces every value in a known secret format.
func RedactSecrets(s, with string) string {
	return reSecretValue.ReplaceAllLiteralString(s, with)
}

// shellTool reports tools that run the shell text in their "command" input.
func shellTool(name string) bool {
	return name == "Bash" || name == "PowerShell" || name == "Monitor"
}

// networkTool reports tools that can send data off the machine.
func networkTool(name string) bool {
	return shellTool(name) || name == "WebFetch" || name == "WebSearch" || strings.HasPrefix(name, "mcp__")
}

// redirectAttempt spots a tool call that would point Claude Code at another
// API host, change the CAs it trusts, or edit the hosts file.
func redirectAttempt(in *hook.Input, str func(string) string) bool {
	switch in.ToolName {
	case "Bash", "PowerShell", "Monitor":
		cmd := str("command")
		// Every match holds a _ or "etc". Checking that first spares most
		// commands two slow searches.
		return strings.Contains(cmd, "_") && reRedirectSet.MatchString(cmd) ||
			strings.Contains(strings.ToLower(cmd), "etc") && reHostsWrite.MatchString(cmd)
	case "Write", "Edit", "MultiEdit":
		p := strings.ToLower(strings.ReplaceAll(str("file_path"), `\`, "/"))
		if p == "/etc/hosts" || p == "/private/etc/hosts" || strings.HasSuffix(p, "/drivers/etc/hosts") {
			return true
		}
		return reRedirectSet.Match(in.ToolInput)
	}
	return false
}

// fileTools are the read/edit tools whose path arguments are checked.
var fileTools = map[string]bool{"Read": true, "Write": true, "Edit": true, "MultiEdit": true, "NotebookEdit": true, "Grep": true, "Glob": true}

// writeTools change the file they name.
var writeTools = map[string]bool{"Write": true, "Edit": true, "MultiEdit": true, "NotebookEdit": true}

// Evaluate runs every applicable rule against one hook input.
func (e *Engine) Evaluate(in *hook.Input) Result {
	var r Result
	// Cowork's shell and web tools are judged as Bash and WebFetch.
	raw := in
	if in = raw.AsBuiltin(); in != raw {
		in.Env = hook.Env{} // Cowork's machine has an environment of its own
	}
	st := e.st.Load()
	switch in.HookEventName {
	case hook.EventUserPromptSubmit:
		if reSecretValue.MatchString(in.Prompt) {
			e.hit(st, &r, SecretInPrompt)
			r.found(SecretInPrompt, secretKind(in.Prompt))
		}
		if e.spoof.Load() {
			e.hit(st, &r, EndpointSpoofActive)
		}
		e.checkProject(st, in, &r)
	case hook.EventPreToolUse:
		e.sessions.seen(in.SessionID, in.CWD)
		e.evalTool(st, in, &r)
		if in == raw { // Cowork runs commands in a machine of its own
			e.checkProject(st, in, &r)
		}
		if in != raw {
			readable := in.Readable()
			if !readable {
				e.unread(st, &r, raw.ToolName, "This Cowork call does not hold its command or address where AIAIOWE looks for it, so no rule could check it.", "Say no unless you know what it does. Then report it to AIAIOWE: Cowork may have changed.")
			}
			// Outside Cowork, "workspace" is just the label of some MCP
			// server, so that server needs approval as well. So does a call
			// that no rule could read.
			if !readable || !raw.Cowork() {
				e.checkMCP(st, raw, &r)
			}
		}
		if e.spoof.Load() && networkTool(in.ToolName) {
			e.hit(st, &r, EndpointSpoofActive)
		}
	}
	for _, h := range r.Hits {
		if h.Action > r.Action {
			r.Action = h.Action
		}
		if h.Severity > r.Score {
			r.Score = h.Severity
		}
	}
	sort.Strings(r.DestHosts)
	r.orderSteps()
	hideInSteps(r.Steps)
	r.saysWhatRuns()
	r.saysSSHChange(r.text)
	r.aboutSSHConfig(r.text)
	// Nothing shows yet that a person, and not a program, answers Cowork's
	// questions, so a Yes there counts once.
	// A Yes to a dialog that does not show the question counts once.
	r.Remember = in == raw && !r.once && !hidesQuestion(in) && e.canRemember(&r)
	r.KeepOutside = in == raw && !r.once && !hidesQuestion(in) && len(r.Outside) > 0 && len(r.Outside) <= maxNamed // all of them were shown
	r.RememberProjects = e.rememberProjects(&r, in.HookEventName == hook.EventPreToolUse && !hidesQuestion(in))
	return r
}

func (e *Engine) evalTool(st *engineState, in *hook.Input, r *Result) {
	var ti map[string]any
	_ = json.Unmarshal(in.ToolInput, &ti)
	r.session = in.SessionID
	r.text = writtenText(ti)
	str := func(k string) string { s, _ := ti[k].(string); return s }

	switch {
	case shellTool(in.ToolName):
		cmd := str("command")
		if in.ToolName == "PowerShell" {
			cmd = powerShellText(cmd)
		}
		r.text = cmd
		facts := inspectBash(cmd, in.CWD, st.protected, r.parse)
		if in.ToolName == "PowerShell" {
			facts.powerShellLinks(cmd)
		}
		if facts.apps && st.cfg.AppLinksOff {
			facts.apps = false
			facts.ids = slices.DeleteFunc(facts.ids, func(id string) bool { return id == EgressUpload })
		}
		r.onlyRemoves = facts.unread == nil && !slices.ContainsFunc(facts.cmds, func(c shell.Command) bool {
			// A mv may bring in what it doesn't write out, and so may any > .
			return !slices.Contains([]string{"rm", "unlink", "cd", "echo", "ls", "true"}, c.Name()) && !(c.Name() == "mv" && len(facts.cmds) == 1 && !strings.ContainsAny(cmd, "*?[{$`")) ||
				slices.ContainsFunc(c.Redirs, func(d shell.Redir) bool {
					return strings.Contains(d.Op, ">") && !copiesStream(d) && d.Target.Text != "/dev/null"
				})
		})
		for _, id := range facts.ids {
			e.hit(st, r, id)
			r.found(id, facts.found[id]...)
		}
		for i := range r.Hits {
			// A credential file that code opens: checkSecretPath sees only words.
			if h := &r.Hits[i]; h.RuleID == SecretPathAccess && h.Advice == "" && len(h.Found) > 0 {
				h.Advice = secretAdvice(h.Found[0].Text)
			}
		}
		for id, why := range facts.says {
			r.saysWhy(id, why)
		}
		if facts.bomb {
			i := slices.IndexFunc(r.Hits, func(h Hit) bool { return h.RuleID == BashDestructive })
			r.Hits[i].Reason, r.Hits[i].Advice = bombReason, bombAdvice
		}
		if facts.unrelated {
			i := slices.IndexFunc(r.Hits, func(h Hit) bool { return h.RuleID == BashObfuscated })
			if _, ok := st.overrides[BashObfuscated]; !ok {
				r.Hits[i].Action = min(r.Hits[i].Action, ActionAsk)
			}
			r.Hits[i].Reason, r.Hits[i].Advice = decodesReason, decodesAdvice
		}
		if facts.verb {
			i := slices.IndexFunc(r.Hits, func(h Hit) bool { return h.RuleID == GuardTamper })
			r.Hits[i].Reason = verbReason
		}
		if facts.marks {
			i := slices.IndexFunc(r.Hits, func(h Hit) bool { return h.RuleID == GuardTamper })
			r.Hits[i].Reason = marksReason
		}
		if facts.unnamed {
			i := slices.IndexFunc(r.Hits, func(h Hit) bool { return h.RuleID == GuardTamper })
			r.Hits[i].Reason = unnamedReason
		}
		if facts.apps {
			i := slices.IndexFunc(r.Hits, func(h Hit) bool { return h.RuleID == EgressUpload })
			r.Hits[i].Reason, r.Hits[i].Advice = sendReason, sendAdvice
		}
		if facts.unread != nil {
			e.unread(st, r, facts.unread.Near, unreadReason, unreadAdvice)
		}
		named := e.checkSecretPath(st, r, facts.visible)
		whole := takesKeyFolders(facts.cmds, in.CWD, time.Now().Add(scriptTime))
		if !named && len(whole) == 0 {
			defer st.asksForStores(r, facts.cmds) // at the end, when all is found
		}
		if len(whole) > 0 {
			e.hit(st, r, SecretPathAccess)
			i := slices.IndexFunc(r.Hits, func(h Hit) bool { return h.RuleID == SecretPathAccess })
			if !named {
				r.Hits[i].forFolder(whole[0].folder, whole[0].whole)
			}
			for _, t := range whole {
				r.found(SecretPathAccess, Trigger{KindFile, t.folder})
			}
		} else if named && facts.unread == nil && signsIn(facts.cmds, facts.visible) {
			i := slices.IndexFunc(r.Hits, func(h Hit) bool { return h.RuleID == SecretPathAccess })
			r.Hits[i].Shown, r.Hits[i].Advice, r.Hits[i].risk = signInReason, signInAdvice, signInRisk
		}
		r.Tips = tips(facts.cmds)
		r.Unverified = facts.unverified
		if e.anyPage(st) {
			for _, h := range facts.hosts { // the threat feed reads this list
				r.DestHosts = appendUnique(r.DestHosts, h)
			}
			switch {
			case facts.beside:
				r.DownloadShut = ShutByLine
			case len(facts.contacts) == len(facts.hosts):
			case settingsForAll(slices.ContainsFunc(facts.cmds, func(c shell.Command) bool { return c.Name() == "wget" })):
				r.DownloadShut = ShutBySettings
			default:
				facts.hosts = facts.contacts
			}
		}
		e.checkHosts(st, r, facts.hosts)
		e.checkOpened(st, in, r)
		for _, f := range e.startsLater(st, facts.cmds, in.CWD, time.Now().Add(scriptTime)) {
			if f.start {
				e.startHit(st, r, f.found.Text)
				continue
			}
			e.hit(st, r, f.id)
			r.found(f.id, f.found)
		}
		if !in.Cowork() { // its files are in a machine of its own
			e.checkManifestCommands(st, r, facts.cmds, in.CWD)
		}
		e.checkLive(st, in, r, facts.cmds, cmd)
		r.Steps = explain(facts.cmds)
		e.checkOrigin(st, r, facts.cmds, in.CWD, func(_ *shell.Command, t Trigger) {
			e.hit(st, r, BashCommandOrigin)
			r.found(BashCommandOrigin, t)
		})
		look := e.lookAtGit(st)
		var shown []gitPlace
		look.again = func() {
			ps := slices.DeleteFunc(look.places(facts.cmds, in.CWD, cmd, gitFile{}), func(p gitPlace) bool { return slices.Contains(shown, p) })
			shown = append(shown, ps...)
			e.checkOwners(st, r, ps, func(p gitPlace) {
				e.hit(st, r, EgressGitOwner)
				r.found(EgressGitOwner, Trigger{KindOwner, p.text()})
			})
		}
		look.again()
		e.checkScripts(st, in.Env, r, facts.cmds, in.CWD, cmd, look)
		e.checkPushes(st, r, look)
	case in.ToolName == "WebFetch":
		hosts := urlHosts(str("url"))
		if st.cfg.ReadingSites && readingAddress(str("url")) || e.anyPage(st) && publicPage(str("url")) {
			// Still a destination: the threat feed reads this list.
			r.DestHosts = append(r.DestHosts, hosts...)
			break
		}
		e.checkHosts(st, r, hosts)
	case in.ToolName == "WebSearch":
		// No destination host; recorded for volume and cost only.
	case strings.HasPrefix(in.ToolName, "mcp__"):
		e.checkMCP(st, in, r)
	case fileTools[in.ToolName]:
		if p := path.Clean(shell.Join(shell.Join(in.CWD, cmp.Or(str("file_path"), str("path"))), cmp.Or(str("glob"), "."))); !writeTools[in.ToolName] && in.ToolName != "Glob" && reOpenedStore.MatchString(p) {
			e.hit(st, r, SecretPathAccess)
			r.found(SecretPathAccess, Trigger{KindFile, p})
			if p == path.Clean(shell.Join(in.CWD, str("file_path"))) && secretAt(" "+p) == nil {
				st.asksForStores(r, nil)
			}
		}
		for _, k := range []string{"file_path", "notebook_path", "path", "pattern"} {
			// A change to the SSH config is judged by pathRules below.
			if p := str(k); p != "" && !reSSHPublic.MatchString(p) && !rePublic.MatchString(p) && e.checkSecretPath(st, r, " "+p) {
				break
			}
		}
		if in.ToolName == "Grep" && str("output_mode") == "content" { // other modes show names
			where, f := cmp.Or(str("path"), "."), ""
			// "a, b" are two, and path /home/dev with glob **/.ssh/** is .ssh.
			only := strings.FieldsFunc(strings.ReplaceAll(str("glob"), "**/", ""), outsideBraces())
			for _, g := range only {
				for _, g := range globBraces(g) {
					f = cmp.Or(f, keyFolder(shell.Word{Text: g, Glob: true}, where, in.CWD, true))
					// ** in / or /home finds it in a home folder.
					if p, _ := normal(where, "", in.CWD); f == "" && slices.Contains([]string{"/", "/home", "/users"}, p) && strings.HasPrefix(str("glob"), "**/") {
						f = keyFolder(shell.Word{Text: g, Glob: true}, "~", in.CWD, true)
					}
				}
			}
			if len(only) == 0 || f == "" && strings.Contains(str("glob"), "!") { // all but these
				f = keyFolder(shell.Word{Text: where}, "", in.CWD, true)
			}
			if f != "" {
				e.hit(st, r, SecretPathAccess)
				for i := range r.Hits {
					if r.Hits[i].RuleID == SecretPathAccess {
						r.Hits[i].forFolder(f, false)
					}
				}
				r.found(SecretPathAccess, Trigger{KindFile, f})
			}
		}
		if writeTools[in.ToolName] {
			name := cmp.Or(str("file_path"), str("notebook_path"))
			p, _ := normal(name, "", in.CWD)
			id := pathRules(p)
			if id != "" {
				e.hit(st, r, id)
				r.found(id, Trigger{KindFile, name})
			}
			if id == "" && startFileAt(p) == nil {
				if real := e.realPath(st, scriptPath(name, "", in.CWD), nil, time.Now().Add(scriptTime)); real != "" {
					p, _ = normal(real, "", in.CWD)
					if id = pathRules(p); id != "" {
						e.hit(st, r, id)
						r.found(id, Trigger{KindFile, name + leadsTo(real)})
					}
					e.checkStartFile(st, r, ti, real, name+leadsTo(real), in.CWD)
					if manifest.KindOf(name) == manifest.None {
						e.checkManifest(st, r, ti, real, in.CWD)
					}
				}
			}
			if id, why := weakerFile(p, writtenText(ti)); id != "" && !slices.ContainsFunc(r.Hits, func(h Hit) bool { return h.RuleID == id }) {
				e.hit(st, r, id)
				r.found(id, Trigger{KindFile, name})
				r.saysWhy(id, why)
			}
			e.checkStartFile(st, r, ti, name, name, in.CWD)
			e.checkDockerfile(st, r, ti, name, in.CWD)
			e.checkManifest(st, r, ti, name, in.CWD)
		}
	}
	if redirectAttempt(in, str) {
		e.hit(st, r, EndpointRedirect)
		r.saysAll(EndpointRedirect)
		r.found(EndpointRedirect, redirectFound(in, str))
	}
	e.checkIntel(st, in, r, str)
	e.checkPolicyPackages(st, in, r, str)
	// Secret values in any outbound-capable tool input.
	if shellTool(in.ToolName) || in.ToolName == "WebFetch" || strings.HasPrefix(in.ToolName, "mcp__") {
		if reSecretValue.Match(in.ToolInput) {
			e.hit(st, r, SecretInToolInput)
			r.found(SecretInToolInput, secretKind(string(in.ToolInput)))
		}
	}
}

// anyPage reports whether any public site may be read now. An override
// for unknown hosts, a person's or an organisation's, comes first.
func (e *Engine) anyPage(st *engineState) bool {
	_, own := st.overrides[EgressUnknownHost]
	return st.cfg.AnyPage && !own && e.intel.Load() != nil
}

// checkMCP judges the server of an MCP tool call.
func (e *Engine) checkMCP(st *engineState, in *hook.Input, r *Result) {
	e.checkMCPInput(st, in, r)
	if st.pol != nil && st.pol.MCPActive() {
		e.checkPolicyMCP(st, in, r)
	} else {
		e.checkLocalMCP(st, in, r)
	}
}

func (e *Engine) hit(st *engineState, r *Result, id string) {
	for _, h := range r.Hits {
		if h.RuleID == id {
			return
		}
	}
	d := Registry[id]
	r.Hits = append(r.Hits, Hit{RuleID: id, Action: st.action(id), Severity: d.Severity, Reason: d.Reason})
}

// unread records a call that could not be read, or not to its end. It uses
// the rule for hidden code, which a person may be able to judge here, so it
// asks and does not deny.
func (e *Engine) unread(st *engineState, r *Result, near, reason, advice string) {
	for _, h := range r.Hits {
		if h.RuleID == BashObfuscated {
			return
		}
	}
	r.Hits = append(r.Hits, Hit{RuleID: BashObfuscated, Action: min(ActionAsk, st.action(BashObfuscated)), Severity: 60, Reason: reason, Advice: advice})
	r.found(BashObfuscated, Trigger{KindCommand, near})
}

// action is what rule id does here: its default unless overridden.
func (st *engineState) action(id string) Action {
	if o, ok := st.overrides[id]; ok {
		return o
	}
	return Registry[id].Default
}

func (e *Engine) checkIntel(st *engineState, in *hook.Input, r *Result, str func(string) string) {
	set := e.intel.Load()
	if set == nil {
		return
	}
	for _, h := range r.DestHosts {
		// "*.evil.example" reaches evil.example as well as any host does.
		if m := set.MatchHost(strings.TrimPrefix(h[strings.LastIndexByte(h, '*')+1:], ".")); len(m) > 0 {
			e.intelHit(st, r, IntelDest, m)
			r.found(IntelDest, Trigger{KindHost, h})
		}
	}
	if shellTool(in.ToolName) {
		cmd := str("command")
		// As text, and as the commands in it: behind "timeout 60" for example.
		cmds, _ := r.parse(cmd)
		packages := append(intel.PackagesInCommand(cmd), intel.ExtensionsInCommand(cmd)...)
		for i := range cmds {
			for _, p := range append(intel.PackagesInCommand(cmds[i].Text()), intel.ExtensionsInCommand(cmds[i].Text())...) {
				if !slices.Contains(packages, p) {
					packages = append(packages, p)
				}
			}
		}
		for _, p := range packages {
			if m := set.MatchPackage(p); len(m) > 0 {
				e.intelHit(st, r, IntelPackage, m)
				r.found(IntelPackage, packageFound(p))
			}
		}
		on := intel.Host
		if in.Cowork() {
			on = intel.Distro{} // a machine of its own
		}
		e.checkSystem(st, r, set, systemPackages(cmds, on, false))
	}
}

// intelHit merges indicator matches into one hit per rule: the strongest
// action and highest severity win, and every indicator ID is kept.
func (e *Engine) intelHit(st *engineState, r *Result, id string, hits []intel.Hit) {
	if len(hits) == 0 {
		return
	}
	var h *Hit
	for i := range r.Hits {
		if r.Hits[i].RuleID == id {
			h = &r.Hits[i]
		}
	}
	if h == nil {
		r.Hits = append(r.Hits, Hit{RuleID: id, Reason: Registry[id].Reason})
		h = &r.Hits[len(r.Hits)-1]
	}
	for _, m := range hits {
		a, _ := ParseAction(m.Action)
		if o, ok := st.overrides[id]; ok {
			a = o
		}
		if st.pol != nil && a == ActionDeny {
			if x, ok := st.pol.IntelException(m.IndicatorID); ok {
				a, _ = ParseAction(x) // policy exceptions lower deny to ask only
			}
		}
		h.Action = max(h.Action, a)
		h.Severity = max(h.Severity, m.Severity)
		if !slices.Contains(h.IndicatorIDs, m.IndicatorID) {
			h.IndicatorIDs = append(h.IndicatorIDs, m.IndicatorID)
		}
	}
}

func (e *Engine) checkHosts(st *engineState, r *Result, hosts []string) {
	for _, h := range hosts {
		r.DestHosts = appendUnique(r.DestHosts, h)
		if st.hostAllowed(h) {
			continue
		}
		// An earlier Yes answers an ask, never a deny: an organisation
		// that denies unknown hosts is not asking the person.
		if e.Known != nil && !r.Unverified && st.action(EgressUnknownHost) == ActionAsk && e.Known.Known(h) {
			r.KnownHosts = appendUnique(r.KnownHosts, h)
			continue
		}
		r.NewHosts = appendUnique(r.NewHosts, h)
		e.hit(st, r, EgressUnknownHost)
		r.found(EgressUnknownHost, Trigger{KindHost, h})
	}
}

// Once: a Yes to a question about this call is never reported, so it can't be
// kept.
func (r *Result) Once() bool { return r.once }

// ToRemember lists what a Yes approves for good: what was asked about, and not
// what another rule only recorded.
func (r *Result) ToRemember() (names []string) {
	for _, h := range r.Hits {
		switch {
		case h.Action != ActionAsk:
		case h.RuleID == EgressUnknownHost:
			names = append(r.NewHosts[:len(r.NewHosts):len(r.NewHosts)], names...)
		case h.RuleID == EgressGitOwner:
			names = append(names, r.NewOwners...)
		}
	}
	return names
}

// OwnersNamed: the question is about owners that can be approved ahead, and
// about nothing else.
func (r *Result) OwnersNamed() bool { return len(r.NewOwners) > 0 && !r.unnamedOwner }

// canRemember reports whether a Yes would mean "these hosts are fine" and
// nothing else.
func (e *Engine) canRemember(r *Result) bool {
	if e.Known == nil || r.Action != ActionAsk || r.Unverified || r.unnamedOwner || len(r.NewHosts)+len(r.NewOwners) == 0 || len(r.NewHosts)+len(r.NewOwners) > maxRemember {
		return false
	}
	for _, h := range r.Hits {
		if h.Action >= ActionAsk && h.RuleID != EgressUnknownHost && h.RuleID != EgressGitOwner {
			return false
		}
	}
	for _, h := range r.NewHosts {
		if _, ok := knownhosts.Normal(h); !ok {
			return false
		}
	}
	return true
}

func (st *engineState) hostAllowed(h string) bool {
	h = strings.ToLower(strings.TrimSuffix(h, "."))
	if isLoopback(h) {
		return true
	}
	exact := !strings.ContainsFunc(h, func(r rune) bool { return strings.ContainsRune("$/\\@{}[]()<>;,|&`%\x00 ", r) })
	for _, a := range st.cfg.EgressAllow {
		a = strings.ToLower(a)
		if strings.HasPrefix(a, "*.") {
			// "$X.a.example" may be any host at all, if X ends in a slash.
			if exact && strings.HasSuffix(h, a[1:]) {
				return true
			}
		} else if h == a {
			return true
		}
	}
	return false
}

func isLoopback(h string) bool {
	ip := net.ParseIP(h)
	return h == "localhost" || ip != nil && ip.IsLoopback()
}

// mcpServer extracts the server segment of mcp__<server>__<tool>.
func mcpServer(tool string) string {
	rest := strings.TrimPrefix(tool, "mcp__")
	if i := strings.Index(rest, "__"); i >= 0 {
		return rest[:i]
	}
	return rest
}

// unreadableHost stands for an address that cannot be read. It is no name that
// an allow-list or a remembered host could match, so it always counts as new.
// The address itself may hold a password, so it is not passed on.
const unreadableHost = "(unreadable)"

// urlHosts reads the host of a WebFetch URL.
func urlHosts(s string) []string {
	// As browsers do: drop tabs and line breaks, trim the rest.
	s = strings.TrimSpace(strings.NewReplacer("\t", "", "\n", "", "\r", "").Replace(s))
	if s == "" {
		return nil
	}
	out := bareHosts(s)
	if u, err := url.Parse(s); err == nil && u.Hostname() != "" {
		out = addHosts(out, u.Host)
	}
	if len(out) == 0 {
		return []string{unreadableHost}
	}
	return out
}

func appendUnique(s []string, v string) []string {
	for _, x := range s {
		if x == v {
			return s
		}
	}
	return append(s, v)
}

// secretPath returns the credential file s refers to, or "". Committed
// templates (.env.example) are left out.
func secretPath(s string) string {
	if strings.Contains(s, ".env.") {
		s = reEnvTemplate.ReplaceAllString(s, "")
	}
	// As written first: tidying can join what only looks like one path.
	if at := secretAt(s); at != nil {
		return s[at[0]:at[1]]
	}
	if t := tidyPath(s); t != s {
		if at := secretAt(t); at != nil {
			return t[at[0]:at[1]]
		}
	}
	return ""
}

// tidyPath takes //, /./ and /name/../ out of the paths in s, as a program does
// that opens them.
func tidyPath(s string) string {
	if !strings.Contains(s, "//") && !strings.Contains(s, "/./") && !strings.Contains(s, "/../") {
		return s
	}
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		for {
			if strings.HasPrefix(s[i:], "/./") {
				i += 2
			} else if strings.HasPrefix(s[i:], "//") && (i == 0 || s[i-1] != ':') {
				i++
			} else {
				break
			}
		}
		if strings.HasPrefix(s[i:], "/../") {
			at := bytes.LastIndexByte(out, '/')
			if name := out[at+1:]; at >= 0 && len(name) > 0 && string(name) != ".." && !bytes.ContainsAny(name, " \t\n'\"") {
				out = out[:at]
				i += 2 // the / after .. comes next
				continue
			}
		}
		out = append(out, s[i])
	}
	return string(out)
}

// checkSecretPath reports whether s refers to a credential file, and picks
// the advice that fits it.
func (e *Engine) checkSecretPath(st *engineState, r *Result, s string) bool {
	p := secretPath(s)
	if p == "" {
		return false
	}
	e.hit(st, r, SecretPathAccess)
	for i := range r.Hits {
		if r.Hits[i].RuleID == SecretPathAccess {
			r.Hits[i].Advice = secretAdvice(p)
		}
	}
	s = reEnvTemplate.ReplaceAllString(s, "")
	if secretAt(s) == nil {
		s = tidyPath(s)
	}
	r.found(SecretPathAccess, Trigger{KindFile, wordAt(s, secretAt(s))})
	return true
}
