// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/aiaiowe/sensor/internal/hook"
	"github.com/aiaiowe/sensor/internal/intel"
	"github.com/aiaiowe/sensor/internal/notice"
	"github.com/aiaiowe/sensor/internal/posing"
	"github.com/aiaiowe/sensor/internal/rules"
)

// knownEvents are the Claude Code hook events the evaluator recognises. A
// recognised event other than PreToolUse and Stop gets no opinion (silence). Anything
// NOT listed here — an empty name, a null body, an unknown event — is denied,
// so a malformed event is refused rather than waved through as an allow.
var knownEvents = map[string]bool{
	hook.EventPreToolUse:         true,
	hook.EventUserPromptSubmit:   true,
	hook.EventPermissionRequest:  true,
	hook.EventPostToolUse:        true,
	hook.EventPostToolUseFailure: true,
	"Notification":               true,
	"Stop":                       true,
	"SubagentStop":               true,
	"PreCompact":                 true,
	"SessionStart":               true,
	"SessionEnd":                 true,
}

// baseEgressAllow is the allowlist the evaluator starts from in a cloud
// container, which keeps no remembered-hosts file. It is the installer's
// defaults plus AIAIOWE's own hosts and Anthropic's, so our feed and the
// product's own links never read as an unknown host.
var baseEgressAllow = []string{
	"api.anthropic.com", "anthropic.com", "*.anthropic.com",
	"claude.ai", "*.claude.ai", "claude.com", "*.claude.com",
	"feed.aiaiowe.uk", "aiaiowe.uk", "*.aiaiowe.uk",
	"github.com", "*.github.com", "*.githubusercontent.com",
	"registry.npmjs.org", "pypi.org", "files.pythonhosted.org", "proxy.golang.org", "sum.golang.org",
}

// guardVersion is the caller's version, from -guard-version. When set it is shown
// at the end of every decision reason, so the user can see what decided.
var guardVersion string

func versionSuffix() string {
	if guardVersion == "" {
		return ""
	}
	return " (aiaiowe-guard " + guardVersion + ")"
}

// cmdHookEval reads a single Claude Code hook event on stdin, runs the rules
// engine in-process, and writes the hook's decision to stdout. It makes no
// network call and keeps no state, so it can run inside a cloud session's
// container as a plugin hook, where the loopback sensor cannot be reached.
//
// For a PreToolUse event it prints a deny or ask when a rule fires, and prints
// nothing (an allow) otherwise. It never prints "allow", exactly as the server
// never does. It fails closed: an event it cannot read, or that is malformed,
// is denied. The command rules read the tool input; no command text leaves.
//
// With -unattended (the mode the cloud plugin uses) it suits a session with no
// person at the keyboard: an "ask" would stall the thread, so it becomes a
// deny, and the plain-text notice is dropped, since nothing is logged locally
// for a person to inspect.
func cmdHookEval(args []string) error {
	fs := flag.NewFlagSet("hook-eval", flag.ExitOnError)
	noColor := fs.Bool("no-color", false, "plain-text messages")
	unattended := fs.Bool("unattended", false, "no person present: never ask (ask would stall the thread), only deny; drop the local notice")
	autoUnattended := fs.Bool("auto-unattended", false, "behave as -unattended automatically when run in a cloud session (CLAUDE_CODE_REMOTE=true), where no person can answer an ask")
	ignoreEnvAllow := fs.Bool("ignore-env-allow", false, "ignore the AIAIOWE_EGRESS_ALLOW environment variable; take the owner's extra hosts only from -egress-allow-file")
	egressAllowFile := fs.String("egress-allow-file", "", "read the owner's extra allowed hosts from this file (a full path, where the agent cannot write; comma, space or newline separated; a # begins a comment)")
	readingSites := fs.Bool("reading-sites", false, "where no person can answer: let WebFetch read pages of a short built-in list of well-known sites, such as Wikipedia; has no effect where a person can be asked")
	openEgress := fs.Bool("open-egress", false, "where no person can answer: let WebFetch read, and a plain curl or wget download, a page of any public site that is not on the threat feed. The address and the headers can carry what the agent knows to that site. Needs -intel-dir; without a feed of the last 45 days only WebFetch is open, for the sites of -reading-sites. Has no effect where a person can be asked")
	var intelDirs []string
	fs.Func("intel-dir", "check hosts and packages against the signed threat feed in this folder (a full path; repeat it to use the newest of several)", func(d string) error {
		intelDirs = append(intelDirs, d)
		return nil
	})
	guardVer := fs.String("guard-version", "", "the caller's version, shown at the end of each decision reason")
	fs.Parse(args)
	guardVersion = *guardVer

	// When a hook runs the engine directly (no wrapper script to test the
	// environment or scrub it), these let the engine stand in for that wrapper:
	// -auto-unattended turns on unattended mode in a cloud session without the
	// caller probing CLAUDE_CODE_REMOTE, and -ignore-env-allow lets a caller that
	// cannot clear the environment still refuse an inherited AIAIOWE_EGRESS_ALLOW,
	// so a value set by a checked-out repository's settings cannot widen the
	// allowlist. An explicit -unattended still forces unattended mode everywhere.
	unatt := *unattended || (*autoUnattended && os.Getenv("CLAUDE_CODE_REMOTE") == "true")

	raw, err := io.ReadAll(io.LimitReader(os.Stdin, 1<<20))
	if err != nil {
		return denyUnreadable("AIAIOWE guard could not read this call, so it blocked it.")
	}
	var in hook.Input
	if err := json.Unmarshal(raw, &in); err != nil {
		return denyUnreadable("AIAIOWE guard could not read this call, so it blocked it.")
	}
	// An event name the guard does not recognise (including an empty name from
	// {} or null) is refused rather than silently allowed.
	if !knownEvents[in.HookEventName] {
		return denyUnreadable("AIAIOWE guard did not recognise this event, so it blocked it.")
	}
	if in.HookEventName == hook.EventStop {
		return replyEval(raw)
	}
	if in.HookEventName == hook.EventPostToolUse {
		return postEval(&in)
	}
	// A recognised event other than PreToolUse gets no opinion.
	if in.HookEventName != hook.EventPreToolUse {
		return nil
	}
	// A PreToolUse event must name a tool and carry an object tool_input, or no
	// rule could read it. A string, array or other non-object input is refused.
	if strings.TrimSpace(in.ToolName) == "" {
		return denyUnreadable("AIAIOWE guard found no tool to check, so it blocked this call.")
	}
	if !objectOrEmpty(in.ToolInput) {
		return denyUnreadable("AIAIOWE guard could not read this call's input, so it blocked it.")
	}

	// In the cloud guard the workspace.* tools are Cowork's shell and fetch by
	// definition, so they are judged as Bash/WebFetch only; the MCP
	// server-approval check must not run on them. A cloud container carries no
	// approved-server list, so that check would otherwise deny every workspace
	// call. The engine decides "is this Cowork?" from the transcript path, and
	// a cloud transcript may not carry the marker, so set it here.
	if strings.HasPrefix(in.ToolName, "mcp__workspace__") && !in.Cowork() {
		in.TranscriptPath += "/local-agent-mode-sessions/"
	}

	// A shell or web-fetch call must carry the text the rules read. If the
	// command or url is missing, null or not a string, no rule could judge it, so
	// refuse rather than let an unreadable call pass as an allow. (File tools
	// carry file_path, not a command, and are judged by the engine instead.)
	if b := in.AsBuiltin(); (b.ToolName == "Bash" || b.ToolName == "WebFetch") && !b.Readable() {
		return denyUnreadable("AIAIOWE guard found no command to check, so it blocked this call.")
	}

	var feed *intel.Feed
	now := time.Now()
	if len(intelDirs) > 0 && !noFeedNeeded[in.ToolName] {
		feed = feedFrom(intelDirs)
	}
	// Only Claude Code's own tools: Cowork's run in the session's own machine,
	// which can reach more than public sites. With an old feed, a site that
	// turned bad since would pass.
	open := *openEgress && unatt && (in.ToolName == "WebFetch" || in.ToolName == "Bash")
	fresh := freshFeed(feed, now)
	e, err := rules.New(rules.Config{EgressAllow: egressAllow(*egressAllowFile, *ignoreEnvAllow),
		ReadingSites: (*readingSites || *openEgress) && unatt && in.ToolName == "WebFetch",
		AnyPage:      open && fresh})
	if err != nil {
		return denyUnreadable("AIAIOWE guard could not start its checker, so it blocked this call.")
	}
	if feed != nil {
		e.SetIntel(intel.NewSet(feed, now))
	}
	res := e.Evaluate(&in)
	if pose := posing.Call(&in); pose != "" && res.Action < rules.ActionDeny {
		out := hook.PreToolUseOutput{HookSpecificOutput: hook.PreToolUseDecision{HookEventName: hook.EventPreToolUse,
			PermissionDecision: "deny", PermissionDecisionReason: notice.OwnWords(pose) + versionSuffix()}}
		if !unatt {
			out.SystemMessage = notice.Refused(in.ToolName, pose, notice.Style{Colour: !*noColor && notice.ColourFor(os.Getenv("CLAUDE_CODE_ENTRYPOINT"))}, notice.HookEvalPosingOff)
		}
		return json.NewEncoder(os.Stdout).Encode(out)
	}
	if res.Action < rules.ActionAsk {
		// It keeps no state, so the tip comes with each such command.
		if len(res.Tips) > 0 && !unatt {
			return json.NewEncoder(os.Stdout).Encode(hook.NoticeOutput{SystemMessage: notice.Tip(res.Tips,
				notice.Style{Colour: !*noColor && notice.ColourFor(os.Getenv("CLAUDE_CODE_ENTRYPOINT"))}) + versionSuffix()})
		}
		return nil // nothing to object to: allow the call to proceed
	}
	decision := res.Action.String()
	// With no person present, an "ask" cannot be answered and would stall the
	// thread. Turn it into a deny (fail-safe) so the thread keeps moving and the
	// call is refused rather than hanging. Floor rules (destructive, secret-path,
	// pipe-to-shell) and attack-feed hosts already deny, so they are unaffected.
	// The deny names the host or trigger, and the owner can add a host to the
	// allowlist to permit it. (Whether an unknown host should deny or be allowed
	// with a notice is a policy choice for the owner; this is the fail-safe
	// default.)
	if unatt && res.Action == rules.ActionAsk {
		decision = rules.ActionDeny.String()
	}
	reason := notice.Model(&in, res, decision)
	if open && !fresh && slices.ContainsFunc(res.Hits, func(h rules.Hit) bool { return h.RuleID == rules.EgressUnknownHost }) {
		reason += " Page reads and plain downloads from other sites are closed for now, because the threat feed is missing or more than 45 days old."
	}
	if open && fresh && onlyTheForm(&res) {
		// Without this, "do not retry" and the open form contradict each other.
		reason = strings.TrimSuffix(reason, notice.NoRetry) + openForms[res.DownloadShut] + " Try nothing else to reach it: tell the user instead."
	}
	out := hook.PreToolUseOutput{
		HookSpecificOutput: hook.PreToolUseDecision{
			HookEventName:            hook.EventPreToolUse,
			PermissionDecision:       decision,
			PermissionDecisionReason: reason + versionSuffix(),
		},
	}
	// Nobody reads the plain-text notice in unattended mode; the model-facing
	// reason still explains why.
	if !unatt {
		out.SystemMessage = notice.Person(&in, res, decision, notice.Style{Colour: !*noColor && notice.ColourFor(os.Getenv("CLAUDE_CODE_ENTRYPOINT")), NoLog: true})
	}
	if err := json.NewEncoder(os.Stdout).Encode(out); err != nil {
		return err // a write that could not complete must not look like an allow
	}
	return nil
}

// noFeedNeeded are tools whose calls name no host and no package. Reading the
// feed takes about 0.15 seconds, so they go without.
var noFeedNeeded = map[string]bool{"Read": true, "Grep": true, "Glob": true, "WebSearch": true}

// openFeedAge is how old the feed may be for -open-egress. A plugin carries a
// copy that is as old as the plugin, and some networks can't fetch a newer one.
const openFeedAge = 45 * 24 * time.Hour

func freshFeed(f *intel.Feed, now time.Time) bool {
	return f != nil && now.Sub(f.Issued) <= openFeedAge
}

// openForms tell the model what -open-egress does allow, by what closed the
// download, so that it doesn't give up on a page that it may read.
var openForms = map[rules.Shut]string{
	0: " One other form is allowed: this site may be read with WebFetch, or with a plain curl or wget as a command of its own, with the address and the headers spelled out, over http or https on the usual port and without a login in the address. If yours already was like that, this site stays closed." + onlyReading,
	rules.ShutByLine: " The download itself is allowed, but not together with what else is on this line, which could change what curl or wget does or run what it gets." +
		" Run the download as a command of its own, or read the site with WebFetch." + onlyReading,
	rules.ShutBySettings: " Plain downloads are closed here, because a file with settings or logins in the home folder (such as .curlrc, .wgetrc or .netrc) can make each of them send more. Leave that file alone. This site may be read with WebFetch." + onlyReading,
}

const onlyReading = " Do that only if reading or downloading the page is all you want, and put nothing of your own into the address or the headers."

// onlyTheForm reports a call that was stopped for an unknown public site and
// for nothing else.
func onlyTheForm(res *rules.Result) bool {
	return len(res.NewHosts) > 0 &&
		!slices.ContainsFunc(res.NewHosts, func(h string) bool { return !rules.PublicName(h) }) &&
		!slices.ContainsFunc(res.Hits, func(h rules.Hit) bool {
			return h.Action >= rules.ActionAsk && h.RuleID != rules.EgressUnknownHost
		})
}

// feedTime is how long hook-eval waits for the feed. Claude Code gives a hook 5
// seconds or more, and the rules need some of them.
const feedTime = 2 * time.Second

// feedFrom is the newest feed in the folders, or nil. A feed that is missing or
// fails a check costs only its own answers: every other rule still judges the
// call, as it does without -intel-dir.
func feedFrom(dirs []string) *intel.Feed {
	now := time.Now()
	roots, err := intel.Roots()
	if err != nil {
		fmt.Fprintln(os.Stderr, "aiaiowe-sensor hook-eval: no threat feed:", err)
		return nil
	}
	// Each on its own: a pipe or an endless file in one folder must not hold up
	// the call, nor cost the feed in another.
	read := make(chan *intel.Verified, len(dirs))
	for _, d := range dirs {
		go func() {
			v, err := intel.Newest([]string{d}, roots, now)
			if err != nil {
				fmt.Fprintln(os.Stderr, "aiaiowe-sensor hook-eval: threat feed not used:", err)
			}
			read <- v
		}()
	}
	var best *intel.Verified
	late := time.After(feedTime)
wait:
	for range dirs {
		select {
		case v := <-read:
			if v != nil && (best == nil || v.Feed.Issued.After(best.Feed.Issued)) {
				best = v
			}
		case <-late:
			fmt.Fprintln(os.Stderr, "aiaiowe-sensor hook-eval: threat feed not used: reading a folder took too long")
			break wait
		}
	}
	if best == nil {
		return nil
	}
	return &best.Feed
}

// cmdIntelFetch downloads the threat feed once and keeps it in a folder that
// hook-eval -intel-dir reads. The feed is used only if its signatures are
// right, so it doesn't matter who carried it.
func cmdIntelFetch(args []string) error {
	fs := flag.NewFlagSet("intel-fetch", flag.ExitOnError)
	dir := fs.String("dir", "", "keep the feed in this folder (a full path)")
	url := fs.String("url", communityFeed, "address of the feed")
	fs.Parse(args)
	if !filepath.IsAbs(*dir) || fs.NArg() > 0 {
		return errors.New("intel-fetch -dir FOLDER [-url URL]")
	}
	roots, err := intel.Roots()
	if err != nil {
		return err
	}
	ctx, stop := context.WithTimeout(context.Background(), time.Minute)
	defer stop()
	v, err := (&intel.Manager{Dir: *dir, URL: *url, Roots: roots}).Refresh(ctx)
	if err != nil {
		return err
	}
	fmt.Printf("ok: feed serial %d (%s tier), issued %s\n", v.Feed.Serial, v.Feed.Tier, v.Feed.Issued.UTC().Format(time.RFC3339))
	return nil
}

// postEval tells the agent when a message that a thread of a Claude project
// posted holds something a person cannot read, or poses as the sensor. The
// message is already out, so the answer carries no decision.
func postEval(in *hook.Input) error {
	server, tool := hook.MCPTool(in.ToolName)
	if server != "hearthbot" || tool != "post_message" && tool != "edit_message" {
		return nil
	}
	// Not in.ProjectPost: it wants to know where the server came from, which
	// matters for a decision and not for advice. A map, because Go would take
	// "Text" for "text".
	var v map[string]json.RawMessage
	var text string
	_ = json.Unmarshal(in.ToolInput, &v)
	_ = json.Unmarshal(v["text"], &text)
	advice := notice.FixPost(text)
	if advice == "" {
		return nil
	}
	return json.NewEncoder(os.Stdout).Encode(hook.PostToolUseOutput{
		HookSpecificOutput: hook.PostToolUseContext{
			HookEventName:     hook.EventPostToolUse,
			AdditionalContext: advice + versionSuffix(),
		},
	})
}

// replyEval sends back, once, a reply that a person cannot read or that poses
// as the sensor. It keeps no state: Claude Code itself says whether the turn
// was sent back before.
func replyEval(raw []byte) error {
	var in hook.StopInput
	if json.Unmarshal(raw, &in) != nil {
		return nil // never a gate
	}
	again, warn, kinds := notice.Judge(in.Reply, notice.Style{}, notice.HookEvalReplyOff)
	if len(kinds) == 0 {
		return nil
	}
	if in.Again {
		return json.NewEncoder(os.Stdout).Encode(hook.NoticeOutput{SystemMessage: warn + versionSuffix()})
	}
	return json.NewEncoder(os.Stdout).Encode(hook.BlockOutput{Decision: "block", Reason: again + versionSuffix()})
}

// objectOrEmpty reports whether tool_input is absent, JSON null, or a JSON
// object. A string, array or scalar returns false: no rule could read it.
func objectOrEmpty(raw json.RawMessage) bool {
	s := strings.TrimSpace(string(raw))
	if s == "" || s == "null" {
		return true
	}
	var m map[string]any
	return json.Unmarshal(raw, &m) == nil
}

// egressAllow is the baseline allowlist plus any hosts the owner added. The
// owner's hosts come from the AIAIOWE_EGRESS_ALLOW environment variable (comma,
// space or newline separated) and, when file is set, from that file as well
// (same separators, with a # beginning a comment). An export in the agent's
// shell does not reach the hook process; the env section of a Claude Code
// settings file might, so an edit of those files is itself a hit
// (aiw.guard.agent_settings), and a repository's own settings file deserves a
// read. ignoreEnv skips the environment variable entirely, for a caller that
// runs the engine directly and so cannot scrub the environment first: the
// owner's hosts then come only from the file that the caller names, and a
// value a checked-out repository set in the environment cannot widen the list.
func egressAllow(file string, ignoreEnv bool) []string {
	allow := append([]string(nil), baseEgressAllow...)
	if !ignoreEnv {
		allow = append(allow, splitHosts(os.Getenv("AIAIOWE_EGRESS_ALLOW"))...)
	}
	if file == "" {
		return allow
	}
	b, err := os.ReadFile(file)
	if !filepath.IsAbs(file) {
		b, err = nil, errors.New("not a full path") // it would depend on the project's folder
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "aiaiowe-sensor hook-eval: -egress-allow-file %q is not used: %v\n", file, err)
	}
	for _, line := range strings.Split(string(b), "\n") {
		line, _, _ = strings.Cut(line, "#")
		allow = append(allow, splitHosts(line)...)
	}
	return allow
}

// splitHosts breaks a comma-, space- or newline-separated host list into its
// non-empty entries.
func splitHosts(s string) []string {
	var out []string
	for _, h := range strings.FieldsFunc(s, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\t' || r == '\n' || r == '\r'
	}) {
		if h != "" {
			out = append(out, h)
		}
	}
	return out
}

// denyUnreadable prints a deny for a call the guard could not evaluate. It
// returns the write error, so a broken stdout gives a non-zero exit that the
// plugin's onFailure:block turns into a deny rather than a silent allow.
func denyUnreadable(reason string) error {
	out := hook.PreToolUseOutput{HookSpecificOutput: hook.PreToolUseDecision{
		HookEventName:            hook.EventPreToolUse,
		PermissionDecision:       "deny",
		PermissionDecisionReason: reason + " [aiw.guard.unreadable]" + versionSuffix() + " Say no unless you know what it does.",
	}}
	fmt.Fprintln(os.Stderr, "aiaiowe-sensor hook-eval:", reason)
	return json.NewEncoder(os.Stdout).Encode(out)
}
