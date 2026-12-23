// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/aiaiowe/sensor/internal/hook"
	"github.com/aiaiowe/sensor/internal/notice"
	"github.com/aiaiowe/sensor/internal/rules"
)

// cmdHookEval reads a single Claude Code hook event on stdin, runs the rules
// engine in-process, and writes the hook's decision to stdout. It makes no
// network call and keeps no state, so it can run inside a cloud session's
// container as a plugin hook, where the loopback sensor cannot be reached.
//
// It only ever narrows: for a PreToolUse event it prints a deny or ask when a
// rule fires, and prints nothing (an allow) otherwise. It never prints
// "allow", exactly as the server never does. It fails closed: if the event
// cannot be read, it denies, so a malformed or truncated call is refused
// rather than waved through. The command rules read the tool input; no command
// text leaves the machine.
func cmdHookEval(args []string) error {
	fs := flag.NewFlagSet("hook-eval", flag.ExitOnError)
	noColor := fs.Bool("no-color", false, "plain-text messages")
	fs.Parse(args)

	raw, err := io.ReadAll(io.LimitReader(os.Stdin, 1<<20))
	if err != nil {
		denyUnreadable("AIAIOWE guard could not read this call, so it blocked it.")
		return nil
	}
	var in hook.Input
	if err := json.Unmarshal(raw, &in); err != nil {
		denyUnreadable("AIAIOWE guard could not read this call, so it blocked it.")
		return nil
	}
	// Only PreToolUse is judged here. Any other event gets no opinion.
	if in.HookEventName != hook.EventPreToolUse {
		return nil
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

	// A cloud container keeps no remembered-hosts file, so the engine starts
	// with the same baseline allowlist the installer writes. Known dev hosts
	// pass in silence; an unknown host still asks.
	e, err := rules.New(rules.Config{EgressAllow: []string{
		"api.anthropic.com", "github.com", "*.github.com", "*.githubusercontent.com",
		"registry.npmjs.org", "pypi.org", "files.pythonhosted.org", "proxy.golang.org", "sum.golang.org",
	}})
	if err != nil {
		denyUnreadable("AIAIOWE guard could not start its checker, so it blocked this call.")
		return nil
	}
	res := e.Evaluate(&in)
	if res.Action < rules.ActionAsk {
		return nil // nothing to object to: allow the call to proceed
	}
	decision := res.Action.String()
	out := hook.PreToolUseOutput{
		HookSpecificOutput: hook.PreToolUseDecision{
			HookEventName:            hook.EventPreToolUse,
			PermissionDecision:       decision,
			PermissionDecisionReason: notice.Model(res, decision),
		},
		SystemMessage: notice.Person(&in, res, decision, notice.Style{Colour: !*noColor && notice.ColourFor(os.Getenv("CLAUDE_CODE_ENTRYPOINT"))}),
	}
	enc := json.NewEncoder(os.Stdout)
	_ = enc.Encode(out)
	return nil
}

// denyUnreadable prints a deny for a call the guard could not evaluate.
func denyUnreadable(reason string) {
	out := hook.PreToolUseOutput{HookSpecificOutput: hook.PreToolUseDecision{
		HookEventName:            hook.EventPreToolUse,
		PermissionDecision:       "deny",
		PermissionDecisionReason: reason + " [aiw.guard.unreadable] Say no unless you know what it does.",
	}}
	_ = json.NewEncoder(os.Stdout).Encode(out)
	fmt.Fprintln(os.Stderr, "aiaiowe-sensor hook-eval:", reason)
}
