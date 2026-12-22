// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package kernel

import (
	"regexp"
	"strings"
)

// SecretSuffixes are the credential files no agent process should read,
// link or rename. They are the Postfix values of
// deploy/tetragon/policies/20-agent-secrets.yaml; on macOS the eslogger
// source matches them itself. TestWatchListsMatchPolicies keeps the two in
// step.
var SecretSuffixes = []string{
	"/.ssh/id_rsa",
	"/.ssh/id_ecdsa",
	"/.ssh/id_ed25519",
	"/.aws/credentials",
	"/.docker/config.json",
	"/.kube/config",
	"/.netrc",
	"/.git-credentials",
	"/.aiaiowe/token",
	"/.aiaiowe/hmac.key",
	"/.aiaiowe/help/contact.key",
	"/.config/gcloud/application_default_credentials.json",
	"/.config/gh/hosts.yml",
}

// TamperSuffixes are the files whose writes by an agent's children are
// reported: the Postfix values of deploy/tetragon/policies/30-agent-tamper.yaml.
var TamperSuffixes = []string{
	"/.claude/settings.json",
	"/.claude/settings.local.json",
	"/.mcp.json",
	"/.claude.json",
	"/.ssh/authorized_keys",
	"/.bashrc",
	"/.zshrc",
	"/.profile",
}

// Claude Code's macOS code signature (checked on a Homebrew cask install,
// 2026-12-20: Developer ID Application: Anthropic PBC). The install path
// changes with every version; the signature does not.
const (
	AnthropicTeamID   = "Q6L2SF6YDW"
	ClaudeCodeSigning = "com.anthropic.claude-code"
)

// DefaultAgent matches Claude Code binaries by path: native installs, npm
// and package-manager shims, and the Homebrew cask on macOS.
var DefaultAgent = regexp.MustCompile(`(/claude/versions/[^/]+|/bin/claude|/Caskroom/claude-code/[^/]+/claude)$`)

// isAgent reports whether p is a Claude Code binary, by path or, where the
// event carries one (macOS), by code signature.
func isAgent(re *regexp.Regexp, p Proc) bool {
	if p.TeamID == AnthropicTeamID && p.SigningID == ClaudeCodeSigning {
		return true
	}
	return re.MatchString(p.Binary)
}

func hasSuffix(path string, list []string) bool {
	for _, s := range list {
		if strings.HasSuffix(path, s) {
			return true
		}
	}
	return false
}

// isTrace reports whether a kernel-policy function reads or controls
// another process (Linux ptrace and process_vm_*, macOS task ports,
// ptrace and remote threads) rather than loading kernel code.
func isTrace(fn string) bool {
	return strings.Contains(fn, "ptrace") || strings.Contains(fn, "process_vm") ||
		strings.HasPrefix(fn, "get_task") || fn == "trace" || fn == "remote_thread_create"
}
