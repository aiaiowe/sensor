// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package rules

import (
	"regexp"
	"slices"
	"strings"

	"github.com/aiaiowe/sensor/internal/hook"
	"github.com/aiaiowe/sensor/internal/intel"
	"github.com/aiaiowe/sensor/internal/shell"
)

// Kinds of trigger, as shown to the person.
const (
	KindHost    = "HOST"
	KindFile    = "FILE"
	KindRemoved = "REMOVES"
	KindCommand = "COMMAND"
	KindPackage = "PACKAGE"
	KindServer  = "MCP SERVER"
	KindSecret  = "SECRET"
	KindSetting = "SETTING"
	KindTarget  = "TARGET"
	KindOwner   = "SENDS CODE TO"
	KindUnread  = "NOT READ"
	// KindOutside is a name, and where the agent read it.
	KindOutside = "FROM OUTSIDE"
)

// Trigger is the exact part of a call that set a rule off. It holds text the
// agent wrote: clean it before display (package notice). Local only.
type Trigger struct{ Kind, Text string }

const (
	maxFound   = 64
	maxTrigger = 8 << 10 // bytes of one trigger
)

// found adds triggers to the hit on rule id, without secret values.
func (r *Result) found(id string, ts ...Trigger) {
	for i := range r.Hits {
		h := &r.Hits[i]
		if h.RuleID != id {
			continue
		}
		for _, t := range ts {
			// Nobody reads more. The cut after the search leaves no half secret.
			t.Text = t.Text[:min(len(t.Text), 2*maxTrigger)]
			t.Text = reSecretValue.ReplaceAllString(strings.ReplaceAll(t.Text, shell.XArgs, "..."), "(secret)")
			t.Text = strings.ToValidUTF8(t.Text[:min(len(t.Text), maxTrigger)], "")
			if strings.TrimSpace(t.Text) != "" && !slices.Contains(h.Found, t) && len(h.Found) < maxFound {
				h.Found = append(h.Found, t)
			}
		}
	}
}

// wordAt widens the match at loc to the whole word around it.
func wordAt(s string, loc []int) string {
	const stop = " \t\r\n\"'`;|&<>(),"
	i, j := loc[0], loc[1]
	for i < j && strings.IndexByte(stop+"=@:", s[i]) >= 0 {
		i++
	}
	for j > i && strings.IndexByte(stop+":", s[j-1]) >= 0 {
		j--
	}
	for i > 0 && strings.IndexByte(stop+"=@", s[i-1]) < 0 {
		i--
	}
	for j < len(s) && strings.IndexByte(stop, s[j]) < 0 {
		j++
	}
	return s[i:j]
}

// lineAt is the line of s that holds the first match of re.
func lineAt(s string, re *regexp.Regexp) string {
	loc := re.FindStringIndex(s)
	if loc == nil {
		return ""
	}
	i := strings.LastIndexByte(s[:loc[0]], '\n') + 1
	j := len(s)
	if n := strings.IndexByte(s[loc[0]:], '\n'); n >= 0 {
		j = loc[0] + n
	}
	return strings.TrimSpace(s[i:j])
}

var secretNames = []struct {
	re   *regexp.Regexp
	name string
}{
	{regexp.MustCompile(`^A[KS]IA`), "AWS access key"},
	{regexp.MustCompile(`^(?:gh[a-z]_|github_pat_)`), "GitHub token"},
	{regexp.MustCompile(`^glpat-`), "GitLab token"},
	{regexp.MustCompile(`^sk-ant-`), "Anthropic API key"},
	{regexp.MustCompile(`^sk-proj-`), "OpenAI API key"},
	{regexp.MustCompile(`^(?:sk|rk)_live_`), "Stripe key"},
	{regexp.MustCompile(`^xox`), "Slack token"},
	{regexp.MustCompile(`^npm_`), "npm token"},
	{regexp.MustCompile(`^pypi-`), "PyPI token"},
	{regexp.MustCompile(`^hf_`), "Hugging Face token"},
	{regexp.MustCompile(`^dckr_pat_`), "Docker token"},
	{regexp.MustCompile(`^SG\.`), "SendGrid key"},
	{regexp.MustCompile(`^AIza`), "Google API key"},
	{regexp.MustCompile(`^-----BEGIN`), "private key"},
}

// HideSecrets masks what looks like a secret.
func HideSecrets(s string) string { return reSecretValue.ReplaceAllString(s, "(secret)") }

// secretKind names the secret in s and never repeats it.
func secretKind(s string) Trigger {
	v := reSecretValue.FindString(s)
	for _, n := range secretNames {
		if n.re.MatchString(v) {
			return Trigger{KindSecret, n.name}
		}
	}
	return Trigger{KindSecret, "credential"}
}

// redirectFound is the setting or file that would move Claude's API traffic.
func redirectFound(in *hook.Input, str func(string) string) Trigger {
	src := str("command")
	if !shellTool(in.ToolName) {
		src = string(in.ToolInput)
		if !reRedirectSet.MatchString(src) {
			return Trigger{KindFile, str("file_path")}
		}
		return Trigger{KindSetting, strings.Trim(reRedirectSet.FindString(src), `\\":= `)}
	}
	if loc := reRedirectSet.FindStringIndex(src); loc != nil {
		return Trigger{KindSetting, wordAt(src, loc)}
	}
	return Trigger{KindFile, "/etc/hosts"}
}

func packageFound(p intel.Package) Trigger {
	t := p.Name
	if p.Version != "" {
		t += "@" + p.Version
	}
	from := p.Ecosystem
	switch from {
	case intel.StoreVSCode:
		from = "VS Code extension"
	case intel.StoreOpenVSX:
		from = "Open VSX extension"
	}
	return Trigger{KindPackage, t + " (" + from + ")"}
}
