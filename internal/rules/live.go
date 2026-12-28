// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package rules

import (
	"cmp"
	"fmt"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/aiaiowe/sensor/internal/hook"
	"github.com/aiaiowe/sensor/internal/shell"
)

// The rule on live changes (docs/live-changes.md). It looks at the command,
// never at the template that an agent edits: a file changes nothing until a
// command uses it. It cannot know what is production, and never says so.

// packageRunners start a program from a package: npx cdk deploy.
var packageRunners = map[string]bool{"npx": true, "bunx": true, "pnpx": true, "npm": true, "pnpm": true, "yarn": true, "bun": true, "uvx": true, "pipx": true}

// packageTools are packages whose program has another name.
var packageTools = map[string]string{"aws-cdk": "cdk", "netlify-cli": "netlify", "firebase-tools": "firebase", "@railway/cli": "railway", "@aws-amplify/cli": "amplify", "ansible-core": "ansible"}

var liveTools = func() map[string]bool {
	m := map[string]bool{}
	for _, r := range LiveTable {
		for _, t := range strings.Fields(r.Tools) {
			m[t] = true
		}
	}
	return m
}()

// wrappersOfTools start another program and are not package runners, with the
// words of which one has to be there, if any. The shell reader takes off the
// ones that it knows itself (sudo, aws-vault, uv run).
var wrappersOfTools = map[string][]string{"cross-env": nil, "cross-env-shell": nil, "dotenv": nil, "env-cmd": nil, "envchain": nil, "dotenvx": {"run"}, "chamber": {"exec"},
	"infisical": {"run"}, "teller": {"run"}, "minikube": {"kubectl"}, "k3s": {"kubectl"}, "k0s": {"kubectl"}, "microk8s": {"kubectl", "helm", "helm3"}, "uv": {"run", "x"}, "pdm": {"run"}, "hatch": {"run"}, "rye": {"run"},
	"mise": {"x", "exec"}, "asdf": {"exec"}, "conda": {"run"}, "mamba": {"run"}, "micromamba": {"run"}, "nix": {"develop", "shell", "run"}, "corepack": {"npx", "pnpm", "yarn", "pnpx"},
	"terragrunt": {"exec"}, "saml2aws": {"exec"}, "devbox": {"run"}, "pixi": {"run"}}

// wrapperValues are flags of these that take a value, with the wrappers for
// which that is certain, or "" for all. wrapperSwitches take none.
var (
	wrapperValues = map[string]string{"-n": "conda mamba micromamba", "-p": "conda mamba micromamba uv", "-e": "dotenv env-cmd pixi hatch", "-f": "dotenv dotenvx env-cmd", "--name": "conda mamba micromamba",
		"--group": "", "--package": "", "--from": "", "--with": "", "--python": "", "--env-file": ""}
	wrapperSwitches = map[string]bool{"-v": true, "--verbose": true, "--quiet": true, "--no-capture-output": true, "--live-stream": true, "--frozen": true, "--locked": true, "--no-sync": true, "--isolated": true}
)

// behindDashes are the wrappers with words of their own before a --.
var behindDashes = map[string]bool{"chamber": true, "mise": true, "infisical": true, "teller": true, "saml2aws": true, "dotenvx": true}

// inWrapper is the command that c, one of wrappersOfTools, starts, or nil. Only
// the first word that can be a program counts: conda run python aws.py. sure is
// false if a flag on the way may or may not have a value.
func inWrapper(c *shell.Command, n string) (d *shell.Command, sure bool) {
	needs := wrappersOfTools[n]
	sure = true
	from := func(i int) (*shell.Command, bool) {
		d := *c
		if d.Args = shell.Unwrap(c.Args[i:]); len(d.Args) == 0 {
			return nil, false
		}
		d.Args = slices.Clone(d.Args)
		return &d, sure
	}
	noDashes := func(d *shell.Command, sure bool) (*shell.Command, bool) {
		if d != nil && len(d.Args) > 1 && d.Args[1].Text == "--" {
			d.Args = slices.Delete(d.Args, 1, 2)
		}
		return d, sure
	}
	verb, maybe := needs == nil, false
	skip := n == "envchain" || n == "env-cmd" && !hasFlag(c, "-f", "--file", "-e", "--environments", "-r", "--rc-file") // one word before the program
	for i := 1; i < len(c.Args); i++ {
		t := c.Args[i].Text
		b := toolName(t)
		switch {
		case n == "nix" && (reNixRuns.MatchString(t) || t == "--command") && i+1 < len(c.Args):
			return from(i + 1)
		case t == "--" && verb && i+1 < len(c.Args) && !(skip && n == "envchain"):
			return from(i + 1)
		case strings.HasPrefix(t, "-"):
			in, value := wrapperValues[t]
			if value {
				i++
			}
			maybe = !value && !strings.Contains(t, "=") && !wrapperSwitches[t]
			sure = sure && !maybe && (!value || in == "" || slices.Contains(strings.Fields(in), n))
			continue
		case skip && (n == "envchain" || !liveTools[b] && !packageRunners[b]):
			skip = false
			continue
		case slices.Contains(needs, t) && (liveTools[b] || packageRunners[b]): // minikube kubectl -- apply
			return noDashes(from(i))
		case !verb && (slices.Contains(needs, t) || n == "uv" && t == "tool"):
			verb, maybe = t != "tool", false
			continue
		case !verb:
			if maybe {
				maybe = false
				continue
			}
			return nil, sure
		case n == "nix":
			_, p, _ := strings.Cut(t, "#")
			p = cmp.Or(nixPackages[p], p)
			if !c.Has("run") || !liveTools[toolName(p)] {
				maybe = false
				continue // -c may follow
			}
			d, _ := noDashes(from(i)) // nix run nixpkgs#terraform -- apply
			d.Args[0].Text = p
			return d, true
		case !strings.HasPrefix(t, "=") && reNameValue.MatchString(t), n == "dotenv" && t == "run":
			continue
		}
		if behindDashes[n] && (!liveTools[b] || i+1 < len(c.Args) && c.Args[i+1].Text == "--") {
			if k := slices.IndexFunc(c.Args[i:], func(w shell.Word) bool { return w.Text == "--" }); k > 0 && i+k+1 < len(c.Args) {
				return from(i + k + 1)
			}
		}
		if maybe && !liveTools[b] && !packageRunners[b] {
			maybe = false
			continue
		}
		return from(i)
	}
	return nil, sure
}

// anyTool is c from the first word on that names a program of the table, for
// when it is not clear which word is the program.
func anyTool(c *shell.Command) *shell.Command {
	for i := 1; i < len(c.Args); i++ {
		if t := toolName(c.Args[i].Text); liveTools[t] && c.Args[i-1].Text != "--from" && c.Args[i-1].Text != "--with" {
			d := *c
			d.Args = slices.Clone(c.Args[i:])
			d.Args[0].Text = t
			return &d
		}
	}
	return c
}

// nixPackages whose program has another name.
var nixPackages = map[string]string{"opentofu": "tofu", "awscli": "aws", "awscli2": "aws", "kubernetes-helm": "helm", "google-cloud-sdk": "gcloud", "azure-cli": "az"}

var (
	reNixRuns   = regexp.MustCompile(`^-[a-z]*c$`)
	reNameValue = regexp.MustCompile(`^[^=/\s]+=`)
)

// runnerSwitches are flags of the package runners that take no value.
var runnerSwitches = map[string]bool{"-y": true, "--yes": true, "-s": true, "--silent": true, "-q": true, "--quiet": true, "-g": true, "--global": true, "--no-install": true, "--no": true,
	"-D": true, "--save-dev": true, "-d": true, "--dev": true, "-r": true, "--recursive": true, "--bun": true, "--offline": true, "--prefer-offline": true, "--isolated": true}

// started is the command without npx, pnpm exec and the like in front, if what
// they start is a program of the live table. Otherwise it is c.
func started(c *shell.Command) *shell.Command {
	work := maxBraceWork * 31 / 32 // most were expanded before
	c, _ = braces(c, &work)
	return plainArgs(unstarted(c, 0))
}

// reBrace is a word that the shell turns into several: {apply,-auto-approve}.
var reBrace = regexp.MustCompile(`^((?:[^{}$]|\$\w)*)\{([^{}]*,[^{}]*)\}(.*)$`)

// maxBraceText ends the work on lists that multiply: {a,b}{a,b}{a,b}...
const (
	maxBraceText = 64 << 10
	maxBraceWork = 2 << 20 // of text that is read for them, in one script or line
)

// listsBraces reports a word that the shell turns into several. Quotes inside
// the list change nothing, quotes around it do.
func listsBraces(w shell.Word) bool {
	if !strings.Contains(w.Text, "{") || !reBrace.MatchString(w.Text) {
		return false
	}
	if !w.Quoted {
		return true
	}
	open, comma, quote := false, false, byte(0)
	for i := 0; i < len(w.Src); i++ {
		switch b := w.Src[i]; {
		case b == '\\' && quote != '\'':
			i++
		case quote != 0:
			if b == quote {
				quote = 0
			}
		case b == '"' || b == '\'':
			quote = b
		case b == '{':
			open, comma = i == 0 || w.Src[i-1] != '$', false
		case b == ',':
			comma = true
		case b == '}' && open && comma:
			return true
		}
	}
	return false
}

// braces is c with the words that its lists in braces stand for. more says
// that there are too many of them, so that some were left as they are.
func braces(c *shell.Command, work *int) (all *shell.Command, more bool) {
	for size := 0; slices.ContainsFunc(c.Args, listsBraces); {
		if size > maxBraceText {
			return c, true
		}
		d := *c
		d.Args, size = nil, 0
		for _, w := range c.Args {
			*work += 3 * len(w.Text) // it is matched three times
			if size += len(w.Text); size > maxBraceText || *work > maxBraceWork {
				return c, true
			}
			if !listsBraces(w) {
				d.Args = append(d.Args, w)
				continue
			}
			w.Quoted, w.Src = w.Quoted && strings.ContainsAny(w.Text, " \t\n"), ""
			m := reBrace.FindStringSubmatch(w.Text)
			items := strings.Split(m[2], ",")
			if size += len(items) * (len(m[1]) + len(m[3])); size > maxBraceText {
				return c, true
			}
			for i, x := range items {
				// {,}{,}{,} gives one word many times over.
				if w.Text = m[1] + x + m[3]; w.Text != "" && !slices.Contains(items[:i], x) {
					d.Args = append(d.Args, w)
				}
			}
		}
		if len(d.Args) == 0 {
			return c, false
		}
		c = &d
	}
	return c, false
}

// expandBraces does so for all commands of a line, and gives the start of the
// first one that has too many.
func expandBraces(cmds []shell.Command) (near string) {
	work := 0
	for i := range cmds {
		if !slices.ContainsFunc(cmds[i].Args, listsBraces) {
			continue
		}
		c, more := braces(&cmds[i], &work)
		work += 4 * len(c.Args) * len(c.Args[0].Text) // the rules read each word
		if more && near == "" {
			near = cutText(cmds[i].Text())
		}
		cmds[i] = *c
	}
	return near
}

func unstarted(c *shell.Command, depth int) *shell.Command {
	n := toolName(c.Name())
	from := func(i int, name string) *shell.Command {
		d := *c
		d.Args = slices.Clone(c.Args[i:])
		d.Args[0].Text = name
		return &d
	}
	if n == "node" && len(c.Args) > 1 && strings.Contains(c.Args[1].Text, "node_modules/") && liveTools[toolName(c.Args[1].Text)] {
		return from(1, toolName(c.Args[1].Text))
	}
	if needs, ok := wrappersOfTools[n]; ok && (needs == nil || c.Has(needs...)) {
		if depth > 3 {
			return anyTool(c)
		}
		d, sure := inWrapper(c, n)
		if d != nil {
			if d = unstarted(d, depth+1); liveTools[toolName(d.Name())] {
				return d
			}
		}
		if !sure {
			return anyTool(c)
		}
		return c
	}
	if !packageRunners[n] {
		if t := c.Name(); n != t && liveTools[n] { // cdk.cmd
			return from(0, n)
		}
		return c
	}
	maybe := false // the word may be the value of a flag that is not known here
	for i := 1; i < len(c.Args); i++ {
		t := c.Args[i].Text
		switch t {
		case "exec", "x", "dlx", "run", "foreach", "--":
			maybe = false
			continue
		case "workspace", "-p", "--package", "--filter", "-F", "-C", "--dir", "--cwd", "--prefix", "-w", "--workspace", "--from", "--with", "--python", "--spec", "--registry", "--cache", "--userconfig":
			i++
			maybe = false
			continue
		}
		if strings.HasPrefix(t, "-") {
			maybe = !strings.Contains(t, "=") && !runnerSwitches[t]
			continue
		}
		if k := strings.LastIndexByte(t, '@'); k > 0 { // npx cdk@2 deploy
			t = t[:k]
		}
		if p, ok := packageTools[t]; ok {
			t = p
		}
		switch b := toolName(t); {
		case liveTools[b]:
			return from(i, b)
		case isWrapper(b):
			if d := unstarted(from(i, t), depth+1); liveTools[toolName(d.Name())] {
				return d
			}
			return c
		case !maybe:
			return c
		}
		maybe = false
	}
	return c
}

func isWrapper(n string) bool { _, ok := wrappersOfTools[n]; return ok }

// toolName is the name of a program without its folder and what Windows adds.
func toolName(s string) string {
	s = path.Base(strings.ReplaceAll(s, `\`, "/"))
	for _, x := range []string{".exe", ".cmd", ".ps1", ".bat"} {
		if len(s) > len(x) && strings.EqualFold(s[len(s)-len(x):], x) {
			s = strings.ToLower(s[:len(s)-len(x)])
			break
		}
	}
	s = strings.TrimPrefix(s, "microk8s.")
	return cmp.Or(otherNames[s], s)
}

// otherNames of the programs in the table.
var otherNames = map[string]string{"vc": "vercel", "wrangler2": "wrangler", "helm3": "helm", "kubecolor": "kubectl"}

// ansibleShort are the one-letter flags of ansible that take no value.
const ansibleShort = "vbokKCDh"

// plainArgs writes the flags of ansible out one by one: -bmshell, --inv x.
func plainArgs(c *shell.Command) *shell.Command {
	if n := c.Name(); n != "ansible" && n != "ansible-playbook" {
		return c
	}
	d := *c
	d.Args = nil
	add := func(w shell.Word, s string) {
		w.Text = s
		d.Args = append(d.Args, w)
	}
	value := false // the word is the value of the flag before it
	for i, w := range c.Args {
		t := w.Text
		if i == 0 || value || !strings.HasPrefix(t, "-") || len(t) < 3 {
			add(w, t)
			value = !value && len(t) == 2 && t[0] == '-' && !strings.Contains(ansibleShort, t[1:])
			continue
		}
		if t[1] == '-' {
			name, v, given := strings.Cut(t, "=")
			for _, f := range []string{"--inventory", "--module-name", "--args", "--connection", "--limit"} {
				if len(name) >= 5 && strings.HasPrefix(f, name) && name != "--module" {
					name = f
				}
			}
			if value = !given && !reAnsibleSwitch.MatchString(name); given {
				name += "=" + v
			}
			add(w, name)
			continue
		}
		for k := 1; k < len(t); k++ {
			add(w, "-"+t[k:k+1])
			if !strings.Contains(ansibleShort, t[k:k+1]) {
				if value = k+1 == len(t); !value {
					add(w, t[k+1:])
				}
				break
			}
		}
	}
	return &d
}

func takesValue(tool, flag string) bool {
	return liveValueFlags[flag] || tool == "aws" && awsValueFlags[flag] || (tool == "kubectl" || tool == "oc") && slices.Contains([]string{"--grace-period", "--timeout", "-o", "-v"}, flag)
}

// verbWords are the words of a command that are not flags or their values, and
// how many flags stand before each that this file does not know. Such a flag
// may have taken the word as its value.
func verbWords(c *shell.Command) (ws []string, unsure []int) { return readWords(c, false) }

// readWords with switches set reads a one-letter flag before the verb as one
// without a value: cdk -e deploy.
func readWords(c *shell.Command, switches bool) (ws []string, unsure []int) {
	n, tool := 0, c.Name()
	for i := 1; i < len(c.Args); i++ {
		t := c.Args[i].Text
		if t == shell.XArgs {
			continue
		}
		if strings.HasPrefix(t, "-") && t != "-" {
			if takesValue(tool, t) && !(switches && len(ws) == 0 && len(t) == 2) {
				i++
			} else if !strings.Contains(t, "=") && !isSwitch(tool, t) {
				n++
			}
			continue
		}
		ws, unsure = append(ws, t), append(unsure, n)
	}
	return ws, unsure
}

// liveRow is the row of the table that a command matches, or nil.
func liveRow(c *shell.Command) *LiveRow {
	n := c.Name()
	if !liveTools[n] {
		return nil
	}
	if r := rowFor(c, n, false); r != nil {
		return r
	}
	return rowFor(c, n, true)
}

func rowFor(c *shell.Command, n string, switches bool) *LiveRow {
	ws, unsure := readWords(c, switches)
	for i := range LiveTable {
		r := &LiveTable[i]
		if !slices.Contains(strings.Fields(r.Tools), n) || len(r.Needs) > 0 && !hasFlag(c, r.Needs...) && !hasShort(c, r.Needs...) {
			continue
		}
		if len(r.Verbs) == 0 {
			return r
		}
		for _, v := range r.Verbs {
			if startsWith(ws, unsure, strings.Fields(v), treeTools[n]) {
				return r
			}
		}
	}
	return nil
}

// startsWith looks for the words of verb, in their order. A flag that this file
// does not know may stand between them, with a value: rollout -v 6 restart.
func startsWith(ws []string, unsure []int, verb []string, anywhere bool) bool {
	for i := range ws {
		if !anywhere && i > unsure[i] {
			return false
		}
		k, last := 0, i
		for j := i; j < len(ws) && k < len(verb); j++ {
			if ws[j] == verb[k] {
				k, last = k+1, j
			} else if k == 0 || j-last > unsure[j]-unsure[last] {
				break
			}
		}
		if k == len(verb) {
			return true
		}
	}
	return false
}

var reShorts = regexp.MustCompile(`^-[a-zA-Z]{2,}$`)

// hasShort finds one-letter flags that are written together: -pd.
func hasShort(c *shell.Command, fs ...string) bool {
	return slices.ContainsFunc(c.Args[min(1, len(c.Args)):], func(a shell.Word) bool {
		return reShorts.MatchString(a.Text) && slices.ContainsFunc(fs, func(f string) bool { return len(f) == 2 && strings.Contains(a.Text[1:], f[1:]) })
	})
}

// saysNo: the word after a flag turns it off, as some programs read it:
// --dry-run false.
func saysNo(c *shell.Command, i int) bool {
	return i+1 < len(c.Args) && slices.Contains([]string{"false", "0", "no"}, strings.ToLower(c.Args[i+1].Text))
}

// isOn finds a flag that nothing turns off.
func isOn(c *shell.Command, flag string) bool {
	return hasFlag(c, flag) && !slices.ContainsFunc(flagValues(c, flag), func(v string) bool {
		return slices.Contains([]string{"false", "0", "no"}, strings.ToLower(v))
	})
}

// hasFlag also finds --flag=value.
func hasFlag(c *shell.Command, fs ...string) bool {
	for _, a := range c.Args[min(1, len(c.Args)):] {
		name, _, _ := strings.Cut(a.Text, "=")
		if slices.Contains(fs, a.Text) || slices.Contains(fs, name) {
			return true
		}
	}
	return false
}

// flagValues are the values that a command gives to any of the flags.
func flagValues(c *shell.Command, fs ...string) (out []string) {
	for i := 1; i < len(c.Args); i++ {
		t := c.Args[i].Text
		if slices.Contains(fs, t) {
			if i+1 < len(c.Args) {
				out = append(out, c.Args[i+1].Text)
				i++
			}
		} else if n, v, ok := strings.Cut(t, "="); ok && slices.Contains(fs, n) {
			out = append(out, v)
		}
	}
	return out
}

// ownValues are the values of a flag that the program itself reads. ok is
// false if one may be the value of the flag before it. What stands after --
// belongs to another program.
func ownValues(c *shell.Command, fs ...string) (out []string, ok bool) {
	for i := 1; i < len(c.Args); i++ {
		t, last := c.Args[i].Text, c.Args[i-1].Text
		if t == "--" {
			break
		}
		name, v, given := strings.Cut(t, "=")
		if !slices.Contains(fs, name) {
			continue
		}
		if i > 1 && strings.HasPrefix(last, "-") && !strings.Contains(last, "=") && !isSwitch(c.Name(), last) {
			return nil, false
		}
		if !given {
			if i++; i == len(c.Args) {
				return nil, false
			}
			v = c.Args[i].Text
		}
		out = append(out, v)
	}
	return out, true
}

const (
	doesAWSDelete = "Deletes something in the AWS account."
	doesAWSChange = "Changes something in the AWS account."
	doesAWSCreate = "Creates something in the AWS account."
	doesAWSOther  = "An AWS operation that is not on AIAIOWE's list of those that only read. It may change something."
)

// liveEffect is what a command changes, from the table or from the name of an
// AWS operation, and whether the rule on live changes asks about it. does is
// "" for a command that this file knows nothing about.
func liveEffect(c *shell.Command) (does string, asks bool) {
	n := c.Name()
	r := liveRow(c)
	if n == "aws" {
		if d, reads := awsOperation(c); reads {
			return "", false
		} else if r == nil {
			return d, d != ""
		}
	}
	if r == nil || rehearsal(c) || onlyReads(c) {
		return "", false
	}
	return r.Does, !r.Loss
}

// onlyReads finds the uses of a row's verbs that change nothing.
func onlyReads(c *shell.Command) bool {
	n := c.Name()
	ws, unsure := verbWords(c)
	is := func(verbs ...string) bool {
		for _, v := range verbs {
			f := strings.Fields(v)
			if len(ws) >= len(f) && slices.Equal(ws[:len(f)], f) && unsure[len(f)-1] == 0 {
				return true
			}
		}
		return false
	}
	switch n {
	case "copilot": // GitHub's, with a task in words
		return c.Args[1].Text == "-p" || c.Args[1].Text == "--prompt"
	case "kubectl", "oc":
		if is("create token", "apply view-last-applied") {
			return true
		}
		if is("set env", "label", "annotate") && isOn(c, "--list") && !hasFlag(c, "-e", "--env", "--from") {
			// With a value to set, or one to remove (KEY-), it may do both.
			return !slices.ContainsFunc(ws, func(w string) bool { return strings.Contains(w, "=") || strings.HasSuffix(w, "-") })
		}
		if len(ws) < 2 || ws[0] != "delete" || hasFlag(c, "--all", "-A", "--all-namespaces") || hasShort(c, "-A") {
			return false
		}
		// One pod that is named: its controller starts a new one.
		if hasFlag(c, "-l", "--selector", "--field-selector", "-f", "--filename", "-k", "--kustomize", "-R", "--recursive") || hasShort(c, "-l") ||
			slices.ContainsFunc(c.Args, func(a shell.Word) bool {
				return a.Text == shell.XArgs || strings.HasPrefix(a.Text, "-l") || reManyWords.MatchString(a.Src)
			}) {
			return false
		}
		if i := slices.IndexFunc(c.Args, func(a shell.Word) bool { return a.Text == "--cascade" }); i > 0 && i+1 < len(c.Args) {
			ws = slices.DeleteFunc(ws, func(w string) bool {
				return w == c.Args[i+1].Text && slices.Contains([]string{"foreground", "background", "orphan"}, w)
			})
		}
		if len(ws) < 2 {
			return false
		}
		pods := []string{"pod", "pods", "po"}
		name := ws[1]
		if slices.Contains(pods, name) && len(ws) == 3 {
			name = ws[2]
		} else if k, v, _ := strings.Cut(name, "/"); slices.Contains(pods, k) && len(ws) == 2 {
			name = v
		} else {
			return false
		}
		i := slices.IndexFunc(c.Args, func(a shell.Word) bool { return strings.HasSuffix(a.Text, name) })
		return !strings.ContainsAny(name, "/,") && (!strings.ContainsAny(name, "$`") || c.Args[i].Quoted && !reManyWords.MatchString(name))
	case "ansible":
		m := flagValues(c, "-m", "--module-name")
		return len(m) == 1 && slices.Contains([]string{"ping", "setup", "debug", "stat", "gather_facts"}, strings.TrimPrefix(strings.TrimPrefix(m[0], "ansible.builtin."), "ansible.legacy."))
	case "salt":
		f := saltFunction(c)
		return slices.Contains(saltReads, f)
	case "vercel":
		if is("env rm", "env remove") {
			return len(ws) > 3 && (ws[3] == "development" || ws[3] == "preview") && unsure[3] == 0
		}
		if len(ws) > 0 && slices.Contains(vercelReads, ws[0]) && unsure[0] == 0 || is("alias ls", "alias list", "promote status", "rollback status") {
			return true
		}
		return !slices.ContainsFunc([]string{"promote", "rollback", "alias", "redeploy", "remove", "rm", "domains rm", "domains remove", "env rm", "env remove"}, func(v string) bool { return startsWith(ws, unsure, strings.Fields(v), false) }) && !hasFlag(c, "--prod", "--production") &&
			!slices.ContainsFunc(flagValues(c, "--target"), func(v string) bool { return v == "production" || strings.ContainsAny(v, "$`") })
	case "fly", "flyctl":
		return is("scale show")
	case "serverless", "sls":
		return is("deploy list")
	case "cdk":
		return is("bootstrap") && isOn(c, "--show-template")
	case "wrangler":
		q := append(flagValues(c, "--command"), flagValues(c, "--file")...)
		return is("d1 execute") && len(q) == 1 && !hasFlag(c, "--file") && reReadSQL.MatchString(q[0])
	case "gh":
		if is("release edit") {
			return !slices.ContainsFunc(c.Args, func(a shell.Word) bool { return strings.HasPrefix(a.Text, "--draft=") && a.Text != "--draft=true" })
		}
		return is("pr merge") && isOn(c, "--disable-auto")
	}
	return false
}

// reManyWords is what stays several words in quotes: "$@", "${PODS[@]}".
var reManyWords = regexp.MustCompile(`\$\{?[@*]|\[[@*]\]`)

// reReadSQL is one statement that only reads, for engines where a query cannot
// hold a change.
var reReadSQL = regexp.MustCompile(`(?i)^\s*(?:select|show|describe|explain\s+select)\b[^;]*;?\s*$`)

// saltFunction is what a salt command runs, or "" if that is unclear.
func saltFunction(c *shell.Command) string {
	var ws []string
	for i := 1; i < len(c.Args); i++ {
		switch t := c.Args[i].Text; {
		case t == "-t" || t == "--timeout" || t == "--out" || t == "--output":
			i++
		case strings.HasPrefix(t, "--out=") || strings.HasPrefix(t, "--output=") || strings.HasPrefix(t, "--timeout="):
		case len(t) == 2 && t[0] == '-' && strings.Contains("GELPCNSIvb", t[1:]): // how the servers are named
		case strings.HasPrefix(t, "-"):
			return ""
		default:
			ws = append(ws, t)
		}
	}
	if len(ws) < 2 {
		return ""
	}
	return ws[1]
}

// awsOperation says what an AWS command does by the name of its operation.
func awsOperation(c *shell.Command) (does string, reads bool) {
	ws, _ := verbWords(c)
	if rehearsal(c) || len(ws) < 2 && !slices.ContainsFunc(c.Args, func(a shell.Word) bool { return a.Text == shell.XArgs }) {
		return "", true
	}
	if len(ws) < 2 {
		return doesAWSOther, false
	}
	// aws --quer sts ec2 ...: the first word may be the value of a flag.
	for i, words := 1, 0; i < len(c.Args) && words < 2; i++ {
		switch t := c.Args[i].Text; {
		case !strings.HasPrefix(t, "-"):
			words++
		case takesValue("aws", t):
			i++
		case !strings.Contains(t, "=") && !isSwitch("aws", t):
			return doesAWSOther, false
		}
	}
	switch ws[0] {
	case "sts", "sso", "configure", "help", "login", "logout", "history":
		return "", true
	}
	op := ws[1]
	if ws[0] == "s3" && (op == "cp" || op == "sync") {
		// Down to this machine, or straight to the screen.
		return doesAWSChange, len(ws) > 3 && !slices.ContainsFunc(ws[3:], maybeS3)
	}
	switch {
	case op == "start-session": // with a document it runs a command there
		return doesAWSOther, ws[0] == "ssm" && !hasFlag(c, "--document-name", "--parameters", "--cli-input-json", "--cli-input-yaml") && !abbreviates(c, "--document-name", "--parameters")
	case op == "start-query-execution":
		q := flagValues(c, "--query-string")
		return doesAWSOther, len(q) == 1 && reReadSQL.MatchString(q[0]) && !abbreviates(c, "--query-string", "--cli-input-json", "--cli-input-yaml") && !hasFlag(c, "--cli-input-json", "--cli-input-yaml")
	case ws[0] == "dynamodb" && op == "execute-statement":
		q := flagValues(c, "--statement")
		return doesAWSOther, len(q) == 1 && reReadSQL.MatchString(q[0]) && !abbreviates(c, "--statement", "--cli-input-json", "--cli-input-yaml") && !hasFlag(c, "--cli-input-json", "--cli-input-yaml")
	case strings.HasPrefix(op, "verify") && ws[0] != "kms" && !strings.HasPrefix(ws[0], "payment-cryptography"):
		return doesAWSOther, false // an address or a number, for this account
	case op == "invoke" && slices.Equal(flagValues(c, "--invocation-type"), []string{"DryRun"}):
		return "", true
	}
	has := func(ps ...string) bool {
		return slices.ContainsFunc(ps, func(p string) bool { return op == p || strings.HasPrefix(op, p+"-") })
	}
	switch {
	case slices.Contains(awsHarmless, op) || has(awsReads...):
		return "", true
	case has("delete", "terminate", "remove", "purge", "deregister"):
		return doesAWSDelete, false
	case has("create", "run", "start", "copy", "import"):
		return doesAWSCreate, false
	case has("update", "modify", "put", "set", "change", "attach", "detach", "add", "stop", "reboot", "authorize", "revoke", "enable", "disable", "tag", "untag"):
		return doesAWSChange, false
	}
	return doesAWSOther, false
}

// maybeS3: the word is an address in S3, or may be one when the command runs.
func maybeS3(w string) bool {
	return strings.Contains(w, "s3://") || strings.HasPrefix(w, "`") || strings.HasPrefix(w, "$") && !reLocalPath.MatchString(w) &&
		(!reFolderVar.MatchString(w) || reFarVar.MatchString(w))
}

var (
	reFolderVar = regexp.MustCompile(`(?i)^\$(?:\w*(?:dir|root|path|te?mp|home|folder)|\{\w*(?:dir|root|path|te?mp|home|folder)\})(?:/|$)`)
	reFarVar    = regexp.MustCompile(`(?i)^\$\{?\w*(?:s3|bucket|remote|dest|target|uri|url|backup|deploy)`)
)

var reLocalPath = regexp.MustCompile(`^\$(?:(?:HOME|PWD|TMPDIR|\{(?:HOME|PWD|TMPDIR)\})(?:/|$)|\((?:mktemp|pwd)\b)`)

// abbreviates reports a flag that is the start of one of fs. Python's argparse
// takes --profil for --profile.
func abbreviates(c *shell.Command, fs ...string) bool {
	return slices.ContainsFunc(c.Args[min(1, len(c.Args)):], func(a shell.Word) bool {
		name, _, _ := strings.Cut(a.Text, "=")
		return len(name) > 2 && strings.HasPrefix(name, "--") && slices.ContainsFunc(fs, func(f string) bool { return f != name && strings.HasPrefix(f, name) })
	})
}

// rehearsalFlags are the flags that make this command only show what it would
// do.
func rehearsalFlags(c *shell.Command) []string {
	n := c.Name()
	switch ws, _ := verbWords(c); {
	case n == "gh" && (len(ws) < 2 || ws[0] != "release" || ws[1] != "create"):
		return nil // -d is --delete-branch in gh pr merge
	case n == "cdk" && len(ws) > 0 && ws[0] == "refactor":
		return []string{"--dry-run"}
	case n == "gcloud" && !startsWith(ws, make([]int, len(ws)), []string{"services", "replace"}, true):
		return nil
	case n == "az" && len(ws) > 1 && ws[0] == "webapp" && ws[1] == "up":
		return []string{"--dryrun"}
	case (n == "fly" || n == "flyctl") && (len(ws) == 0 || ws[0] != "deploy"):
		return nil
	case n == "cdk" && (len(ws) == 0 || ws[0] != "deploy" || slices.ContainsFunc(c.Args, func(a shell.Word) bool { return strings.HasPrefix(a.Text, "--hotswap") })),
		n == "az" && (len(ws) == 0 || ws[0] != "deployment" && ws[0] != "stack"):
		return nil
	case n == "salt" && (!reSaltState.MatchString(saltFunction(c)) || strings.Count(c.Text(), "test=") != 1):
		return []string{"--version", "--versions-report"}
	}
	return rehearsals[n]
}

var reSaltState = regexp.MustCompile(`^state\.\w+$`)

// rehearsal reports a flag that makes the program only show what it would do,
// and that no later flag takes back. A word after a flag that may take a value
// does not count: gh ... --comment help.
func rehearsal(c *shell.Command) bool {
	n, dry := c.Name(), false
	flags := rehearsalFlags(c)
	for i := 1; i < len(c.Args); i++ {
		t, last := c.Args[i].Text, c.Args[i-1].Text
		if t == "--" && n != "terragrunt" {
			break
		}
		if strings.HasPrefix(t, "--") && (n == "terraform" || n == "tofu") {
			t = t[1:] // both spellings are the same
		}
		own := i == 1 || !strings.HasPrefix(last, "-") || strings.Contains(last, "=") || isSwitch(n, last)
		name, v, given := strings.Cut(t, "=")
		switch {
		case saysNo(c, i) && (t == "--help" || t == "-help" || t == "-h"):
		case own && (t == "--help" || t == "-help" || t == "-h" && n != "redis-cli"):
			return true
		case t == "help" && (i == 1 || n == "aws" && i == len(c.Args)-1 && i <= 3 && !strings.HasPrefix(c.Args[1].Text, "-") && !strings.HasPrefix(last, "-")):
			return true
		case slices.Contains(flags, t):
			dry = (dry || own) && !saysNo(c, i)
		case t == "--method" && n == "cdk" && i+1 < len(c.Args):
			i++
			dry = own && c.Args[i].Text == "prepare-change-set"
		case given && (slices.Contains(flags, name) || slices.Contains(flags, name+"=client") || name == "--method"):
			dry = own && (v == "true" || v == "1")
		case len(t) > 5 && strings.HasPrefix(t, "--no-") && slices.ContainsFunc(flags, func(f string) bool { return strings.HasPrefix(f, "--"+t[5:]) }), n == "gh" && len(name) > 2 && name[1] != '-' && strings.Contains(name, "d") && name[0] == '-', name == "--execute" && n == "cdk", name == "--execute-changeset" && (n == "sam" || n == "aws"), t == "--remote" && n == "wrangler":
			dry = false
		}
	}
	return dry
}

// isSwitch: the flag takes no value, as far as this file knows.
func isSwitch(tool, flag string) bool {
	return strings.HasPrefix(flag, "--no-") || switches[flag] || switches[tool+" "+flag] || slices.Contains(rehearsals[tool], flag) || strings.HasPrefix(tool, "ansible") && reAnsibleSwitch.MatchString(flag)
}

// liveCommand is one command that changes something live.
type liveCommand struct {
	c *shell.Command // without npx and the like
	// assign are the values that the line itself sets for it.
	assign []string
	// fill, if set, says what the command line gives a script for a variable.
	fill func(string) string
}

// liveCommands are the commands about which a person has to be asked. moved
// says what comes before them on the command line and in the scripts, and above
// only what comes from the scripts and the line that run these.
func (e *Engine) liveCommands(st *engineState, cmds []shell.Command, moved, above func() move, env hook.Env, script bool) (out []liveCommand) {
	// An earlier choice of the person answers an ask, never a deny.
	ask := st.action(BashLiveChange) == ActionAsk
	onlyMover := sync.OnceValue(func() int { // the one command that movesFile, or -1
		by := -1
		for i := range cmds {
			if movesFile(&cmds[i]) {
				if by >= 0 {
					return -1
				}
				by = i
			}
		}
		return by
	})
	for i := range cmds {
		c := started(&cmds[i])
		_, asks := liveEffect(c)
		if !asks && ask && e.Targets != nil && renamesTarget(c) {
			asks = !e.Targets.Empty()
		}
		moved := func() move {
			m := moved()
			// time A=/x kubectl apply: its own A=/x is no program that ran.
			if m == fileMoved && i > 0 && cmds[i-1].Again && (above == nil || above() == notMoved) && onlyMover() == i-1 {
				return notMoved
			}
			return m
		}
		if !asks || onThisMachine(c) || ask && (e.trusted(c, moved()) || localCluster(c, env, moved())) {
			continue
		}
		// Data that has no undo is asked about already, by a stricter rule.
		f := bashFacts{}
		j := judge{f: &f, c: &cmds[i], script: script}
		if j.infra(); len(f.ids) > 0 && st.action(BashDataLoss) >= ActionAsk && (!script || j.countsInScript(BashDataLoss, Trigger{})) {
			continue
		}
		out = append(out, liveCommand{c: c, assign: cmds[i].Assign})
	}
	return out
}

// onThisMachine: the command names an address or a connection that stays here.
func onThisMachine(c *shell.Command) bool {
	switch n := c.Name(); n {
	case "aws", "cdk", "sam":
		var to []string
		if n == "aws" { // the others have no such flag, and ignore it
			if abbreviates(c, "--endpoint-url") {
				return false
			}
			var ok bool
			if to, ok = ownValues(c, "--endpoint-url"); !ok {
				return false
			}
		}
		if len(to) == 0 {
			for _, a := range c.Assign {
				k, v, _ := strings.Cut(a, "=")
				switch {
				case k == "AWS_ENDPOINT_URL":
					to = append(to, v)
				case strings.HasPrefix(k, "AWS_ENDPOINT_URL"), strings.HasPrefix(k, "AWS_IGNORE"):
					return false // one service goes elsewhere
				}
			}
		}
		return len(to) > 0 && !slices.ContainsFunc(to, func(s string) bool { return !loopbackURL(s) })
	case "ansible", "ansible-playbook":
		if slices.ContainsFunc(c.Args, func(a shell.Word) bool {
			return strings.Contains(reAnsibleHere.ReplaceAllString(a.Text, ""), "ansible_") || strings.HasPrefix(a.Text, "--i") && !hasFlag(&shell.Command{Args: []shell.Word{{}, a}}, "--inventory", "--inventory-file")
		}) {
			return false // -e ansible_host=x
		}
		inv, conn := flagValues(c, "-i", "--inventory", "--inventory-file"), flagValues(c, "-c", "--connection")
		here := len(inv) == 1 && (inv[0] == "localhost," || inv[0] == "127.0.0.1,")
		if h := ansibleHosts(c); n == "ansible" && len(h) == 1 && (h[0] == "localhost" || h[0] == "127.0.0.1") {
			return true
		}
		return here || len(inv) == 0 && len(conn) == 1 && conn[0] == "local"
	}
	return false
}

var reAnsibleHere = regexp.MustCompile(`ansible_(?:python_interpreter|become\w*|connection=local\b)`)

func loopbackURL(s string) bool {
	if m := reVarPort.FindStringSubmatch(s); m != nil {
		s = m[1] // http://localhost:$PORT
	}
	u, err := url.Parse(s)
	return err == nil && u.User == nil && isLoopback(u.Hostname())
}

var reVarPort = regexp.MustCompile(`^(https?://(?:localhost|127\.0\.0\.1)):\$\{?\w+\}?$`)

// ansibleHosts are the servers that an ansible command names.
func ansibleHosts(c *shell.Command) (out []string) {
	for i := 1; i < len(c.Args); i++ {
		switch t := c.Args[i].Text; {
		case !strings.HasPrefix(t, "-"):
			out = append(out, t)
		case strings.Contains(t, "=") || reAnsibleSwitch.MatchString(t):
		default:
			i++
		}
	}
	return out
}

var reAnsibleSwitch = regexp.MustCompile(`^(?:-[vbokKCD]+|--(?:become|check|diff|one-line|list-hosts|verbose|ask-\S+|version|help))$`)

// targetFlags name what a command changes, with the word for a person.
var targetFlags = map[string]string{
	"--stack-name": "stack", "--profile": "profile", "--aws-profile": "profile", "--region": "region", "--context": "context", "--kube-context": "context",
	"--namespace": "namespace", "--project": "project", "--subscription": "subscription", "--resource-group": "resource group", "--app": "app",
	"--stage": "stage", "--env": "environment", "--environment": "environment", "--inventory": "inventory", "--limit": "limit", "--repo": "repository",
	"--cluster": "cluster", "--service": "service", "--stack": "stack", "--kubeconfig": "kubeconfig", "--host": "host", "-chdir": "folder", "--cwd": "folder", "--server": "server",
	"--endpoint-url": "address", "--bucket": "bucket", "--project-name": "project",
}

var shortTargets = map[string]map[string]string{
	"aws":     {"--key": "object"},
	"kubectl": {"-n": "namespace", "-s": "server"}, "oc": {"-n": "namespace", "-s": "server"}, "helm": {"-n": "namespace"}, "helmfile": {"-n": "namespace", "-e": "environment"},
	"pulumi": {"-s": "stack", "-C": "folder"}, "serverless": {"-s": "stage", "-r": "region"}, "sls": {"-s": "stage", "-r": "region"},
	"fly": {"-a": "app"}, "flyctl": {"-a": "app"}, "heroku": {"-a": "app"}, "az": {"-g": "resource group", "-n": "name"}, "gh": {"-R": "repository"}, "glab": {"-R": "repository"},
	"ansible": {"-i": "inventory", "-l": "limit"}, "ansible-playbook": {"-i": "inventory", "-l": "limit"}, "wrangler": {"-e": "environment"},
	"eksctl": {"-n": "cluster", "-r": "region"}, "firebase": {"-P": "project"}, "psql": {"-h": "host", "-d": "database"}, "docker": {"-c": "file"},
}

var targetVars = map[string]string{"AWS_PROFILE": "profile", "AWS_REGION": "region", "AWS_DEFAULT_REGION": "region", "KUBECONFIG": "kubeconfig", "HELM_KUBECONTEXT": "context",
	"TF_WORKSPACE": "workspace", "CLOUDSDK_CORE_PROJECT": "project", "PULUMI_STACK": "stack", "VAULT_ADDR": "server", "AWS_ENDPOINT_URL": "address"}

var reAWSName = regexp.MustCompile(`^--((?:[a-z0-9]+-)*(?:name|id|ids|identifier|arn))$`)

const (
	maxTargets  = 6
	notYet      = " (only known when it runs)"
	targetBlind = "not named in the command. AIAIOWE can't see which account, cluster or server it reaches"
)

// targetOf says what a command names as its target, as far as the command and
// the environment of Claude Code show it.
func targetOf(l liveCommand, env hook.Env, moved move) string {
	c := l.c
	var out []string
	known := func(v string) string {
		// '$default' in single quotes is a name.
		if !strings.ContainsAny(v, "$`") || slices.ContainsFunc(c.Args, func(w shell.Word) bool { return strings.HasSuffix(w.Src, "'"+v+"'") }) {
			return v
		}
		if l.fill != nil {
			if given := l.fill(v); given != "" {
				return v + " (given as " + given + ")"
			}
		}
		return v + notYet
	}
	add := func(what, v string) {
		if v = strings.TrimSpace(v); v == "" || strings.HasPrefix(v, "-") {
			return
		}
		v = known(v)
		// The last one counts, and stands in for those before it.
		if k := slices.IndexFunc(out, func(s string) bool { return strings.HasPrefix(s, what+" ") }); k >= 0 {
			out[k] = what + " " + v
			return
		}
		out = append(out, what+" "+v)
	}
	n := c.Name()
	for i := 1; i < len(c.Args); i++ {
		name, v, given := strings.Cut(c.Args[i].Text, "=")
		if name == "--" {
			break
		}
		what := targetFlags[name]
		if what == "" {
			what = shortTargets[n][name]
		}
		if m := reAWSName.FindStringSubmatch(name); what == "" && n == "aws" && m != nil {
			what = strings.ReplaceAll(m[1], "-", " ")
		}
		if what == "" {
			continue
		}
		if !given && i+1 < len(c.Args) {
			v = c.Args[i+1].Text
		}
		add(what, v)
	}
	for _, a := range l.assign {
		k, v, _ := strings.Cut(a, "=")
		if what := targetVars[k]; what != "" {
			add(what, v)
		}
	}
	ws, _ := verbWords(c)
	switch {
	case n == "aws" && len(ws) > 2 && ws[0] == "s3":
		for _, w := range ws[2:] {
			if strings.HasPrefix(w, "s3://") {
				out = append(out, known(w))
			}
		}
	case n == "cdk" && len(ws) > 1:
		add("stack", strings.Join(ws[1:], " "))
	case n == "ansible":
		add("servers", strings.Join(ansibleHosts(c), " "))
	case n == "salt" && len(ws) > 0:
		add("servers", ws[0])
	case n == "vercel" || n == "netlify" || n == "ntl":
		out = append(out, "the live site of this project")
	case n == "gh" || n == "glab":
		if len(ws) > 2 {
			add(map[string]string{"pr": "pull request", "mr": "merge request", "release": "release", "workflow": "workflow", "run": "run"}[ws[0]], ws[2])
		}
		if !slices.ContainsFunc(out, func(s string) bool { return strings.HasPrefix(s, "repository ") }) {
			out = append(out, "the repository of this folder")
		}
	case renamesTarget(c):
		return "a name that decides which account or cluster later commands reach"
	}
	has := func(what string) bool {
		return slices.ContainsFunc(out, func(s string) bool { return strings.HasPrefix(s, what+" ") })
	}
	if moved == notMoved { // the environment that Claude Code was started in
		if env.AWSProfile != "" && !has("profile") && slices.Contains(profileTools, n) {
			add("profile", env.AWSProfile+" (from the environment)")
		}
		if slices.Contains(kubeTools, n) && !has("context") && !has("kubeconfig") && !has("server") {
			if k, ok := readKube(env); ok {
				add("context", k.current+" (your current one)")
			}
		}
	}
	if len(out) == 0 {
		return targetBlind
	}
	// What is known comes first.
	slices.SortStableFunc(out, func(a, b string) int {
		return cmp.Compare(btoi(strings.HasSuffix(a, notYet)), btoi(strings.HasSuffix(b, notYet)))
	})
	if n := len(out); n > maxTargets {
		// The account or cluster first.
		slices.SortStableFunc(out, func(a, b string) int {
			return cmp.Compare(btoi(!reMainTarget.MatchString(a)), btoi(!reMainTarget.MatchString(b)))
		})
		out = append(out[:maxTargets], fmt.Sprintf("and %d more", n-maxTargets))
	}
	return HidePasswords(strings.Join(out, ", "))
}

var reMainTarget = regexp.MustCompile(`^(?:profile|context|server|kubeconfig|address|project|subscription|inventory|host|cluster|app|bucket|s3:)\b`)

func btoi(b bool) int {
	if b {
		return 1
	}
	return 0
}

const (
	liveAdvice  = "Say yes only if you know what it changes, and where. A yes covers this one run."
	trustAdvice = " If this is a test target, you can stop these questions about it in your own terminal: aiaiowe-sensor targets trust "
	movedAdvice = " You named this as a test target, but an earlier part of the command could change where it goes: "
	localAdvice = " This looks like the cluster on this machine, but an earlier part of the command could change that. If the command names the cluster with --context, it passes without a question."

	aloneAdvice = " This looks like the cluster on this machine, but an earlier part of the command could change that. As a command of its own, it passes without a question."

	renameReason = "This can make a name that you trust as a test target lead to another account or cluster."
	renameAdvice = "You see this because you named test targets. To list them, run this in your own terminal: aiaiowe-sensor targets"
)

// checkLive asks about the commands of a call that change something live. The
// scripts that they run are judged in scripts.go.
func (e *Engine) checkLive(st *engineState, in *hook.Input, r *Result, cmds []shell.Command, text string) {
	moved := sync.OnceValue(func() move { return movesTarget(cmds, text) })
	lives := e.liveCommands(st, cmds, moved, nil, in.Env, false)
	if len(lives) == 0 {
		return
	}
	e.hit(st, r, BashLiveChange)
	advice := e.found(r, lives, in.Env, moved())
	for i := range r.Hits {
		if h := &r.Hits[i]; h.RuleID == BashLiveChange && h.Advice == "" {
			h.Advice = advice
			if advice == renameAdvice {
				h.Reason = renameReason
			}
		}
	}
}

// found adds the targets of the commands to the question, and returns what the
// person can do.
func (e *Engine) found(r *Result, lives []liveCommand, env hook.Env, moved move) string {
	// One of each kind first, so that many of one kind hide no other.
	seen := map[string]bool{}
	var first, rest []liveCommand
	renames := 0
	for _, l := range lives {
		does, _ := liveEffect(l.c)
		if k := l.c.Name() + does; !seen[k] {
			seen[k] = true
			first = append(first, l)
		} else {
			rest = append(rest, l)
		}
		if does == "" && renamesTarget(l.c) {
			renames++
		}
	}
	for _, l := range append(first, rest...) {
		t := targetOf(l, env, moved)
		if len(lives) > 1 {
			t = l.c.Name() + ": " + t
		}
		r.found(BashLiveChange, Trigger{KindTarget, t})
	}
	if renames == len(lives) {
		return renameAdvice
	}
	if len(lives) > 1 || e.Targets == nil {
		return liveAdvice
	}
	if localCluster(lives[0].c, env, notMoved) {
		if moved == shellMoved {
			return liveAdvice + aloneAdvice
		}
		return liveAdvice + localAdvice
	}
	name, ok := selector(lives[0].c, notMoved)
	switch {
	case ok && moved < shellMoved:
		return liveAdvice + trustAdvice + name
	case ok && e.Targets.Known(name):
		return liveAdvice + movedAdvice + name
	}
	return liveAdvice
}

// onlyPlans: terraform plan -destroy shows what a destroy would delete.
func onlyPlans(c *shell.Command) bool {
	ws, unsure := verbWords(c)
	return startsWith(ws, unsure, []string{"plan"}, false) && !c.Has("apply")
}

// reCompletion is a line that only names functions, for the Tab key.
var reCompletion = regexp.MustCompile(`(?m)^[ \t]*(?:complete|compctl|compdef)[ \t][\w \t-]*$`)

var (
	rePlainName = regexp.MustCompile(`^[\w-]+$`)
	// reShellCalls are functions that the shell calls by itself.
	reShellCalls = regexp.MustCompile(`^(?:command_not_found_handler?|TRAP\w+|chpwd|precmd|preexec|periodic|zshaddhistory|zshexit)$`)
	reGivenFile  = regexp.MustCompile(`\$\{?[0-9@*]`)
)

var reShellName = regexp.MustCompile(`[\w-]+`)

// maxFuncs is how many functions onlyDefined follows.
const maxFuncs = 2048

// shellText is text that one shell reads, as one of several.
type shellText struct {
	text string
	shell.ScriptText
}

// readShell reads a command line or a file. ok is false if a part of it could
// not be read.
func readShell(text string) (t shellText, ok bool) {
	t = shellText{text, shell.ParseScript(text)}
	return t, t.whole()
}

func (t shellText) whole() bool { return !t.Full && t.Unread == "" && !t.Partly }

// onlyDefined finds the functions in the first text that nothing calls, in any
// of the texts: a file of functions that a command reads with source. The others
// are the command line and the files that it reads too. If a command that runs
// has a name that only the shell can work out, any function may be called.
func onlyDefined(all []shellText) (out [][2]int) {
	type body struct {
		text  int
		at    [2]int
		name  string // "" for what is outside every function
		words map[string]bool
		globs []string // patterns in the place of a command
		any   bool     // a command in it may call any function
		runs  bool
	}
	outside := &body{words: map[string]bool{}, runs: true}
	bodies := []*body{outside}
	for k, t := range all {
		var fs []*body // in their order, without those inside another
		for _, f := range t.Funcs {
			fs = slices.DeleteFunc(fs, func(g *body) bool { return f.From <= g.at[0] })
			fs = append(fs, &body{text: k, at: [2]int{f.From, f.To}, name: f.Name, words: map[string]bool{}, runs: !rePlainName.MatchString(f.Name) || reShellCalls.MatchString(f.Name)})
		}
		if bodies = append(bodies, fs...); len(bodies) > maxFuncs {
			return nil
		}
		in := func(at int) *body {
			i, found := slices.BinarySearchFunc(fs, at, func(f *body, at int) int { return cmp.Compare(f.at[1], at) })
			if found {
				i++ // it starts where that one ends
			}
			if i < len(fs) && fs[i].at[0] <= at {
				return fs[i]
			}
			return outside
		}
		text := reCompletion.ReplaceAllStringFunc(t.text, func(l string) string { return strings.Repeat(" ", len(l)) })
		for _, m := range reShellName.FindAllStringIndex(text, -1) {
			in(m[0]).words[text[m[0]:m[1]]] = true
		}
		test, defines := -1, -1 // the depth of an open [[, and where an eval stands that only defines
		for i := range t.Commands {
			c := &t.Commands[i]
			b := in(c.At)
			if c.Name() != "complete" && c.Name() != "compctl" && c.Name() != "compdef" {
				for _, w := range reShellName.FindAllString(c.Text(), -1) {
					b.words[w] = true
				}
			}
			// Words in [[ ... ]], x=( ... ) and (( ... )) are read as commands
			// too, but none of them runs.
			inTest := test >= 0 && test == c.Depth
			if len(c.Args) > 0 && c.Args[0].Text == "[[" && !c.Args[0].Quoted {
				test, inTest = c.Depth, true
			}
			if inTest && slices.ContainsFunc(c.Args, func(w shell.Word) bool { return w.Text == "]]" && !w.Quoted }) {
				test = -1
			}
			if c.Name() == "eval" && len(c.Args) == 2 && reEvalDefines.MatchString(c.Args[1].Src) && !reEvalEnds.MatchString(c.Args[1].Src) {
				defines = c.At
			}
			if inTest || c.At == defines || c.Depth == 0 && (slices.ContainsFunc(t.Lists, func(l [2]int) bool { return l[0] <= c.At && c.At < l[1] }) ||
				reSumBefore.MatchString(t.text[max(0, c.At-16):min(len(t.text), c.At)]) && reSumAfter.MatchString(t.text[min(len(t.text), c.At):])) {
				continue
			}
			b.any = b.any || callsAny(c)
			if len(c.Args) > 0 && c.Args[0].Src != "[" && c.Args[0].Src != "[[" && strings.ContainsAny(c.Args[0].Src, "*?[") {
				// In a case, it is a label: *)
				if g := c.Args[0].Src; c.Depth > 0 || !strings.HasPrefix(strings.TrimLeft(t.text[min(len(t.text), c.At+len(g)):], " \t"), ")") {
					b.globs = append(b.globs, g)
				}
			}
		}
	}
	calls := func(b *body, name string) bool {
		return b.words[name] || slices.ContainsFunc(b.globs, func(g string) bool {
			ok, err := path.Match(g, name)
			return ok || err != nil
		})
	}
	queue := slices.DeleteFunc(slices.Clone(bodies), func(b *body) bool { return !b.runs })
	for ; len(queue) > 0; queue = queue[1:] {
		if queue[0].any {
			return nil
		}
		for _, f := range bodies {
			if !f.runs && calls(queue[0], f.name) {
				f.runs = true
				queue = append(queue, f)
			}
		}
	}
	for _, f := range bodies[1:] {
		// One that only an idle function calls still counts, to be careful.
		if f.text == 0 && !f.runs && !slices.ContainsFunc(bodies, func(g *body) bool { return g != f && calls(g, f.name) }) {
			out = append(out, f.at)
		}
	}
	return out
}

var (
	reQuotedPath = regexp.MustCompile(`^"(?:[^"$` + "`" + `]|\$\{?\w+\}?)*/(?:[^"$` + "`" + `]|\$\{?\w+\}?)*"$`)
	// eval "function $1 { ... }", as shell plugins do for a list of names.
	reEvalEnds    = regexp.MustCompile(`\}[ \t]*[;&|\n]`)
	reEvalDefines = regexp.MustCompile(`(?s)^"function \w*\$\w+ \{.*\}"$`)
	reSumBefore   = regexp.MustCompile(`\(\([ \t]*!?[ \t]*$`)
	reSumAfter    = regexp.MustCompile(`^[^()\n;]*\)\)`)
	reLiteral     = regexp.MustCompile(`^'[^']*'$`)
)

// callsAny: which command runs shows only when it runs. A name with a / in it
// is a file.
func callsAny(c *shell.Command) bool {
	made := func(w shell.Word) bool {
		s := cmp.Or(w.Src, w.Text)
		return strings.ContainsAny(s, "$`{") && !reLiteral.MatchString(s)
	}
	switch {
	case len(c.Args) == 0:
		return false
	case c.Name() == "eval":
		return slices.ContainsFunc(c.Args[1:], made)
	case c.Name() == "source" || c.Name() == ".":
		return slices.ContainsFunc(c.Args[1:], func(w shell.Word) bool { return reGivenFile.MatchString(w.Src) })
	case c.Name() == "trap" && len(c.Args) > 1 && made(c.Args[1]): // trap "rm -rf $TMP" EXIT
		cs, err := shell.Parse(strings.Trim(c.Args[1].Src, `"`))
		return err != nil || slices.ContainsFunc(cs, func(c shell.Command) bool { return callsAny(&c) })
	}
	return made(c.Args[0]) && !reQuotedPath.MatchString(c.Args[0].Src)
}
