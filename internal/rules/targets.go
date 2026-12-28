// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package rules

import (
	"cmp"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/aiaiowe/sensor/internal/hook"
	"github.com/aiaiowe/sensor/internal/knowntargets"
	"github.com/aiaiowe/sensor/internal/shell"
)

// Which live changes pass without a question: those on a test target that the
// person named (aiaiowe-sensor targets trust), and those on a Kubernetes
// cluster that runs on this machine.

// profileTools take the AWS account from --profile, and from nothing else once
// it is given. terraform and pulumi do not: their files can name another one.
var profileTools = []string{"aws", "cdk", "sam", "eksctl"}

var kubeTools = []string{"kubectl", "oc", "helm", "helmfile", "skaffold"}

// selector is what a command names as its account or cluster, as the person
// would trust it: "profile:dev". It is only given if nothing else in the
// command could lead somewhere else.
func selector(c *shell.Command, moved move) (string, bool) {
	if moved == shellMoved {
		return "", false
	}
	var kind string
	var flags, other []string
	switch n := c.Name(); n {
	case "aws", "cdk", "sam", "eksctl":
		kind, flags, other = "profile", []string{"--profile", "-p"}, []string{"--endpoint-url", "--role-arn", "-r"}
		if n != "eksctl" {
			flags = flags[:1]
		}
	case "kubectl", "oc":
		kind, flags, other = "context", []string{"--context"}, []string{"--kubeconfig", "--server", "-s", "--cluster", "--user", "--token"}
	case "helm":
		kind, flags, other = "context", []string{"--kube-context"}, []string{"--kubeconfig", "--kube-apiserver", "--kube-token", "--kube-as-user"}
	case "gcloud":
		kind, flags, other = "project", []string{"--project"}, []string{"--account", "--configuration", "--flags-file", "--access-token-file", "--impersonate-service-account", "--folder", "--organization", "--billing-account"}
	case "az":
		kind, flags, other = "subscription", []string{"--subscription"}, []string{"--ids", "--scope", "--scopes", "--management-group", "--management-group-id"}
	default:
		return "", false
	}
	for _, a := range c.Args { // -shttps://x: a value in the same word
		if a.Text == shell.XArgs || strings.HasPrefix(a.Text, "-s") && kind == "context" && !strings.HasPrefix(a.Text, "--") {
			return "", false
		}
	}
	// What it changes may lie outside the project or subscription it names.
	if kind == "project" || kind == "subscription" {
		if ws, _ := verbWords(c); slices.ContainsFunc(ws, func(w string) bool {
			return w == "projects" || w == "organizations" || w == "folders" || w == "billing" || w == "management-group"
		}) || slices.ContainsFunc(c.Args, func(a shell.Word) bool { return reOtherPlace.MatchString(a.Text) }) {
			return "", false
		}
	}
	v, own := ownValues(c, flags...)
	if !own || len(v) != 1 || hasFlag(c, other...) || abbreviates(c, append(flags, other...)...) {
		return "", false
	}
	return knowntargets.Normal(kind + ":" + v[0])
}

var reOtherPlace = regexp.MustCompile(`(?i)\b(?:projects|subscriptions|organizations|folders|managementGroups)/`)

// trusted reports whether the person named the target of c as a test target.
func (e *Engine) trusted(c *shell.Command, moved move) bool {
	if e.Targets == nil {
		return false
	}
	s, ok := selector(c, moved)
	return ok && e.Targets.Known(s)
}

var (
	// reMovesTarget is anything that can change where a later command goes.
	reMovesTarget = regexp.MustCompile(`(?i)\b(?:AWS_(?:CONFIG|SHARED|ENDPOINT|ACCESS|SECRET|SESSION|ROLE|WEB|CONTAINER)\w*|KUBERNETES_\w+|HELM_KUBE\w+|CLOUDSDK_\w+|AZURE_\w+|HOME|XDG_\w+|(?:https?|all)_proxy)["']?\]?\s*=` +
		`|(?-i:\bKUBECONFIG\b)|--kubeconfig\b|\bupdate-kubeconfig\b|\bget-credentials\b|\bkube(?:ctx|switch)\b|\bkubie\b|\b(?:kubectl|oc)\b[^\n;&|]*\sconfig\s|\boc\b[^\n;&|]*\s(?:login|project)\s|\baws\b[^\n;&|]*\sconfigure\s|\bminikube\s+profile\b|(?:^|[/\s"'=~])\.(?:kube|aws)(?:[/\s"';&|)]|$)`)
	reKeepsTarget = regexp.MustCompile(`^--?(?:namespace|current|n)\b`)
)

// reKeeps are the forms of what reMovesTarget finds that only read, or that
// change only the namespace.
var reKeeps = regexp.MustCompile(`\b(?:(?:kubectl|oc)\s+config\s+(?:(?:current-context|get-contexts|get-clusters|view)\b|set-context\s+--current\s+(?:--namespace[= ]|-n\s*)[\w-]+(?:\s*(?:[;&|\n]|$)))` +
	`|aws(?:\s+--(?:profile|region)[= ][\w.-]+)*\s+configure\s+(?:list|list-profiles|get)\b)[^\n;&|<>$` + "`" + `()]*`)

// move is what the parts of a command line or script around a command can
// change about where it goes.
type move int

const (
	notMoved   move = iota
	fileMoved       // a program that runs first could change files, such as the current Kubernetes context
	shellMoved      // the shell's own settings may change: export, source, ssh
)

// movesTarget reports whether something on the line may change which account
// or cluster a command reaches.
func movesTarget(cmds []shell.Command, text string) move {
	if reMovesTarget.MatchString(text) && reMovesTarget.MatchString(reKeeps.ReplaceAllString(text, ";")) {
		return shellMoved
	}
	for _, f := range reFunctionWord.FindAllStringSubmatch(text, -1) {
		if liveTools[toolName(strings.NewReplacer(`"`, "", "'", "", `\`, "").Replace(f[1]))] {
			return shellMoved // function kubectl { ...
		}
	}
	m := notMoved
	for i := range cmds {
		c := &cmds[i]
		n := c.Name()
		if setsTarget(c) || liveTools[toolName(n)] && len(c.Args) == 1 && definedIn(text, c.Args[0].Src) {
			return shellMoved
		}
		if movesFile(c) {
			m = fileMoved // ./setup.sh && kubectl apply
		}
		switch {
		case n == "source" || n == "." || n == "eval" || n == "alias", n == "ssh", n == "docker" && c.Has("exec", "run"),
			shell.IsShell(n) && slices.ContainsFunc(c.Args[1:], func(a shell.Word) bool { return reLoginShell.MatchString(a.Text) }):
			return shellMoved
		}
	}
	return m
}

// movesFile reports that c runs a program that could change any file.
func movesFile(c *shell.Command) bool {
	n := c.Name()
	return !liveTools[toolName(n)] && (shell.IsShell(n) || startsCode[n] ||
		len(c.Args) > 0 && strings.ContainsAny(c.Args[0].Text, "/$`") && !strings.HasPrefix(c.Args[0].Text, "/usr/") && !strings.HasPrefix(c.Args[0].Text, "/opt/homebrew/"))
}

// definedIn finds name(), as it is spelled there.
func definedIn(text, name string) bool {
	if name == "" {
		return false
	}
	for {
		_, rest, ok := strings.Cut(text, name)
		if !ok {
			return false
		}
		if reDefines.MatchString(rest) {
			return true
		}
		text = rest
	}
}

var reDefines = regexp.MustCompile(`^[ \t]*\(\s*\)`)

var reFunctionWord = regexp.MustCompile(`(?m)(?:^|[;&|({!]|\b(?:then|do|else)\b)[ \t]*function\s+([^\s({]+)\s*(?:\(\s*\))?\s*[{(]`)

// setsTarget finds in the words of a command what reMovesTarget finds in the
// text: the shell puts KUBE""CONFIG together first. A variable whose name only
// the shell can work out may be any.
func setsTarget(c *shell.Command) bool {
	moves := func(s string) bool {
		return reMovesTarget.MatchString(s) && reMovesTarget.MatchString(reKeeps.ReplaceAllString(s, ";"))
	}
	if moves(strings.Join(c.Assign, "\n")) || moves(c.Text()) {
		return true
	}
	switch c.Name() {
	case "export", "declare", "typeset", "readonly", "local", "read", "printf":
	default:
		return false
	}
	args := c.Args[1:]
	if c.Name() == "printf" {
		if len(args) < 2 || !strings.HasPrefix(args[0].Text, "-v") {
			return false
		}
		args = args[:2]
	}
	return slices.ContainsFunc(args, func(a shell.Word) bool {
		name, _, _ := strings.Cut(cmp.Or(a.Src, a.Text), "=")
		return strings.ContainsAny(name, "$`{*") || moves(a.Text+"=")
	})
}

var reLoginShell = regexp.MustCompile(`^(?:-[a-z]*[li][a-z]*|--login|--rcfile\S*|--init-file\S*)$`)

// startsCode are programs that run code of the project.
var startsCode = map[string]bool{"make": true, "gmake": true, "just": true, "task": true, "npm": true, "pnpm": true, "yarn": true, "bun": true, "npx": true, "node": true, "deno": true,
	"python": true, "python3": true, "ruby": true, "perl": true, "php": true, "rake": true, "tox": true, "nox": true, "go": true}

// renamesTarget: a command that gives a trusted name to another account or
// cluster.
func renamesTarget(c *shell.Command) bool {
	ws, _ := verbWords(c)
	if c.Name() == "kubectx" {
		return slices.ContainsFunc(ws, func(w string) bool { return strings.Contains(w, "=") })
	}
	if len(ws) < 2 {
		return false
	}
	switch c.Name() {
	case "az":
		return slices.Contains(ws, "get-credentials")
	case "kubectl", "oc":
		if ws[0] != "config" || !slices.Contains([]string{"set", "set-context", "set-cluster", "rename-context"}, ws[1]) {
			return false
		}
		// Only another namespace.
		return ws[1] != "set-context" || slices.ContainsFunc(c.Args[1:], func(a shell.Word) bool {
			return strings.HasPrefix(a.Text, "-") && !reKeepsTarget.MatchString(a.Text)
		})
	case "aws":
		if slices.Contains(ws, "update-kubeconfig") {
			return hasFlag(c, "--alias") || abbreviates(c, "--alias")
		}
		if ws[0] != "configure" {
			return false
		}
		switch ws[1] {
		case "set":
			return len(ws) < 3 || !slices.Contains([]string{"region", "output", "cli_pager"}, ws[2])
		case "import", "sso":
			return true
		}
	}
	return false
}

// kubeFile is the part of a kubeconfig that says where kubectl goes. Nothing
// else in the file is kept: it holds credentials.
type kubeFile struct {
	current  string
	contexts map[string]string // context -> cluster
	servers  map[string]string // cluster -> address, or "" if it is unclear
}

const maxKubeFile = 1 << 20

// kubeHome is where kubectl looks for its file. Tests change it.
var kubeHome = homeDir

// readKube reads the file that kubectl uses in Claude Code's environment. It
// fails if that is not known, or if there is more than one file.
func readKube(env hook.Env) (*kubeFile, bool) {
	p := env.Kubeconfig
	switch {
	case !env.Known || env.HelmContext != "":
		return nil, false
	case p == "" && kubeHome == "":
		return nil, false
	case p == "":
		p = filepath.Join(kubeHome, ".kube", "config")
	case !filepath.IsAbs(p) || strings.ContainsRune(p, os.PathListSeparator):
		return nil, false
	}
	fi, err := os.Stat(p)
	if err != nil || !fi.Mode().IsRegular() || fi.Size() > maxKubeFile {
		return nil, false
	}
	f, err := os.Open(p)
	if err != nil {
		return nil, false
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxKubeFile+1))
	if err != nil || len(b) > maxKubeFile {
		return nil, false
	}
	return parseKube(string(b))
}

// parseKube reads the plain form that kubectl and the cluster tools write.
// Any other YAML is refused.
func parseKube(s string) (*kubeFile, bool) {
	k := &kubeFile{contexts: map[string]string{}, servers: map[string]string{}}
	section := ""
	seen := map[string]bool{}
	// The item of a list that is being read.
	var name, value, inner string
	open, odd := false, false
	key := 0    // indent of the item's own keys
	nested := 0 // indent of the keys below cluster: or context:
	flush := func() bool {
		if !open {
			return true
		}
		to := k.contexts
		if section == "clusters" {
			to = k.servers
		}
		if _, twice := to[name]; name == "" || twice {
			return false
		}
		if odd {
			value = ""
		}
		to[name] = value
		name, value, inner, open, odd, nested = "", "", "", false, false, 0
		return true
	}
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimRight(line, " \r")
		t := strings.TrimLeft(line, " ")
		if t == "" || t[0] == '#' {
			continue
		}
		in := len(line) - len(t)
		item := strings.HasPrefix(t, "- ")
		if in == 0 && !item {
			if !flush() {
				return nil, false
			}
			n, v, ok := yamlPair(t)
			if !ok || seen[n] {
				return nil, false
			}
			seen[n], section = true, n
			if n == "current-context" {
				k.current = v
			}
			if (n == "clusters" || n == "contexts") && v != "" && v != "[]" && v != "null" {
				return nil, false
			}
			continue
		}
		if section != "clusters" && section != "contexts" {
			continue
		}
		if strings.Contains(line, "\t") {
			return nil, false
		}
		if item && (!open || in < key) {
			if !flush() {
				return nil, false
			}
			t = strings.TrimLeft(t[2:], " ")
			in = len(line) - len(t)
			open, key = true, in
		}
		n, v, ok := yamlPair(t)
		if !ok || !open {
			return nil, false
		}
		want := strings.TrimSuffix(section, "s") // clusters: cluster:, contexts: context:
		switch {
		case in == key:
			if n == "name" {
				if name != "" {
					return nil, false
				}
				name = v
			}
			if inner = n; n == want && v != "" {
				return nil, false
			}
			nested = 0
		case in > key && inner == want:
			if nested == 0 {
				nested = in
			}
			if in != nested {
				odd = odd || in < nested
				continue // extensions
			}
			switch n {
			case "server", "cluster":
				if n == "server" == (section == "contexts") {
					break
				}
				odd = odd || value != ""
				value = v
			case "proxy-url", "tls-server-name": // the address is only the way there
				odd = true
			}
		}
	}
	return k, flush() && k.current != ""
}

// yamlPair splits "key: value". It refuses what a plain reader could take for
// something else.
func yamlPair(s string) (string, string, bool) {
	s = strings.TrimPrefix(s, "- ")
	n, v, ok := strings.Cut(s, ":")
	if !ok || n == "" || strings.ContainsAny(n, "\"'{}[]&*!?|>%@` ") || v != "" && v[0] != ' ' {
		return "", "", false
	}
	v = strings.TrimSpace(v)
	if v == "[]" || v == "{}" || v == "null" {
		return n, v, true
	}
	if len(v) > 1 && (v[0] == '"' || v[0] == '\'') && v[len(v)-1] == v[0] && !strings.ContainsAny(v[1:len(v)-1], `"'\`) {
		return n, v[1 : len(v)-1], true
	}
	if v != "" && strings.ContainsAny(v[:1], "\"'{}[]&*!?|>%@`,") || strings.Contains(v, " #") {
		return "", "", false
	}
	return n, v, true
}

var reLocalCluster = regexp.MustCompile(`^(?:kind-[\w.-]+|k3d-[\w.-]+|minikube|docker-desktop|docker-for-desktop|rancher-desktop|orbstack|colima(?:-[\w.-]+)?)$`)

func named(c *shell.Command, flag string) bool {
	v, ok := ownValues(c, flag)
	return ok && len(v) > 0
}

// localCluster reports that c changes a Kubernetes cluster on this machine. The
// context must have the name that a known tool gives it, and its address must
// be this machine: a tunnel can make any cluster look local.
func localCluster(c *shell.Command, env hook.Env, moved move) bool {
	var flag string
	switch c.Name() {
	case "kubectl", "oc":
		flag = "--context"
	case "helm":
		flag = "--kube-context"
	default:
		return false
	}
	if moved == shellMoved || moved == fileMoved && !named(c, flag) || !env.Known || hasFlag(c, "--kubeconfig", "--server", "-s", "--cluster", "--user", "--kube-apiserver", "--tls-server-name", "--proxy-url") {
		return false
	}
	if slices.ContainsFunc(c.Args, func(a shell.Word) bool { return strings.HasPrefix(a.Text, "-s") && !strings.HasPrefix(a.Text, "--") }) {
		return false
	}
	k, ok := readKube(env)
	if !ok {
		return false
	}
	name := k.current
	if v, own := ownValues(c, flag); !own || len(v) > 1 {
		return false
	} else if len(v) == 1 {
		name = v[0]
	}
	if !reLocalCluster.MatchString(name) {
		return false
	}
	u, err := url.Parse(k.servers[k.contexts[name]])
	if err != nil || u.Scheme != "https" || u.User != nil {
		return false
	}
	switch h := u.Hostname(); h {
	case "0.0.0.0": // what k3d writes
		return strings.HasPrefix(name, "k3d-")
	case "kubernetes.docker.internal": // Docker Desktop puts it in the hosts file
		return strings.HasPrefix(name, "docker-")
	default:
		return isLoopback(h)
	}
}
