// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package rules

import (
	"regexp"
	"slices"
	"strings"

	"github.com/aiaiowe/sensor/internal/shell"
)

// Tips on ssh. A tip changes no answer: it is a suggestion for the person.
const (
	lendsTip = "This lends the keys in your ssh-agent to the server (-A, ForwardAgent). While you are connected, whoever has root there can use them to sign in as you. " +
		"If you only go through it to another server, use -J (ProxyJump), or -W without -A: the keys then stay here."
	// Agent forwarding is asked for with a session, and -W and -N open none.
	idleTip = "Agent forwarding (-A, ForwardAgent) does nothing in this ssh command: with -W or -N, no keys are lent. Leave it out, so that a later change to the command does not lend them."
)

// The words for a private key that a command only signs in with.
const (
	signInReason = "This command signs in with a private key file. AIAIOWE policy keeps agents away from those files."
	signInRisk   = "The command does not show the key, but it signs in as you wherever that key is accepted. An agent that can use the file can also copy it."
	signInAdvice = "Load the key into ssh-agent yourself (ssh-add), and have the agent leave the key file out. It can then use the key, but not copy it."
)

// sshUse is what a command does with your SSH keys.
type sshUse struct {
	keys        []string // words that name a key file to sign in with
	lends, idle bool     // agent forwarding: with a session, or without one
}

func (u *sshUse) add(v sshUse) {
	u.keys = append(u.keys, v.keys...)
	u.lends, u.idle = u.lends || v.lends, u.idle || v.idle
}

const maxSSHDepth = 3 // a ProxyCommand in a ProxyCommand

var (
	reSSHKeyword = regexp.MustCompile(`(?is)^\s*([a-z]+)(?:\s*=\s*|\s+)(.*)$`)
	reAnsibleKey = regexp.MustCompile(`\bansible_(?:ssh_)?private_key_file["']?\s*[=:]\s*["']?([^\s"',}]+)`)
)

// sshUses reads one command. What ~/.ssh/config says is not known here.
func sshUses(c *shell.Command, depth int) (u sshUse) {
	if depth > maxSSHDepth {
		return u
	}
	var args []string
	for _, a := range c.Args {
		args = append(args, a.Text)
	}
	name, assign := c.Name(), c.Assign
	if name == "export" || name == "declare" || name == "typeset" {
		assign = append(slices.Clone(assign), args[1:]...)
	}
	for _, a := range assign {
		switch k, v, _ := strings.Cut(a, "="); k {
		case "GIT_SSH_COMMAND", "RSYNC_RSH":
			u.add(sshText(v, depth))
		case "ANSIBLE_SSH_ARGS", "ANSIBLE_SSH_COMMON_ARGS", "ANSIBLE_SSH_EXTRA_ARGS":
			u.add(sshText("ssh "+v, depth))
		case "ANSIBLE_PRIVATE_KEY_FILE":
			u.keys = append(u.keys, v)
		}
	}
	if len(args) == 0 {
		return u
	}
	// value is what the flag at i holds, in the same word or the one after.
	value := func(i int, flags ...string) (string, bool) {
		for _, f := range flags {
			if args[i] == f && i+1 < len(args) {
				return args[i+1], true
			}
			if v, ok := strings.CutPrefix(args[i], f+"="); ok && strings.HasPrefix(f, "--") {
				return v, true
			}
		}
		return "", false
	}
	switch {
	case name == "ssh" || name == "slogin" || name == "autossh" || name == "scp" || name == "sftp":
		u.add(sshArgs(name, args[1:], depth))
	case name == "rsync":
		for i, a := range args {
			if v, ok := value(i, "--rsh"); ok {
				u.add(sshText(v, depth))
			} else if len(a) > 1 && a[0] == '-' && a[1] != '-' {
				if e := strings.IndexAny(a, "eBfTM"); e > 0 && a[e] == 'e' {
					if v = a[e+1:]; v == "" && i+1 < len(args) {
						v = args[i+1]
					}
					u.add(sshText(v, depth))
				}
			}
		}
	case name == "git":
		for i, a := range args {
			if v, ok := cutFold(a, "core.sshcommand="); ok {
				u.add(sshText(v, depth))
			} else if strings.EqualFold(a, "core.sshcommand") && i+1 < len(args) {
				u.add(sshText(args[i+1], depth))
			}
		}
	case name == "ansible" || strings.HasPrefix(name, "ansible-"):
		for i, a := range args {
			if v, ok := value(i, "--private-key", "--key-file"); ok {
				u.keys = append(u.keys, v)
			} else if v, ok := value(i, "--ssh-common-args", "--ssh-extra-args"); ok {
				u.add(sshText("ssh "+v, depth))
			} else {
				for _, m := range reAnsibleKey.FindAllStringSubmatch(a, 8) {
					u.keys = append(u.keys, m[1])
				}
			}
		}
	}
	return u
}

func cutFold(s, prefix string) (string, bool) {
	if len(s) < len(prefix) || !strings.EqualFold(s[:len(prefix)], prefix) {
		return "", false
	}
	return s[len(prefix):], true
}

// sshText reads a command that is held in a flag or a variable.
func sshText(s string, depth int) (u sshUse) {
	if len(s) > 4096 || !strings.Contains(s, "ssh") {
		return u
	}
	cmds, _ := shell.Parse(s)
	for i := range cmds {
		u.add(sshUses(&cmds[i], depth+1))
	}
	return u
}

// sshArgs reads the options as ssh does: -A and -a in their order, and of -o
// only the first word on a setting that nothing has set yet.
func sshArgs(name string, args []string, depth int) (u sshUse) {
	letters := "BbcDEeFIiJLlmOoPpQRSWw"
	switch name {
	case "scp", "sftp":
		letters = "BcDFiJloPRSsX"
	case "autossh":
		letters += "M"
	}
	forward, session, host := -1, true, false
	for i := 0; i < len(args); i++ {
		t := args[i]
		if len(t) < 2 || t[0] != '-' {
			if name == "scp" || name == "sftp" {
				continue
			}
			// The host. ssh reads options after it as well, up to the command.
			if host {
				break
			}
			host = true
			if i+1 < len(args) && strings.HasPrefix(args[i+1], "-") && args[i+1] != "--" {
				continue
			}
			break
		}
		if t == "--" {
			break
		}
		for k := 1; k < len(t); k++ {
			if strings.IndexByte(letters, t[k]) < 0 {
				switch t[k] {
				case 'A':
					forward = 1
				case 'a':
					forward = 0
				case 'N', 'G', 'V':
					session = session && name != "ssh" && name != "slogin" && name != "autossh"
				}
				continue
			}
			v := t[k+1:]
			if v == "" && i+1 < len(args) {
				i++
				v = args[i]
			}
			switch t[k] {
			case 'W', 'O', 'Q':
				session = false
			case 'i':
				u.keys = append(u.keys, v)
			case 'o':
				m := reSSHKeyword.FindStringSubmatch(v)
				if m == nil {
					break
				}
				val := strings.Trim(m[2], `"' `)
				switch strings.ToLower(m[1]) {
				case "identityfile":
					u.keys = append(u.keys, val)
				case "forwardagent":
					// Anything but no is yes, or names an agent to lend.
					if forward < 0 {
						forward = 1
						if strings.EqualFold(val, "no") || strings.EqualFold(val, "false") {
							forward = 0
						}
					}
				case "sessiontype":
					if strings.EqualFold(val, "none") {
						session = false
					}
				case "proxycommand":
					u.add(sshText(val, depth))
				}
			}
			break
		}
	}
	if forward == 1 {
		u.lends, u.idle = u.lends || session, u.idle || !session
	}
	return u
}

// signsIn reports whether every credential file in the command is a private
// key that ssh, or a program that starts it, signs in with. visible is what
// checkSecretPath reads. In doubt it says no: then the text says that the key
// would be in the conversation, as it does for cat.
func signsIn(cmds []shell.Command, visible string) bool {
	some := false
	for i := range cmds {
		c := &cmds[i]
		// With the folder it may show the file by another name, or all of them:
		// cd ~/.ssh && cat id_x.
		if slices.ContainsFunc(c.Args, func(w shell.Word) bool {
			if strings.Contains(w.Text, "$_") { // the last word before: cat $_
				return true
			}
			t := strings.TrimRight(w.Text, "/.")
			return strings.HasSuffix(t, ".ssh") || c.Name() != "ssh" && slices.Contains(aboveKeys, t)
		}) {
			return false
		}
		var words []string
		for _, w := range c.Args {
			if reSSHPublic.MatchString(w.Text) { // a public key, or the config
				visible = strings.ReplaceAll(visible, w.Text, "")
				continue
			}
			words = append(words, w.Text)
		}
		for _, r := range c.Redirs {
			words = append(words, r.Target.Text)
		}
		text := " " + strings.Join(append(words, c.Assign...), " ")
		for _, k := range sshUses(c, 0).keys {
			if secretPath(" "+k) == "" {
				continue
			}
			for j := range cmds { // sftp -i KEY host <<< 'put KEY'
				if strings.Contains(cmds[j].Heredoc, k) {
					return false
				}
			}
			some = true
			// Once for each use: in `ssh -i KEY host < KEY` one is left.
			text = strings.Replace(text, k, "", 1)
			visible = strings.ReplaceAll(visible, k, "")
		}
		if secretPath(text) != "" {
			return false
		}
	}
	return some && secretPath(visible) == ""
}

// aboveKeys are folders that hold ~/.ssh. scp -r and rsync take it along.
var aboveKeys = []string{"~", "$HOME", "${HOME}", "/home", "/Users", "/root"}

// tips are the suggestions for a command, at most one of them.
func tips(cmds []shell.Command) []string {
	var u sshUse
	for i := range cmds {
		u.add(sshUses(&cmds[i], 0))
	}
	switch {
	case u.lends:
		return []string{lendsTip}
	case u.idle:
		return []string{idleTip}
	}
	return nil
}
