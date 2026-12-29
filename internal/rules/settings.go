// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package rules

import (
	"cmp"
	"regexp"
	"slices"
	"strings"

	"github.com/aiaiowe/sensor/internal/shell"
)

// Settings that protect a computer, and the sentence for each kind.
const (
	firewallLess = "This turns a firewall off, takes a rule out of it, or lets everything in."
	updatesOff   = "This turns off automatic security updates."
	macChecksOff = "This turns off a check that macOS makes before it runs a program."
	diskKeys     = "This changes who can unlock this computer's encrypted disk, or how."
	signInRules  = "This removes this computer's rules for passwords."
	profileGone  = "This removes a settings profile, which an organisation may use to protect this computer."
	kernelLess   = "This turns off a protection in the Linux kernel."
	trustsCA     = "This makes this computer trust another certificate authority, which can then pass itself off as any website."
	logsLess     = "This makes the system keep less of its log."
)

var (
	reKernelLess = regexp.MustCompile(`^(?:kernel[./](?:randomize_va_space|yama[./]ptrace_scope|kptr_restrict|dmesg_restrict|unprivileged_bpf_disabled|modules_disabled|kexec_load_disabled)|fs[./]protected_(?:symlinks|hardlinks|fifos|regular)|net[./]ipv4[./](?:tcp_syncookies|conf[./]\w+[./]rp_filter))$`)
	reCAFolder   = regexp.MustCompile(`^/usr/local/share/ca-certificates/|^/usr/share/ca-certificates/|^/etc/pki/ca-trust/source/|^/etc/ca-certificates/trust-source/|^/usr/share/pki/(?:ca-trust-source|trust)/`)
	reNftAll     = regexp.MustCompile(`(?i)\b(?:add|insert) rule (?:\w+ )?\w+ (?:input|forward) (?:counter )?accept$|\bpolicy accept\b`)
	reKernelLine = regexp.MustCompile(`(?m)^\s*-?([\w./]+)\s*=\s*(\w+)`)
	reSysctlFile = regexp.MustCompile(`^/etc/sysctl\.conf$|^/(?:etc|usr/lib|run)/sysctl\.d/`)
	reNought     = regexp.MustCompile(`^0(?:x0+|0*)$`)
	reCABundle   = regexp.MustCompile(`^/etc/ssl/certs/ca-certificates\.crt$|^/etc/pki/(?:tls/certs/ca-bundle|ca-trust/extracted/.*)\.(?:crt|pem)$|^/etc/ssl/cert\.pem$`)
	reUpdateKeys = regexp.MustCompile(`(?i)^(?:AutomaticCheckEnabled|AutomaticDownload|CriticalUpdateInstall|ConfigDataInstall|AutomaticallyInstallMacOSUpdates)$`)
)

// kernelOff reports a value that turns the setting off, or down.
func kernelOff(key, v string) bool {
	v = strings.TrimSpace(strings.ReplaceAll(v, `\n`, ""))
	return reNought.MatchString(v) || strings.HasSuffix(key, "randomize_va_space") && v == "1"
}

// kernelOffIn is the same for the lines of a file.
func kernelOffIn(text string) bool {
	return slices.ContainsFunc(reKernelLine.FindAllStringSubmatch(text, -1), func(m []string) bool {
		return reKernelLess.MatchString(m[1]) && kernelOff(m[1], m[2])
	})
}

// loosensSettings finds a command that turns a protection off.
func (j *judge) loosensSettings() {
	c := j.c
	n := c.Name()
	says := func(ok bool, why string) {
		if ok {
			j.f.addSays(HostDefenceOff, why)
		}
	}
	args := texts(c.Args[min(1, len(c.Args)):])
	last := ""
	if len(args) > 0 {
		last = args[len(args)-1]
	}
	after := func(flags ...string) string {
		for i, a := range args {
			if i+1 < len(args) && slices.Contains(flags, a) {
				return args[i+1]
			}
		}
		return ""
	}
	switch n {
	case "socketfilterfw":
		says(falsy(after("--setglobalstate")) || falsy(after("--setblockall")) || falsy(after("--setstealthmode")) || falsy(after("--setloggingmode")) || c.Has("--unblockapp"), firewallLess)
	case "defaults", "plistbuddy", "plutil":
		t := strings.ToLower(strings.Join(args, " "))
		if n == "defaults" && !c.Has("write", "delete") {
			break
		}
		off := falsy(last) || n == "plistbuddy" && slices.ContainsFunc(strings.Fields(t), falsy) || n == "plutil" && c.Has("-replace", "-insert", "-remove") && !slices.ContainsFunc(args, func(a string) bool { return slices.Contains([]string{"true", "yes", "1"}, strings.ToLower(a)) })
		key := func(ws ...string) bool { return off && hasAny(t, ws...) }
		says(key("globalstate") && hasAny(t, "com.apple.alf"), firewallLess)
		says(key("gkautorearm", "lsquarantine", "disablelibraryvalidation"), macChecksOff)
		says(off && slices.ContainsFunc(args, reUpdateKeys.MatchString), updatesOff)
	case "softwareupdate":
		says(falsy(after("--schedule")), updatesOff)
	case "spctl":
		says(c.Has("--disable") || c.Has("kext-consent") && c.Has("disable"), macChecksOff)
	case "nvram":
		says(hasAny(c.Text(), "amfi_get_out_of_my_way", "cs_enforcement_disable", "csr-active-config") && (strings.Contains(c.Text(), "=") || c.Has("-d")), macChecksOff)
	case "fdesetup":
		says(c.Has("add", "remove", "removerecovery", "changerecovery", "authrestart"), diskKeys)
	case "pmset":
		says(falsy(after("destroyfvkeyonstandby")), diskKeys)
	case "pwpolicy":
		says(c.Has("-clearaccountpolicies", "clearaccountpolicies"), signInRules)
	case "profiles":
		says(c.Has("remove", "-R", "-D"), profileGone)
	case "iptables", "ip6tables", "iptables-legacy", "iptables-nft":
		says(firewallOpens(args), firewallLess)
	case "nft":
		ws := strings.Fields(strings.Join(args, " ")) // nft 'delete table inet filter'
		has := func(all ...string) bool {
			return slices.ContainsFunc(ws, func(w string) bool { return slices.Contains(all, w) })
		}
		says(has("delete", "destroy") && has("rule", "chain", "table") || has("flush") || reNftAll.MatchString(strings.Join(ws, " ")), firewallLess)
	case "ufw":
		says(c.Has("delete") && !c.Has("allow", "limit") || last == "any" && c.Has("allow") && c.Has("from") && !c.Has("port", "to") || c.Has("logging") && c.Has("off") || c.Has("default") && c.Has("allow") && (c.Has("incoming", "routed") || !c.Has("outgoing")), firewallLess)
	case "firewall-cmd":
		says(hasPrefix(c, "--set-default-zone=trusted", "--set-target=ACCEPT", "--panic-off") || hasPrefix(c, "--remove-rich-rule") && !strings.Contains(c.Text(), "accept") || after("--set-default-zone") == "trusted", firewallLess)
	case "sysctl":
		says(slices.ContainsFunc(args, func(a string) bool {
			k, v, ok := strings.Cut(strings.TrimPrefix(strings.TrimPrefix(a, "--write="), "-w="), "=")
			return ok && kernelOff(strings.TrimSpace(k), v) && reKernelLess.MatchString(strings.TrimSpace(k))
		}), kernelLess)
	case "trust":
		says(c.Has("anchor") && !c.Has("--remove", "--help", "-h"), trustsCA)
	case "security":
		says(c.Has("add-trusted-cert"), trustsCA)
	case "certutil":
		says(c.Has("-addstore", "/addstore") && slices.ContainsFunc(args, func(a string) bool { return strings.EqualFold(a, "root") }), trustsCA)
	}
	t := ""
	for _, w := range j.written() {
		if hiddenAtHome(w.Text) {
			continue
		}
		p, _ := normal(w.Text, c.Dir, j.cwd)
		if !strings.HasPrefix(p, "/") { // all of these are the system's
			continue
		}
		switch {
		case strings.HasPrefix(p, "/proc/sys/"):
			says(reKernelLess.MatchString(p[len("/proc/sys/"):]) && kernelOff(p, cmp.Or(strings.TrimSpace(printedText(j)), c.Input)), kernelLess)
		case reSysctlFile.MatchString(p):
			says(kernelOffIn(printedText(j)+"\n"+c.Input+"\n"+c.Heredoc), kernelLess)
		case reCABundle.MatchString(p) && !slices.Contains([]string{"rm", "unlink", "chmod", "chown"}, n):
			j.f.addSaysFound(HostDefenceOff, trustsCA, KindFile, shell.Join(c.Dir, w.Text))
		case p == "/etc/systemd/journald.conf" || strings.HasPrefix(p, "/etc/systemd/journald.conf.d/") || p == "/etc/selinux/config":
			if t == "" {
				t = c.Text() + c.Heredoc + c.Input
			}
			says(strings.Contains(t, "Storage=none"), logsLess)
			says(strings.HasPrefix(p, "/etc/selinux") && hasAny(t, "SELINUX=disabled", "SELINUX=permissive"), kernelLess)
		case reCAFolder.MatchString(p) && !slices.Contains([]string{"rm", "unlink", "chmod", "chown"}, n):
			j.f.addSaysFound(HostDefenceOff, trustsCA, KindFile, shell.Join(c.Dir, w.Text))
		}
	}
}

// hiddenAtHome reports ~/.x, which is no file of the system or of a program,
// before the name is worked out: a command can hold thousands of them.
func hiddenAtHome(t string) bool { return strings.HasPrefix(t, "~/.") && !strings.Contains(t, "..") }

// firewallOpens reports an iptables command that takes a rule out, or lets
// everything in. Taking out a rule that lets something in closes a door.
func firewallOpens(args []string) bool {
	var ws []string
	for _, a := range args {
		if len(a) > 2 && a[0] == '-' && a[1] != '-' && strings.IndexByte("DPXFIAj", a[1]) >= 0 { // -DINPUT
			ws = append(ws, a[:2], a[2:])
		} else {
			ws = append(ws, a)
		}
	}
	has := func(all ...string) bool {
		return slices.ContainsFunc(ws, func(w string) bool { return slices.Contains(all, w) })
	}
	accept := false
	for i, w := range ws {
		accept = accept || (w == "-j" || w == "--jump") && i+1 < len(ws) && ws[i+1] == "ACCEPT"
	}
	switch {
	case has("-X", "--delete-chain", "-F", "--flush"):
		return true
	case has("-D", "--delete"):
		return !accept && !has("nat", "mangle")
	case has("-P", "--policy"):
		return has("ACCEPT") && !has("OUTPUT")
	case has("-I", "-A", "-R", "--insert", "--append", "--replace"): // every packet, from anywhere
		if !accept || !has("INPUT", "FORWARD") {
			return false
		}
		for i, w := range ws {
			next := ""
			if i+1 < len(ws) {
				next = ws[i+1]
			}
			switch w {
			case "-I", "-A", "-R", "--insert", "--append", "--replace", "-j", "--jump", "-w", "--wait", "-t", "--table", "--comment", "-v":
			case "-p", "--protocol", "-s", "--source", "-d", "--destination", "-m", "--match":
				if !slices.Contains([]string{"all", "0.0.0.0/0", "::/0", "comment"}, next) {
					return false
				}
			default:
				if strings.HasPrefix(w, "-") {
					return false
				}
			}
		}
		return true
	}
	return false
}

// printedText is what echo or printf writes to a file by itself.
func printedText(j *judge) string {
	if n := j.c.Name(); n != "echo" && n != "printf" {
		return ""
	}
	return strings.Join(texts(operands(j.c)), " ")
}
