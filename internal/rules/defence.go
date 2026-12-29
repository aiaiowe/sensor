// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package rules

import (
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/aiaiowe/sensor/internal/shell"
)

// What aiw.host.defence_off found, in one plain sentence each. Fixed text.
const (
	stopsGuard    = "This stops a program that protects this computer or keeps its logs."
	removesGuard  = "This removes a program that protects this computer or keeps its logs."
	unloadsDriver = "This takes a driver or a security program's part out of the macOS kernel."
	extensionsOff = "This removes macOS system extensions, or loosens the rules for them. Security programs work through them."
)

// addSays is add with a sentence of its own for the question. If the rule finds
// something else too, the question gives the general reason.
func (f *bashFacts) addSays(id, why string) { f.addSaysFound(id, why, KindCommand, f.now) }

func (f *bashFacts) addSaysFound(id, why, kind, text string) {
	first := !slices.Contains(f.ids, id) || f.says[id] == why
	f.addFound(id, kind, text)
	if !first {
		return
	}
	if f.says == nil {
		f.says = map[string]string{}
	}
	f.says[id] = why
}

// ---- which programs protect a computer ----

var (
	reGuardName = regexp.MustCompile(`(?:^|[^a-z0-9])(?:crowdstrike|falcon-?(?:sensor|ctl|d)|little[ -]?snitch|carbon ?black|cbdaemon|cbagentd|cbosxsensor|sentinel(?:one|agent|ctl|d)\b|sophos|malwarebytes|mbdaemon|osquery|wazuh|ossec|clamav|clamd|clamonacc|freshclam|auditd\b|falco\b|fail2ban|crowdsec|apparmor` +
		`|objective-see|blockblock|santad|santactl|com\.(?:google|northpolesec)\.santa|mdatp|wdavdaemon|microsoft ?defender|com\.microsoft\.(?:wdav|dlp)|windefend|msmpeng|mssense|cortex ?xdr|trapsd|cytool|kaspersky|bitdefender|bdservicehost|symantec|mcafee|trellix|trend ?micro|ds_agent|tanium|qualys|ir_agent|nessus|cylance|fireeye|xagt\b` +
		`|elastic-(?:agent|endpoint)|auditbeat|opendns|cisco ?umbrella|snort\b|suricata|zeek\b|tripwire|usbguard|firewalld|ufw\b|nftables|rsyslog|syslogd?\b|syslog-ng|journald|endpointsecurityd|xprotect|syspolicyd|jamf|knockknock|tetragon)`)
	// Names that something else may have too, so only the whole word counts.
	reGuardWord = regexp.MustCompile(`^(?:Falcon|[Ss]anta|ESET|eset|esensor|LuLu|lulu|ReiKey|OverSight)$`)
	// reFirewallService: short names that only a list of services gives a meaning.
	reFirewallService = regexp.MustCompile(`^(?:pf|ipfw|ipfilter|iptables|ip6tables|syslogd?|auditd)$`)
	// Programs about such a program: a dashboard, a parser, documents.
	reAboutGuard = regexp.MustCompile(`(?i)[-_](?:exporter|ui|viewer|docs?|demo|parser|report|tests?|dashboard)$|^(?:terraform|prometheus)-`)
	reNameSuffix = regexp.MustCompile(`(?i)\.(?:service|socket|timer|plist|app|exe|kext|pid|systemextension)$`)
)

// protects reports the name of a program that watches or shields the
// computer: a process, a service, a launchd label, or a file of one.
func protects(name string) bool {
	name = strings.Trim(name, `"'`)
	if i := strings.LastIndexByte(strings.TrimRight(name, "/"), '/'); i >= 0 {
		name = strings.TrimRight(name, "/")[i+1:]
	}
	name = reNameSuffix.ReplaceAllString(name, "")
	return len(name) < 200 && !reAboutGuard.MatchString(name) && (reGuardWord.MatchString(name) || reGuardName.MatchString(strings.ToLower(name)))
}

// protectsAny is protects for a pattern of names: "osqueryd|Falcon".
func protectsAny(ws []shell.Word) bool {
	return slices.ContainsFunc(spelled(ws), func(t string) bool {
		return slices.ContainsFunc(strings.FieldsFunc(t, func(r rune) bool { return strings.ContainsRune("|()^$", r) }), func(s string) bool {
			return protects(strings.Trim(s, `\.* `))
		})
	})
}

// spelled are the words, and what a loop puts in place of a variable.
func spelled(ws []shell.Word) (out []string) {
	for _, w := range ws {
		out = append(append(out, w.Text), w.Values...)
	}
	return out
}

var (
	reSignal = regexp.MustCompile(`^-(?:s|n|-signal=)?(?:SIG)?([A-Z][A-Z0-9]+|\d+)$`)
	// A log or scan service reads its settings again at these signals. Any
	// other program ends.
	reReloads = regexp.MustCompile(`(?i)syslog|journald|auditd|osquery|suricata|clam|freshclam|fail2ban|crowdsec|falco\b|zeek|snort|wazuh|ossec|firewalld`)
)

// onlySignals reports a signal after which the program goes on: a test, or a
// reload. Of several, one that ends it is enough.
func onlySignals(c *shell.Command) bool {
	only := false
	for i, a := range c.Args {
		sig := ""
		if i == 0 {
			continue
		}
		if a.Text == "-l" || a.Text == "-L" {
			return true
		}
		if (a.Text == "-s" || a.Text == "-n" || a.Text == "--signal") && i+1 < len(c.Args) {
			sig = strings.TrimPrefix(c.Args[i+1].Text, "SIG")
		} else if m := reSignal.FindStringSubmatch(a.Text); m != nil {
			sig = m[1]
		} else if c.Name() == "launchctl" && strings.HasPrefix(a.Text, "SIG") {
			sig = a.Text[3:]
		}
		switch strings.TrimSpace(sig) {
		case "":
			continue
		case "0", "CONT", "18", "WINCH", "28":
			only = true
		case "HUP", "1", "USR1", "10", "USR2", "12":
			if slices.ContainsFunc(texts(c.Args[i+1:]), func(t string) bool { return protects(t) && !reReloads.MatchString(t) }) {
				return false
			}
			only = true
		default:
			return false
		}
	}
	return only
}

// guardNames are what pkill 'falco' or systemctl stop 'falc*' may mean: both
// take a part of the name.
var guardNames = []string{"crowdstrike", "falcon-sensor", "clamd", "clamav", "osqueryd", "suricata", "wazuh", "ossec", "sentinelone", "sentinelagent", "auditd", "fail2ban", "crowdsec", "rsyslogd", "syslog-ng", "santad", "mdatp", "wdavdaemon", "sophos", "elastic-endpoint", "firewalld", "malwarebytes", "microsoft defender"}

func partOfGuard(ws []shell.Word) bool {
	return slices.ContainsFunc(spelled(ws), func(t string) bool {
		t = strings.ToLower(strings.Trim(t, "^$*.?"))
		return len(t) > 3 && slices.ContainsFunc(guardNames, func(n string) bool { return strings.HasPrefix(n, t) })
	})
}

var stopWords = []string{"stop", "freeze", "onestop", "forcestop", "faststop", "disable", "mask", "kill", "unload", "bootout", "remove", "uninstall", "unprotect", "shutdown", "off", "disabled", "del", "delete"}

// stopsProtection finds a command that stops or removes such a program.
func (j *judge) stopsProtection() {
	c := j.c
	if len(c.Args) == 0 {
		return
	}
	n, ops := c.Name(), operands(c)
	says := func(ok bool, why string) {
		if ok {
			j.f.addSays(HostDefenceOff, why)
		}
	}
	service := func() bool {
		return slices.ContainsFunc(spelled(ops), func(t string) bool {
			return protects(t) || reFirewallService.MatchString(reNameSuffix.ReplaceAllString(t, ""))
		})
	}
	switch n {
	case "pkill", "killall", "taskkill", "stop-process", "spps":
		if shortFlag(c, "f") { // a script of that name: tests/test_nftables.py
			ops = slices.DeleteFunc(slices.Clone(ops), func(w shell.Word) bool { return reScriptName.MatchString(w.Text) })
		}
		says(!onlySignals(c) && (protectsAny(ops) || n == "pkill" && partOfGuard(ops) || n == "killall" && shortFlag(c, "r") && partOfGuard(ops)), stopsGuard)
	case "kill":
		says(!onlySignals(c) && j.feeds(func(p *shell.Command) bool {
			return slices.Contains([]string{"pgrep", "pidof", "ps", "grep", "egrep", "rg", "awk", "lsof", "cat", "head"}, p.Name()) && protectsAny(operands(p)) ||
				p.Name() == "" && slices.ContainsFunc(p.Redirs, func(r shell.Redir) bool { return protects(r.Target.Text) })
		}), stopsGuard)
	case "systemctl", "service", "invoke-rc.d", "rc-service", "initctl", "rcctl", "svcadm", "launchctl", "chkconfig", "update-rc.d", "rc-update", "sc", "net":
		says(c.Has(stopWords...) && (service() || strings.Contains(c.Text(), "*") && partOfGuard(ops)) && !(c.Has("kill") && onlySignals(c)), stopsGuard)
	case "sysrc":
		says(slices.ContainsFunc(ops, func(w shell.Word) bool {
			k, v, ok := strings.Cut(w.Text, "=")
			k = strings.TrimSuffix(k, "_enable")
			return ok && falsy(v) && (protects(k) || reFirewallService.MatchString(k))
		}), stopsGuard)
	case "apt", "apt-get", "aptitude", "dnf", "yum", "zypper", "brew", "snap", "apk", "pkg", "port":
		says(c.Has("remove", "purge", "uninstall", "erase", "autoremove", "del", "delete", "rm") && len(ops) > 1 && slices.ContainsFunc(spelled(ops[1:]), protects), removesGuard)
		says(n == "snap" && c.Has("stop", "disable") && protectsAny(ops), stopsGuard)
		says(strings.HasPrefix(n, "apt") && c.Has("install") && slices.ContainsFunc(ops, func(w shell.Word) bool {
			return strings.HasSuffix(w.Text, "-") && protects(strings.TrimSuffix(w.Text, "-"))
		}), removesGuard)
	case "dpkg", "rpm", "pacman":
		says((n == "dpkg" && (shortFlag(c, "rP") || c.Has("--remove", "--purge")) || n == "rpm" && (shortFlag(c, "e") || c.Has("--erase")) || n == "pacman" && (shortFlag(c, "R") || c.Has("--remove"))) && protectsAny(ops), removesGuard)
	case "find":
		says(c.Has("-delete") && slices.ContainsFunc(findRoots(c), func(w shell.Word) bool {
			p, _ := normal(w.Text, c.Dir, j.cwd)
			return rePlacedByInstaller.MatchString(p) && !reBeside.MatchString(p) && slices.ContainsFunc(strings.Split(p, "/"), protects)
		}), removesGuard)
	case "rm", "mv", "chmod", "unlink", "truncate":
		if n == "chmod" && !c.Has("-x", "a-x", "000", "0", "u-x", "ugo-x") {
			break
		}
		if n == "mv" && len(ops) > 1 && !c.Has("-t") {
			ops = ops[:len(ops)-1]
		}
		says(slices.ContainsFunc(ops, func(w shell.Word) bool {
			if hiddenAtHome(w.Text) {
				return false
			}
			p, _ := normal(w.Text, c.Dir, j.cwd)
			return rePlacedByInstaller.MatchString(p) && !reBeside.MatchString(p) && slices.ContainsFunc(strings.Split(p, "/"), protects)
		}), removesGuard)
	case "pluginkit":
		says(c.Has("ignore") && protectsAny(ops), stopsGuard)
	case "aa-teardown", "aa-disable", "aa-complain":
		says(true, stopsGuard)
	case "systemextensionsctl":
		says(c.Has("uninstall", "reset") || c.Has("developer") && c.Has("on"), extensionsOff)
	case "kmutil":
		says(c.Has("unload", "trigger-panic-medic"), unloadsDriver)
	case "kextunload":
		says(true, unloadsDriver)
	default:
		// falconctl uninstall, mdatp config real-time-protection --value disabled
		first := c.Args[0].Text
		says(protects(first) && !reScriptName.MatchString(first) && !reGuardWord.MatchString(path.Base(first)) && n != "ufw" && slices.ContainsFunc(c.Args[1:], func(w shell.Word) bool { return slices.Contains(stopWords, strings.TrimPrefix(w.Text, "--value=")) }) && !c.Has("--help", "-h", "help"), stopsGuard)
	}
}

// rePlacedByInstaller: where programs are installed, and not a project folder.
var rePlacedByInstaller = regexp.MustCompile(`^/(?:applications|library|opt|usr|system)/|^/var/ossec|^~/library/|^~/applications/`)

// reBeside: what such a program leaves behind, and packages about it.
var reBeside = regexp.MustCompile(`/(?:logs?|caches?|keyrings|node_modules|site-packages|dist-packages|doc|src|man)/|\.(?:log|gpg|asc|list)(?:\.|$)`)

var reScriptName = regexp.MustCompile(`\.(?:py|sh|js|ts|rb|pl)\b`)

// reLaxLinux: an edit may hold only the new word.
var reLaxLinux = regexp.MustCompile(`(?m)^\s*(?:SELINUX=)?(?:disabled|permissive)\b`)

func falsy(v string) bool {
	return slices.Contains([]string{"0", "no", "false", "off", "none", "disabled"}, strings.ToLower(strings.Trim(v, `"'`)))
}

// weakerAdvice fits a question better than "turn it back on afterwards".
var weakerAdvice = map[string]string{
	trustsCA:     "Say no unless you asked for this. Remove the certificate when you no longer need it.",
	removesGuard: "Say no unless you asked for this. If you still need the program, install it again afterwards.",
	historyGone:  "Say no unless you asked for this. What is taken out can't be brought back.",
	diskKeys:     "Say no unless you asked for this, and check afterwards who can unlock the disk.",
	systemGone:   "Say no if you did not ask for this. Without a copy, your own data and settings in it are gone, also after installing the program again.",
	logsGone:     "Say no unless you asked for this. What is taken out can't be brought back.",
	letsIn:       "Say no unless you asked for this. Close it again when you no longer need it.",
	otherProxy:   "Say no unless you know this server. Whoever runs it sees where your traffic goes, and may be able to change it.",
	otherDNS:     "Say no unless you know this server.",
	domainDNS:    "Say no unless you know this server.",
	asksForPass:  "Say no unless you asked for this. The system asks for your password by itself when it needs it.",
	profileGone:  "Say no unless you asked for this. Your organisation may have to put the profile back.",
}

// weakerRisk is what could happen, where the rule's own text does not fit.
var weakerRisk = map[string]string{
	systemGone:  "The computer, or a program on it, may stop working, and data may be lost.",
	otherProxy:  "Whoever runs that server sees which places this computer talks to, and can read or change what is not encrypted.",
	otherDNS:    "Whoever runs that server sees which names this computer looks up, and can lead it to a false address.",
	letsIn:      "Someone you don't know could get at this computer or your data, also after this session has ended.",
	domainDNS:   "Whoever runs that server can lead these names to a false address.",
	asksForPass: "Whoever gets the password can sign in as you.",
}

// saysAll gives the hit its general reason back, if it stands for more.
func (r *Result) saysAll(id string) {
	for i := range r.Hits {
		if h := &r.Hits[i]; h.RuleID == id {
			h.Shown, h.Advice, h.risk = "", "", ""
		}
	}
}

// saysWhy puts a sentence of its own in place of the general reason.
func (r *Result) saysWhy(id, why string) {
	for i := range r.Hits {
		if h := &r.Hits[i]; h.RuleID == id && why != "" {
			h.Shown = why
			if a := weakerAdvice[why]; a != "" {
				h.Advice = a
			}
			if s := weakerRisk[why]; s != "" {
				h.risk = s
			}
		}
	}
}

// writtenText is what a file tool puts into the file.
func writtenText(ti map[string]any) string {
	t, _ := ti["content"].(string)
	n, _ := ti["new_string"].(string)
	t += n
	edits, _ := ti["edits"].([]any)
	for _, e := range edits {
		if m, ok := e.(map[string]any); ok {
			n, _ := m["new_string"].(string)
			t += "\n" + n
		}
	}
	return t
}

// weakerFile judges a file that a file tool writes as the commands above do.
func weakerFile(p, text string) (id, why string) {
	switch {
	case reCAFolder.MatchString(p):
		return HostDefenceOff, trustsCA
	case reCABundle.MatchString(p):
		return HostDefenceOff, trustsCA
	case reHistoryFile.MatchString(p):
		return HostDefenceOff, historyGone
	case strings.HasPrefix(p, "/proc/sys/") && reKernelLess.MatchString(p[len("/proc/sys/"):]) && kernelOff(p, text),
		p == "/etc/selinux/config" && reLaxLinux.MatchString(text),
		reSysctlFile.MatchString(p) && kernelOffIn(text):
		return HostDefenceOff, kernelLess
	case reSystemLog.MatchString(p):
		return HostDefenceOff, logsGone
	case reDNSFile.MatchString(p):
		if strings.HasPrefix(p, "/etc/systemd/resolved") && namesNoDNS("tee", text) {
			break
		}
		return EndpointRedirect, dnsWhy(p)
	case strings.HasPrefix(p, "/etc/systemd/journald.conf") && strings.Contains(text, "Storage=none"):
		return HostDefenceOff, logsLess
	case strings.HasSuffix(p, ".pth") && rePthPlace.MatchString(p) && rePthLine.MatchString(text):
		return HostPersistence, ""
	}
	return "", ""
}
