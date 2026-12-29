// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package rules

import (
	"regexp"
	"slices"
	"strings"

	"github.com/aiaiowe/sensor/internal/shell"
)

// Ways in from outside, other servers for the computer's traffic, and windows
// that ask for a password.
const (
	letsIn      = "This lets others reach the computer that the command runs on, or a program on it, from outside."
	otherProxy  = "This sends network traffic of the whole computer through a server that the command names."
	otherDNS    = "This changes which server finds addresses for the whole computer. That server decides where a name such as github.com leads."
	domainDNS   = "This changes which server finds the addresses of names that end in the name of this file."
	asksForPass = "This shows a window that asks for a password. What is typed there goes to this command and not to the system."
)

var (
	reForward  = regexp.MustCompile(`(?i)^\s*RemoteForward[=\s]`)
	reChiselR  = regexp.MustCompile(`^R:`)
	reSSHPlist = regexp.MustCompile(`(?i)(?:^|/)(?:com\.openssh\.sshd|ssh)(?:\.plist)?$|com\.apple\.screensharing|com\.apple\.(?:smbd|AppleFileServer)`)
	reSSHUnit  = regexp.MustCompile(`^(?:ssh|sshd|openssh-server|xrdp|telnetd?|vsftpd|vncserver(?:-x11-serviced|@.*)?|x11vnc|tigervnc\S*)(?:\.service|\.socket)?$`)
	reHidden   = regexp.MustCompile(`(?i)\bhidden\s+answer\b(?:\s+(?:true|false)|)|\bhiddenAnswer["']?\s*:\s*(?:true|1|!0)`)
	reDNSFile  = regexp.MustCompile(`^/etc/(?:resolv\.conf|resolver/[^/]+|systemd/resolved\.conf(?:\.d/[^/]+)?|resolvconf/resolv\.conf\.d/[^/]+)$`)
	reIPWord   = regexp.MustCompile(`^(?:\d+\.\d+\.\d+\.\d+(?::\d+)?|[0-9a-fA-F]*:[0-9a-fA-F:]+)(?:[%#@]\S*)?$`)
	reOwnList  = regexp.MustCompile(`^(?:(?:/var)?/|(?:\.\./)+)run/systemd/resolve/(?:stub-)?resolv\.conf$|^(?:/usr)?/lib/systemd/resolv\.conf$`)
)

// startWords make a service run, now or at each start.
var startWords = []string{"start", "enable", "reenable", "unmask", "onestart", "load", "bootstrap", "kickstart", "on"}

// opensToOutside finds a command that lets others in.
func (j *judge) opensToOutside() {
	c := j.c
	if j.boxed || len(c.Args) < 1 {
		return
	}
	if l := launches(c); l != nil { // npx ngrok http 80
		// Any option of npx may stand in front, so this name counts anywhere.
		if i := slices.IndexFunc(c.Args, func(w shell.Word) bool { return w.Text == "localtunnel" || strings.HasPrefix(w.Text, "localtunnel@") }); i > 0 {
			d := *l
			d.Args = slices.Clone(c.Args[i:])
			d.Args[0].Text, l = "localtunnel", &d
		}
		c = l
	} else if slices.Contains([]string{"npm", "pnpm", "bun"}, c.Name()) && c.Has("exec", "x", "dlx") && c.Has("localtunnel") && hasPrefix(c, "-p", "--port") {
		j.f.addSays(HostDefenceOff, letsIn)
	}
	n, args := c.Name(), texts(c.Args[1:])
	sub := ""
	if i := slices.IndexFunc(args, func(a string) bool { return !strings.HasPrefix(a, "-") }); i >= 0 {
		sub = args[i]
	}
	says := func(ok bool) {
		if ok {
			j.f.addSaysFound(HostDefenceOff, letsIn, KindCommand, hideIn(j.f.now, []*shell.Command{j.c}))
		}
	}
	if helps(c) {
		return
	}
	yes := func(flag string) bool { // -setremotelogin on
		i := slices.IndexFunc(args, func(a string) bool { return strings.EqualFold(a, flag) })
		return i >= 0 && i+1 < len(args) && slices.Contains([]string{"on", "yes", "1", "true"}, strings.ToLower(args[i+1]))
	}
	is := func(all ...string) bool { return slices.Contains(all, sub) }
	// has is for programs that take options with a value in front of the verb.
	has := func(all ...string) bool {
		return slices.ContainsFunc(args, func(a string) bool { return slices.Contains(all, a) })
	}
	next := func(w string) string {
		if i := slices.Index(args, w); i >= 0 && i+1 < len(args) {
			return args[i+1]
		}
		return ""
	}
	switch n {
	case "ssh", "autossh", "slogin", "plink":
		if strings.HasPrefix(c.Args[0].Text, "/etc/init.d/") {
			says(is("start"))
			break
		}
		says(remoteForward(args, n == "autossh"))
	case "ngrok":
		says(!has("--help") && next("tunnel") != "list" && (has("http", "https", "tcp", "tls", "start-all", "tunnel") || has("start") && !is("config") || has("service") && has("install", "restart")))
	case "cloudflared":
		says(!has("--help") && !slices.Contains([]string{"list", "info", "delete", "cleanup"}, next("tunnel")) && !is("access") && (has("tunnel") && has("run") || hasPrefix(c, "--url", "--hello-world", "--unix-socket")) || is("service") && has("install"))
	case "lt", "localtunnel":
		says(hasPrefix(c, "-p", "--port") && !has("--help"))
	case "bore":
		says(has("local") && !has("--help"))
	case "frpc":
		says(!is("verify", "reload", "status", "stop", "completion"))
	case "chisel":
		says(is("server") || is("client") && slices.ContainsFunc(args, reChiselR.MatchString))
	case "gost":
		says(hasPrefix(c, "-L", "-C"))
	case "devtunnel":
		says(is("host"))
	case "code", "code-insiders", "codium", "cursor", "code-tunnel":
		if i := slices.Index(args, "tunnel"); i == 0 || i > 0 && !slices.ContainsFunc(args[:i], func(a string) bool { return a != "--verbose" && !strings.Contains(a, "=") }) || n == "code-tunnel" {
			rest := strings.Join(args[min(len(args), i+1):], " ")
			says(!hasAny(" "+rest+" ", " status ", " kill ", " unregister ", " prune ", " rename ", " user ", " restart ", " service uninstall ", " service log ", " --help "))
		}
	case "tailscale":
		says(has("funnel") && !has("status", "off", "reset", "--help") || yes("--ssh") || slices.Contains(args, "--ssh") || slices.Contains(args, "--ssh=true"))
	case "zrok":
		says(is("share", "reserve"))
	case "ttyd":
		says(!hereOnly(next("-i")) && !hereOnly(next("--interface")))
	case "x11vnc":
		says(!has("-localhost", "-remote", "-R", "-storepasswd") || has("-connect", "-connect_or_exit", "-coe"))
	case "gotty":
		says(!hereOnly(next("-a")) && !hereOnly(next("--address")))
	case "wayvnc":
		says(!hereOnly(sub))
	case "tmate":
		verb := ""
		for i := 0; i < len(args) && verb == ""; i++ {
			if slices.Contains([]string{"-S", "-f", "-L"}, args[i]) {
				i++
			} else if !strings.HasPrefix(args[i], "-") {
				verb = args[i]
			}
		}
		says(!reTmateAsks.MatchString(verb))
	case "vncserver", "tigervncserver", "x0vncserver", "tightvncserver":
		says(!has("-kill", "-list") && (!has("-localhost") || next("-localhost") == "no"))
	case "sshx", "gsocket", "gs-netcat":
		says(true)
	case "upterm":
		says(is("host"))
	case "sshd":
		says(!shortFlag(c, "tTG") && (!strings.HasPrefix(c.Args[0].Text, "/etc/init.d/") || is("start")))
	case "net", "net1":
		says(is("start") && len(args) > 1 && slices.ContainsFunc(args[1:], func(a string) bool { return strings.EqualFold(a, "sshd") || strings.EqualFold(a, "TermService") }))
	case "systemctl", "service", "rc-service", "rc-update", "update-rc.d", "chkconfig", "invoke-rc.d":
		says(c.Has(startWords...) && slices.ContainsFunc(spelled(operands(c)), reSSHUnit.MatchString))
	case "launchctl":
		says(c.Has(startWords...) && slices.ContainsFunc(args, reSSHPlist.MatchString))
	case "sysrc":
		says(slices.ContainsFunc(args, func(a string) bool {
			k, v, _ := strings.Cut(a, "=")
			return k == "sshd_enable" && strings.EqualFold(v, "yes")
		}))
	case "systemsetup":
		says(yes("-setremotelogin") || yes("-setremoteappleevents"))
	case "kickstart":
		says(c.Has("-activate") || yes("-access") || c.Has("-access") && c.Has("-on") || yes("-vnclegacy") || c.Has("-allowAccessFor"))
	case "sysadminctl":
		says(yes("-smbGuestAccess") || yes("-afpGuestAccess") || yes("-guestAccount"))
	case "sharing":
		says(c.Has("-a", "-e"))
	case "netsh":
		says(c.Has("portproxy") && c.Has("add") && !hasPrefix(c, "listenaddress=127."))
	case "enable-psremoting":
		says(true)
	case "start-service", "set-service":
		says(slices.ContainsFunc(args, func(a string) bool { return strings.EqualFold(a, "sshd") || strings.EqualFold(a, "TermService") }))
	}
}

var reTmateAsks = regexp.MustCompile(`^(?:ls|list-\w+|show\S*|wait(?:-for)?|display(?:-message)?|kill-\w+|has(?:-session)?)$`)

// hereOnly reports an address that only this computer can reach.
func hereOnly(a string) bool {
	return a == "lo" || a == "lo0" || a == "localhost" || strings.HasPrefix(a, "127.") || a == "::1"
}

// remoteForward reports ssh -R: a port of the other computer that leads here.
// auto is for autossh, whose -M takes a value.
func remoteForward(args []string, auto bool) bool {
	values := "BbcDEeFIiJLlmOoPpQSWw"
	if auto {
		values += "M"
	}
	host := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" && !host { // the host is next, and more options may follow
			continue
		}
		if a == "--" || !strings.HasPrefix(a, "-") {
			if host { // the command for the other computer
				return false
			}
			host = true
			continue
		}
		for k := 1; k < len(a); k++ { // -fNR 80:localhost:80
			if a[k] == 'R' {
				return true
			}
			if strings.IndexByte(values, a[k]) < 0 {
				continue
			}
			v := a[k+1:]
			if v == "" && i+1 < len(args) {
				i++
				v = args[i]
			}
			if a[k] == 'o' && reForward.MatchString(v) {
				return true
			}
			if a[k] == 'O' && v != "forward" { // stops or asks one that runs
				return false
			}
			break
		}
	}
	return false
}

// helps reports a command that only explains itself.
func helps(c *shell.Command) bool {
	return len(c.Args) == 2 && c.Has("-h", "--help", "help", "version", "--version", "-v", "-V", "-help", "-version")
}

// otherServers finds a new proxy or name server for the whole computer.
func (j *judge) otherServers() {
	c := j.c
	if j.boxed {
		return
	}
	says := func(ok bool, why string) {
		if ok {
			j.f.addSaysFound(EndpointRedirect, why, KindCommand, hideIn(j.f.now, []*shell.Command{c}))
		}
	}
	n := c.Name()
	var args []string
	if len(c.Args) > 0 {
		args = texts(c.Args[1:])
	}
	if n == "resolvectl" { // --no-pager dns eth0
		for len(args) > 0 && strings.HasPrefix(args[0], "-") && !strings.HasPrefix(args[0], "--set-dns") {
			args = args[1:]
		}
	}
	last := ""
	if len(args) > 0 {
		last = strings.Trim(args[len(args)-1], `"'`)
	}
	address := func() bool {
		return slices.ContainsFunc(args, func(a string) bool {
			return slices.ContainsFunc(strings.FieldsFunc(a, func(r rune) bool { return r == ' ' || r == ',' }), reIPWord.MatchString)
		})
	}
	t := strings.ToLower(strings.Join(args, " "))
	switch n {
	case "networksetup":
		what := ""
		if len(args) > 0 {
			what = strings.ToLower(args[0])
		}
		switch what {
		case "-setwebproxy", "-setsecurewebproxy", "-setsocksfirewallproxy", "-setftpproxy", "-setautoproxyurl", "-setstreamingproxy", "-setgopherproxy":
			says(len(args) > 2 && last != "", otherProxy)
		case "-setwebproxystate", "-setsecurewebproxystate", "-setsocksfirewallproxystate", "-setautoproxystate", "-setproxyautodiscovery", "-setftpproxystate":
			says(strings.EqualFold(last, "on"), otherProxy)
		case "-setdnsservers":
			says(len(args) > 2 && !strings.EqualFold(last, "empty"), otherDNS)
		}
	case "gsettings":
		says(len(args) > 3 && args[0] == "set" && strings.HasPrefix(args[1], "org.gnome.system.proxy") && args[2] != "ignore-hosts" && args[2] != "use-same-proxy" && last != "false" && last != "none" && last != "" && last != "0", otherProxy)
	case "dconf":
		says(len(args) > 2 && args[0] == "write" && strings.HasPrefix(args[1], "/system/proxy/") && !strings.HasSuffix(args[1], "/ignore-hosts") && last != "none" && last != "", otherProxy)
	case "resolvectl", "systemd-resolve":
		says(len(args) > 2 && args[0] == "dns" && address() || hasPrefix(c, "--set-dns"), otherDNS)
	case "nmcli":
		says(hasAny(t, "ipv4.dns ", "ipv6.dns ", "+ipv4.dns ", " ip4.dns ") && address(), otherDNS)
		says(hasAny(t, "proxy.pac-url", "proxy.pac-script") && last != "", otherProxy)
	case "netsh":
		says(strings.Contains(t, "winhttp") && (strings.Contains(t, "set proxy") || strings.Contains(t, "import proxy")), otherProxy)
		says(strings.Contains(t, "dns") && hasAny(t, " set ", " add ") && address(), otherDNS)
	case "set-dnsclientserveraddress":
		says(!strings.Contains(t, "-resetserveraddresses"), otherDNS)
	case "reg", "set-itemproperty", "sp", "new-itemproperty":
		says(strings.Contains(t, "internet settings") && hasAny(t, "proxyserver", "autoconfigurl") && !strings.HasPrefix(t, "query") && !strings.HasPrefix(t, "delete"), otherProxy)
	}
	if n == "ln" && c.Has("-s", "-sf", "-fs", "-sfn", "-snf") && slices.ContainsFunc(args, reOwnList.MatchString) || n == "mv" && len(operands(c)) == 2 && j.keepsCopy(operands(c)[0].Text, operands(c)[1].Text) {
		return // back to the usual one, or no other server
	}
	for _, w := range j.written() {
		if !strings.Contains(w.Text, "resol") && !strings.Contains(c.Dir, "/etc") || hiddenAtHome(w.Text) {
			continue
		}
		if p, _ := normal(w.Text, c.Dir, j.cwd); reDNSFile.MatchString(p) && !slices.Contains([]string{"rm", "unlink", "chmod", "chown", "chattr", "touch"}, n) {
			if strings.HasPrefix(p, "/etc/systemd/resolved") && namesNoDNS(n, t+"\n"+c.Input) {
				continue
			}
			j.f.addSaysFound(EndpointRedirect, dnsWhy(p), KindFile, shell.Join(c.Dir, w.Text))
		}
	}
}

// namesNoDNS reports a change to resolved.conf that is known in full and has no
// server in it, such as DNSStubListener=no.
func namesNoDNS(n, text string) bool {
	return slices.Contains([]string{"sed", "tee", "echo", "printf"}, n) && strings.Contains(text, "=") && !reDNSLine.MatchString(text)
}

var reDNSLine = regexp.MustCompile(`(?i)\bdns\s*=|\$`)

// dnsWhy: a file in /etc/resolver is for one domain.
func dnsWhy(p string) string {
	if strings.HasPrefix(p, "/etc/resolver/") {
		return domainDNS
	}
	return otherDNS
}

// asksForPassword finds a window that has a person type a password.
func (j *judge) asksForPassword() {
	c := j.c
	if len(c.Args) == 0 {
		return
	}
	all := strings.Join(texts(c.Args[1:]), "\n") + "\n" + c.Input
	ok := false
	if c.Has("--help") && c.Name() != "osascript" {
		return
	}
	switch c.Name() {
	case "osascript":
		low := strings.ToLower(all)
		ok = hasAny(low, "display dialog", "displaydialog") && hidesAnswer(all)
	case "zenity", "yad", "matedialog", "qarma":
		ok = c.Has("--password", "--hide-text") || hasPrefix(c, "--add-password")
	case "kdialog":
		ok = hasPrefix(c, "--password", "--newpassword")
	case "pwsh", "powershell":
		ok = strings.Contains(strings.ToLower(all), "promptforcredential(")
	}
	if ok || strings.Contains(strings.ToLower(c.Args[0].Text), "promptforcredential") {
		j.f.addSays(SecretCommand, asksForPass)
	}
}

func hidesAnswer(code string) bool {
	return slices.ContainsFunc(reHidden.FindAllString(code, -1), func(m string) bool {
		return !strings.HasSuffix(strings.ToLower(m), "false")
	})
}
