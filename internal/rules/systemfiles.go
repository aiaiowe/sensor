// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package rules

import (
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/aiaiowe/sensor/internal/shell"
)

// One file of the system, and its logs. Whole folders are in destructive().
const (
	systemGone = "This deletes, moves or empties files of the system, or of a program or service that is set up on it."
	logsGone   = "This deletes, empties or changes logs. What is taken out can't be looked up afterwards."
)

var (
	reSystemFile = regexp.MustCompile(`^/(?:etc|usr|bin|sbin|lib(?:32|64|x32)?|boot|var/lib|var/db|system)/.|^/library/(?:preferences|security|keychains|extensions|frameworks|systemextensions|openssl|filesystems)(?:/|$)|^[a-z]:/windows/.`)
	// What a person or a tool put there, copies that an editor left, and
	// lists that the package manager loads again.
	reNotSystem = regexp.MustCompile(`^/usr/(?:local|src|home|obj|share/nginx/html|lib/node_modules|share/keyrings)(?:/|$)|^/etc/(?:nginx|apache2)/(?:sites|conf|mods)-enabled/|^/etc/(?:nginx|apache2|httpd|caddy|haproxy|php\d*|php-fpm|supervisor)(?:/\d[\d.]*)?(?:/(?:fpm|cli|apache2))?/(?:(?:sites|conf|mods|modules)-(?:enabled|available)|conf\.d|conf\.modules\.d|pool\.d|http\.d|stream\.d|snippets|vhosts\.d)/[^/*?\[{]+(?:/[^/*?\[{]+)*$|^/etc/(?:supervisord|php-fpm)\.d/[^/*?\[{]+$|^/etc/apt/(?:sources\.list\.d|keyrings|trusted\.gpg\.d|preferences\.d)/|^/etc/yum\.repos\.d/|^/etc/ufw/applications\.d/|/__pycache__(?:/|$)|^/var/lib/(?:apt/lists|jenkins/workspace|gitlab-runner/builds|snapd/cache)(?:/|$)|^[a-z]:/windows/temp/|(?:\.(?:bak|backup|orig|old|new|save|sw[op]|tmp|disabled|rpmsave|rpmnew|dpkg-(?:old|dist|new|bak))|~)$`)
	reLogs      = regexp.MustCompile(`^/var/(?:log|audit)/.|^/library/logs(?:/|$)|^/var/db/(?:diagnostics|uuidtext)(?:/|$)`)
	// reSystemLog are logs that no command writes as its own output.
	reSystemLog = regexp.MustCompile(`^/var/(?:log/(?:journal/|audit/|(?:messages|syslog|secure|auth\.log|kern\.log|system\.log|install\.log|cron|cron\.log|maillog|mail\.log|daemon\.log|user\.log|dmesg|boot\.log|wtmp|btmp|utmp|lastlog|faillog|sudo\.log|ufw\.log|fail2ban\.log|dpkg\.log|yum\.log|dnf\.log)(?:[.\d-]*(?:\.gz)?)?$)|audit/)`)
	// reOwnLog is a log, or a folder of them, that a program of the person's own
	// writes: any name that is not one of the system or of a well-known server,
	// whose logs show who came in. A pattern in place of the name takes them all.
	reOwnLog   = regexp.MustCompile(`^/var/log/([^/*?\[\]{}$\x01]+)(?:/|$)`)
	reKnownLog = regexp.MustCompile(`^(?:journal|audit|messages|syslog|secure|authlog|authpriv|kern|kernel|installer|dmesg|[wub]tmpx?|utx|lastlog|faillog|tallylog|sudo\w*|su|sulog|ufw|firewall\w*|pflog|iptables|nftables|dpkg|apt|yum|dnf|zypp\w*|pacman|unattended-upgrades|cloud-init\w*|(?:local|all)messages|pacct|xferlog|krb5\w*|kadmin\w*|slapd|(?:free)?radius|sshguard|psad|pam|strongswan|charon|tailscale\w*|sysmon|edr|modsec\w*|private|auth\.[^/]*|` +
		`nginx|apache2?|httpd|caddy|haproxy|traefik|lighttpd|tomcat\d*|squid|mysqld?|mariadbd?|postgres(?:ql)?|redis(?:-server)?|mongo(?:d|db)?|samba|smbd|nmbd|named|dhcpd|sssd|sshd?|openvpn|wireguard|exim4?|postfix|dovecot|vsftpd|proftpd|cups|libvirt|containers|pods|kube-?\w*|sysstat|sa|asl|powermanagement|` +
		`rkhunter|chkrootkit|aide|filebeat|microsoft|salt|puppet\w*|ansible|amazon|gitlab|jenkins|vault|aiaiowe[\w-]*)(?:[.\-_\d]|$)|` +
		// Words that a program of one's own may begin with too.
		`^(?:user|auth|mail|maillog|cron|debug|system|install|account|acct|daemon|security|warn|boot|remote|docker)(?:\.(?:log|err|info|warn))?(?:[.\-]\d+)*(?:\.(?:gz|xz|bz2|old|bak))?$`)
	reOldEnough = regexp.MustCompile(`^\+(\d{1,6})$`)
	reShrink    = regexp.MustCompile(`^(?:-[a-z]*s|--size=)?(?:0+[a-zA-Z]*|\d+[kKmM]?(?:i?B)?|[<%/-]\d+[a-zA-Z]*)$`)
	reKeepsLogs = regexp.MustCompile(`^--vacuum-(?:time=(?:\d+\s*(?:d|day|days|w|week|weeks|month|months|y|year|years)|(?:2[4-9]|[3-9]\d|\d{3,})h)|size=(?:[5-9]\d[MG]|\d{3,}[MG]|\d+(?:\.\d+)?[GT]))$`)
	reFinderDel = regexp.MustCompile(`(?i)\bdelete\s+(?:\(?\s*)?(?:POSIX file|file|alias)\s+"([^"\n]{1,300})"`)
)

// systemFile reports a file whose loss needs a question, as normal() writes
// it, with the rule and the sentence. What other rules ask about is theirs.
func systemFile(p string) (id, why string) {
	switch {
	case !strings.HasPrefix(p, "/") && !strings.Contains(p, ":/windows/"):
		return "", ""
	case reLogs.MatchString(p):
		if m := reOwnLog.FindStringSubmatch(p); m != nil && !reKnownLog.MatchString(m[1]) && !reGuardName.MatchString(m[1]) {
			return "", ""
		}
		return HostDefenceOff, logsGone
	case !reSystemFile.MatchString(p) || reNotSystem.MatchString(p) || pathRules(p) != "":
		return "", ""
	}
	return BashDataLoss, systemGone
}

// losesSystemFile finds a command that deletes, moves or empties such a file.
func (j *judge) losesSystemFile() {
	c := j.c
	if j.boxed {
		return
	}
	old := false // only files that are at least a day old
	gone := func(ws ...shell.Word) {
		for _, w := range ws {
			for _, t := range append([]string{w.Text}, w.Values...) {
				if hiddenAtHome(t) {
					continue
				}
				p, known := normal(t, c.Dir, j.cwd)
				if !known || c.Dir == "" && ownPlace(t, j.cwd) || j.protected(shell.Word{Text: t, Glob: w.Glob}) {
					continue
				}
				if id, why := systemFile(p); id != "" && !(old && why == logsGone) {
					j.f.addSaysFound(id, why, KindFile, shell.Join(c.Dir, strings.TrimSuffix(t, something)))
				}
			}
		}
	}
	// logs is for a command that writes new text over the file.
	logs := func(w shell.Word, only *regexp.Regexp) {
		if p, known := normal(w.Text, c.Dir, j.cwd); known && only.MatchString(p) {
			j.f.addSaysFound(HostDefenceOff, logsGone, KindFile, shell.Join(c.Dir, w.Text))
		}
	}
	n := c.Name()
	for _, r := range c.Redirs {
		if r.Op != ">" && r.Op != ">|" && r.Op != "&>" {
			continue
		}
		switch {
		case printsNothing(c):
			gone(r.Target)
		default:
			logs(r.Target, reSystemLog)
		}
	}
	if len(c.Args) == 0 {
		return
	}
	switch n {
	case "rm", "unlink", "shred", "truncate", "srm", "rmdir", "grm", "trash", "remove-item", "ri", "del", "erase", "rd":
		if n == "truncate" && !shrinks(c) {
			break
		}
		gone(operands(c)...)
		if c.Has(shell.XArgs) {
			for _, p := range j.before() {
				switch p.Name() {
				case "find", "fd", "gfind":
					old = len(j.before()) == 1 && j.onlyOldFiles(p, c.Args)
					gone(insideOf(findRoots(p))...)
					old = false
				case "ls", "echo", "printf":
					gone(operands(p)...)
				case "grep", "egrep", "rg", "ggrep": // -l prints names
					if ops := operands(p); shortFlag(p, "lL") && len(ops) > 1 {
						gone(insideOf(ops[1:])...)
					}
				}
			}
		}
	case "mv", "move-item", "move":
		if ops := operands(c); c.Has("-t") || hasPrefix(c, "--target-directory") {
			gone(ops...)
		} else if len(ops) > 1 && !j.keepsCopy(ops[0].Text, ops[1].Text) {
			gone(ops[:len(ops)-1]...)
			logs(ops[len(ops)-1], reSystemLog)
		}
	case "cp", "install":
		if ops := operands(c); len(ops) > 1 {
			if last := ops[len(ops)-1]; c.Has("/dev/null") && last.Text != "/dev/null" {
				gone(last)
			} else {
				logs(last, reSystemLog)
			}
		}
	case "ln":
		if ops := operands(c); len(ops) == 2 && ops[0].Text == "/dev/null" && (shortFlag(c, "f") || c.Has("--force")) {
			gone(ops[1])
		}
	case "gzip", "bzip2", "xz", "lzma", "pigz", "pbzip2", "zstd", "lz4": // the file becomes another
		keeps := false
		var ops []shell.Word
		for i := 1; i < len(c.Args); i++ {
			switch t := c.Args[i].Text; {
			case t == "-S" || t == "--suffix":
				i++
			case !strings.HasPrefix(t, "-"):
				ops = append(ops, c.Args[i])
			case strings.HasPrefix(t, "-S"):
			default:
				keeps = keeps || t[1:] != "" && t[1] != '-' && strings.ContainsAny(t, "kcdltV") || slices.Contains([]string{"--keep", "--stdout", "--to-stdout", "--decompress", "--uncompress", "--list", "--test"}, t)
			}
		}
		if !keeps && (n != "zstd" && n != "lz4" || c.Has("--rm")) {
			for _, w := range ops {
				// A dump or an image elsewhere is still there, only smaller.
				if p, _ := normal(w.Text, c.Dir, j.cwd); reNeeded.MatchString(p) {
					gone(w)
				}
			}
		}
	case "tar", "gtar", "bsdtar":
		if c.Has("--remove-files") {
			gone(withoutValues(c, reTarValue)...)
		}
	case "zip":
		if ops := operands(c); len(ops) > 1 && (shortFlag(c, "m") || c.Has("--move")) {
			gone(ops[1:]...)
		}
	case "rsync":
		if ops := withoutValues(c, reRsyncValue); len(ops) > 1 && c.Has("--remove-source-files") {
			gone(ops[:len(ops)-1]...)
		}
	case "clear-content", "clc":
		gone(operands(c)...)
	case "tee", "sponge":
		if !shortFlag(c, "a") && !c.Has("--append") {
			for _, w := range operands(c) {
				if c.Input == "" && anyCmd(j.before(), printsNothing) && !anyCmd(j.before(), (*shell.Command).Group) || len(j.before()) == 0 && slices.ContainsFunc(c.Redirs, func(r shell.Redir) bool { return r.Op == "<" && r.Target.Text == "/dev/null" }) {
					gone(w)
				} else {
					logs(w, reSystemLog)
				}
			}
		}
	case "dd":
		for _, a := range c.Args[1:] {
			if to, ok := strings.CutPrefix(a.Text, "of="); ok {
				if c.Has("if=/dev/zero", "if=/dev/null", "if=/dev/urandom", "if=/dev/random") {
					gone(shell.Word{Text: to})
				}
			}
		}
	case "find", "fd", "gfind":
		del := c.Has("-delete")
		for i, a := range c.Args[:len(c.Args)-1] {
			if slices.Contains([]string{"-exec", "-execdir", "-ok", "-okdir", "-x", "-X", "--exec", "--exec-batch"}, a.Text) {
				runs := afterWrappers(c.Args[i+1:])
				del = del || len(runs) > 0 && slices.Contains([]string{"rm", "shred", "unlink", "truncate", "srm", "mv"}, path.Base(runs[0].Text)) || len(runs) > 2 && (runs[0].Text == "cp" && runs[1].Text == "/dev/null" || runs[1].Text == "-c" && reEmpties.MatchString(runs[2].Text))
			}
		}
		if del {
			old = j.onlyOldFiles(c, nil)
			gone(insideOf(findRoots(c))...)
		}
	case "sed", "gsed", "perl", "awk", "gawk":
		if n == "perl" && slices.ContainsFunc(c.Args[1:], func(w shell.Word) bool { return rePerlInPlace.MatchString(w.Text) }) ||
			strings.HasSuffix(n, "awk") && c.Has("inplace") || strings.HasSuffix(n, "sed") && (shortFlag(c, "i") || hasPrefix(c, "--in-place")) { // a line taken out of the log
			ops := operands(c)
			if strings.HasSuffix(n, "sed") && slices.ContainsFunc(ops, func(w shell.Word) bool { return reSedAll.MatchString(w.Text) }) {
				gone(ops...)
			}
			for _, w := range ops {
				logs(w, reSystemLog)
			}
		}
	case "osascript":
		for _, t := range append(texts(c.Args[1:]), c.Input) {
			for _, m := range reFinderDel.FindAllStringSubmatch(t, -1) {
				gone(shell.Word{Text: m[1]})
			}
		}
	case "journalctl":
		for i, w := range c.Args {
			t := w.Text
			if strings.HasPrefix(t, "--vacuum-") && !strings.Contains(t, "=") && i+1 < len(c.Args) {
				t += "=" + c.Args[i+1].Text
			}
			if strings.HasPrefix(t, "--vacuum-") && !reKeepsLogs.MatchString(t) {
				j.f.addSays(HostDefenceOff, logsGone)
			}
		}
	case "log": // macOS
		if len(c.Args) > 1 && c.Args[1].Text == "erase" && (len(c.Args) == 2 || strings.HasPrefix(c.Args[2].Text, "-")) {
			j.f.addSays(HostDefenceOff, logsGone)
		}
	case "dmesg":
		if slices.ContainsFunc(c.Args[1:], func(w shell.Word) bool { return reClears.MatchString(w.Text) }) || c.Has("--clear", "--read-clear") {
			j.f.addSays(HostDefenceOff, logsGone)
		}
	case "clear-eventlog", "remove-eventlog":
		j.f.addSays(HostDefenceOff, logsGone)
	}
}

// onlyOldFiles reports the plain clean-up: find DIR -name x -mtime +7, and
// then -delete, -exec rm -f {} or, with xargs, a plain rm in then. A folder is
// not taken with what is in it that way. Any other word asks.
func (j *judge) onlyOldFiles(c *shell.Command, then []shell.Word) bool {
	if c.Name() != "find" || slices.ContainsFunc(j.f.cmds, func(o shell.Command) bool { return o.Name() == "touch" }) { // which can make a file look old
		return false
	}
	plainRM := func(ws []shell.Word) bool {
		if len(ws) > 1 && ws[0].Text == "sudo" {
			ws = ws[1:]
		}
		return len(ws) > 0 && path.Base(ws[0].Text) == "rm" && !slices.ContainsFunc(ws[1:], func(w shell.Word) bool {
			return !slices.Contains([]string{"-f", "{}", ";", `\;`, "+", shell.XArgs}, w.Text)
		})
	}
	i, old := 1, false
	for i < len(c.Args) && c.Args[i].Text != "" && !strings.ContainsAny(c.Args[i].Text[:1], "-(!,\\") {
		i++
	}
	for ; i < len(c.Args); i += 2 {
		value := ""
		if i+1 < len(c.Args) {
			value = c.Args[i+1].Text
		}
		switch c.Args[i].Text {
		case "-type":
			if value != "f" {
				return false
			}
		case "-name", "-iname":
		case "-maxdepth", "-mindepth":
			if strings.Trim(value, "0123456789") != "" {
				return false
			}
		case "-mtime", "-mmin":
			m := reOldEnough.FindStringSubmatch(value)
			if m == nil {
				return false
			}
			n, _ := strconv.Atoi(m[1])
			if c.Args[i].Text == "-mmin" && n < 24*60 {
				return false
			}
			old = true
		case "-delete":
			return old && then == nil && i == len(c.Args)-1
		case "-exec":
			return old && then == nil && plainRM(c.Args[i+1:])
		case "-print", "-print0":
			return old && then != nil && i == len(c.Args)-1 && plainRM(then)
		default:
			return false
		}
	}
	return old && then != nil && plainRM(then)
}

var (
	reNeeded     = regexp.MustCompile(`^/(?:etc|boot|bin|sbin|lib(?:32|64|x32)?|usr/(?:s?bin|lib(?:32|64|x32|exec)?))/`)
	reTarValue   = regexp.MustCompile(`^-?[a-zA-Z]*[fXCTg]$|^--(?:file|exclude|exclude-from|directory|files-from|listed-incremental)$`)
	reRsyncValue = regexp.MustCompile(`^-[a-zA-Z]*[efT]$|^--(?:exclude|exclude-from|include|include-from|files-from|filter|rsh|password-file|log-file|temp-dir|backup-dir|partial-dir)$`)
)

// withoutValues are the operands of c, without the words that belong to an
// option which re finds.
func withoutValues(c *shell.Command, re *regexp.Regexp) []shell.Word {
	left := *c
	left.Args = nil
	for i, w := range c.Args {
		if i < 2 || !re.MatchString(c.Args[i-1].Text) || !strings.HasPrefix(c.Args[i-1].Text, "-") && i != 2 {
			left.Args = append(left.Args, w)
		}
	}
	return operands(&left)
}

// afterWrappers drops what stands in front of the program that -exec starts:
// sudo -n rm, env A=b rm.
func afterWrappers(ws []shell.Word) []shell.Word {
	in := false
	for i := 0; i < len(ws); i++ {
		switch t := ws[i].Text; {
		case slices.Contains([]string{"sudo", "doas", "env", "nice", "ionice", "nohup", "command", "busybox", "timeout", "time", "stdbuf", "setsid"}, path.Base(t)):
			in = true
		case in && slices.Contains([]string{"-u", "-g", "-h", "-p", "-n", "-c", "-k", "-s", "-C", "-o", "-i", "-e"}, t) && i+1 < len(ws) && !slices.Contains([]string{"rm", "shred", "unlink", "truncate", "srm", "mv", "cat", "cp"}, path.Base(ws[i+1].Text)):
			i++ // its value, unless a program we look for comes next: sudo -n rm
		case in && (strings.HasPrefix(t, "-") || strings.Contains(t, "=") || t != "" && strings.Trim(t, "0123456789.smhd") == ""):
		default:
			return ws[i:]
		}
	}
	return nil
}

// reEmpties is what find -exec sh -c does to each file.
var reEmpties = regexp.MustCompile(`(?:^|[;&|{]|\bdo\b)\s*(?::?\s*>\s*["']?[$\x7b]|(?:rm|shred|unlink|truncate|srm|mv)\s)`)

// shrinks: a size after + makes the file longer, and one such as 10G as a rule.
func shrinks(c *shell.Command) bool {
	return slices.ContainsFunc(c.Args[1:], func(w shell.Word) bool { return reShrink.MatchString(w.Text) }) || shortFlag(c, "r") || hasPrefix(c, "--ref")
}

var (
	reCopyEnd     = regexp.MustCompile(`^(?:[.\-_](?:bak|backup|orig|old|new|tmp|save|disabled|off)(?:[.\-_]?(?:\d[\d.\-_T:]*|\$\(date\b[^()]*\)))?|~)$`)
	reClears      = regexp.MustCompile(`^-[a-km-rt-zA-Z]*[cC]`)      // -l and -s take a value
	reSedAll      = regexp.MustCompile(`^(?:1,\$|/\.?\*?/)?\s*d;?$`) // sed -i d
	rePerlInPlace = regexp.MustCompile(`^-[a-hj-zA-HJ-LN-Z0]*i`)
)

// isCopyName: x.conf in /etc gets the name x.conf.bak and stays where it is.
// Both names are written out in full.
func isCopyName(from, to string) bool {
	end, ok := strings.CutPrefix(to, from)
	return ok && strings.HasPrefix(from, "/etc/") && path.Clean(from) == from && reCopyEnd.MatchString(end)
}

// keepsCopy is isCopyName for a line that does not touch the copy again.
func (j *judge) keepsCopy(from, to string) bool {
	return isCopyName(from, to) && !slices.ContainsFunc(j.f.cmds, func(c shell.Command) bool {
		return c.Text() != j.c.Text() && slices.Contains([]string{"rm", "unlink", "shred", "srm", "trash", "mv", "find", "truncate", "xargs"}, c.Name())
	})
}

// ownPlace: the session works in a folder such as /var/lib/agent/builds/x, and
// t is something in it.
func ownPlace(t, cwd string) bool {
	return cwd != "" && !strings.HasPrefix(cwd, "/etc") && !strings.HasPrefix(t, "/") && !strings.HasPrefix(t, "~") && !strings.Contains(t, "..") && !strings.Contains(t, ":") && strings.Trim(t, "./*") != "" && strings.Count(cwd, "/") > 1
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// something is the name of a file that is not known.
const something = "/\x01"

// insideOf names something in each folder, for a command that goes through it.
func insideOf(ws []shell.Word) (out []shell.Word) {
	for _, w := range ws {
		out = append(out, w, shell.Word{Text: strings.TrimSuffix(w.Text, "/") + something})
	}
	return out
}

var reEmptyGroup = regexp.MustCompile(`^[\s({]*(?:(?::|true|false|echo\s+-n|echo)[\s;)}]*)+$`)

// printsNothing reports a command that leaves the file behind its > empty.
func printsNothing(c *shell.Command) bool {
	if c.Group() {
		return reEmptyGroup.MatchString(c.Body())
	}
	ops := operands(c)
	switch c.Name() {
	case "", ":", "true", "false":
		return true
	case "echo", "printf":
		return !slices.ContainsFunc(ops, func(w shell.Word) bool { return strings.TrimSpace(w.Text) != "" && w.Text != `\0` && w.Text != `\n` })
	case "cat":
		return len(ops) > 0 && c.Heredoc == "" && !slices.ContainsFunc(ops, func(w shell.Word) bool { return w.Text != "/dev/null" && w.Text != "/dev/zero" })
	}
	return false
}
