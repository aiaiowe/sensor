// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package shell

import (
	"regexp"
	"slices"
	"strings"
)

// Which strings and which input a command runs as shell text.

var shells = map[string]bool{"sh": true, "bash": true, "zsh": true, "dash": true, "ksh": true, "ash": true, "fish": true}

// IsShell reports whether name is a command interpreter.
func IsShell(name string) bool { return shells[name] }

// stdinFiles are names for a command's own standard input.
var stdinFiles = map[string]bool{"-": true, "/dev/stdin": true, "/dev/fd/0": true, "/proc/self/fd/0": true}

// remote commands run what follows somewhere else, by another shell if they
// name one.
var remote = map[string]bool{"docker": true, "podman": true, "nerdctl": true, "kubectl": true, "oc": true, "nsenter": true, "su": true, "machinectl": true, "lxc": true}

// reShellWord finds something in a remote command line that could read
// commands from standard input.
var reShellWord = regexp.MustCompile(`(?:^|[^\w-])(?:(?:ba|z|da|k|a|fi)?sh|eval|source|xargs|su|at)(?:$|[^\w-])|[$` + "`" + `]`)

// runsStdin reports whether c reads commands from its standard input.
func runsStdin(c *Command) bool {
	switch n := c.Name(); {
	case n == "at" || n == "batch":
		return true
	case n == "parallel":
		return !c.Has(":::") && len(flagless(c.Args[1:], parallelFlags)) == 0
	case n == "source" || n == ".":
		return len(c.Args) > 1 && stdinFiles[c.Args[1].Text]
	case n == "ssh":
		// Without a command ssh starts a shell; "cat > file" does not.
		rest := sshCommand(c)
		return rest == "" || reShellWord.MatchString(rest)
	case remote[n]:
		for i, a := range c.Args[1:] {
			if shells[base(a.Text)] {
				_, _, stdin := shellArgs(c.Args[i+2:])
				return stdin
			}
		}
		return n == "su" && !c.Has("-c", "--command")
	case shells[n]:
		_, _, stdin := shellArgs(c.Args[1:])
		return stdin
	}
	return false
}

// RunsStdin reports whether c executes what is piped into it.
func (c *Command) RunsStdin() bool { return runsStdin(c) }

// shellArgs reads the arguments of sh: the -c string, the words after it,
// and whether the shell reads its commands from standard input.
func shellArgs(args []Word) (script string, rest []Word, stdin bool) {
	script, rest, stdin, _ = shellWords(args)
	return script, rest, stdin
}

// shellWords is shellArgs, and returns the script file too, if there is one.
func shellWords(args []Word) (script string, rest []Word, stdin bool, file *Word) {
	command := false
	i := 0
	for ; i < len(args); i++ {
		t := args[i].Text
		if t == "--" || t == "-" {
			i++
			break
		}
		if v, ok := strings.CutPrefix(t, "--command="); ok {
			return v, args[i+1:], false, nil
		}
		if len(t) < 2 || t[0] != '-' && t[0] != '+' {
			break
		}
		if strings.HasPrefix(t, "--") {
			command = command || t == "--command"
			if t == "--rcfile" || t == "--init-file" {
				i++
			}
			continue
		}
		command = command || strings.Contains(t, "c")
		stdin = stdin || strings.Contains(t, "s")
		if strings.HasSuffix(t, "o") || strings.HasSuffix(t, "O") {
			i++ // -o pipefail
		}
	}
	switch {
	case i >= len(args):
		return "", nil, !command, nil
	case command:
		return args[i].Text, args[i+1:], false, nil
	case stdin || stdinFiles[args[i].Text]:
		return "", nil, true, nil
	}
	return "", nil, false, &args[i]
}

// ShellFile returns the script file that c, a shell, is told to run. A check
// of the syntax alone (-n) runs nothing.
func (c *Command) ShellFile() (Word, bool) {
	_, _, _, f := shellWords(c.Args[1:])
	if f == nil {
		return Word{}, false
	}
	for _, a := range c.Args[1:] {
		if a.Text == f.Text {
			break
		}
		if len(a.Text) > 1 && a.Text[0] == '-' && a.Text[1] != '-' && strings.Contains(a.Text, "n") {
			return Word{}, false
		}
	}
	return *f, true
}

// Output is the text c is known to print, or "".
func (c *Command) Output() string { return output(c) }

// sshCommand returns the command ssh is told to run on the other side.
func sshCommand(c *Command) string {
	skip := false
	for i, a := range c.Args[1:] {
		switch {
		case skip:
			skip = false
		case strings.HasPrefix(a.Text, "-"):
			skip = strings.ContainsRune("BbcDEeFIiJLlmOoPpQRSWw", rune(a.Text[len(a.Text)-1]))
		default:
			return strings.TrimPrefix(texts(c.Args[i+2:]), "-- ")
		}
	}
	return ""
}

// texts joins words the way ssh, eval and watch do.
func texts(ws []Word) string {
	var b strings.Builder
	for i, w := range ws {
		if i > 0 {
			b.WriteByte(' ')
		}
		b.WriteString(w.Text)
	}
	return b.String()
}

// quoted joins words so that reading them again gives the same words.
func quoted(ws []Word) string {
	var b strings.Builder
	for i, w := range ws {
		if i > 0 {
			b.WriteByte(' ')
		}
		if w.Quoted || strings.ContainsAny(w.Text, " \t\n;&|<>()'\"\\`#") {
			b.WriteString("'" + strings.ReplaceAll(w.Text, "'", `'\''`) + "'")
		} else {
			b.WriteString(w.Text)
		}
	}
	return b.String()
}

// fill puts the words after `sh -c script` in place of $0, $1 and $@.
func fill(script string, rest []Word) string {
	if len(rest) == 0 || !strings.Contains(script, "$") {
		return script
	}
	esc := strings.NewReplacer(`\`, `\\`, `"`, `\"`, "$", `\$`, "`", "\\`")
	pairs := []string{`"$@"`, quoted(rest[1:]), "$@", quoted(rest[1:]), "$*", esc.Replace(texts(rest[1:]))}
	for i, w := range rest[:min(len(rest), 10)] {
		n := string(rune('0' + i))
		pairs = append(pairs, "$"+n, esc.Replace(w.Text), "${"+n+"}", esc.Replace(w.Text))
	}
	out := strings.NewReplacer(pairs...).Replace(script)
	if len(out) > maxValue {
		return script
	}
	return out
}

// output is what c is known to print: the text of echo and printf, or its
// input, which cat, tee and most filters pass on.
func output(c *Command) string {
	if c.prints != "" {
		return c.prints
	}
	switch c.Name() {
	case "echo", "printf", "print":
		args := c.Args[1:]
		for len(args) > 0 && len(args[0].Text) > 1 && args[0].Text[0] == '-' && strings.Trim(args[0].Text, "-neErl") == "" {
			args = args[1:]
		}
		if c.Name() == "printf" && len(args) > 1 && strings.Contains(args[0].Text, "%") {
			args = args[1:]
		}
		return texts(args)
	}
	return c.Input
}

// Decoded undoes backslash escapes, as printf and some echos do.
func Decoded(s string) string { return decoded(s) }

// decoded undoes backslash escapes, as printf and some echos do.
func decoded(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	l := &lexer{s: strings.ReplaceAll(s, "'", `\'`) + "'"}
	var b strings.Builder
	if l.ansiC(&b) != nil {
		return s
	}
	return b.String()
}

// dashC are commands that run the value of -c in a shell.
var dashC = map[string]bool{"su": true, "sg": true, "script": true, "flock": true, "runuser": true, "npx": true, "npm": true}

// tmuxRuns are the tmux commands that start a program or type into one.
var tmuxRuns = []string{"new", "new-session", "neww", "new-window", "split-window", "splitw", "respawn-pane", "respawnp", "respawn-window", "respawnw",
	"run-shell", "run", "if-shell", "if", "popup", "display-popup", "pipe-pane", "pipep", "send-keys", "send"}

const parallelFlags = "jaINnLSPdrwmM"

// flagless drops leading flags; those in flags take the next word.
func flagless(ws []Word, flags string) []Word {
	for len(ws) > 0 && len(ws[0].Text) > 1 && ws[0].Text[0] == '-' {
		t := ws[0].Text
		ws = ws[1:]
		if t == "--" {
			break
		}
		if len(ws) > 0 && (strings.ContainsRune(flags, rune(t[len(t)-1])) && t[1] != '-' || longValue[t]) {
			ws = ws[1:]
		}
	}
	return ws
}

// reSSHRuns are ssh options whose value is a command.
var reSSHRuns = regexp.MustCompile(`(?is)^(?:-\w*o)?\s*(?:Proxy|Local|Remote|KnownHosts)Command\s*[=\s]\s*(.+)$`)

// reDashC is a flag cluster that ends in c.
var reDashC = regexp.MustCompile(`^-[a-z]*c$`)

// scripts returns the strings that c would itself run as shell commands.
// all are its words before wrappers such as sudo were dropped. loose ones may
// be prose, or text for another program: they are judged as far as they can
// be read, and no question is asked about the rest.
func scripts(c *Command, all []Word) (out, loose []string) {
	name := c.Name()
	after := func(flags string) []Word { return flagless(c.Args[1:], flags) }
	for i, a := range all {
		if _, ok := wrappers[base(all[0].Text)]; i > 0 && !ok {
			break
		}
		switch b := base(a.Text); {
		case b == "env" || b == "genv":
			for j := i + 1; j < len(all) && (strings.HasPrefix(all[j].Text, "-") || strings.Contains(all[j].Text, "=")); j++ {
				t := all[j].Text
				if v, ok := strings.CutPrefix(t, "--split-string="); ok {
					out = append(out, v+" "+quoted(all[j+1:]))
				} else if k := strings.IndexByte(t, 'S'); t == "--split-string" || k > 0 && t[1] != '-' && t[0] == '-' {
					v := ""
					if k > 0 {
						v = t[k+1:]
					}
					out = append(out, v+" "+texts(all[j+1:min(j+2, len(all))])+" "+quoted(all[min(j+2, len(all)):]))
					break
				}
			}
		case dashC[b] && (b != "npm" || i+1 < len(all) && (all[i+1].Text == "exec" || all[i+1].Text == "x")):
			for j := i + 1; j < len(all); j++ {
				t := all[j].Text
				if t == "-c" || t == "--command" || t == "--session-command" || t == "--call" || len(t) > 2 && t[0] == '-' && t[1] != '-' && strings.HasSuffix(t, "c") {
					if j+1 < len(all) {
						out = append(out, all[j+1].Text)
					}
					break
				}
				if _, v, ok := strings.Cut(t, "="); ok && (strings.HasPrefix(t, "--command=") || strings.HasPrefix(t, "--call=")) {
					out = append(out, v)
				}
			}
		}
	}
	switch name {
	case "eval":
		return append(out, strings.TrimPrefix(texts(c.Args[1:]), "-- ")), nil
	case "ssh", "scp", "sftp", "autossh", "mosh", "sshfs":
		for i, a := range c.Args {
			if m := reSSHRuns.FindStringSubmatch(a.Text); m != nil && i > 0 {
				out = append(out, strings.Trim(m[1], `"`))
			}
			if a.Text == "-S" && (name == "scp" || name == "sftp") && i+1 < len(c.Args) {
				out = append(out, c.Args[i+1].Text)
			}
		}
	case "source", ".":
		if len(c.Args) > 1 {
			out = append(out, c.Args[1].proc)
		}
	case "trap":
		if ws := after(""); len(ws) > 1 {
			out = append(out, ws[0].Text)
		}
	case "watch":
		out = append(out, texts(after("nq")))
	case "parallel", "sem", "hyperfine":
		out = append(out, strings.ReplaceAll(" "+texts(after(parallelFlags))+" ", " ::: ", " "))
	case "tmux":
		ws := after("LSfc")
		if len(ws) > 1 && slices.Contains(tmuxRuns, ws[0].Text) {
			keys := strings.HasPrefix(ws[0].Text, "send")
			for ws = ws[1:]; len(ws) > 1 && strings.HasPrefix(ws[0].Text, "-"); {
				value := len(ws[0].Text) > 1 && strings.ContainsRune("cntsxyFelpwhTSN", rune(ws[0].Text[len(ws[0].Text)-1]))
				if ws = ws[1:]; value {
					ws = ws[1:]
				}
			}
			ws = slices.DeleteFunc(slices.Clone(ws), func(w Word) bool { return keys && (w.Text == "Enter" || w.Text == "C-m") })
			if keys {
				loose = append(loose, texts(ws))
			} else {
				out = append(out, texts(ws))
			}
		}
	case "find", "fd":
		for i := 1; i < len(c.Args); i++ {
			switch c.Args[i].Text {
			case "-exec", "-execdir", "-ok", "-okdir", "-x", "-X", "--exec", "--exec-batch":
				j := i + 1
				for j < len(c.Args) && c.Args[j].Text != ";" && c.Args[j].Text != "+" {
					j++
				}
				out = append(out, quoted(c.Args[i+1:j]))
				i = j
			}
		}
	case "pwsh", "powershell":
		for i, a := range c.Args[1:] {
			if f := strings.ToLower(a.Text); (f == "-c" || f == "-command") && i+2 < len(c.Args) {
				loose = append(loose, texts(c.Args[i+2:]))
			}
		}
	case "vi", "vim", "nvim", "ex":
		for _, a := range c.Args[1:] {
			if v, ok := strings.CutPrefix(strings.TrimLeft(a.Text, "+:"), "!"); ok {
				out = append(out, v)
			}
		}
	}
	for _, a := range c.Assign {
		if n, v, _ := strings.Cut(a, "="); runsValue[strings.TrimSuffix(n, "+")] {
			out = append(out, v)
		}
	}
	out = append(out, settings(c)...)
	for i, a := range c.Args {
		// sh -c '...', also behind docker exec, su, nsenter and the like.
		if shells[base(a.Text)] {
			s, rest, _ := shellArgs(c.Args[i+1:])
			out = append(out, fill(s, rest))
			if i+1 < len(c.Args) && i == 0 {
				for _, w := range c.Args[1:] {
					out = append(out, w.proc)
				}
			}
			break
		}
	}
	if len(c.Args) > 2 && (c.Args[0].Glob || strings.ContainsAny(c.Args[0].Text, "${")) {
		// $0 -c, /bin/s? -c: it may be a shell, or $PYTHON.
		if reDashC.MatchString(c.Args[1].Text) {
			loose = append(loose, c.Args[2].Text)
		}
	}
	if name == "ssh" {
		out = append(out, sshCommand(c))
	}
	if codeRunners[strings.TrimRight(name, "0123456789.")] {
		for _, a := range c.Args[1:] {
			loose = append(loose, codeCommands(a.Text)...)
		}
	}
	return out, loose
}

// inputScripts returns what c runs of the text on its standard input.
func inputScripts(c *Command) (out, loose []string) {
	if c.Input == "" {
		return nil, nil
	}
	if runsStdin(c) {
		out = append(out, c.Input)
		if d := decoded(c.Input); d != c.Input && c.Heredoc == "" { // echo '...\n' | sh
			out = append(out, d)
		}
	}
	if codeRunners[strings.TrimRight(c.Name(), "0123456789.")] {
		loose = codeCommands(c.Input)
	}
	return out, loose
}

// settings returns commands held in flags and settings of git and rsync.
func settings(c *Command) (out []string) {
	name := c.Name()
	if name != "export" && name != "declare" && name != "typeset" && name != "rsync" && name != "git" {
		return nil
	}
	for i, a := range c.Args {
		k, v, ok := strings.Cut(a.Text, "=")
		switch {
		case name == "rsync" && len(a.Text) > 1 && a.Text[0] == '-' && a.Text[1] != '-':
			// -e, or a cluster such as -avze
			if e := strings.IndexAny(a.Text, "eBfTM"); e > 0 && a.Text[e] == 'e' {
				if e < len(a.Text)-1 {
					out = append(out, a.Text[e+1:])
				} else if i+1 < len(c.Args) {
					out = append(out, c.Args[i+1].Text)
				}
			}
		case name == "rsync" && k == "--rsh" && !ok && i+1 < len(c.Args):
			out = append(out, c.Args[i+1].Text)
		case ok && (runsValue[k] || k == "--rsh" || strings.EqualFold(k, "core.sshCommand")):
			out = append(out, v)
		case name == "git" && !ok && strings.EqualFold(k, "core.sshCommand") && i+1 < len(c.Args):
			out = append(out, c.Args[i+1].Text)
		}
	}
	return out
}

// runsValue are variables whose value git or rsync runs as a command.
var runsValue = map[string]bool{"GIT_SSH_COMMAND": true, "GIT_SSH": true, "RSYNC_RSH": true, "GIT_PROXY_COMMAND": true}

// codeRunners are other languages whose code can start a command.
var codeRunners = map[string]bool{"python": true, "node": true, "deno": true, "bun": true, "perl": true, "ruby": true, "php": true, "awk": true, "gawk": true, "mawk": true, "osascript": true, "expect": true}

const literal = `(?:"""(.*?)"""|'''(.*?)'''|"((?:[^"\\]|\\.)*)"|'((?:[^'\\]|\\.)*)'|` + "`([^`]*)`)"

var (
	reCodeCall = regexp.MustCompile(`(?s)\b(?:system|popen|Popen|run|call|check_\w+|getoutput|getstatusoutput|exec\w*|spawn\w*|shell_exec|passthru|do shell script|spawn)\s*\(?\s*(?:args\s*=\s*)?[rfbu]?` + literal)
	reCodeList = regexp.MustCompile(`(?s)\b(?:Popen|run|call|check_\w+|exec\w*|spawn\w*|system)\s*\(\s*(?:args\s*=\s*)?(?:` + literal + `\s*,\s*)?\[([^\]]*)\]`)
	reLiteral  = regexp.MustCompile(`(?s)` + literal)
	reSpawn    = regexp.MustCompile(`(?m)\bspawn\s+(?:-noecho\s+)?(\w.*)$`)
)

// codeCommands finds the shell commands that code in another language
// starts with a fixed string or list of strings.
func codeCommands(code string) []string {
	if len(code) < 6 || len(code) > maxInput {
		return nil
	}
	var out []string
	for _, m := range reCodeCall.FindAllStringSubmatch(code, 32) {
		out = append(out, unquote(m))
	}
	for _, m := range reCodeList.FindAllStringSubmatch(code, 32) {
		out = append(out, listCommand(m))
	}
	for _, m := range reSpawn.FindAllStringSubmatch(code, 8) {
		out = append(out, m[1])
	}
	return out
}

// callWords start every match of reCodeCall and reCodeList.
var callWords = []string{"system", "popen", "Popen", "run", "call", "check_", "getoutput", "getstatusoutput", "exec", "spawn", "shell_exec", "passthru", "do shell script"}

const (
	maxCalls   = 2048 // for each word
	callWindow = 2 << 10
)

var (
	reCallHere = regexp.MustCompile(`^` + reCodeCall.String())
	reListHere = regexp.MustCompile(`^` + reCodeList.String())
)

// CodeCall is a command that a source file starts, and where.
type CodeCall struct {
	Text string
	At   int
}

// CodeCommands is codeCommands for a source file. It looks only where one of
// the words is, because the patterns are slow on a long text.
// full reports that it holds more calls than are read.
func CodeCommands(code string) (out []CodeCall, full bool) {
	for _, w := range callWords {
		for at, n := 0, 0; ; n++ {
			i := strings.Index(code[at:], w)
			if i < 0 {
				break
			}
			if n == maxCalls {
				full = true
				break
			}
			i += at
			at = i + len(w)
			if i > 0 && nameByte(code[i-1], false) {
				continue
			}
			s := code[i:min(len(code), i+callWindow)]
			if open := strings.IndexByte(s, '['); open < 0 || strings.IndexByte(s[open:], ']') < 0 {
				// no list
			} else if m := reListHere.FindStringSubmatch(s); m != nil {
				out = append(out, CodeCall{listCommand(m), i})
			}
			if m := reCallHere.FindStringSubmatch(s); m != nil {
				out = append(out, CodeCall{unquote(m), i})
			}
		}
	}
	return out, full
}

// unquote returns the string that literal matched.
func unquote(m []string) string {
	s := m[1] + m[2] + m[3] + m[4] + m[5]
	return strings.NewReplacer(`\"`, `"`, `\'`, "'", `\n`, "\n").Replace(s)
}

// listCommand reads a match of reCodeList: run(["git", "status"]).
func listCommand(m []string) string {
	var ws []Word
	if s := unquote(m); s != "" {
		ws = append(ws, Word{Text: s})
	}
	for _, item := range listItems(unquote(m), m[6]) {
		ws = append(ws, Word{Text: item, Quoted: true})
	}
	if len(ws) > 1 && base(ws[0].Text) == base(ws[1].Text) {
		ws = ws[1:] // execvp("sh", ["sh", ...])
	}
	return quoted(ws)
}

// rePlus is a name joined to the string after it: dir + "/".
var rePlus = regexp.MustCompile(`[A-Za-z_$][\w$.]*(?:\([^()'"` + "`" + `]*\))?[ \t]*\+[ \t]*$`)

var reSep = regexp.MustCompile(`\bsep\b`)

// pathTools take a folder that code often puts together.
var pathTools = []string{"rm", "mv", "cp", "rsync", "chmod", "chown", "mkdir"}

// listItems returns the strings in a list in code. In ["rm", "-rf", dir + "/"]
// the last one is $_/, which is known only at run time, and not the root.
func listItems(tool, s string) (out []string) {
	from := 0
	for _, m := range reLiteral.FindAllStringSubmatchIndex(s, 64) {
		item := unquote(reLiteral.FindStringSubmatch(s[m[0]:m[1]]))
		if n := len(out); n == 0 && tool == "" {
			tool = item
		} else if strings.HasPrefix(item, "/") && slices.Contains(pathTools, base(tool)) && rePlus.MatchString(s[from:m[0]]) && !reSep.MatchString(s[from:m[0]]) {
			item = "$_" + item
		}
		from = m[1]
		out = append(out, item)
	}
	return out
}

// wrappers run the command that follows them. The value lists the flags
// that take an argument.
var wrappers = map[string]string{
	"sudo": "ugpCThrtRDU", "doas": "uC", "env": "uCS", "command": "", "builtin": "", "exec": "a", "nohup": "",
	"time": "fo", "nice": "n", "ionice": "cnp", "timeout": "ks", "stdbuf": "ioe", "setsid": "",
	"caffeinate": "tw", "xargs": "ILnPsdEaJRS", "busybox": "", "toybox": "", "unbuffer": "", "chroot": "",
	"repeat": "", "coproc": "", "flock": "wE", "taskset": "", "chrt": "TPD", "strace": "eopsuEPaISbOX", "ltrace": "eopsuaFnl", "torsocks": "", "torify": "",
	"proxychains": "f", "proxychains4": "f", "eatmydata": "", "fakeroot": "lsib", "unshare": "SGR", "systemd-run": "pEuGMH", "dbus-run-session": "", "setarch": "", "arch": "e",
	"rlwrap": "", "screen": "SceTtshp", "script": "tTIOBEm", "runuser": "uglG", "entr": "", "chronic": "", "ssh-agent": "tEP", "sshpass": "pfdeP",
}

// longValue are long flags of the wrappers whose value is the next word.
var longValue = map[string]bool{"--user": true, "--group": true, "--host": true, "--prompt": true, "--signal": true, "--kill-after": true, "--max-args": true, "--max-procs": true, "--process-slot-var": true, "--max-chars": true,
	"--delimiter": true, "--arg-file": true, "--unset": true, "--chdir": true, "--split-string": true, "--format": true, "--output": true, "--adjustment": true, "--class": true, "--classdata": true, "--role": true,
	"--type": true, "--chroot": true, "--other-user": true, "--close-from": true, "--command-timeout": true, "--input": true, "--error": true, "--property": true, "--unit": true, "--slice": true, "--setenv": true, "--uid": true, "--gid": true, "--interval": true, "--jobs": true}

// operand marks the wrappers that take one word of their own first: a
// duration, a count, a folder, a file.
var operand = map[string]bool{"timeout": true, "chroot": true, "repeat": true, "flock": true, "taskset": true, "chrt": true, "setarch": true, "script": true}

// runners start a command with a word of their own in front: uv run x.
var runners = map[string]string{"uv": "run", "poetry": "run", "pipenv": "run", "op": "run", "doppler": "run", "bundle": "exec", "direnv": "exec", "mise": "exec", "aws-vault": "exec"}

// keywords can stand in front of a command. "always" and the last line are
// zsh's.
var keywords = map[string]bool{"if": true, "then": true, "elif": true, "else": true, "do": true, "while": true, "until": true, "!": true, "{": true, "}": true, "fi": true, "done": true, "esac": true,
	"always": true, "noglob": true, "nocorrect": true, "-": true, "end": true}

// Unwrap drops sudo, env, timeout and the like in front of a command.
func Unwrap(args []Word) []Word {
	rest, _ := unwrap(args)
	return rest
}

// unwrap drops keywords and wrappers, so Args[0] is what really runs. xargs
// is kept as a trailing marker because its input matters: see XArgs.
// assign holds the NAME=value words given to env or sudo.
func unwrap(args []Word) (rest []Word, assign []string) {
	rest, assign, _ = unwrapIn(args)
	return rest, assign
}

// unwrapIn is unwrap, and returns the folders that the wrappers change to, each
// seen from the one before.
func unwrapIn(args []Word) (rest []Word, assign, folders []string) {
	viaXargs, brace := false, false
	for len(args) > 0 {
		if !args[0].Quoted {
			t := args[0].Text
			brace = brace || t == "{"
			if keywords[t] {
				args = args[1:]
				continue
			}
			if t == "function" && len(args) > 1 { // function f { ...
				args = args[2:]
				continue
			}
			if t == "[[" { // zsh: if [[ ... ]] { command
				if i := slices.IndexFunc(args, func(w Word) bool { return w.Text == "]]" }); i > 0 && i+1 < len(args) {
					args = args[i+1:]
					continue
				}
			}
		}
		name := base(args[0].Text)
		if sub, ok := runners[name]; ok && len(args) > 2 && args[1].Text == sub {
			rest := args[2:]
			if i := slices.IndexFunc(rest, func(w Word) bool { return w.Text == "--" }); i >= 0 {
				rest = rest[i+1:]
			} else {
				for len(rest) > 1 && strings.HasPrefix(rest[0].Text, "-") {
					rest = rest[1:]
				}
				if (name == "direnv" || name == "aws-vault") && len(rest) > 1 {
					rest = rest[1:]
				}
			}
			if len(rest) == 0 {
				break
			}
			args = rest
			continue
		}
		flags, ok := wrappers[name]
		if g := strings.TrimPrefix(name, "g"); !ok && g != name { // gtimeout: GNU tools on a Mac
			if flags, ok = wrappers[g]; ok {
				name = g
			}
		}
		if !ok || len(args) == 1 {
			break
		}
		rest := args[1:]
		folder := "" // the last one counts
		for len(rest) > 0 {
			t := rest[0].Text
			if n, _, ok := strings.Cut(t, "="); ok && isName(n) && (name == "env" || name == "sudo") {
				assign = append(assign, t)
				rest = rest[1:]
				continue
			}
			if !strings.HasPrefix(t, "-") || t == "-" {
				break
			}
			rest = rest[1:]
			if t == "--" {
				break
			}
			next := ""
			if len(rest) > 0 {
				next = rest[0].Text
			}
			if f := startFolder(name, flags, t, next); f != "" {
				folder = f
			}
			if len(rest) > 0 && (len(t) == 2 && strings.Contains(flags, t[1:]) || slices.Contains(together, name) && lastTakes(t, flags) || name == "env" && len(t) > 2 && strings.HasPrefix("--chdir", t) || name == "sudo" && len(t) > 4 && strings.HasPrefix("--chdir", t) || name == "screen" && strings.HasSuffix(t, "S") || name == "xargs" && t == "-i" && rest[0].Text == "{}" || longValue[t] && name != "systemd-run" || name == "systemd-run" && t == "--working-directory") {
				rest = rest[1:]
			}
		}
		if folder != "" {
			folders = append(folders, folder)
		}
		if operand[name] && len(rest) > 0 {
			rest = rest[1:]
		}
		if name == "coproc" && len(rest) > 1 && rest[1].Text == "{" { // coproc NAME { ...
			rest = rest[1:]
		}
		if len(rest) == 0 {
			break
		}
		if name == "xargs" {
			viaXargs = true
		}
		args = rest
	}
	if n := len(args) - 1; brace && n > 0 && args[n].Text == "}" && !args[n].Quoted {
		args = args[:n] // zsh: { command }
	}
	if viaXargs {
		args = append(append([]Word{}, args...), Word{Text: XArgs})
	}
	return args, assign, folders
}

// front is what unwrap dropped of args in front of kept.
func front(args, kept []Word) []Word {
	n := len(args) - len(kept)
	if len(kept) > 0 && kept[len(kept)-1].Text == XArgs {
		n++
	}
	return args[:max(0, min(n, len(args)))]
}

// later says that among the words that unwrap dropped is a systemd-run that
// sets a timer.
func later(args, kept []Word) bool {
	args = args[:max(0, len(args)-len(kept))]
	i := slices.IndexFunc(args, func(w Word) bool { return base(w.Text) == "systemd-run" })
	return i >= 0 && slices.ContainsFunc(args[i:], func(w Word) bool {
		return strings.HasPrefix(w.Text, "--on-") || strings.HasPrefix(w.Text, "--timer-property")
	})
}

// together are wrappers whose short options are often written as one word.
var together = []string{"xargs", "env", "sudo", "doas", "timeout", "nice", "ionice"}

// runsIn is the folder that a command starts in when the shell is in dir: env
// -C, sudo -D and systemd-run --working-directory name another one. dropped are
// the words in front of the command, which unwrap reads once more, so that the
// value of another option is not taken for a folder.
func runsIn(dir string, dropped []Word) string {
	if !slices.ContainsFunc(dropped, func(w Word) bool { return strings.HasPrefix(w.Text, "-") }) {
		return dir
	}
	_, _, folders := unwrapIn(append(slices.Clone(dropped), Word{Text: "x"}))
	for _, f := range folders {
		dir = Join(dir, f)
	}
	return dir
}

// startFolder is the folder that the option t of a wrapper names, if it does.
// next is the word after it.
func startFolder(wrapper, flags, t, next string) string {
	long, v, eq := strings.Cut(t, "=")
	switch wrapper {
	case "systemd-run":
		if long != "--working-directory" {
			return ""
		}
	case "env", "sudo":
		if strings.HasPrefix(t, "--") {
			if len(long) < 3 || wrapper == "sudo" && len(long) < 5 || !strings.HasPrefix("--chdir", long) {
				return ""
			}
			break
		}
		k := strings.IndexAny(t, flags)
		if k < 0 || t[k] != map[string]byte{"env": 'C', "sudo": 'D'}[wrapper] {
			return ""
		}
		v, eq = t[k+1:], k+1 < len(t)
	default:
		return ""
	}
	if !eq {
		return next
	}
	return v
}

// lastTakes says that the last of several short options written together takes
// the next word: xargs -0n 1.
func lastTakes(t, flags string) bool {
	i := strings.IndexAny(t, flags)
	return i > 0 && i == len(t)-1 && t[1] != '-'
}

// XArgs is appended to a command that xargs runs: more arguments arrive from
// the previous stage of the pipeline.
const XArgs = "\x00xargs"

// feedXArgs adds the arguments xargs is known to pass on.
func feedXArgs(c *Command) {
	n := len(c.Args) - 1
	if n < 1 || c.Args[n].Text != XArgs || c.Input == "" || len(c.Input) > maxValue {
		return
	}
	var given []Word
	for _, f := range strings.Fields(decoded(c.Input)) {
		given = append(given, Word{Text: strings.Trim(f, `"'`)})
	}
	args := slices.Clone(c.Args[:n])
	if i := slices.IndexFunc(args, func(w Word) bool { return strings.Contains(w.Text, "{}") }); i > 0 && len(given) > 0 {
		args[i].Text = strings.ReplaceAll(args[i].Text, "{}", given[0].Text)
		given = given[1:]
	}
	c.Args = append(append(args, given...), Word{Text: XArgs})
}
