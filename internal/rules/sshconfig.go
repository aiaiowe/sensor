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

// The SSH client config holds no key, so an agent may read it. It lies next to
// the private keys, though, and names them. A line that cuts the config's name,
// or opens the files that the config names, could read a key. This file finds
// such lines by following the variables that hold the config's name or text.
// It also has the texts about the config.

const configFile = `\.ssh/(?:config|config\.d/\.?[\w-][\w.-]*)` // not config.d/..

var (
	reSSHConfig  = regexp.MustCompile(`(?:^|/)` + configFile + `$`)
	reConfigWord = regexp.MustCompile(`[\w~$/{}.-]*` + configFile)
	// f=x, for f in x, printf -v f x and read f <<< x give f a value.
	reGives     = regexp.MustCompile(`(?:^|[^\w$])(\w+)\+?=([^\s;&|]*)|\bfor\s+(\w+)\s+in\b([^;\n]*)|\bprintf\s+-v\s*(\w+)([^;\n|&]*)`)
	reReads     = regexp.MustCompile(`\b(?:read|mapfile|readarray|select)\b([^;\n|&<]*)`)
	reGivenName = regexp.MustCompile(`\w+`)
	reUsesVar   = regexp.MustCompile(`\$\{?[!#^=~]?(\w+)`)
	// ${f%x}, ${f/x/y}, ${f:0:7}, ${(M)f#x}, $f:h and $f[1,5]. Not ${f:-y}.
	reCutsNamed = regexp.MustCompile(`\$\{(?:[!^=~]|\([^)]*\))?(\w+)(?:[^\w}:\[+=?-]|:[^+=?-]|\[(?:[^@*]|[@*][^\]]|[@*\]][^}]))|\$(\w+)(?::[A-Za-z&]|\[|\(:)`)
	reSplits    = regexp.MustCompile(`\bIFS=`)
	reNoIFS     = regexp.MustCompile(`\bIFS=(?:''|"")?(?:\s|$)`) // splits nothing
	reSedName   = regexp.MustCompile(`(?:^|[;{}\s\d$/!])F(?:$|[;}\s])`)
	// awk code that opens a file or starts a program, and code that writes one.
	reAwkStarts = regexp.MustCompile(`\bgetline\b|\bsystem\b|\bARG[VC]\b|\\\n|@\s*\w+\s*\(|[^|]\|&?\s*(?:""|\()|print[^}]*[^|]\|[^|]`)
	reAwkWrites = regexp.MustCompile(`(?s:print.*(?:>|[^|]\|[^|]))|\b(?:ENVIRON|FILENAME|PROCINFO|SYMTAB|FUNCTAB)\b|@(?:include|load|namespace)`)
	reCodeOpens = regexp.MustCompile(`(?i)\bopen\b|\bfile\b|urlopen|readfile|(?-i:\bPath\b)|\bsystem\b|\bexec|popen|subprocess|spawn|child_process|file_get_contents|fopen|\bqx\b|` + "`" + `|<\$|<>`)
	// readFileSync(0) is the program's input.
	reReadsInput = regexp.MustCompile(`\breadFileSync\(\s*(?:0|'/dev/stdin'|"/dev/stdin")\s*[,)]`)
	reOpensOne   = regexp.MustCompile(`\bopen\(\s*(?:'[^'"$\\]*'|"[^'"$\\]*")\s*[,)]`) // the name is written out
)

// inner returns the text inside each $( ), <( ) and ` ` of a line.
func inner(cmd string) (out []string) {
	for i := 0; i < len(cmd); i++ {
		if cmd[i] == '`' {
			n := strings.IndexByte(cmd[i+1:], '`')
			if n < 0 {
				return append(out, cmd[i+1:])
			}
			out = append(out, cmd[i+1:i+1+n])
			i += n + 1
			continue
		}
		if (cmd[i] != '$' && cmd[i] != '<') || i+1 == len(cmd) || cmd[i+1] != '(' {
			continue
		}
		depth, end := 0, len(cmd)
		for k := i + 1; k < len(cmd); k++ {
			if cmd[k] == '(' {
				depth++
			} else if cmd[k] == ')' {
				if depth--; depth == 0 {
					end = k
					break
				}
			}
		}
		out = append(out, cmd[i+2:end])
		i = end
	}
	return out
}

// configLine is what a line does with the name and the text of the config.
type configLine struct {
	inside bool // the config is named in a $( ), <( ) or ` `
	cuts   bool // a variable that holds its name is cut
	moves  bool // output may go elsewhere without a redirect: exec >a
	opens  bool // a file is opened by a name that may come from its text
}

func newConfigLine(cmd string, cmds []shell.Command) (l configLine) {
	bare := strings.NewReplacer("\\\n", "", `\`, "", `"`, "", "'", "").Replace(cmd)
	named, filled := map[string]bool{}, map[string]bool{}
	in := inner(cmd)
	l.inside = slices.ContainsFunc(in, reConfigWord.MatchString)
	unknown := slices.ContainsFunc(in, func(t string) bool { return !drawsOnly(t, bare) })
	uses := func(t string, set map[string]bool) bool {
		return slices.ContainsFunc(reUsesVar.FindAllStringSubmatch(t, -1), func(m []string) bool { return set[m[1]] })
	}
	fromOutput := func(t string) bool {
		return unknown && (strings.Contains(t, "$(") || strings.Contains(t, "`"))
	}
	for _, m := range reReads.FindAllStringSubmatch(withoutFind(bare), -1) {
		for _, n := range reGivenName.FindAllString(m[1], -1) {
			filled[n] = true
		}
		filled["REPLY"], filled["MAPFILE"] = true, true
	}
	gives := reGives.FindAllStringSubmatch(bare, -1)
	lastConfig := slices.ContainsFunc(cmds, func(c shell.Command) bool {
		return len(c.Args) > 0 && reSSHConfig.MatchString(c.Args[len(c.Args)-1].Text)
	})
	more := true
	for i := 0; i <= 20 && more; i++ { // g=$f; h=$g
		more = false
		for _, m := range gives {
			n, v := m[1]+m[3]+m[5], m[2]+m[4]+m[6]
			if !named[n] && (reConfigWord.MatchString(v) || uses(v, named) || reLastWord.MatchString(v+" ") && lastConfig) {
				named[n], more = true, true
			}
			if !filled[n] && (fromOutput(v) || uses(v, filled)) {
				filled[n], more = true, true
			}
		}
	}
	l.inside = l.inside || slices.ContainsFunc(in, func(t string) bool { return uses(t, named) })
	l.opens = l.inside && slices.ContainsFunc(cmds, func(c shell.Command) bool { // awk PROGRAM <(cat F)
		return runsOrOpens(&c) && hasPrefix(&c, "/dev/fd/")
	})
	l.moves = reMovesOut.MatchString(bare)
	if strings.Contains(bare, "<<<") && uses(bare, named) || reSetsConfig.MatchString(bare) || slices.ContainsFunc(reSetWord.FindAllString(bare, -1), func(t string) bool { return uses(t, named) }) {
		for n := range filled {
			named[n] = true
		}
		for _, n := range []string{"1", "2", "3", "4", "5", "6", "7", "8", "9", "@", "*"} {
			named[n] = true
		}
	}
	for _, t := range []string{cmd, bare} {
		for _, m := range reCutsNamed.FindAllStringSubmatch(t, -1) {
			l.cuts = l.cuts || named[m[1]+m[2]]
		}
	}
	l.cuts = l.cuts || more || len(named) > 0 && (reSplits.MatchString(reNoIFS.ReplaceAllString(bare, " ")) || strings.Contains(bare, "${!")) || lastWordCut(cmds)
	l.opens = l.opens || slices.ContainsFunc(cmds, func(c shell.Command) bool {
		return runsOwn(&c, bare) || opensNamed(&c, cmds, func(t string) bool { return uses(t, filled) || fromOutput(t) })
	})
	return l
}

// lastWordCut reports a $_ after a command that ends in the config's name:
// cat F; cat ${_%config}x.
func lastWordCut(cmds []shell.Command) bool {
	for i := 1; i < len(cmds); i++ {
		if a := cmds[i-1].Args; len(a) > 0 && reSSHConfig.MatchString(a[len(a)-1].Text) &&
			slices.ContainsFunc(cmds[i].Args, func(w shell.Word) bool {
				return reLastWord.MatchString(w.Text) && !strings.HasPrefix(w.Src, "'")
			}) {
			return true
		}
	}
	return false
}

var (
	reSetsConfig = regexp.MustCompile(`\bset\b[^;\n]*\.ssh/config`)
	reSetWord    = regexp.MustCompile(`\bset\b[^;\n|&]*`)
	reMovesOut   = regexp.MustCompile(`\b(?:exec|coproc|script)\b`)
)

var reLastWord = regexp.MustCompile(`\$_(?:\W|$)|\$\{_\W`)

// makesNames reports that the name of a private key could be made from the
// name of the SSH config that this command reads, or be read from the config.
func (j *judge) makesNames() bool {
	if j.names == nil {
		n := j.findsNames()
		j.names = &n
	}
	return *j.names
}

func (j *judge) findsNames() bool {
	l := j.line.config()
	if l.cuts || anyCmd(j.after(), runsOrOpens) || runsOrOpens(j.c) {
		return true
	}
	if !l.opens {
		return false
	}
	names := false
	switch j.c.Name() {
	case "ls", "stat", "file", "wc", "diff", "cmp":
		names = true
	case "sed", "gsed":
		names = slices.ContainsFunc(texts(j.c.Args[1:]), reSedName.MatchString)
	case "grep", "egrep", "rg":
		names = shortFlag(j.c, "HlL") || hasPrefix(j.c, "--files") || hasPrefix(j.c, "--with-f")
	}
	// grep IdentityFile F | while read a b; do cat $b.
	return j.c.Name() == "cp" || j.keepsOutput() || l.inside || l.moves || anyCmd(j.after(), writesFile) || !j.viewed() || names && !j.keepsNames()
}

// runsOrOpens reports a command that runs its input, or opens the files that
// its input names.
func runsOrOpens(c *shell.Command) bool {
	args := texts(c.Args[min(1, len(c.Args)):])
	switch n := c.Name(); n {
	case "sh", "bash", "zsh", "dash", "ash", "ksh", "csh", "tcsh", "fish", "source", ".", "parallel", "cpio":
		return true
	case "awk", "gawk", "mawk", "nawk":
		return awkOpens(c)
	case "sed", "gsed":
		return sedOpens(c)
	case "tar", "bsdtar", "sort", "wc", "du", "rsync", "zip", "cat", "head", "grep":
		return hasPrefix(c, "--files", "--file") || slices.Contains([]string{"tar", "bsdtar"}, n) && shortFlag(c, "T") || n == "zip" && shortFlag(c, "@")
	case "python", "python3", "perl", "ruby", "node", "php":
		// Without a program of its own it runs its input.
		own := false
		for i, a := range args {
			value := i > 0 && (args[i-1] == "-W" || args[i-1] == "-X")
			own = own || !strings.HasPrefix(a, "-") && !value && !strings.HasPrefix(a, "/dev/") && !strings.HasPrefix(a, "/proc/")
			if strings.HasPrefix(n, "python") {
				a = reOpensOne.ReplaceAllString(a, "") // in Perl and Ruby such a name can be a program
			}
			if reCodeOpens.MatchString(reReadsInput.ReplaceAllString(a, "")) {
				return true
			}
		}
		return !own
	}
	return false
}

// writesFile reports a filter that writes to a file without a redirect.
func writesFile(c *shell.Command) bool {
	switch c.Name() {
	case "sort", "less":
		return shortFlag(c, "oO") || hasPrefix(c, "--o", "--log", "--LOG")
	case "uniq":
		return len(operands(c)) > 1
	case "python", "python3", "perl", "ruby", "node", "php":
		return slices.ContainsFunc(texts(c.Args[1:]), reCodeOpens.MatchString)
	}
	return false
}

// opensNamed reports a command that opens a file by a name that is filled in,
// unless it is known to leave the content alone.
func opensNamed(c *shell.Command, cmds []shell.Command, filled func(string) bool) bool {
	if slices.ContainsFunc(c.Redirs, func(r shell.Redir) bool {
		return strings.Contains(r.Op, "<") && !strings.HasPrefix(r.Op, "<<") && filled(r.Target.Text)
	}) {
		return true
	}
	if len(c.Args) == 1 && reGivesOnly.MatchString(c.Args[0].Text) {
		return false // x=$(dig "$h") opens nothing; what dig does counts by itself
	}
	if len(c.Args) == 0 || slices.Contains(leavesContent, c.Name()) || slices.Contains(leavesIfPlain, c.Name()) && !shortFlag(c, "fFec") && !hasPrefix(c, "--f") && (c.Name() != "ansible" || !shortFlag(c, "ai") && !hasPrefix(c, "--a", "--i", "--e")) {
		return false
	}
	args := c.Args
	switch n := c.Name(); n {
	case "grep", "egrep", "rg": // the pattern opens nothing
		if k := slices.IndexFunc(args[1:], func(w shell.Word) bool { return !strings.HasPrefix(w.Text, "-") }); k >= 0 && !shortFlag(c, "fe") && !hasPrefix(c, "--f", "--r") {
			args = append(slices.Clone(args[:k+1]), args[k+2:]...)
		}
	case "tee": // tee "out/$h.txt" writes a new file, tee "$h" could be over a key
		args = slices.DeleteFunc(slices.Clone(args), func(w shell.Word) bool { return !reOnlyVar.MatchString(w.Text) })
	case "scp", "rsync": // "$h:/srv" is on another machine
		args = slices.DeleteFunc(slices.Clone(args), func(w shell.Word) bool { return reOtherHost.MatchString(w.Text) })
	}
	if c.Name() == "cp" && !shortFlag(c, "t") && !hasPrefix(c, "--t") { // the copy's own name may be filled in
		args = args[:len(args)-1]
	}
	return slices.ContainsFunc(args, func(w shell.Word) bool {
		if strings.Contains(w.Text, shell.XArgs) {
			// find . | xargs wc gets its names from elsewhere.
			feeds := false
			for i := range cmds {
				if o := &cmds[i]; o.Pipe == c.Pipe && o.Stage == c.Stage-1 {
					feeds = true
					names := o.Name() == "find" || o.Name() == "fd" || o.Name() == "git" && (o.Has("ls-files") || o.Has("diff") && o.Has("--name-only"))
					if !names || reReadsNames.MatchString(o.Text()) {
						return true
					}
				}
			}
			return !feeds
		}
		own := slices.Contains(ownVariables, c.Name()) && strings.HasPrefix(w.Src, "'") && strings.HasSuffix(w.Src, "'")
		return !own && filled(w.Text)
	})
}

var (
	reOtherHost  = regexp.MustCompile(`^(?:[\w.-]+@)?\$(?:\w+|\{\w+\}):[\w./~-]*$`)
	reFromFind   = regexp.MustCompile(`(?:^|[;&|(\n]|\b(?:do|then)\s)\s*(?:find|fd|git ls-files)\b[^|;&\n]*\|\s*while\s+(?:IFS=\S*\s+)?read\b[^;\n|&<]*`)
	reNewMeaning = regexp.MustCompile(`<|\(\s*\)|\b(?:alias|function|eval)\b`)
	reGivesOnly  = regexp.MustCompile(`^\w+\+?=`)
	// ownVariables have a $ of their own: awk '{print $2}'.
	ownVariables = []string{"awk", "gawk", "mawk", "nawk", "sed", "gsed", "grep", "egrep", "rg"}
	// leavesContent print or use the words they are given, not the content of
	// files with those names. leavesIfPlain do so without options like -f.
	leavesContent = []string{"", "echo", "printf", "ls", "stat", "test", "[", "[[", "for", "while", "until", "read", "true", "mkdir", "touch", "kill", "case", "whois", "cd", "basename", "dirname", "ssh-keygen", "ssh-add", "ping", "export", "local"}
	leavesIfPlain = []string{"date", "ssh", "ssh-keyscan", "host", "dig", "nc", "du", "wc", "nslookup", "traceroute", "mtr", "getent", "ansible"}
	// configReaders may show the config, besides readers and searches. Not
	// uniq and xxd, which write to a second file.
	configReaders = []string{"base64", "od", "hexdump", "strings", "tr", "nl", "comm", "paste", "column", "fold", "tac", "md5", "md5sum", "shasum", "sha1sum", "sha256sum", "sha512sum", "cksum", "b2sum"}
)

// withoutFind takes loops out of a line that read names from find, which are
// not from the config. Not if anything on the line may show what a file holds
// in their place.
func withoutFind(bare string) string {
	if reReadsNames.MatchString(bare) || reNewMeaning.MatchString(bare) {
		return bare
	}
	return reFromFind.ReplaceAllString(bare, " ")
}

// awkShows reports awk that only prints: a program that the shell leaves as it
// is, and no option but -F and -v.
func awkShows(c *shell.Command) bool {
	if runsOrOpens(c) || slices.ContainsFunc(texts(c.Args[1:]), func(a string) bool { return strings.Contains(a, "/inet") || reAwkWrites.MatchString(awkCode(a)) }) {
		return false
	}
	for i := 1; i < len(c.Args); i++ {
		w := c.Args[i]
		switch t := w.Text; {
		case t == "-F" || t == "-v":
			i++
		case strings.HasPrefix(t, "-F") || strings.HasPrefix(t, "-v"):
		case strings.HasPrefix(t, "-"):
			return false
		default: // the program
			return strings.HasPrefix(w.Src, "'") && strings.Count(w.Src, "'") == 2 && strings.HasSuffix(w.Src, "'") || !strings.ContainsAny(w.Src+t, "$`")
		}
	}
	return false
}

// sendsStream reports a redirect to another machine: > /dev/tcp/host/80.
func (j *judge) sendsStream() bool {
	return slices.ContainsFunc(j.pipes[j.c.Pipe], func(c *shell.Command) bool {
		return slices.ContainsFunc(c.Redirs, func(r shell.Redir) bool {
			return strings.Contains(r.Target.Text, "/dev/tcp/") || strings.Contains(r.Target.Text, "/dev/udp/")
		})
	})
}

// readsConfig reports a command that only shows the config that it names, in
// a plain line. The readers that harmlessSSH knows do not need one.
func (j *judge) readsConfig() bool {
	switch n := j.c.Name(); n {
	case "awk", "gawk", "mawk", "nawk", "for":
		return j.line.plain()
	default:
		return slices.Contains(configReaders, n) && j.line.plain()
	}
}

// plainLine reports a line in which every part is known to print and nothing
// else: a short list of commands, no output to a file, and no variable but
// that of a loop, as a whole word. What is not on the list makes it not plain.
func plainLine(cmd string, cmds []shell.Command) bool {
	bare := strings.NewReplacer("\\\n", "", `\`, "", `"`, "", "'", "").Replace(cmd)
	if reNotPlain.MatchString(cmd) || reNotPlain.MatchString(bare) || reUsesNames.MatchString(cmd) || reUsesNames.MatchString(bare) {
		return false
	}
	return !slices.ContainsFunc(cmds, func(c shell.Command) bool {
		return !plainCommand(&c) || slices.ContainsFunc(c.Redirs, func(r shell.Redir) bool {
			switch t := r.Target.Text; {
			case strings.Contains(r.Op, ">"):
				return t != "/dev/null" && (r.Op != ">&" || t != "1" && t != "2")
			default:
				return r.Op != "<" || strings.ContainsAny(t, "$`")
			}
		})
	})
}

func plainCommand(c *shell.Command) bool {
	if len(c.Args) == 0 {
		return true // the end of a loop
	}
	args := c.Args[1:]
	only := func(w shell.Word) bool { // "$f", not "$f"x, whose Text is $fx
		return reOnlyVar.MatchString(w.Text) && reOnlyVar.MatchString(strings.Trim(w.Src, `"`))
	}
	whole := func(w shell.Word) bool {
		return !strings.Contains(w.Text+w.Src, "$") || only(w) || reSSHConfig.MatchString(w.Text) && reHomeConfig.MatchString(w.Src)
	}
	switch n := c.Name(); n {
	case "echo", "true", "continue", "break":
		return true
	case "for", "cd": // the loop's files and the folder are written out
		return !slices.ContainsFunc(args, func(w shell.Word) bool {
			t := strings.TrimPrefix(w.Text, "$HOME/")
			return strings.Contains(t, "$") || n == "cd" && strings.Contains(t, ".ssh")
		})
	case "printf":
		return len(args) > 0 && !strings.HasPrefix(args[0].Text, "-") && !strings.Contains(args[0].Text, "$")
	case "awk", "gawk", "mawk", "nawk":
		return awkShows(c) && !slices.ContainsFunc(args, func(w shell.Word) bool { return !strings.HasPrefix(w.Src, "'") && !whole(w) })
	case "sed":
		return !slices.ContainsFunc(args, func(w shell.Word) bool {
			return !reSSHConfig.MatchString(w.Text) && !reSedShows.MatchString(w.Text) && !only(w)
		})
	case "uniq":
		return len(args) == 0 || len(args) == 1 && !strings.Contains(args[0].Text, "$")
	case "sort":
		return !shortFlag(c, "oT") && !hasPrefix(c, "--") && !slices.ContainsFunc(args, func(w shell.Word) bool { return !whole(w) })
	case "base64":
		return !shortFlag(c, "oD") && !hasPrefix(c, "--o") && !slices.ContainsFunc(args, func(w shell.Word) bool { return !whole(w) })
	default:
		return slices.Contains(plainCommands, n) && !slices.ContainsFunc(args, func(w shell.Word) bool { return !whole(w) })
	}
}

var (
	// Assignments, functions, and words that change what others mean.
	reNotPlain   = regexp.MustCompile(`(?:^|[;&|(\s])\w+(?:\[[^\]]*\])?\+?=|\(\s*\)|\b(?:set|declare|typeset|local|export|readonly|function|coproc|exec|alias|script|select|IFS|BASH_\w+|shopt|setopt|trap|enable)\b|=~|\.\./|/\.\.|\$_|\$\{[^}]*\W|\$[^\w{\s"'|/)]`)
	reHomeConfig = regexp.MustCompile(`^"?\$HOME/` + configFile + `"?$`)
	reOnlyVar    = regexp.MustCompile(`^\$(?:[A-Za-z]\w*|\{[A-Za-z]\w*\})$`)
	// plainCommands show what they are given and have no option that writes.
	plainCommands = []string{"cat", "head", "tail", "wc", "ls", "stat", "test", "[", "[[", "grep", "egrep", "fgrep", "nl", "cut", "tr",
		"od", "hexdump", "strings", "comm", "paste", "column", "fold", "tac", "md5", "md5sum", "shasum", "sha1sum", "sha256sum", "sha512sum", "cksum", "b2sum"}
)

const (
	sshConfigRisk   = "This file says which servers you use, with which user names and keys. It seldom holds a password, but whoever has it knows where you can sign in. Reading it with cat or grep alone is fine. This command could do more, such as send the text away or open a key that the file names."
	sshConfigAdvice = "If the agent should see it, ask for cat or grep on that file, with nothing else on the line. A copy of it needs a command of its own too."
	sshNamesRisk    = "The command makes a file name out of the name of your SSH settings. That could make the name of a private key, and whoever has the key can sign in as you."
	sshNamesAdvice  = "Say what the agent should read, and have it write the file name out."
	changesSSH      = "This changes the SSH settings, which can name commands to run when you connect."
	sshUnseen       = "AIAIOWE can't say which settings change."
	sshMaybeMore    = "There may be changes that AIAIOWE can't see."
	sshChangeAdvice = "Read what is written to the file. Say no if you did not ask for this."
)

// aboutSSHConfig puts the right risk on a refusal that is about nothing but
// the SSH config. Any other file keeps the text about keys.
func (r *Result) aboutSSHConfig(cmd string) {
	for i := range r.Hits {
		h := &r.Hits[i]
		if h.RuleID != SecretPathAccess || h.Shown != "" || h.risk != "" || len(h.Found) == 0 || len(h.Found) == maxFound ||
			slices.ContainsFunc(h.Found, func(t Trigger) bool { return t.Kind != KindFile || !isSSHConfig(t.Text) }) {
			continue
		}
		if secretPath(reConfigWord.ReplaceAllString(cmd, " ")) != "" {
			return // it names another file too
		}
		h.risk, h.Advice = sshConfigRisk, sshConfigAdvice
		if newConfigLine(cmd, nil).cuts {
			h.risk, h.Advice = sshNamesRisk, sshNamesAdvice
		}
	}
}

func isSSHConfig(file string) bool { return path.Clean(file) == file && reSSHConfig.MatchString(file) }

// sshSettings are the settings that a question names, by what they can do.
var sshSettings = []struct {
	names []string
	does  string // follows the names of those that were found
}{
	{[]string{"ProxyCommand", "LocalCommand", "KnownHostsCommand", "XAuthLocation", matchExec}, "can run a program on this computer when you connect"},
	{[]string{"PKCS11Provider", "SmartcardDevice", "SecurityKeyProvider"}, "can load code into ssh"},
	{[]string{"ForwardAgent"}, "can let a server use your keys while you are connected"},
	{[]string{"StrictHostKeyChecking", "UserKnownHostsFile", "GlobalKnownHostsFile"}, "can change the check that you reach the right server"},
	{[]string{"Include"}, "can load settings from another file"},
	{[]string{"HostName", "ProxyJump"}, "can send a connection to another server"},
	{[]string{"IdentityFile", "IdentitiesOnly", "IdentityAgent", "CertificateFile"}, "can change which key is used"},
}

const matchExec = "Match exec"

var (
	reSSHWord = regexp.MustCompile(`[A-Za-z][\w-]*`)
	// A setting with a value, where a line of the file may start.
	reSSHLine    = regexp.MustCompile(`(?m)(?:^|["'/|]|\\[nt])[ \t]*([A-Za-z]\w+)(?:[ \t]*=[ \t]*|[ \t]+)[^\s=]`)
	reSSHComment = regexp.MustCompile(`(?m)^[ \t]*#.*$`)
	reMatchExec  = regexp.MustCompile(`(?i)\bmatch\s[^\n]*\bexec\b`)
)

// sshChange says which settings the text of a change names. The names shown
// are ours, not the agent's. A word that can run something counts anywhere.
func sshChange(text string) string {
	text = reSSHComment.ReplaceAllString(text, "")
	anywhere := map[string]bool{strings.ToLower(matchExec): reMatchExec.MatchString(text)}
	for _, w := range reSSHWord.FindAllString(text, -1) {
		anywhere[strings.ToLower(w)] = true
	}
	lines := map[string]bool{}
	for _, m := range reSSHLine.FindAllStringSubmatch(text, -1) {
		lines[strings.ToLower(m[1])] = true
	}
	s := ""
	for i, g := range sshSettings {
		var found []string
		for _, n := range g.names {
			if lines[strings.ToLower(n)] || i < 3 && anywhere[strings.ToLower(n)] {
				found = append(found, n)
			}
		}
		if len(found) > 0 {
			s += "It names " + strings.Join(found, " and ") + ", which " + g.does + ". "
		}
	}
	if s == "" {
		return sshUnseen
	}
	return s + sshMaybeMore
}

// saysSSHChange adds to the question about a change of the SSH config. text is
// the command, or what a file tool writes.
func (r *Result) saysSSHChange(text string) {
	for i := range r.Hits {
		h := &r.Hits[i]
		if h.RuleID != HostPersistence || h.Shown != changesSSH {
			continue
		}
		h.Advice, h.Aside = sshChangeAdvice, sshChange(text)
		if slices.ContainsFunc(h.Found, func(t Trigger) bool { return strings.Contains(t.Text, "  (") }) {
			h.Aside = sshUnseen // a script does it
		}
	}
}
