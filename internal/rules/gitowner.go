// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package rules

import (
	"cmp"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/aiaiowe/sensor/internal/knownhosts"
	"github.com/aiaiowe/sensor/internal/shell"
)

// Where the project's code goes. github.com is on every allow-list, so the
// host alone does not tell a push to your own repository from one to somebody
// else's. The owner does (docs/git-owners.md).

// gitPlace is one place that a command sends code to, or names as such.
type gitPlace struct {
	owner   string // github.com/acme, or "" if it can't be worked out
	host    string // if that is known
	shown   string // for the person: the address, and the name that led to it
	short   string // a host without a dot that ssh looks up in its settings
	public  bool   // what goes there can be read by anyone
	saved   bool   // nothing goes there yet: the command saves the address
	account bool   // the owner is whoever gh is signed in as
	at      int    // the command
	maybe   bool   // only if a shift dropped other arguments than it seems
}

// gitTie says that a branch belongs to a remote. Without a name it is the one
// that the line is on, or one that is not known.
type gitTie struct{ branch, remote string }

const (
	unknownPlace   = "an address that is only known when the command runs"
	unreadPlace    = "an address that AIAIOWE could not read from git's settings"
	unknownAccount = "the account that gh is signed in to"
	ownReceiver    = "a program of its own that takes the push  (--receive-pack)"
	envPlace       = "an address that settings on the command line can change"
	unknownCommand = "a git command that is only known when it runs"
	morePlaces     = "more places than AIAIOWE looks at in one command"
	maxPlaces      = 256
)

var (
	// reGitEnv are variables that give git other settings, and reGhEnv those
	// that give gh another account.
	reGitEnv  = regexp.MustCompile(`(?s)^(?:GIT_(?:CONFIG|CONFIG_(?:GLOBAL|SYSTEM|COUNT|KEY\w*|VALUE\w*|PARAMETERS)|DIR|COMMON_DIR|EXEC_PATH|TEMPLATE_DIR)|HOME|XDG_CONFIG_HOME|CDPATH)(?:=|$)`)
	reGhEnv   = regexp.MustCompile(`^(?:GH_(?:TOKEN|HOST|CONFIG_DIR|ENTERPRISE_TOKEN|REPO)|GITHUB_(?:TOKEN|ENTERPRISE_TOKEN)|HOME|XDG_CONFIG_HOME)(?:=|$)`)
	reHereDoc = regexp.MustCompile(`^<<-?[ \t]*["'\\]?([\w.-]+)["']?`)
	// reRunsIn: env -C and sudo -D start a command in another folder.
	reRunsIn = regexp.MustCompile(`\benv(?:\s[^;&|\n]*?)?\s["']?(?:-[a-zA-Z]*C["']?\s*|--ch[a-z]*["']?[=\s]\s*)("[^"\n]*"|[^\s;&|"']+)|\bsudo(?:\s[^;&|\n]*?)?\s["']?(?:-[a-zA-Z]*D["']?\s*|--ch[a-z]*["']?[=\s]\s*)("[^"\n]*"|[^\s;&|"']+)`)
	// reRunsElsewhere: other programs that do.
	reRunsElsewhere = regexp.MustCompile(`\s-(?:execdir|okdir)\b|\s--(?:working-directory|workdir|wd)\b`)
	reShellEnv      = regexp.MustCompile(`(?i)(?:\$\{?env:|\b(?:set|new)-item\s+(?:-path\s+)?["']?env:[\\/]?)(?:GIT_(?:CONFIG|DIR|COMMON_DIR|EXEC_PATH|TEMPLATE_DIR|SSH)\w*|HOME|XDG_CONFIG_HOME)(?:\}?\s*=|\b[^=\n]*$|["']?\s)`)
	reDotNetEnv     = regexp.MustCompile(`(?i)::SetEnvironmentVariable\(\s*["'](?:GIT_(?:CONFIG|DIR|COMMON_DIR|EXEC_PATH|TEMPLATE_DIR|SSH)\w*|HOME|XDG_CONFIG_HOME)["']`)
	reToOutput      = regexp.MustCompile(`[0-9]*>&[0-9-]|&>`)
	reBundledExec   = regexp.MustCompile(`(?s)^-[a-zA-Z]*?x(.*)$`)
	reLoginVar      = regexp.MustCompile(`^\w+://[^/@\s]*\$\{?(\w+)`)
	reSSHLeads      = regexp.MustCompile(`(?i)^\s*(?:proxycommand|proxyusefdpass|hostname|include)(?:[=\s]|$)|^[^=\s]*[$` + "`" + `]`)
	// reAsksGit: the name of a remote that git itself gives. Which one is not
	// known, but it is one of the repository's.
	reAsksGit = regexp.MustCompile(`^\$\(\s*git\s+(?:remote(?:\s+(?:-v|show|get-url\s+(?:--push\s+)?[\w./-]+))?|config\s+(?:--get\s+|get\s+)?"?(?:branch\.(?:[\w./"${}-]|\$\(\s*git\s+(?:branch\s+--show-current|rev-parse\s+--abbrev-ref\s+HEAD|symbolic-ref\s+(?:-q\s+)?--short\s+(?:-q\s+)?HEAD)\s*\))+\.(?:push)?remote|remote\.(?:pushdefault|[\w./-]+\.(?:push)?url))"?|rev-parse\s+(?:--abbrev-ref\s+|--symbolic-full-name\s+)+['"]?[\w./"${}-]*@\{(?:u|upstream|push)\}['"]?)\s*(?:2>\s*/dev/null\s*)?` +
		// What follows may pick a line, but not bring one of its own.
		`(?:(?:\|\s*(?:awk\s+'(?:/[\w()]+/\s*)?\{\s*print \$1;?\s*(?:exit;?\s*)?\}'|(?:head|tail|sort|uniq)(?:\s+-(?:n\s*)?\w+)*|grep(?:\s+-[vEFimxwqoe]+)*\s+(?:-e\s+)?(?:"[^"$` + "`" + `]*"|'[^']*'|[\w^.-]+)|cut\s+-d\s*['"]?/['"]?\s+-f\s*1)|(?:\|\||;)\s*(?:echo\s+["']?[\w-]+["']?|true))\s*)*\)$`)
	reElseName = regexp.MustCompile(`(?:\|\||;)\s*echo\s+["']?([\w-]+)`)
	// reOwnURL: the address of one remote, asked from git.
	reOwnURL = regexp.MustCompile(`^\$\(\s*git\s+(?:remote\s+get-url\s+(?:--push\s+)?|config\s+(?:--get\s+|get\s+)?remote\.)([\w-]+)(?:\.(?:push)?url)?\s*(?:2>\s*/dev/null\s*)?\)$`)
	// reBaseName is a name without a slash, whatever it is.
	reBaseName = regexp.MustCompile("\\$\\(\\s*basename\\s+(?:\"(?:\\$\\w+|\\$\\((?:pwd|git rev-parse --show-toplevel)\\)|[\\w./-]*)\"|\\$?[\\w./-]+)(?:\\s+[\\w.]+)?\\s*\\)|\\$\\{\\w+##\\*/\\}")
	// reLocalStart: a path on this computer, whatever a variable further on holds.
	reLocalStart = regexp.MustCompile(`^(?:\.{0,2}/|~/|file:///)`)
	// reLocalPlace: a folder on this computer, whatever the variable holds.
	reLocalPlace = regexp.MustCompile("^(?:\\$\\(\\s*mktemp\\b[^()$;&|`]*\\)|\\$\\(\\s*(?:pwd|git\\s+rev-parse\\s+--show-toplevel)\\s*\\)|\\$\\{?(PWD|HOME|TMPDIR|OLDPWD)\\}?)(?:/[^`]*)?$")
	// reGitFile are the files that hold git's settings.
	reGitFile = regexp.MustCompile(`(?:^|[/~])\.gitconfig$|(?:^|/)git/config$|(?:^|/)\.git/(?:config|config\.lock|config\.worktree|commondir|HEAD|packed-refs)$|(?:^|/)\.git/(?:remotes|branches)/|^/etc/gitconfig$`)
	// reEditors are variables, and rePrograms settings, with a command that git
	// starts.
	reEditors  = regexp.MustCompile(`^(?:GIT_(?:SEQUENCE_EDITOR|EDITOR|PAGER|ASKPASS|EXTERNAL_DIFF)|EDITOR|VISUAL|PAGER)=(.*)$`)
	rePrograms = regexp.MustCompile(`^(?:sequence\.editor|core\.(?:editor|pager|fsmonitor|askpass)|pager\.\w+|(?:difftool|mergetool|diff|merge|filter)\.(?:cmd|command|driver|textconv|clean|smudge|process|external)|credential\.helper)$`)
	// reMovesGit are the settings that decide where a push goes.
	reMovesGit = regexp.MustCompile("(?i)^(?:remote|branch|url|include|includeif)(?:\\.|$)|[$`]")
	// reUnmovesGit are those whose old value leads elsewhere if they go.
	reUnmovesGit = regexp.MustCompile("(?i)^(?:remote|branch)(?:\\.[^.]*)?$|^remote\\..*(?:url|pushdefault)$|^branch\\..*remote$|^(?:url|include|includeif)(?:\\.|$)|[$`]")
	reKnownHost  = regexp.MustCompile(`^(?i:https?|ssh)://(?:[^/@\s]*@)?([A-Za-z0-9.-]+)(?::\d+)?/|^(?:[\w.-]+@)?([A-Za-z0-9.-]+):(?:[^/]|/[^/])`)
)

// reBashDrive is /c/ for C:\.
var reBashDrive = regexp.MustCompile(`^/([A-Za-z])(?:/|$)`)

// gitLine is what the commands of one line or script did before.
type gitLine struct {
	*gitLook
	cwd    string
	script string // the file that the commands are in
	src    *gitText
	here   int // where the current command starts
	depth  int // and how deep it is nested
	env    gitEnv
	// apart are other folders that the current command may run in, and odder
	// says that something like env starts it there.
	apart   []string
	odder   bool
	folder1 string // where it was read, for the names of files
	word    string // how the push spells the place
	// chain: all commands are joined by &&, so that each one runs only if those
	// before it did what they say.
	chain bool
	// trying: the arguments of this command are one guess of several. resolved
	// says that one of them names a remote.
	trying, resolved bool
	written          *shell.Command      // this command as the text has it
	gone             map[string][]string // remotes that the line takes away, by repository
	maybeLists       bool                // the text may name a list of ignored files
}

// gitEnv says which variables are set that lead git or gh elsewhere.
type gitEnv struct{ git, gh, ghHost bool }

func (a gitEnv) or(b gitEnv) gitEnv {
	return gitEnv{a.git || b.git, a.gh || b.gh, a.ghHost || b.ghHost}
}

// gitState is what the command line and its scripts change for all that
// follows.
type gitState struct {
	env    gitEnv              // exported, or set for a command that may run a script
	extra  []gitPair           // settings that are made
	moved  bool                // settings changed in a way that is not followed
	odd    bool                // to something that is only known later
	folder map[string]madeRepo // folders that are made
	mkdirs []string            // folders that mkdir makes
	copied map[string]bool     // names that a cp, mv or tar was given
	opened bool                // an archive was unpacked

	heads    map[string]*gitHead // by folder
	tracks   []gitTie            // the remotes of branches
	anyone   bool                // the branch may belong to any remote
	branches []string            // that git branch made, or named
	fetched  []string            // remotes that new branches may have come from
	pruned   bool                // branches of remotes went
	wrote    map[string]bool     // names of files that commands write
	subs     []string            // repositories with a submodule whose address changed
	saved    map[string]string   // variables with the branch at the start, and the folder
	stranger bool                // gh fetched the branch, maybe from somebody's fork
	made     gitMade             // what the line does to what a push sends
}

// gitHead is the branch that the line switched to, and the one before it.
type gitHead struct{ now, was string }

// madeRepo is a repository that the line makes.
type madeRepo struct {
	pairs []gitPair
	as    string // a worktree of the repository in this folder
	on    string // with this branch
}

// gitLook reads git's settings for one tool call, each folder once, and does
// not wait longer than gitTime in all. It takes no time from reading scripts.
type gitLook struct {
	gitState
	e     *Engine
	st    *engineState
	repos map[string]gitRepo
	left  time.Duration
	later []func()
	again func() // judges the command line once more, after a script changed something
	// set holds all that a variable may have been given, on the command line and
	// in the scripts: a word only shows the last value.
	set map[string][]string
	// guess are arguments that may not be meant for git.
	guess map[string]bool
	// pushes are looked at in the end, for keys in what they send.
	pushes []gitPush
	sent   *gitSend // what the current push says to send
}

const gitTime = 700 * time.Millisecond

func (e *Engine) lookAtGit(st *engineState) *gitLook {
	return &gitLook{e: e, st: st, repos: map[string]gitRepo{}, left: gitTime, set: map[string][]string{}, guess: map[string]bool{},
		gitState: gitState{folder: map[string]madeRepo{}, copied: map[string]bool{}, wrote: map[string]bool{}, saved: map[string]string{}, heads: map[string]*gitHead{}}}
}

// timed looks at the disk near p in what is left of the time.
func timed[T any](k *gitLook, p string, look func() T) (T, bool) {
	from := time.Now()
	v, ok := onDisk(k.e, k.st, p, from.Add(k.left), look)
	k.left = max(0, k.left-time.Since(from))
	return v, ok
}

// guarded says that the sensor must not open files near p.
func (k *gitLook) guarded(p string) bool {
	return k.st.cfg.ScriptsOff || k.e.SkipScript != nil && k.e.SkipScript(p)
}

// asksOwner: without a memory of approved owners the rule would ask at every
// push, so it rests. Where it refuses, it needs no memory.
func (e *Engine) asksOwner(st *engineState) bool {
	return e.Known != nil || st.action(EgressGitOwner) == ActionDeny
}

// mark changes if a script changes what holds for the command line after it.
func (k *gitLook) mark() string {
	var heads []string
	for d, h := range k.heads {
		heads = append(heads, d+"\x00"+h.now)
	}
	slices.Sort(heads)
	return fmt.Sprint(len(k.extra), len(k.tracks), len(k.folder), k.moved, k.odd, k.anyone, k.stranger, k.opened, len(k.subs), len(k.wrote), heads, k.made)
}

// runLater judges the scripts, and then the command line again if they changed
// something for it.
func (k *gitLook) runLater() {
	was := k.mark()
	for _, f := range k.later {
		f()
	}
	if k.again != nil && k.mark() != was {
		k.again()
	}
}

// gitFile is the script that commands stand in.
type gitFile struct {
	path  string
	args  []string
	known bool // it gets these arguments and no others
	shape *shell.ScriptText
}

// places lists where the commands send code, or say that code should go. They
// stand in the text of a file, or on the command line. What they change holds
// for the scripts that are looked at later.
func (k *gitLook) places(cmds []shell.Command, cwd, text string, file gitFile) (out []gitPlace) {
	if !k.e.asksOwner(k.st) && !k.e.checksPush(k.st) {
		return nil
	}
	plain := unquoted(text)
	k.made.waits = k.made.waits || waits(plain)
	if len(cmds) == 0 { // a long program that starts nothing: no need to read it as a shell script
		return nil
	}
	l := &gitLine{gitLook: k, cwd: cwd, script: file.path, src: newGitText(text, cmds, file.shape), gone: map[string][]string{}}
	l.maybeLists = maybeLists(text)
	if file.path == "" {
		joined := unquoted(text[:lastPush(cmds, text)])
		if fastToOutput.in(joined) {
			joined = reToOutput.ReplaceAllString(joined, "")
		}
		l.chain = !strings.ContainsAny(strings.ReplaceAll(joined, "&&", ""), ";&|\n(){}!`")
	}
	l.env.git = strings.Contains(plain, ":") && reShellEnv.MatchString(plain) || strings.Contains(text, "::") && reDotNetEnv.MatchString(text)
	if file.path != "" {
		l.env = l.env.or(k.gitState.env)
		r := argRun{loose: len(file.args)}
		if len(file.args) > maxFills/2 {
			r = argRun{args: []string{unknownArg}}
		} else {
			r.args = file.args
			if i := slices.IndexFunc(r.args, func(a string) bool { return strings.ContainsAny(a, "$`*?") || strings.Contains(a, shell.XArgs) }); i >= 0 {
				r.loose = i
			}
		}
		l.src.runs, l.src.known = []argRun{r}, file.known
	}
	out = l.pass(cmds, nil)
	if l.src.repeats() {
		// What runs later than it is read, or again, does so with all that the
		// text has changed by then.
		out = l.pass(cmds, out)
	}
	return out
}

var fastToOutput = needs(reToOutput)

// lastPush is where the last command stands that may be a push.
func lastPush(cmds []shell.Command, text string) int {
	end := -1
	for i := range cmds {
		c := &cmds[i]
		if isGit(c) && len(c.Args) > 1 && c.At <= len(text) {
			if v := c.Args[1].Text; !slices.Contains(gitVerbs, v) && !slices.Contains([]string{"remote", "fetch", "pull", "config", "checkout", "switch", "branch", "init", "clone"}, v) {
				end = max(end, c.At)
			}
		}
	}
	if end < 0 {
		return len(text)
	}
	return end
}

func (l *gitLine) pass(cmds []shell.Command, out []gitPlace) []gitPlace {
	far := map[int]bool{}    // where a command for another machine starts
	with := map[int]gitEnv{} // the variables for all that a command starts
	for i := range cmds {
		c := &cmds[i]
		if c.Again { // the next one is the same, read as it runs
			continue
		}
		l.here, l.depth, l.apart, l.odder = c.At, c.Depth, nil, false
		var ps []gitPlace
		l.trying, l.resolved, l.written = false, false, c
		for _, c := range l.spread(c) {
			l.lists(c)
			ps = addPlace(ps, l.judge(c, cmds[:i], far, with)...)
		}
		if l.resolved {
			ps = slices.DeleteFunc(ps, func(p gitPlace) bool { return p.maybe })
		}
		for _, p := range ps {
			p.at = i
			if k := slices.IndexFunc(out, func(o gitPlace) bool { return o.owner == p.owner && o.shown == p.shown && o.public == p.public }); k < 0 {
				out = append(out, p)
			} else {
				out[k].saved = out[k].saved && p.saved
			}
		}
		if len(out) > maxPlaces {
			return append(out, gitPlace{shown: morePlaces, at: i})
		}
	}
	return out
}

// judge is step for a command that may be started by another one, or on
// another machine.
func (l *gitLine) judge(c *shell.Command, before []shell.Command, far map[int]bool, with map[int]gitEnv) (ps []gitPlace) {
	if slices.ContainsFunc(c.Args, namesGit) {
		l.goesApart(c)
		c = started(c)
		// An option of env that was not read as env does.
		if at := slices.IndexFunc(c.Args, func(w shell.Word) bool { return path.Base(w.Text) == "git" || path.Base(w.Text) == "gh" }); at > 0 && l.odder && !readsText[c.Name()] {
			d := *c
			d.Args = d.Args[at:]
			c = &d
		}
	}
	if elsewhere[c.Name()] && len(c.Subs) == 0 && !slices.ContainsFunc(c.Args, func(w shell.Word) bool { return reThisHost.MatchString(w.Text) }) {
		far[c.At] = true
	}
	if far[c.At] && c.Depth > 0 {
		ps = l.farAway(c)
	} else {
		if was := l.env; c.Depth > 0 && with[c.At] != (gitEnv{}) {
			l.env = was.or(with[c.At])
			ps = l.step(c, before, 0)
			l.env = was
		} else {
			ps = l.step(c, before, 0)
		}
		if env, all := l.envOf(c); !all {
			with[c.At] = with[c.At].or(env)
		}
	}
	return ps
}

// goesApart looks for a program that starts git in another folder.
func (l *gitLine) goesApart(c *shell.Command) {
	s := l.src.ahead(c)
	if s == "" {
		return
	}
	l.odder = reRunsElsewhere.MatchString(s)
	if l.odder {
		l.apart = []string{"$elsewhere"}
	}
	ms := reRunsIn.FindAllStringSubmatch(s, maxPlaces)
	l.odd = l.odd || len(ms) == maxPlaces
	for _, m := range ms {
		l.odder, l.apart = true, appendUnique(l.apart, strings.Trim(cmp.Or(m[1], m[2]), `"'`))
	}
}

// step judges one command with the variables that are set for it.
func (l *gitLine) step(c *shell.Command, before []shell.Command, depth int) []gitPlace {
	l.sets(c)
	env, all := l.envOf(c)
	was := l.env
	l.env = was.or(env)
	ps := l.command(c, before, depth)
	if !all { // A=b before a command is for that one only, and what it starts
		l.env = was
	}
	if n := c.Name(); all || n != "git" && n != "gh" {
		l.gitState.env = l.gitState.env.or(env)
	}
	return ps
}

// unquoted is a shell text without what stands in quotes, in comments and in
// here-documents.
func unquoted(s string) string {
	var b strings.Builder
	var ends []string // of here-documents that start on this line
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '\\':
			i++
		case c == '\'':
			n := strings.IndexByte(s[i+1:], '\'')
			if n < 0 {
				return b.String()
			}
			i += n + 1
			b.WriteByte('_')
		case c == '"':
			for i++; i < len(s) && s[i] != '"'; i++ {
				if s[i] == '\\' {
					i++
				}
			}
			b.WriteByte('_')
		case c == '#' && (i == 0 || strings.IndexByte(" \t\n;", s[i-1]) >= 0):
			n := strings.IndexByte(s[i:], '\n')
			if n < 0 {
				return b.String()
			}
			i += n - 1
		case c == '<' && !strings.HasPrefix(s[i:], "<<<"):
			if m := reHereDoc.FindStringSubmatch(s[i:min(len(s), i+200)]); m != nil {
				ends = append(ends, m[1])
				i += len(m[0]) - 1
				continue
			}
			b.WriteByte(c)
		case c == '<':
			i += 2
		case c == '\n' && len(ends) > 0:
			for _, e := range ends {
				for i < len(s) {
					line, _, _ := strings.Cut(s[i+1:], "\n")
					if i += len(line) + 1; strings.TrimSpace(line) == e {
						break
					}
				}
			}
			ends = nil
			b.WriteByte(c)
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}

// readsText are programs that only print or search the words behind them.
var readsText = map[string]bool{"echo": true, "printf": true, "grep": true, "rg": true, "which": true, "type": true, "command": true, "git": true, "gh": true, "man": true}

func namesGit(w shell.Word) bool {
	return strings.Contains(w.Text, "git") || strings.Contains(w.Text, "gh")
}

// reThisHost: ssh to this computer.
var reThisHost = regexp.MustCompile(`(?i)^(?:ssh://)?(?:[^@/]*@)?(?:localhost|127\.[0-9.]+|\[?::1\]?|0(?:\.0\.0\.0)?)(?:[:/].*)?$`)

// farAway judges a push on another machine: only an address in the command
// itself says where it goes.
func (l *gitLine) farAway(c *shell.Command) (out []gitPlace) {
	if g, ok := l.readGitCall(c); isGit(c) && ok && slices.Contains(g.verbs, "push") {
		ops, _ := splitArgs(g.args, gitPushValues)
		if len(ops) > 0 && strings.Contains(ops[0].Text, ":") {
			out = addPlace(nil, place(ops[0].Text, ""))
		}
	}
	return out
}

func setsForAll(c *shell.Command) bool {
	return len(c.Args) == 0 || slices.Contains([]string{"export", "declare", "typeset", "readonly", "read", "for"}, c.Name()) || reSetsVar.MatchString(c.Args[0].Text)
}

// envOf looks at the variables that a command sets, for all that follows or
// for itself.
func (l *gitLine) envOf(c *shell.Command) (env gitEnv, all bool) {
	all = setsForAll(c)
	ws := slices.Clone(c.Assign)
	if all {
		ws = append(ws, texts(c.Args)...)
	}
	for _, w := range ws {
		n, v, _ := strings.Cut(w, "=")
		switch {
		case n == "GIT_SSH" || n == "GIT_SSH_COMMAND":
			env.git = env.git || otherSSH(v)
		case n == "HOME" && (slices.Contains([]string{"$HOME", "${HOME}", "~"}, strings.Trim(v, `"`)) || homeDir != "" && v == homeDir):
		case n == "CDPATH" && strings.Trim(v, `"'`) == "":
		case n == "XDG_CONFIG_HOME" && (v == "$HOME/.config" || v == "~/.config" || homeDir != "" && v == homeDir+"/.config"):
		default:
			env.git = env.git || reGitEnv.MatchString(w)
			env.gh = env.gh || reGhEnv.MatchString(w)
			env.ghHost = env.ghHost || n == "GH_HOST"
		}
	}
	return env, all
}

// sshValues are the options of ssh that take a value.
const sshValues = "BbcDEeFIiJLlmOoPpQRSWw"

// otherSSH says that a value of GIT_SSH_COMMAND can lead an address to another
// host: another program, other settings for ssh, or a host of its own.
func otherSSH(v string) bool {
	if v = strings.TrimSpace(v); len(v) > 1 && (v[0] == '"' || v[0] == '\'') && strings.IndexByte(v[1:], v[0]) == len(v)-2 {
		v = v[1 : len(v)-1]
	}
	if v == "" {
		return false
	}
	cs, err := shell.Parse(strings.ReplaceAll(v, `\`, "/"))
	if err != nil || len(cs) != 1 || len(cs[0].Args) == 0 {
		return true
	}
	if n := cs[0].Name(); n != "ssh" {
		return true
	}
	args := texts(cs[0].Args[1:])
	for i := 0; i < len(args); i++ {
		a := args[i]
		if len(a) < 2 || a[0] != '-' {
			return true // the host, for ssh
		}
		k := 1
		for k < len(a) && !strings.Contains(sshValues, a[k:k+1]) {
			k++
		}
		if k == len(a) {
			continue
		}
		o, v := a[k], a[k+1:]
		if v == "" {
			if i++; i == len(args) {
				return true
			}
			v = args[i]
		}
		switch {
		case o == 'F' && v != "/dev/null" && v != "none", o == 'W', o == 'o' && reSSHLeads.MatchString(v):
			return true
		}
	}
	return false
}

// command judges one command. before are those that stand in front of it.
func (l *gitLine) command(c *shell.Command, before []shell.Command, depth int) []gitPlace {
	n := c.Name()
	l.folder1 = c.Folder
	switch {
	case isGit(c):
		return l.git(c, before, depth)
	case n == "gh":
		return l.gh(c)
	case slices.Contains([]string{"cp", "mv", "rsync", "ln", "ditto", "install"}, n):
		for i, a := range c.Args[1:] {
			if c.Args[i].Text == "--exclude" || strings.HasPrefix(a.Text, "-") {
				continue
			}
			b := path.Base(a.Text)
			// It may be the one of a repository here. A copy of our own is not.
			l.odd = l.odd || b == ".git" && (n == "mv" || a.Text != ".git" || i == len(c.Args)-2 || l.hasRepo(inside(c.Folder, c.Args[len(c.Args)-1].Text)))
			if len(l.copied) < maxPlaces {
				l.copied[b] = true
			} else {
				l.opened = true
			}
		}
		if len(c.Args) > 2 {
			l.writes(c.Args[len(c.Args)-1])
		}
	case n == "tee", (n == "sed" || n == "perl" || n == "gsed") && slices.ContainsFunc(c.Args, func(w shell.Word) bool {
		return strings.HasPrefix(w.Text, "-") && strings.Contains(w.Text, "i")
	}):
		for _, a := range c.Args[1:] {
			l.writes(a)
		}
	case n == "touch" || n == "rm":
		for _, a := range c.Args[1:] {
			l.odd = l.odd || strings.HasSuffix(a.Text, "config.lock") // then git changes no settings
			l.pruned = l.pruned || n == "rm" && strings.Contains(inside(c.Folder, a.Text), ".git/")
		}
	case n == "mkdir":
		for _, a := range c.Args[1:] {
			for _, d := range l.wordValues(a) {
				if !strings.HasPrefix(d, "-") && len(l.mkdirs) < maxPlaces {
					l.mkdirs = append(l.mkdirs, l.at(shell.Join(c.Folder, d)))
				}
			}
		}
	case slices.Contains([]string{"tar", "bsdtar", "gtar", "unzip", "7z", "7za", "cpio", "unar", "pax"}, n):
		l.opened = true
	}
	for _, r := range c.Redirs {
		if strings.Contains(r.Op, ">") && path.Base(r.Target.Text) == ".git" {
			l.odd = true
		}
		if strings.Contains(r.Op, ">") {
			l.writes(r.Target)
		}
	}
	return nil
}

// hasRepo says that there may be a repository in the folder d already.
func (l *gitLine) hasRepo(d string) bool {
	at := l.path(d)
	return at == "" || !l.guarded(filepath.Join(at, "x")) && (l.isFile(at, ".git") || l.isFile(at, "HEAD"))
}

// writes notes a change to a file with git's settings.
func (l *gitLine) writes(w shell.Word) {
	for _, p := range l.wordValues(w) {
		if len(l.wrote) < maxPlaces {
			l.wrote[path.Base(p)] = true
		} else {
			l.odd = true
		}
		m := reGitFile.FindString(inside(l.folder1, p))
		if m == "" {
			continue
		}
		if !strings.Contains(m, ".git/") { // only those of the person count
			full := l.path(inside(l.folder1, p))
			if full != "" && homeDir != "" && full != filepath.Join(homeDir, ".gitconfig") && full != filepath.Join(homeDir, ".config", "git", "config") && !strings.HasPrefix(full, "/etc/") {
				continue
			}
		}
		if path.Base(p) == "HEAD" {
			l.anyone = true
		} else {
			l.odd = true
		}
	}
}

// serves judges a program that git starts in place of its own at the other end,
// which is here if that is a folder.
func (l *gitLine) serves(g *gitCall, flags map[string]shell.Word, depth int) (out []gitPlace) {
	for _, n := range []string{"--upload-pack", "--exec", "-u"} {
		if w, ok := flags[n]; ok && strings.Contains(w.Text, "push") {
			out = addPlace(out, l.inner(w.Text, l.top(g), nil, depth)...)
		}
	}
	return out
}

// starts judges the commands that git itself starts, from settings and
// variables. Most are editors, which push nothing.
func (l *gitLine) starts(g *gitCall, c *shell.Command, depth int) (out []gitPlace) {
	run := func(v string) {
		if strings.Contains(v, "push") {
			out = addPlace(out, l.inner(v, l.top(g), nil, depth)...)
		}
	}
	for _, a := range c.Assign {
		if m := reEditors.FindStringSubmatch(a); m != nil {
			run(strings.Trim(m[1], `"'`))
		}
	}
	for _, p := range slices.Concat(l.extra, g.pairs) {
		if rePrograms.MatchString(p.section + "." + p.key) {
			run(strings.TrimPrefix(p.value, "!"))
		}
	}
	for i, a := range g.args {
		for _, o := range []string{"-x", "--extcmd", "-O", "--open-files-in-pager"} {
			v, ok := strings.CutPrefix(a.Text, o)
			switch {
			case !ok || !slices.Contains(g.verbs, "difftool") && !slices.Contains(g.verbs, "grep"):
			case v == "" && i+1 < len(g.args):
				run(g.args[i+1].Text)
			default:
				run(strings.TrimPrefix(v, "="))
			}
		}
	}
	return out
}

// inner judges commands that git runs, given as text.
func (l *gitLine) inner(text, dir string, more []shell.Word, depth int) (out []gitPlace) {
	if depth > 3 {
		return []gitPlace{{shown: unknownPlace}}
	}
	cs, _ := shell.Parse(text)
	if n := len(cs); n > 0 && len(more) > 0 {
		cs[n-1].Args = append(cs[n-1].Args[:len(cs[n-1].Args):len(cs[n-1].Args)], more...)
	}
	src, here, env := l.src, l.here, l.env
	l.src = newGitText(text, cs, nil)
	if l.src.outer, l.src.outerAt = src, here; more != nil {
		l.src.outer = nil
		l.src.runs, l.src.known = src.callOf(more, src.runsAt(here, 0), src.shifts(here)), true
	}
	for i := range cs {
		cs[i].Folder = inside(dir, cs[i].Folder)
	}
	for i := range l.src.funcs {
		l.src.funcs[i].Folder = inside(dir, l.src.funcs[i].Folder)
	}
	for i := range l.src.loops {
		p := &l.src.loops[i]
		p.Start, p.Folder = inside(dir, p.Start), inside(dir, p.Folder)
	}
	l.src.last = inside(dir, l.src.last)
	for range 2 {
		for i := range cs {
			l.here = cs[i].At
			out = addPlace(out, l.step(&cs[i], cs[:i], depth+1)...)
		}
		if !l.src.repeats() {
			break
		}
	}
	l.src, l.here, l.env = src, here, env
	return out
}

// place judges one address. how is the name that led to it, or "".
func place(address, how string) gitPlace {
	if reLocalPlace.MatchString(address) || reLocalStart.MatchString(address) {
		return gitPlace{}
	}
	owner, ok := ownerOf(address)
	if i := reBaseName.FindStringIndex(address); i != nil && !strings.Contains(address[i[1]:], "/") {
		// The name is that of the repository only if the owner stands before it.
		one, ok1 := ownerOf(address[:i[0]] + "NAME" + address[i[1]:])
		two, ok2 := ownerOf(address[:i[0]] + "OTHER" + address[i[1]:])
		if ok1 && ok2 && one == two && one != "" {
			owner, ok = one, true
		}
	}
	if ok && owner == "" {
		if !strings.ContainsAny(address, "$`") {
			return gitPlace{} // on this computer
		}
		ok = false
	}
	p := gitPlace{owner: owner, shown: shownAddress(address)}
	if m := reKnownHost.FindStringSubmatch(address); m != nil && !ok {
		if hs := authorityHosts(m[1] + m[2]); len(hs) == 1 {
			p.host = cmp.Or(sameHost[hs[0]], hs[0])
		}
	} else if ok {
		p.host, _, _ = strings.Cut(owner, "/")
	}
	if m := reSSHName.FindStringSubmatch(address); m != nil && !strings.EqualFold(m[1]+m[2], "localhost") {
		p.short = m[1] + m[2]
	}
	if how != "" && how != address {
		if strings.ContainsAny(how, ":@") {
			how = shownAddress(how)
		}
		p.shown += "  (" + how + ")"
	}
	return p
}

func addPlace(out []gitPlace, ps ...gitPlace) []gitPlace {
	for _, p := range ps {
		if p.shown != "" && !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	return out
}

func (l *gitLine) git(c *shell.Command, before []shell.Command, depth int) (out []gitPlace) {
	g, ok := l.readGitCall(c)
	if !ok {
		return nil
	}
	out = l.starts(&g, c, depth)
	for _, v := range g.verbs {
		out = addPlace(out, l.verb(&g, v, c, before, depth)...)
	}
	return out
}

// reXArgsName is what xargs replaces: xargs -I{}. Without a name it is {}.
var reXArgsName = regexp.MustCompile(`\bxargs\s+(?:-\S+\s+(?:(?:"[^"]*"|'[^']*'|[^-\s]\S*)\s+)?)*-(?:\w*[IJ]\s*|\w*i|-replace=)["']?([^\s"']+)`)

// reBringsSettings is an option of git clone that sets something for later.
var reBringsSettings = regexp.MustCompile(`^(?:-[a-zA-Z0-9]*[co]|--(?:c|t|o))`)

var reSingleQuoted = regexp.MustCompile(`^'[^']*'$`)

// isLiteral says that a word is what it is in any case. A variable may hold
// something else by the time that the command runs. So nothing that lets a
// push pass without a question may rest on a word that is not literal.
func isLiteral(w shell.Word) bool {
	return !strings.ContainsAny(w.Src, "$`") || reSingleQuoted.MatchString(w.Src)
}

func literal(ws []shell.Word) []shell.Word {
	return slices.DeleteFunc(slices.Clone(ws), func(w shell.Word) bool { return !isLiteral(w) })
}

// given says that an option was used, also shortened, as git allows.
func given(flags map[string]shell.Word, name string) bool {
	if _, ok := flags[name]; ok || !strings.HasPrefix(name, "--") {
		return ok
	}
	for f := range flags {
		if len(f) > 3 && strings.HasPrefix(f, "--") && strings.HasPrefix(name, f) {
			return true
		}
	}
	return false
}

func (l *gitLine) verb(g *gitCall, verb string, c *shell.Command, before []shell.Command, depth int) (out []gitPlace) {
	has := func(flags map[string]shell.Word, names ...string) bool {
		return slices.ContainsFunc(names, func(n string) bool { return given(flags, n) })
	}
	l.word, l.sent = "", nil
	l.prepares(g, verb, c)
	switch verb {
	case "push":
		ops, flags := splitArgs(g.args, gitPushValues)
		l.pruned = l.pruned || has(flags, "-d", "--delete", "--prune", "--mirror") || slices.ContainsFunc(ops, func(w shell.Word) bool { return strings.HasPrefix(w.Text, ":") })
		if has(flags, "--help", "-h", "-n", "--dry-run") {
			_, sure := splitArgs(literal(g.args), gitPushValues)
			wet := func() bool {
				return slices.ContainsFunc(g.args, func(w shell.Word) bool {
					return slices.ContainsFunc(l.anyValues(w), func(v string) bool { return strings.HasPrefix(v, "--no-d") })
				})
			}
			if has(sure, "--help", "-h") && has(flags, "--help", "-h") || has(sure, "-n", "--dry-run") && has(flags, "-n", "--dry-run") && !wet() {
				return nil
			}
		}
		for _, n := range []string{"--receive-pack", "--exec"} {
			if w, ok := flags[n]; ok && (otherReceiver(w.Text) || !isLiteral(w)) {
				out = addPlace(out, gitPlace{shown: ownReceiver})
			}
		}
		for len(ops) > 0 { // ${FORCE:+--force}
			vs := l.anyValues(ops[0])
			if !strings.Contains(ops[0].Src, "$") || !slices.ContainsFunc(vs, func(v string) bool { return strings.HasPrefix(v, "-") }) || slices.ContainsFunc(vs, func(v string) bool { return v != "" && v[0] != '-' }) {
				break
			}
			ops = ops[1:]
		}
		to := []string(nil)
		if len(ops) > 0 {
			l.word = strings.Trim(ops[0].Src, `"`)
			to = l.wordValues(ops[0])
			if m := reXArgsName.FindStringSubmatch(l.src.ahead(c)); ops[0].Text == shell.XArgs || strings.Contains(ops[0].Text, "{}") && slices.ContainsFunc(c.Args, func(w shell.Word) bool { return w.Text == shell.XArgs }) || m != nil && strings.Contains(ops[0].Text, m[1]) {
				to = []string{unknownArg}
				if len(before) > 0 && before[len(before)-1].Pipe == c.Pipe && before[len(before)-1].Text() == "git remote" {
					to = []string{"$(git remote)"}
				}
			}
		} else if w, ok := flags["--repo"]; ok {
			l.word = strings.Trim(w.Src, `"`)
			to = l.wordValues(w)
		}
		if len(to) == 1 && to[0] == "" { // an unknown option, or none was given
			to = nil
		}
		s := sending(g.args, ops[min(1, len(ops)):], flags)
		s.hidden = g.hidden
		l.sent = &s
		return addPlace(out, l.push(g, to)...)
	case "send-pack", "http-push":
		if ops, flags := splitArgs(g.args, []string{"--receive-pack", "--exec", "--push-option", "--remote"}); len(ops) > 0 {
			l.word = strings.Trim(ops[0].Src, `"`)
			s := sending(g.args, ops[1:], flags)
			l.sent = &s
			return l.push(g, l.wordValues(ops[0]))
		}
	case "subtree":
		if ops, _ := splitArgs(g.args, []string{"-P", "--prefix", "-m", "--message", "-b", "--branch", "--annotate", "--onto"}); len(ops) > 1 && ops[0].Text == "push" {
			l.word = strings.Trim(ops[1].Src, `"`)
			l.sent = &gitSend{}
			out = l.push(g, l.wordValues(ops[1]))
		}
		return addPlace(out, l.alias(g, verb, depth)...) // it may not be installed
	case "lfs":
		if ops, _ := splitArgs(g.args, nil); len(ops) > 1 && ops[0].Text == "push" {
			l.word = strings.Trim(ops[1].Src, `"`)
			out = l.push(g, l.wordValues(ops[1]))
		}
		return addPlace(out, l.alias(g, verb, depth)...)
	case "pull", "fetch":
		ops, flags := splitArgs(g.args, []string{"--upload-pack", "--depth", "-j", "--jobs", "-o", "--server-option", "-s", "--strategy", "-X", "--strategy-option", "--refmap", "--filter"})
		if len(ops) > 0 {
			l.fetched = append(l.fetched, l.wordValues(ops[0])...)
			if has(flags, "--set-upstream") {
				l.tie("", l.wordValues(ops[0])...)
			}
			for _, w := range ops[1:] {
				_, to, ok := strings.Cut(w.Text, ":")
				local := strings.TrimPrefix(to, "refs/heads/")
				switch {
				case strings.ContainsAny(w.Text, "$`") || ok && (strings.HasPrefix(local, "refs/") || strings.HasPrefix(local, "remotes/")):
					r := l.repo(g.dirs[0], g)
					l.fetched = append(l.fetched, r.remotes()...)
				case has(flags, "--multiple"):
					l.fetched = append(l.fetched, w.Text)
				case ok && to != "" && len(l.branches) < maxPlaces:
					l.branches = append(l.branches, local)
				}
			}
		} else {
			r := l.repo(g.dirs[0], g)
			if l.fetched = append(l.fetched, r.defaults(false)...); has(flags, "--all", "--multiple") {
				l.fetched = append(l.fetched, r.remotes()...)
			}
		}
		l.pruned = l.pruned || has(flags, "-p", "--prune", "--refmap") || slices.ContainsFunc(g.pairs, func(p gitPair) bool { return p.key == "prune" })
		out = l.serves(g, flags, depth)
	case "update-ref":
		l.pruned = true
	case "fetch-pack", "archive":
		_, flags := splitArgs(g.args, []string{"--upload-pack", "--exec", "--remote", "-o", "--output", "--format", "--prefix"})
		out = l.serves(g, flags, depth)
	case "ls-remote":
		_, flags := splitArgs(g.args, []string{"--upload-pack", "--exec", "-o", "--server-option", "--sort"})
		out = l.serves(g, flags, depth)
	case "symbolic-ref":
		ops, flags := splitArgs(g.args, []string{"-m"})
		l.anyone = l.anyone || len(ops) > 1 || has(flags, "-d", "--delete")
	case "remote":
		return l.remote(g)
	case "config":
		return l.config(g)
	case "clone":
		ops, flags := splitArgs(g.args, gitCloneValues)
		if len(ops) == 0 {
			return nil
		}
		name := "origin"
		for _, n := range []string{"-o", "--origin"} {
			if w, ok := flags[n]; ok {
				name = w.Text
			}
		}
		var more []gitPair
		for i, a := range g.args { // each -c counts, so not from flags
			kv, ok := strings.CutPrefix(a.Text, "--config=")
			if (a.Text == "-c" || a.Text == "--config") && i+1 < len(g.args) {
				kv, ok = g.args[i+1].Text, true
			} else if !ok && a.Text != "-o" && !strings.HasPrefix(a.Text, "--origin") && !strings.HasPrefix(a.Text, "--template") && reBringsSettings.MatchString(a.Text) {
				l.odd = true // written in another way
			}
			if k, v, _ := strings.Cut(kv, "="); ok {
				more = append(more, gitKey(k, v))
			}
		}
		_, own := flags["--template"]
		l.odd = l.odd || own // it brings settings with it
		l.clones(g, name, ops, more)
		out = l.serves(g, flags, depth)
	case "init":
		d := "."
		ops, flags := splitArgs(g.args, []string{"-b", "--initial-branch", "--template", "--separate-git-dir", "--object-format", "--ref-format"})
		if len(ops) > 0 {
			d = ops[0].Text
		}
		if w, ok := flags["--template"]; ok && w.Text != "" {
			l.odd = true
		}
		l.makes(g, d, madeRepo{})
	case "worktree":
		if ops, flags := splitArgs(g.args, []string{"-b", "-B", "--reason"}); len(ops) > 1 && ops[0].Text == "add" {
			on := path.Base(ops[1].Text)
			if len(ops) > 2 {
				on = ops[2].Text
			}
			makes := false
			for _, n := range []string{"-b", "-B"} {
				if w, ok := flags[n]; ok {
					on, makes = w.Text, true
					if len(ops) > 2 && !has(flags, "--no-track") {
						l.follow(on, l.wordValues(ops[2])...)
					}
				}
			}
			l.makes(g, ops[1].Text, madeRepo{as: cmp.Or(g.dirs[0], "."), on: on})
			r := l.repo(g.dirs[0], g)
			if own, _, remotes, ok := l.whose(&r, on); ok && !own && !makes && len(r.all("branch", on, "remote")) == 0 {
				l.tie(on, append(remotes, l.alsoFrom(&r, remotes)...)...)
			}
		}
	case "checkout", "switch":
		l.checkout(g, verb == "switch")
	case "branch":
		ops, flags := splitArgs(g.args, []string{"-u", "--set-upstream-to"})
		first := ""
		if len(ops) > 0 {
			first = ops[0].Text
		}
		for _, n := range []string{"-u", "--set-upstream-to"} {
			if w, ok := flags[n]; ok {
				l.follow(first, l.wordValues(w)...)
				return nil
			}
		}
		moves := has(flags, "-m", "-M", "--move", "-c", "-C", "--copy")
		switch {
		case len(ops) == 0:
		case has(flags, "-d", "-D", "--delete"):
			l.pruned = l.pruned || has(flags, "-r", "--remotes")
			l.branches = slices.DeleteFunc(l.branches, func(b string) bool {
				return slices.ContainsFunc(ops, func(w shell.Word) bool { return w.Text == b || strings.ContainsAny(w.Text, "$`") })
			})
		case moves:
			// The settings of the branch go with it, onto those that the new
			// name may have.
			r, to := l.repo(g.dirs[0], g), ops[len(ops)-1].Text
			from := r.branch
			if h := l.heads[l.headAt(g.dirs[0], &r)]; h != nil {
				from = h.now
			}
			if len(ops) > 1 {
				from = first
			}
			l.inherits(&r, to, from)
			if len(l.branches) < maxPlaces {
				l.branches = append(l.branches, to)
			}
			l.anyone = l.anyone || strings.ContainsAny(first+to, "$`") || len(g.dirs) > 1 || len(r.all("branch", to, "remote"))+len(r.all("branch", to, "pushremote")) > 0
		case len(ops) < 3 && !has(flags, "-l", "--list", "-a", "--all", "-r", "--remotes", "-v", "--verbose", "--contains", "--no-contains", "--merged", "--no-merged", "--points-at", "--sort", "--format", "--edit-description", "--unset-upstream", "--show-current"):
			if len(l.branches) < maxPlaces {
				l.branches = append(l.branches, first)
			}
			if len(ops) == 2 && !has(flags, "--no-track") {
				l.follow(first, l.wordValues(ops[1])...)
				if flags["--track"].Text == "inherit" {
					r := l.repo(g.dirs[0], g)
					l.inherits(&r, first, ops[1].Text)
				}
			}
		}
	case "filter-branch":
		for i, a := range g.args[:max(0, len(g.args)-1)] {
			if strings.HasPrefix(a.Text, "--") && strings.HasSuffix(a.Text, "-filter") {
				out = addPlace(out, l.inner(g.args[i+1].Text, l.top(g), nil, depth)...)
			}
		}
	case "rebase":
		if ops, _ := splitArgs(g.args, []string{"-x", "--exec", "--onto", "-s", "--strategy", "-X", "--strategy-option", "-C", "--whitespace"}); len(ops) > 1 {
			for _, d := range g.dirs {
				l.switches(d, ops[1].Text, g)
			}
		}
		for i, a := range g.args {
			t, ok := strings.CutPrefix(a.Text, "--exec=")
			if (a.Text == "-x" || strings.HasPrefix("--exec", a.Text) && len(a.Text) > 3) && i+1 < len(g.args) {
				t, ok = g.args[i+1].Text, true
			} else if m := reBundledExec.FindStringSubmatch(a.Text); m != nil {
				if t, ok = m[1], true; t == "" && i+1 < len(g.args) {
					t = g.args[i+1].Text
				}
			}
			if ok {
				out = addPlace(out, l.inner(t, l.top(g), nil, depth)...)
			}
		}
	case "stash":
		if len(g.args) > 1 && g.args[0].Text == "branch" {
			l.checkout(&gitCall{dirs: g.dirs, gitDir: g.gitDir, pairs: g.pairs, args: []shell.Word{{Text: "-b"}, g.args[1]}}, true)
		}
	case "bisect", "submodule":
		ops, _ := splitArgs(g.args, []string{"-b", "--branch", "--name", "--reference", "--depth"})
		if verb == "submodule" && len(ops) > 1 && ops[0].Text == "add" {
			l.clones(g, "origin", ops[1:], nil)
		}
		if len(ops) > 0 {
			switch ops[0].Text {
			case "reset":
				if len(ops) > 1 && verb == "bisect" {
					l.checkout(&gitCall{dirs: g.dirs, gitDir: g.gitDir, pairs: g.pairs, args: ops[1:2]}, true)
				}
			case "set-url":
				l.changesSubs(g)
			case "sync":
				if slices.ContainsFunc(l.extra, func(p gitPair) bool { return p.section == "submodule" }) {
					l.changesSubs(g)
				}
			}
		}
		if len(ops) > 1 && (ops[0].Text == "run" || ops[0].Text == "foreach") {
			i := slices.IndexFunc(g.args, func(w shell.Word) bool { return w.Text == ops[1].Text })
			d := l.top(g)
			text := strings.Join(texts(g.args[i:]), " ")
			if verb == "submodule" {
				d = "$submodule"
				if !strings.Contains(text, "..") && !strings.Contains(text, "$") && !strings.Contains(text, "-C") {
					// What it does there does not change the branch here.
					defer func(was bool) { l.anyone = was }(l.anyone)
				}
			}
			return l.inner(text, d, nil, depth)
		}
	default:
		if strings.ContainsAny(verb, "$`") && len(g.args) > 0 {
			// It may be push. Then what follows is the place.
			l.sent = &gitSend{specs: g.args[1:]}
			for _, p := range l.push(g, l.wordValues(g.args[0])) {
				if p.owner != "" {
					out = addPlace(out, p)
				}
			}
			return out
		}
		if strings.HasPrefix(verb, "$(") || strings.HasPrefix(verb, "`") {
			if !slices.ContainsFunc(l.written.Args, func(w shell.Word) bool { return path.Base(w.Text) == "git" }) {
				return nil // a guess of several, as in "$@"
			}
			return []gitPlace{{shown: unknownCommand}}
		}
		out = l.alias(g, verb, depth)
		if len(out) == 0 && !slices.Contains(gitVerbs, verb) && likePush(verb) && l.corrects(g, verb) {
			l.sent = &gitSend{specs: g.args[min(1, len(g.args)):]}
			out = l.push(g, texts(g.args[:min(1, len(g.args))])) // psuh
		}
		return out
	}
	return out
}

// corrects says that git may run another command than the one that was typed.
func (l *gitLine) corrects(g *gitCall, verb string) bool {
	return slices.ContainsFunc(g.dirs, func(d string) bool {
		r := l.repo(d, g)
		return len(r.all("alias", "", strings.ToLower(verb))) == 0 && slices.ContainsFunc(r.all("help", "", "autocorrect"), func(v string) bool {
			return !slices.Contains([]string{"0", "never", "show", "false", "off", "no"}, strings.ToLower(v))
		})
	})
}

// likePush says that git may take a word for a push that was misspelled. It
// counts as git does: a letter too few costs 1, a wrong one 2, one too many 3,
// and two that changed places nothing. Git takes no word that costs 7 or more.
func likePush(verb string) bool {
	const push = "push"
	if len(verb) > 2*len(push) {
		return false
	}
	var before, last [len(push) + 1]int
	for j := range last {
		last[j] = j
	}
	for i := range len(verb) {
		row := [len(push) + 1]int{(i + 1) * 3}
		for j := range len(push) {
			n := last[j]
			if verb[i] != push[j] {
				n += 2
			}
			if i > 0 && j > 0 && verb[i-1] == push[j] && verb[i] == push[j-1] {
				n = min(n, before[j-1])
			}
			row[j+1] = min(n, last[j+1]+3, row[j]+1)
		}
		before, last = last, row
	}
	return last[len(push)] < 7
}

// changesSubs notes that a submodule of the repository gets another address.
func (l *gitLine) changesSubs(g *gitCall) {
	for _, d := range g.dirs {
		r := l.repo(d, g)
		l.subs = appendUnique(l.subs, l.headAt(d, &r))
	}
}

// top is the folder that git starts other commands in.
func (l *gitLine) top(g *gitCall) string {
	r := l.repo(g.dirs[0], g)
	return cmp.Or(r.top, g.dirs[0])
}

// alias follows an alias, on the command line or in the settings.
func (l *gitLine) alias(g *gitCall, verb string, depth int) (out []gitPlace) {
	if slices.Contains(gitVerbs, verb) {
		return nil
	}
	for _, d := range g.dirs {
		r := l.repo(d, g)
		for _, a := range r.all("alias", "", strings.ToLower(verb)) {
			text, from := a, d
			if s, ok := strings.CutPrefix(a, "!"); ok {
				text, from = s, cmp.Or(r.top, d)
			} else {
				var own []string
				for _, w := range g.own {
					own = append(own, "'"+strings.ReplaceAll(w.Text, "'", `'\''`)+"'")
				}
				text = "git " + strings.Join(append(own, a), " ")
			}
			out = addPlace(out, l.inner(text, from, g.args, depth)...)
		}
	}
	return out
}

// clones notes the repository that a clone makes: an address, and a folder if
// it is given.
func (l *gitLine) clones(g *gitCall, name string, ops []shell.Word, more []gitPair) {
	l.odd = l.odd || g.env || l.env.git // it may bring settings with it
	var made madeRepo
	from := l.wordValues(ops[0])
	if m := reOwnURL.FindStringSubmatch(from[0]); m != nil && len(from) == 1 {
		r := l.repo(g.dirs[0], g)
		if us := r.all("remote", m[1], "url"); len(us) > 0 {
			from = us
		}
	}
	for _, u := range from {
		made.pairs = append(made.pairs, gitPair{"remote", name, "url", u})
	}
	made.pairs = append(made.pairs, more...)
	if len(ops) > 1 {
		for _, d := range l.wordValues(ops[1]) {
			l.makes(g, d, made)
		}
		return
	}
	for _, u := range from {
		d := strings.TrimSuffix(path.Base(strings.TrimRight(u, "/")), ".git")
		l.makes(g, d[strings.LastIndexByte(d, ':')+1:], madeRepo{pairs: append([]gitPair{{"remote", name, "url", u}}, more...)})
	}
}

// gitVerbs are git's own commands that people use, for which no settings need
// to be read. An alias cannot take the name of one: they are part of git itself
// and not programs of their own, which may be missing.
var gitVerbs = strings.Fields(`add am annotate apply archive blame bundle cat-file check-ignore cherry cherry-pick clean commit commit-tree count-objects
	describe diff diff-tree for-each-ref format-patch fsck gc grep hash-object help interpret-trailers log ls-files ls-remote ls-tree
	maintenance merge merge-base merge-tree mv name-rev notes pack-refs prune range-diff read-tree reflog repack replace reset restore
	rev-list rev-parse revert rm shortlog show show-branch show-ref sparse-checkout stash status tag update-index update-ref var verify-commit verify-tag version whatchanged write-tree`)

// makes notes that the line makes a repository in the folder d.
func (l *gitLine) makes(g *gitCall, d string, m madeRepo) {
	for _, from := range g.dirs {
		k := l.at(shell.Join(from, d))
		n := madeRepo{as: m.as, on: m.on, pairs: slices.Clone(l.folder[k].pairs)}
		for _, p := range m.pairs {
			if !slices.Contains(n.pairs, p) {
				n.pairs = append(n.pairs, p)
			}
		}
		if len(l.folder) >= maxPlaces || len(n.pairs) >= maxPlaces {
			l.odd = true // not followed any further
			return
		}
		l.folder[k] = n
	}
}

// keeps adds settings that the line makes.
func (l *gitLine) keeps(ps ...gitPair) {
	for _, p := range ps {
		switch {
		case slices.Contains(l.extra, p):
		case len(l.extra) >= 2*maxPlaces:
			l.odd = true // not followed any further
		default:
			l.extra = append(l.extra, p)
		}
	}
}

// tie notes the remotes of a branch.
func (l *gitLine) tie(branch string, remotes ...string) {
	if strings.ContainsAny(branch, "$`") {
		branch = ""
	}
	for _, r := range remotes {
		if len(l.tracks) >= maxPlaces {
			l.anyone = true
			return
		}
		if t := (gitTie{branch, r}); !slices.Contains(l.tracks, t) {
			l.tracks = append(l.tracks, t)
		}
	}
}

// inherits gives a branch the remotes of another one.
func (l *gitLine) inherits(r *gitRepo, to, from string) {
	for _, t := range slices.Clone(l.tracks) {
		if t.branch == "" || t.branch == from {
			l.tie(to, t.remote)
		}
	}
	l.tie(to, append(r.all("branch", from, "remote"), r.all("branch", from, "pushremote")...)...)
}

// follow ties a branch to the remote in origin/main.
func (l *gitLine) follow(branch string, refs ...string) {
	for _, r := range refs {
		n, _, ok := strings.Cut(strings.TrimPrefix(r, "refs/remotes/"), "/")
		switch {
		case strings.ContainsAny(r, "$`"):
			l.anyone = true
		case ok:
			l.tie(branch, n)
		}
	}
}

// alsoFrom lists the remotes that git may make a branch from although the
// repository only knew it from these: if two have it, git makes none.
func (l *gitLine) alsoFrom(r *gitRepo, known []string) []string {
	if d := r.all("checkout", "", "defaultremote"); len(d) > 0 || len(known) != 1 || l.pruned || slices.ContainsFunc(r.pairs, func(p gitPair) bool { return p.key == "prune" }) {
		return append(slices.Clone(l.fetched), d...)
	}
	return nil
}

// headAt names the repository of the folder d, for what is known of its branch.
func (l *gitLine) headAt(d string, r *gitRepo) string {
	if r.dir != "" && !r.missing {
		return r.dir
	}
	return l.at(d)
}

// switches notes that the repository in the folder d is on another branch.
func (l *gitLine) switches(d, to string, g *gitCall) {
	r := l.repo(d, g)
	k := l.headAt(d, &r)
	h := l.heads[k]
	if h == nil {
		h = &gitHead{now: r.branch}
		l.heads[k] = h
	}
	h.was, h.now = h.now, to
}

// checkout follows a change of branch. never: the name is not one of files.
func (l *gitLine) checkout(g *gitCall, never bool) {
	ops, flags := splitArgs(g.args, []string{"-b", "-B", "-c", "-C", "--create", "--force-create", "--orphan", "--conflict", "-t", "--track"})
	made := false
	for _, n := range []string{"-b", "-B", "-c", "-C", "--create", "--force-create", "--orphan"} {
		if w, ok := flags[n]; ok {
			made = true
			for _, d := range g.dirs {
				l.switches(d, w.Text, g)
			}
			if _, no := flags["--no-track"]; len(ops) > 0 && !no {
				l.follow(w.Text, l.wordValues(ops[0])...)
				if flags["--track"].Text == "inherit" {
					r := l.repo(g.dirs[0], g)
					l.inherits(&r, w.Text, ops[0].Text)
				}
			}
		}
	}
	// --track takes no value of its own, but what follows is the branch.
	for _, n := range []string{"-t", "--track"} {
		if w, ok := flags[n]; ok {
			l.follow("", l.wordValues(w)...)
			if len(ops) > 0 {
				l.follow("", l.wordValues(ops[0])...)
			}
			return
		}
	}
	if made || len(ops) != 1 || slices.ContainsFunc(g.args[:max(0, len(g.args)-1)], func(w shell.Word) bool { return w.Text == "--" }) {
		return // files
	}
	name := ops[0].Text
	if m := reAnyVar.FindStringSubmatch(ops[0].Src); m != nil && strings.Trim(ops[0].Src, `"`) == m[0] && len(g.dirs) == 1 {
		if at, ok := l.saved[m[1]+m[4]]; ok && at == l.at(g.dirs[0]) && len(l.set[m[1]+m[4]]) == 1 {
			r := l.repo(g.dirs[0], g)
			l.switches(g.dirs[0], r.branch, g)
			return
		}
	}
	if strings.ContainsAny(name, "$`") {
		l.anyone = true
		return
	}
	for _, d := range g.dirs {
		r, to := l.repo(d, g), name
		at := l.path(d)
		if h := l.heads[l.headAt(d, &r)]; to == "-" || to == "@{-1}" {
			if to = ""; h != nil {
				to = h.was
			} else if at != "" && r.dir != "" {
				to, _ = timed(l.gitLook, filepath.Join(at, "x"), func() string { return lastBranch(r.dir, l.e.SkipScript) })
			}
			if to == "" {
				l.anyone = true
				continue
			}
		}
		if strings.ContainsAny(to, "~^") { // a commit: on no branch, a push without a name fails
			l.switches(d, "", g)
			continue
		}
		if len(r.all("branch", to, "remote"))+len(r.all("branch", to, "pushremote")) > 0 || to == r.branch {
			l.switches(d, to, g)
			continue
		}
		own, named, remotes, ok := l.whose(&r, to)
		switch {
		case ok && own, slices.Contains(l.branches, to) && (l.chain || ok && len(remotes) == 0):
			l.switches(d, to, g)
		case !never && l.isFile(at, to), strings.ContainsAny(to, "*?"): // files, so the branch stays
		case ok && named:
			if to != "HEAD" {
				l.switches(d, "", g)
			}
		case ok && len(remotes)+len(l.fetched) > 0: // git makes it from the one there is
			l.switches(d, to, g)
			l.tie(to, append(remotes, l.alsoFrom(&r, remotes)...)...)
		case ok && reCommit.MatchString(to):
			l.switches(d, "", g)
		default:
			l.anyone = true // git may make it from a branch of any remote
		}
	}
}

// reThisBranch asks git for the branch that the line is on.
var reThisBranch = regexp.MustCompile(`^\$\(\s*git\s+(?:branch\s+--show-current|rev-parse\s+--abbrev-ref\s+HEAD|symbolic-ref\s+--short\s+(?:-q\s+)?HEAD)\s*\)$`)

// reCommit is the ID of a commit.
var reCommit = regexp.MustCompile(`^[0-9a-f]{7,64}$`)

// isFile says that there is something called name in the folder at.
func (l *gitLine) isFile(at, name string) bool {
	is, ok := timed(l.gitLook, filepath.Join(at, "x"), func() bool {
		_, err := os.Lstat(filepath.Join(at, filepath.FromSlash(name)))
		return err == nil
	})
	return is && ok
}

// whose is whoseBranch for a repository that was found.
func (l *gitLine) whose(r *gitRepo, name string) (own, named bool, remotes []string, ok bool) {
	if r.dir == "" {
		return false, false, nil, false
	}
	ok, in := timed(l.gitLook, filepath.Join(r.dir, "x"), func() bool {
		own, named, remotes = whoseBranch(r.dir, name, r.remotes(), l.e.SkipScript)
		return true
	})
	if !in || !ok {
		return false, false, nil, false
	}
	return own, named, remotes, true
}

func (l *gitLine) remote(g *gitCall) (out []gitPlace) {
	ops, flags := splitArgs(g.args, []string{"-t", "--track", "-m", "--master"})
	if len(ops) > 0 && ops[0].Text == "update" {
		r := l.repo(g.dirs[0], g)
		l.fetched = append(l.fetched, r.remotes()...)
		l.pruned = l.pruned || given(flags, "-p") || given(flags, "--prune")
	}
	if len(ops) < 2 {
		return nil
	}
	_, deletes := flags["--delete"]
	switch ops[0].Text {
	case "prune":
		l.pruned = true
	case "add":
		if len(ops) < 3 {
			return nil
		}
		if given(flags, "-f") || given(flags, "--fetch") {
			l.fetched = append(l.fetched, ops[1].Text)
		}
		for _, u := range l.wordValues(ops[2]) {
			l.keeps(gitPair{"remote", ops[1].Text, "url", u})
			// A push is judged when it comes. Where the sensor can't read what
			// this saves, only now.
			if at := l.path(g.dirs[0]); at != "" && l.guarded(filepath.Join(at, "x")) {
				out = addPlace(out, l.saves(g, u, ops[1].Text)...)
			}
		}
	case "set-url":
		if len(ops) < 3 || deletes {
			l.moved = l.moved || deletes
			return nil
		}
		for _, u := range l.wordValues(ops[2]) {
			l.keeps(gitPair{"remote", ops[1].Text, "url", u}, gitPair{"remote", ops[1].Text, "pushurl", u})
			if _, push := flags["--push"]; !push {
				l.moved = l.moved || strings.ContainsAny(ops[1].Text, "$`")
			}
			out = addPlace(out, l.saves(g, u, ops[1].Text)...)
		}
	case "rename":
		if len(ops) > 2 {
			for _, d := range g.dirs {
				r := l.repo(d, g)
				if !l.chain && len(r.all("remote", ops[2].Text, "url")) > 0 {
					l.anyone, l.moved = true, true // it fails
				}
				for _, u := range r.addresses(ops[1].Text, true) {
					l.keeps(gitPair{"remote", ops[2].Text, "url", u})
				}
			}
			l.takes(g, ops[1].Text)
		}
	case "remove", "rm":
		l.takes(g, ops[1].Text)
	}
	return out
}

// reTakes is a command that takes a remote away and has no reason to fail. Any
// other form may.
var reTakes = regexp.MustCompile(`^git[ \t]+remote[ \t]+(?:remove|rm|rename[ \t]+[\w.-]+)[ \t]+["']?[\w.][\w.-]*["']?(?:[ \t]+(?:2|&)?>[ \t]*/dev/null|[ \t]+2>&1)*[ \t]*(?:\|\|[ \t]*(?:true|:|echo\b[^;&|<>()$` + "`" + `\n]*)[ \t]*)?(?:#[^\n]*)?(?:;|\n|&&|$)`)

// takes notes that a remote goes. If it may not have gone, a push without a
// name may lead to any other.
func (l *gitLine) takes(g *gitCall, name string) {
	if !l.chain && !(l.src.always(l.here, l.depth) && reTakes.MatchString(l.src.text[l.here:])) || strings.ContainsAny(name, "$`") || len(g.dirs) != 1 {
		l.anyone = true
		return
	}
	d := g.dirs[0]
	if m, ok := l.folder[l.at(d)]; ok && m.as == "" {
		m.pairs = slices.DeleteFunc(slices.Clone(m.pairs), func(p gitPair) bool { return p.section == "remote" && p.sub == name })
		l.folder[l.at(d)] = m
		return
	}
	if r := l.repo(d, g); r.dir != "" && !r.missing {
		was := l.read(l.path(d), "", cmp.Or(l.path(d), "x"))
		if slices.Contains(was.remotes(), name) && !slices.Contains(was.own, name) {
			l.anyone = true // git takes none away that an included file names
			return
		}
		l.gone[r.dir] = append(l.gone[r.dir], name)
	}
}

// saves judges an address that a command puts in the place of another. The
// next push may be the person's own, in a terminal, where nothing asks. An
// address that is only known when the command runs can wait for a push.
func (l *gitLine) saves(g *gitCall, u, name string) (out []gitPlace) {
	for _, d := range g.dirs {
		r := l.repo(d, g)
		if p := place(r.instead(u, "insteadof"), name); p.owner != "" {
			p.saved = true
			out = addPlace(out, p)
		}
	}
	return out
}

// stands judges the address in url.<address>.insteadOf. A whole host in place
// of another says nothing about the owner.
func (l *gitLine) stands(address, section, how string) []gitPlace {
	if _, p, _, ok := remoteAddress(address); section != "url" || !ok || strings.Trim(p, "/") == "" {
		return nil
	}
	p := place(address, how)
	if p.saved = true; p.owner == "" {
		return nil
	}
	return []gitPlace{p}
}

// config follows a change to git's settings.
func (l *gitLine) config(g *gitCall) (out []gitPlace) {
	ops, _ := splitArgs(g.args, gitConfValues)
	head := g.args // git takes no option after the first other word
	for len(head) > 0 {
		if first, _ := splitArgs(head, gitConfValues); len(first) == 0 {
			break
		}
		head = head[:len(head)-1]
	}
	_, flags := splitArgs(head, gitConfValues)
	_, sure := splitArgs(literal(head), gitConfValues)
	for f := range sure {
		if _, ok := flags[f]; !ok {
			continue // it is the value of an option that a variable holds
		}
		if strings.HasPrefix(f, "--get") || f == "-l" || f == "--list" {
			return nil
		}
	}
	renames := func(ops []shell.Word) {
		if len(ops) < 2 {
			return
		}
		for _, from := range l.wordValues(ops[0]) {
			for _, to := range l.wordValues(ops[1]) {
				old, new := gitKey(from+".x", ""), gitKey(to+".x", "")
				for _, d := range g.dirs {
					r := l.repo(d, g)
					for _, p := range r.pairs {
						if p.section == old.section && p.sub == old.sub {
							p.section, p.sub = new.section, new.sub
							l.keeps(p)
						}
					}
				}
				out = addPlace(out, l.stands(new.sub, new.section, from)...)
			}
		}
	}
	gone := func(ops []shell.Word) {
		l.moved = l.moved || len(ops) == 0 || slices.ContainsFunc(l.wordValues(ops[0]), reUnmovesGit.MatchString)
	}
	for f := range flags {
		one := map[string]shell.Word{f: {}}
		switch {
		case f == "-e", given(one, "--edit"):
			l.odd = true
			return nil
		case given(one, "--rename-section"):
			renames(ops)
			gone(ops)
			return out
		case strings.HasPrefix(f, "--unset"), given(one, "--unset"), given(one, "--remove-section"):
			gone(ops)
			return nil
		}
	}
	if len(ops) > 0 {
		switch ops[0].Text {
		case "get", "list":
			return nil
		case "set":
			ops = ops[1:]
		case "rename-section":
			renames(ops[1:])
			gone(ops[1:])
			return out
		case "edit":
			l.odd = true
			return nil
		case "unset", "remove-section":
			gone(ops[1:])
			return nil
		}
	}
	if len(ops) < 2 {
		return nil
	}
	for _, key := range l.wordValues(ops[0]) {
		l.odd = l.odd || strings.HasPrefix(key, "$") || strings.HasPrefix(key, "`")
		for _, v := range l.wordValues(ops[1]) {
			k := gitKey(key, v)
			l.keeps(k)
			switch {
			case k.section == "remote" && (k.key == "url" || k.key == "pushurl"):
				out = addPlace(out, l.saves(g, v, k.sub)...)
			case k.section == "remote" && k.key == "pushdefault", k.section == "branch" && (k.key == "remote" || k.key == "pushremote"):
				for _, d := range g.dirs {
					r := l.repo(d, g)
					for _, u := range r.addresses(v, false) {
						if strings.Contains(u, ":") {
							out = addPlace(out, l.saves(g, u, key)...)
						}
					}
				}
			case k.section == "url":
				out = addPlace(out, l.stands(k.sub, k.section, v)...)
			}
		}
	}
	return out
}

// path is the folder d in full, or "" if that is only known later.
func (l *gitLine) path(d string) string {
	d = cmp.Or(plainFolder(d, l.script), ".")
	if m := reBashDrive.FindStringSubmatch(d); m != nil && runtime.GOOS == "windows" {
		d = m[1] + ":/" + d[len(m[0]):] // as Git Bash writes it
	}
	return scriptPath(d, "", l.cwd)
}

// physical is the folder d as git -C finds it: through a link first, and then
// back with "..".
func (l *gitLine) physical(d string) string {
	p := plainFolder(d, l.script)
	if !strings.Contains(p, "..") || strings.ContainsAny(p, "$`") {
		return d
	}
	if rest, ok := strings.CutPrefix(p, "~/"); ok {
		p = homeDir + "/" + rest
	}
	if !filepath.IsAbs(p) {
		p = l.cwd + "/" + p
	}
	if !filepath.IsAbs(p) || l.guarded(p) {
		return d
	}
	to, ok := timed(l.gitLook, l.cwd+"/x", func() string {
		at := filepath.VolumeName(p) + "/"
		for _, n := range strings.Split(filepath.ToSlash(p[len(filepath.VolumeName(p)):]), "/") {
			if n == ".." {
				if real, ok := follow(at, l.e.SkipScript); ok {
					at = real
				}
			}
			at = filepath.Join(at, n)
		}
		return at
	})
	if !ok {
		return d
	}
	return to
}

// at names a folder also if its path is only known later: as it is written.
func (l *gitLine) at(d string) string { return cmp.Or(l.path(d), d) }

// repo reads the settings that a command in the folder d would use, with those
// that the line itself makes.
func (l *gitLine) repo(d string, g *gitCall) gitRepo {
	dir, gitDir := l.path(d), ""
	if g.gitDir != "" {
		gitDir = l.path(l.physical(shell.Join(d, g.gitDir)))
	}
	var r gitRepo
	if near := cmp.Or(gitDir, dir); near == "" || g.gitDir != "" && gitDir == "" {
		r = gitRepo{nowhere: true}
	} else {
		r = l.read(dir, gitDir, near)
	}
	if gone := l.gone[r.dir]; len(gone) > 0 {
		r.pairs = slices.DeleteFunc(slices.Clone(r.pairs), func(p gitPair) bool {
			return p.section == "remote" && slices.Contains(gone, p.sub) || p.section == "branch" && strings.HasSuffix(p.key, "remote") && slices.Contains(gone, p.value)
		})
	}
	r.pairs = slices.Concat(r.pairs, l.extra, g.pairs)
	if i := slices.IndexFunc(r.pairs[len(r.pairs)-len(l.extra)-len(g.pairs):], isInclude); i >= 0 {
		from := cmp.Or(r.dir, l.cwd)
		more, ok := timed(l.gitLook, filepath.Join(from, "x"), func() gitRepo { return readIncludes(slices.Concat(l.extra, g.pairs), from, l.e.SkipScript) })
		r.broken = r.broken || !ok || more.broken
		r.pairs = append(r.pairs, more.pairs...)
	}
	return r
}

func (l *gitLine) read(dir, gitDir, near string) gitRepo {
	key := dir + "\x00" + gitDir
	r, ok := l.repos[key]
	if !ok {
		skip := l.e.SkipScript
		if l.guarded(filepath.Join(near, "x")) {
			r = gitRepo{guarded: true}
		} else if r, ok = timed(l.gitLook, filepath.Join(near, "x"), func() gitRepo { return readGit(dir, gitDir, skip) }); !ok {
			r = gitRepo{broken: true}
		}
		l.repos[key] = r
	}
	return r
}

// push lists where a push goes. to are the remotes or addresses that it
// names, or none.
func (l *gitLine) push(g *gitCall, to []string) (out []gitPlace) {
	if l.env.git {
		l.sends(g.dirs[0], &gitRepo{}, to, false, gitRepo{})
		return []gitPlace{{shown: envPlace}}
	}
	// Then it is not known where the push goes, but still what it sends.
	elsewhere := g.env || slices.ContainsFunc(l.extra, leads)
	if elsewhere {
		defer func() { out = []gitPlace{{shown: envPlace}} }()
	}
	dirs := slices.Clone(g.dirs)
	if !g.fixed {
		for _, d := range l.apart {
			dirs = append(dirs, l.fill(d)...)
		}
	}
	for i := 0; i < len(dirs); i++ {
		if at := l.path(dirs[i]); strings.ContainsAny(at, "*?[") { // for d in */
			found, ok := timed(l.gitLook, at[:strings.IndexAny(at, "*?[")]+"x", func() []string {
				ds, more := globIn(at, l.e.SkipScript, time.Now().Add(l.left), func(d string) bool {
					if _, ok := follow(filepath.Join(d, "x"), l.e.SkipScript); !ok {
						return false
					}
					fi, err := os.Stat(d)
					return err == nil && fi.IsDir()
				})
				if more {
					return nil
				}
				return ds
			})
			// Where there is no repository, a push fails.
			if some := slices.DeleteFunc(slices.Clone(found), func(d string) bool {
				r := l.repo(d, g)
				return !r.found && !r.broken && !r.guarded && len(l.folder)+len(l.copied) == 0 && !l.opened
			}); len(some) > 0 {
				found = some
			}
			if ok && len(found) > 0 && len(found) <= maxFills {
				dirs = slices.Replace(dirs, i, i+1, found...)
				i += len(found) - 1
			}
		}
	}
	seen := map[string]bool{}
	for _, d := range dirs {
		at := l.at(d)
		if seen[at] {
			continue
		}
		seen[at] = true
		if len(l.subs) > 0 { // it may be the submodule
			if r := l.repo(d, g); !slices.Contains(l.subs, l.headAt(d, &r)) {
				out = addPlace(out, gitPlace{shown: unreadPlace})
			}
		}
		made, isNew := l.madeAt(at)
		if made.as != "" {
			// If the folder is there already, git makes nothing in it.
			if r := l.repo(d, g); r.found && !r.missing {
				out = addPlace(out, l.from(&r, to)...)
			}
			d, isNew = made.as, false
		}
		r := l.repo(d, g)
		was := gitRepo{nowhere: r.nowhere, missing: r.missing}
		if isNew {
			if r.nowhere || r.missing {
				// Settings for all repositories count here as well.
				r = l.repo("", g)
				r.pairs = slices.DeleteFunc(slices.Clone(r.pairs), func(p gitPair) bool {
					return (p.section == "remote" && p.sub != "" || p.section == "branch") && !slices.Contains(l.extra, p) && !slices.Contains(g.pairs, p)
				})
				r.branch, r.nowhere, r.missing = "", false, false
			}
			r.pairs = append(slices.Clone(r.pairs), made.pairs...)
		} else if r.missing && (l.brought(at) || !l.gives(to) && !(r.found && l.mkdir(at))) {
			// It may come from a program or an archive.
			out = addPlace(out, gitPlace{shown: unreadPlace})
		}
		if made.as != "" {
			r.branch = made.on
		} else if h := l.heads[l.headAt(d, &r)]; h != nil {
			if l.script != "" { // it may run before the branch changes
				out = addPlace(out, l.from(&r, to)...)
			}
			r.branch = h.now
		}
		if at := l.from(&r, to); len(at) > 0 || was.nowhere || elsewhere { // else it is a folder on this computer
			l.sends(d, &r, to, isNew, was)
			out = addPlace(out, at...)
		}
	}
	return out
}

// madeAt finds the repository that the line makes in the folder at or above it.
func (l *gitLine) madeAt(at string) (madeRepo, bool) {
	for d := at; ; d = path.Dir(d) {
		if m, ok := l.folder[d]; ok {
			return m, true
		}
		if d == path.Dir(d) || d == "." {
			return madeRepo{}, false
		}
	}
}

// mkdir says that the line makes the folder at, so that it is empty.
func (l *gitLine) mkdir(at string) bool {
	return slices.ContainsFunc(l.mkdirs, func(d string) bool { return d == at || strings.HasPrefix(d, at+"/") })
}

// brought says that a cp, mv or an archive may have made the folder at.
func (l *gitLine) brought(at string) bool {
	return l.opened || slices.ContainsFunc(strings.Split(filepath.ToSlash(at), "/"), func(n string) bool { return n != "" && l.copied[n] })
}

// gives says that the line itself gives all these remotes an address.
func (l *gitLine) gives(to []string) bool {
	return len(to) > 0 && !slices.ContainsFunc(to, func(n string) bool {
		return !strings.Contains(n, ":") && !slices.ContainsFunc(l.extra, func(p gitPair) bool { return p.section == "remote" && p.sub == n && p.key == "url" })
	})
}

func (l *gitLine) from(r *gitRepo, to []string) (out []gitPlace) {
	names := slices.Clone(to)
	if len(names) == 0 {
		names = r.defaults(false)
		for _, t := range l.tracks {
			if t.branch == "" || r.branch == "" || t.branch == r.branch {
				names = append(names, t.remote)
			}
		}
		if l.stranger {
			out = addPlace(out, gitPlace{shown: unknownPlace})
		}
	}
	all := l.moved || len(to) == 0 && l.anyone
	named := func(n string) bool { return !strings.ContainsAny(n, ":") }
	for _, n := range to {
		if (strings.Contains(n, "@{") || strings.Contains(n, "branch.$(git")) && reAsksGit.MatchString(n) { // the remote of this branch
			all = all || l.anyone
			names = append(names, r.defaults(false)...)
			continue
		}
		if m := reOwnURL.FindStringSubmatch(n); m != nil {
			// git gives the address that it fetches from, unless asked for the
			// other one.
			us := []string{m[1]}
			if !strings.Contains(n, "--push") && !strings.Contains(n, ".pushurl") {
				if of := r.all("remote", m[1], "url"); len(of) > 0 && l.moved {
					us = append(us, of...)
				} else if len(of) > 0 {
					us = of
				}
			}
			names = append(names, us...)
			continue
		}
		if strings.Contains(n, "branch.") && reAsksGit.MatchString(n) { // of some branch
			all = all || l.anyone
			names = append(names, r.defaults(true)...)
			continue
		}
		all = all || reAsksGit.MatchString(n) || l.moved && named(n)
	}
	for _, n := range to {
		if reAsksGit.MatchString(n) {
			for _, m := range reElseName.FindAllStringSubmatch(n, -1) { // || echo origin
				names = appendUnique(names, m[1])
			}
		}
	}
	if all {
		for _, n := range append(r.remotes(), r.defaults(true)...) {
			names = appendUnique(names, n)
		}
	}
	if r.broken || l.odd || len(l.wrote) > 0 && slices.ContainsFunc(r.pairs, func(p gitPair) bool { return isInclude(p) && l.wrote[path.Base(p.value)] }) || r.nowhere && slices.ContainsFunc(names, func(n string) bool { return named(n) && len(r.all("remote", n, "url")) == 0 }) {
		out = addPlace(out, gitPlace{shown: unreadPlace})
	}
	why := ""
	if len(to) > 0 {
		why = l.asWritten()
	}
	unknown := len(to) > 0 && !r.guarded && !r.broken && !r.nowhere
	// No name of a remote holds a space, and no owner on GitHub.
	if ns := slices.DeleteFunc(slices.Clone(names), func(n string) bool {
		if !strings.Contains(n, " ") || strings.ContainsAny(n, "$`") || len(r.all("remote", n, "url"))+len(r.all("remote", n, "pushurl")) > 0 {
			return false
		}
		p := place(n, "")
		return !strings.ContainsAny(n, ":/") || p.owner == "" && p.host == "github.com"
	}); len(ns) > 0 {
		names = ns
	}
	// Such a setting may turn a folder that is only known in part into an address.
	moves := r.movesFolders()
	inPart := func(n string) bool {
		return reLocalPlace.MatchString(n) || strings.HasPrefix(n, "~") || strings.HasPrefix(n, ".") && strings.Contains(l.word, "$") || reLocalStart.MatchString(n) && strings.ContainsAny(n, "$`")
	}
	if len(to) > 0 && moves && (inPart(l.word) || slices.ContainsFunc(names, inPart)) {
		out = addPlace(out, gitPlace{shown: unknownPlace + why})
	}
	for _, n := range names {
		if m := reLoginVar.FindStringSubmatch(n); m != nil && slices.Contains(l.set[m[1]], "$"+m[1]) {
			out = addPlace(out, gitPlace{shown: unknownPlace + why}) // read from somewhere, maybe with a host in it
		}
		if m := reLocalPlace.FindStringSubmatch(n); m != nil && m[1] != "" && slices.Contains(l.set[m[1]], "$"+m[1]) {
			out = addPlace(out, gitPlace{shown: unknownPlace + why}) // the line reads a value for it
		}
		if slices.ContainsFunc(r.all("remote", n, "receivepack"), otherReceiver) {
			out = addPlace(out, gitPlace{shown: "a program of its own that takes the push  (" + shownAddress(n) + ")"})
		}
		if len(r.all("remote", n, "vcs")) > 0 {
			out = addPlace(out, gitPlace{shown: "a helper program decides  (" + shownAddress(n) + ")"})
		}
		if reAsksGit.MatchString(n) {
			unknown = false
			continue // all remotes are looked at
		}
		if strings.ContainsAny(n, "$`") || strings.Contains(n, shell.XArgs) {
			unknown = false
			p := place(n, "")
			if p.owner == "" && p.shown != "" {
				p.shown = unknownPlace + why
			}
			out = addPlace(out, p)
			continue
		}
		for _, u := range r.addresses(n, l.moved) {
			if moves && inPart(u) {
				out = addPlace(out, gitPlace{shown: unknownPlace + why})
			}
			if u == n && !strings.Contains(n, ":") {
				unknown = unknown && !l.isPlace(r, n)
				continue // no remote of that name: a folder, or a push that fails
			}
			unknown = false
			out = addPlace(out, l.named(u, n))
		}
	}
	if unknown {
		// Something else may make the remote before the push, or the name was
		// not read as git reads it.
		name := "  (" + shownAddress(to[0]) + ")"
		if r.missing {
			return addPlace(out, gitPlace{shown: unreadPlace})
		}
		if l.guess[to[0]] {
			name = why // it may be a password that is meant for something else
		}
		out = addPlace(out, gitPlace{shown: "a remote that is not in git's settings" + name, maybe: l.trying})
	} else if len(to) > 0 {
		l.resolved = true
	}
	return out
}

// movesFolders says that a setting puts an address in the place of folders, or
// that a remote has a name that looks like a folder.
func (r *gitRepo) movesFolders() bool {
	return slices.ContainsFunc(r.pairs, func(p gitPair) bool {
		if p.section == "remote" && (reLocalStart.MatchString(p.sub) || strings.HasPrefix(p.sub, "file:")) {
			return true
		}
		return p.section == "url" && (p.key == "insteadof" || p.key == "pushinsteadof") && (p.value == "" || strings.ContainsAny(p.value[:1], "/.~") || strings.HasPrefix(p.value, "file:") || strings.HasPrefix("file:", p.value) || len(p.value) > 2 && p.value[1] == ':' && strings.ContainsAny(p.value[2:3], `/\`))
	})
}

// isPlace says that n is a folder, and not the name of a remote.
func (l *gitLine) isPlace(r *gitRepo, n string) bool {
	return n == "" || strings.ContainsAny(n, `/\`) || n == "." || n == ".."
}

// ghMe stands for the account that gh is signed in to, until it is needed.
const ghMe = "$gh-account"

func (l *gitLine) named(u, how string) gitPlace {
	if strings.Contains(u, ghMe) {
		a := l.account("github.com")
		if a == "" {
			return gitPlace{shown: unknownAccount}
		}
		u = strings.Replace(u, ghMe, a, 1)
	}
	return place(u, how)
}

// asWritten is the variable that a push names its place with, for the
// question, or "".
func (l *gitLine) asWritten() string {
	if l.word == "" || strings.Contains(l.word, unknownArg) || !strings.HasPrefix(l.word, "$") || len(l.word) > 40 {
		return ""
	}
	return "  (" + l.word + ")"
}

// gh looks at a repository that gh creates or opens to the public, and follows
// the changes that gh makes to this one.
func (l *gitLine) gh(c *shell.Command) []gitPlace {
	// Options may stand before the names of the command.
	ops, _ := splitWords(c.Args[1:], slices.Concat([]string{"-R", "--repo"}, ghValues["create"], ghValues["edit"]), false)
	if len(ops) < 2 {
		return nil
	}
	group, verb := ops[0].Text, ops[1].Text
	if group == "pr" && verb == "checkout" || group == "co" {
		l.stranger = true
		return nil
	}
	if verb == "new" {
		verb = "create"
	}
	ops, flags := splitWords(c.Args[1:], append([]string{"-R", "--repo"}, ghValues[verb]...), false)
	is := func(names ...string) bool {
		return slices.ContainsFunc(names, func(n string) bool {
			w, ok := flags[n]
			return ok && !slices.Contains([]string{"false", "False", "FALSE", "f", "F", "0"}, w.Text)
		})
	}
	_, sure := splitWords(literal(c.Args[1:]), append([]string{"-R", "--repo"}, ghValues[verb]...), false)
	if _, ok := sure["--help"]; ok && is("--help") || group != "repo" || len(ops) < 2 {
		return nil
	}
	ops = ops[2:]
	g := &gitCall{dirs: l.folders(c)}
	clone := is("--clone") || verb == "create" && is("-c")
	if (verb == "clone" || verb == "fork" && clone) && len(ops) > 0 {
		if i := slices.IndexFunc(c.Args, func(w shell.Word) bool { return w.Text == "--" }); i > 0 {
			// These go to git clone, and may bring settings with them.
			l.odd = l.odd || slices.ContainsFunc(c.Args[i:], func(w shell.Word) bool { return !isLiteral(w) || reBringsSettings.MatchString(w.Text) })
		}
		for _, name := range l.wordValues(ops[0]) {
			u, d := name, path.Base(name)
			switch {
			case verb == "fork" && l.isOrg(flags) != "":
				u = "https://github.com/" + l.isOrg(flags) + "/" + d
			case verb == "fork" || !strings.Contains(u, "/"):
				u = "https://github.com/" + ghMe + "/" + d
			case !strings.Contains(u, ":"):
				u = "https://github.com/" + strings.TrimPrefix(u, "github.com/")
			}
			in := []string{d}
			if verb == "clone" && len(ops) > 1 && !strings.HasPrefix(ops[1].Text, "-") {
				in = l.wordValues(ops[1])
			}
			for _, d := range in {
				l.makes(g, strings.TrimSuffix(d, ".git"), madeRepo{pairs: []gitPair{{"remote", "origin", "url", u}}})
			}
		}
		return nil
	}
	public := is("--public")
	if w, ok := flags["--visibility"]; ok && (!isLiteral(w) || !slices.Contains([]string{"private", "internal"}, strings.ToLower(w.Text))) {
		public = true
	}
	switch verb {
	case "create":
	case "edit":
		if !public {
			return nil
		}
	default:
		return nil
	}
	host, name := "github.com", ""
	if len(ops) > 0 {
		name = ops[0].Text
	}
	var p gitPlace
	parts := strings.Split(name, "/")
	if len(parts) == 3 && !strings.Contains(name, "://") {
		host, parts = parts[0], parts[1:]
	}
	switch {
	case strings.Contains(name, "://"):
		p = place(name, "")
	case len(parts) > 1:
		p = place("https://"+host+"/"+strings.Join(parts, "/"), "")
	case verb == "edit": // the project's own repository, or one of the account
		p = gitPlace{shown: cmp.Or(name, "this project's repository")}
	default:
		if user := l.account(host); user != "" {
			p = place("https://"+host+"/"+user+"/"+name, "")
		} else {
			p = gitPlace{shown: strings.TrimSpace(name + "  (" + unknownAccount + ")"), account: true}
		}
	}
	if l.env.ghHost && p.owner != "" {
		p = gitPlace{shown: name + "  (on the host in GH_HOST)"}
	}
	p.public = public
	if verb == "create" && is("--push") {
		src := "."
		for _, n := range []string{"-s", "--source"} {
			if w, ok := flags[n]; ok {
				src = w.Text
			}
		}
		l.sent = &gitSend{}
		for _, d := range g.dirs {
			at := shell.Join(d, src)
			r := l.repo(at, g)
			made, isNew := l.madeAt(l.at(at))
			r.pairs = append(slices.Clone(r.pairs), made.pairs...)
			l.sends(at, &r, []string{"https://" + cmp.Or(p.owner, "new.invalid") + "/x"}, isNew, gitRepo{nowhere: r.nowhere, missing: r.missing})
		}
	}
	if p.owner != "" && verb != "edit" {
		remote := "origin"
		for _, n := range []string{"-r", "--remote"} {
			if w, ok := flags[n]; ok {
				remote = w.Text
			}
		}
		l.keeps(gitPair{"remote", remote, "url", "https://" + p.owner + "/x"})
		if clone {
			l.makes(g, path.Base(name), madeRepo{pairs: []gitPair{{"remote", "origin", "url", "https://" + p.owner + "/x"}}})
		}
	}
	return []gitPlace{p}
}

// isOrg is the organisation that a fork goes to, or "".
func (l *gitLine) isOrg(flags map[string]shell.Word) string { return flags["--org"].Text }

// account is the name that gh is signed in with, or "" if that is not sure.
func (l *gitLine) account(host string) string {
	if l.env.gh {
		return ""
	}
	user, _ := timed(l.gitLook, ghHosts(), func() string { return ghAccount(host, l.e.SkipScript) })
	return user
}

func ghHosts() string {
	if homeDir == "" {
		return ""
	}
	return filepath.Join(homeDir, ".config", "gh", "hosts.yml")
}

// ghAccount is the name that gh is signed in with. Its file can also hold a
// token: nothing but the name is kept.
func ghAccount(host string, skip func(string) bool) string {
	if os.Getenv("GH_TOKEN") != "" || os.Getenv("GITHUB_TOKEN") != "" {
		return ""
	}
	g := gitFiles{left: 1, skip: skip}
	b, ok := g.read(ghHosts(), &gitRepo{})
	if !ok {
		return ""
	}
	in, user := false, ""
	for _, line := range strings.Split(b, "\n") {
		t := strings.TrimSpace(line)
		if line != "" && line[0] != ' ' && line[0] != '#' {
			in = strings.TrimSuffix(t, ":") == host
			continue
		}
		if v, ok := strings.CutPrefix(line, "    user:"); ok && in {
			user = strings.Trim(strings.TrimSpace(v), `"'`)
		}
	}
	return user
}

const (
	ownerReason       = "The project's code would go to an owner that you have not approved yet."
	ownerDenied       = "Only owners that your settings or your organisation name under egress_allow pass. What you approved yourself does not count here."
	publicDenied      = "Your settings refuse this for every owner. Make it private, or do it yourself in your own terminal."
	ownerSavedReason  = "This changes where git sends code later, to an owner that you have not approved yet."
	ownerPublicReason = "This makes a repository that anyone can read."
	ownerOfGh         = "The project's code would go to the account that gh is signed in to, and AIAIOWE can't tell which one that is. Written as OWNER/NAME, the question can name it."
	ownerNoCommand    = "AIAIOWE can't tell which git command this is, so it may be a push. Written out, it can be judged."
	ownerUnknown      = "The project's code would go to a place that AIAIOWE can't name. If the push runs as a command of its own and names a remote, the question can say where it goes."
)

// checkOwners asks before code goes to an owner that the person has not
// approved. Without a memory it stays quiet: the question would come back at
// every push.
func (e *Engine) checkOwners(st *engineState, r *Result, places []gitPlace, hit func(p gitPlace)) {
	if !e.asksOwner(st) {
		return
	}
	for _, p := range places {
		if p.host != "" && !p.public {
			if st.hostAllowed(p.owner) || st.hostAllowed(p.host+"/*") {
				continue
			}
			if st.action(EgressGitOwner) == ActionAsk && (e.Known.Known(p.owner) || e.Known.Known(p.host+"/*")) {
				r.KnownHosts = appendUnique(r.KnownHosts, cmp.Or(p.owner, p.host+"/*"))
				continue
			}
		}
		if st.action(EgressGitOwner) == ActionRecord {
			// Nobody is asked about it, so no Yes is about it either.
		} else if _, ok := knownhosts.Name(p.owner); ok && !p.public {
			r.NewOwners = appendUnique(r.NewOwners, p.owner)
		} else {
			r.unnamedOwner = true
		}
		hit(p)
		r.ownerShown(p)
		if i := slices.IndexFunc(r.Hits, func(h Hit) bool { return h.RuleID == EgressGitOwner }); i >= 0 && p.short != "" && r.Hits[i].Aside == "" {
			r.Hits[i].Aside = sshName(p.short)
		}
		if i := slices.IndexFunc(r.Hits, func(h Hit) bool { return h.RuleID == EgressGitOwner && h.Action == ActionDeny }); i >= 0 {
			r.Hits[i].Advice = ownerDenied
			if p.public {
				r.Hits[i].Advice = publicDenied
			}
		}
	}
}

// reSSHName matches an address for ssh whose host has no dot: git@work:acme/x.
var reSSHName = regexp.MustCompile(`^(?:(?i:(?:git\+)?ssh(?:\+git)?://)(?:[\w.-]+@)?([\w-]{2,60})(?::\d+)?/|(?:[\w.-]+@)?([\w-]{2,60}):[^/\\:])`)

// sshName says what such a name is. The sensor doesn't read those settings: a
// change between the question and the push would make the answer wrong.
func sshName(host string) string {
	return host + " is a short name. Which server it means is up to your own ssh settings (~/.ssh/config), which AIAIOWE doesn't read."
}

// text names a place in the question.
func (p gitPlace) text() string {
	if p.owner == "" {
		return p.shown
	}
	return p.owner + "  " + p.shown
}

// ownerShown gives the question the reason that fits the place.
func (r *Result) ownerShown(p gitPlace) {
	i := slices.IndexFunc(r.Hits, func(h Hit) bool { return h.RuleID == EgressGitOwner })
	switch {
	case i < 0:
	case p.public:
		r.Hits[i].Shown = ownerPublicReason
	case r.Hits[i].Shown == ownerPublicReason:
	case p.account && r.Hits[i].Shown != ownerUnknown:
		r.Hits[i].Shown = ownerOfGh
	case p.shown == unknownCommand && r.Hits[i].Shown == "":
		r.Hits[i].Shown = ownerNoCommand
	case p.owner == "":
		r.Hits[i].Shown = ownerUnknown
	case p.saved && r.Hits[i].Shown == "":
		r.Hits[i].Shown = ownerSavedReason
	case !p.saved && r.Hits[i].Shown == ownerSavedReason:
		r.Hits[i].Shown = ownerReason
	}
}
