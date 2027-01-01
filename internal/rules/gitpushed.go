// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package rules

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/aiaiowe/sensor/internal/gitread"
	"github.com/aiaiowe/sensor/internal/shell"
)

// What a push sends (docs/push-secrets.md). gitowner.go finds out where a push
// goes. This looks at what the commits hold that the other side does not have
// yet, and asks or refuses if that is a key or a password.

// pushTime is how long that may take for one tool call. Claude Code waits 5 s,
// and reading scripts and settings has its share. A variable for the tests.
var pushTime = 1500 * time.Millisecond

const (
	pushedAny      = "The commits that this push sends hold a key or password, may hold one, or could not all be read. Whoever can read that repository could use it, and deleting it later does not take it back."
	pushedReason   = "The commits that this push sends hold a key or password. Whoever can read that repository can then use it. Deleting it later does not take it back."
	pushedMaybe    = "The commits that this push sends hold what may be a key or password. AIAIOWE can't tell if it is a real one. Whoever can read that repository could use it, and deleting it later does not take it back."
	pushedUnread   = "AIAIOWE could not read all that this push sends, so it can't say if there is a key or password in it."
	pushedRisk     = "If there is one, whoever can read that repository can use it, and deleting it later does not take it back."
	pushedAdvice   = "Take it out of the files and out of every commit that is not pushed yet, not only the newest one. Do that in a command of its own, and push after it. If it is only a test key, push it yourself in your own terminal: then the remote has it, and the sensor does not stop it there again."
	pushedYes      = "Say yes only if it is not a real one, such as a test key. If it is real, say no, and have it taken out of every commit that is not pushed yet, not only the newest one."
	pushedSmaller  = "Say yes if you know what is in it. To have it checked, let the push run as a command of its own, in the folder of the project, or push fewer commits at a time."
	maxShownFinds  = 5
	maxPushes      = 32
	maxSpecs       = 100 // names in one push
	unreadFolder   = "a folder that is only known when the command runs"
	unreadNew      = "a folder that is not there yet"
	unreadSettings = "settings on the command line that lead git elsewhere"
	unreadPlumbing = "commits that the same command makes in an unusual way"
	unreadName     = "a commit that is named in a way that AIAIOWE can't follow"
	unreadMany     = "a command that does more with git than AIAIOWE follows"
	unreadPatch    = "a patch that AIAIOWE can't find or that comes from another program"
	unreadFrom     = "commits that the same command gets from another folder, or from a place that is only known when it runs"
	unreadInput    = "names of branches that come from another program"
	unreadSubs     = "submodules that hold submodules"
)

// gitAdd is a git add, or a commit that adds, in the same command.
type gitAdd struct {
	dir       string
	paths     []string // from dir, or none for all
	untracked bool
	force     bool
}

// gitMade is what the line does to what a push will send.
type gitMade struct {
	adds    []gitAdd
	commits bool
	names   []string // commits that the line may bring into a branch
	looked  []string // commits that it goes to: they count if it makes a branch or a commit there
	makes   []string // branches and tags that it makes or moves
	files   []string // messages that become part of a commit
	patches []string // the same for patches: "" for one that can't be read
	texts   []string // messages on the command line or in a script
	from    []string // where it gets commits from
	clones  []string // and what it clones: that is not for a project that is there
	moved   bool     // the commit that is checked out may not be sent as it is
	amends  bool     // nor will the newest one, but those before it are
	moves   []string // commits that it puts the branch on
	stashed bool     // the line itself makes a stash
	odd     bool     // it makes commits or branches with git's inner tools
	noted   bool     // it writes a note
	unlfs   bool     // it may take files away from git-lfs
	steps   bool     // it goes to a commit that git bisect picks
	waits   bool     // some of it runs beside the rest
	lists   []string // lists of ignored files that it may shorten
	cut     bool     // there was more than is kept here
}

// gitSend is what one push command says about what to send.
type gitSend struct {
	specs  []shell.Word
	all    bool // every branch
	mirror bool // everything
	tags   bool
	none   bool // it only deletes
	follow bool // tags with a message that belong to the commits
	subs   bool // submodules too
	hidden bool // a setting for it is not known
	input  bool // the names come from another program
}

// gitPush is one push from one repository.
type gitPush struct {
	repo   gitRepo
	dir    string // where it runs
	to     []string
	send   gitSend
	specs  []string // the names of what is sent; "$" for one that is not known
	made   gitMade
	branch string // the one that the line switched to, or ""
	fresh  bool   // git init in the same command
	unread string // why it can't be looked at, or ""
	script string
	cmd    *shell.Command
	id     string // its key
}

func (p *gitPush) key() string {
	return fmt.Sprint(p.repo.dir, "\x00", p.dir, "\x00", p.to, "\x00", p.specs, fmt.Sprint(p.send.all, p.send.mirror, p.send.tags, p.send.follow, p.send.subs, p.send.hidden), p.made, p.branch, p.unread)
}

// checksPush: with scripts_off the sensor opens no files of a project.
func (e *Engine) checksPush(st *engineState) bool { return !st.cfg.ScriptsOff }

// sending reads the arguments of a push. What makes it send less must be written
// out, and must not be taken back by a later option.
func sending(args, ops []shell.Word, flags map[string]shell.Word) (s gitSend) {
	_, sure := splitArgs(literal(args), gitPushValues)
	s.specs = ops
	s.all = given(flags, "--all") || given(flags, "--branches")
	s.mirror = given(flags, "--mirror")
	s.tags = given(flags, "--tags")
	s.follow = given(flags, "--follow-tags")
	s.input = given(flags, "--stdin")
	s.none = (given(sure, "--delete") || given(sure, "-d")) && !takenBack(args, "--no-de")
	if w, ok := flags["--recurse-submodules"]; ok {
		s.subs = w.Text != "no" && w.Text != "check"
	}
	return s
}

// takenBack says that an option such as --no-delete may be there.
func takenBack(args []shell.Word, start string) bool {
	return slices.ContainsFunc(args, func(w shell.Word) bool {
		return strings.HasPrefix(w.Text, start) || !isLiteral(w) && strings.Contains(w.Src, "--no")
	})
}

var gitCommitValues = []string{"-m", "--message", "-F", "--file", "-C", "--reuse-message", "-c", "--reedit-message", "-t", "--template", "--author", "--date", "--fixup", "--squash", "--trailer", "--cleanup", "--pathspec-from-file"}

// notKnown says that a name is only known when the command runs.
func notKnown(n string) bool {
	return strings.ContainsAny(n, "$`") || strings.Contains(n, shell.XArgs) || strings.Contains(n, "{}")
}

// prepares follows the commands that make a commit or a branch.
func (l *gitLine) prepares(g *gitCall, verb string, c *shell.Command) {
	m := &l.made
	whole := *g
	g = &whole
	g.args = joined(g.args)
	// Another folder with files, or another list of ignored ones.
	if slices.Contains([]string{"add", "stage", "commit", "stash", "am", "apply", "rm", "mv", "merge", "cherry-pick", "checkout", "restore", "reset"}, verb) {
		m.odd = m.odd || g.gitDir != "" || slices.ContainsFunc(g.own, func(w shell.Word) bool { return strings.HasPrefix(w.Text, "--work-tree") }) ||
			slices.ContainsFunc(g.pairs, func(p gitPair) bool {
				return p.section == "core" && slices.Contains([]string{"worktree", "excludesfile", "attributesfile", "bare", "ignorecase"}, p.key)
			}) ||
			l.env.git || slices.ContainsFunc(c.Assign, func(a string) bool { return reGitFolders.MatchString(a) })
	}
	flat := func(ws []shell.Word) (out []string) {
		for _, w := range ws {
			// Not known, or a pattern: then it may be all.
			if !isLiteral(w) || strings.ContainsAny(w.Text, "*?[\\") || strings.HasPrefix(w.Text, ":") || strings.Contains(w.Text, shell.XArgs) {
				return nil
			}
			out = append(out, w.Text)
		}
		return out
	}
	keep := func(to *[]string, vs ...string) {
		for _, v := range vs {
			if len(*to) < maxPlaces {
				*to = appendUnique(*to, v)
			} else if !slices.Contains(*to, v) {
				m.cut = true
			}
		}
	}
	note := func(a gitAdd) {
		for _, d := range g.dirs {
			a.dir = d
			if len(m.adds) < maxPushes && !slices.ContainsFunc(m.adds, func(b gitAdd) bool { return fmt.Sprint(a) == fmt.Sprint(b) }) {
				m.adds = append(m.adds, a)
			} else if len(m.adds) >= maxPushes {
				m.cut = true
			}
		}
	}
	name := func(to *[]string, ws ...shell.Word) {
		for _, w := range ws {
			for _, v := range l.wordValues(w) {
				m.odd = m.odd || m.stashed && reStash.MatchString(v)
				if strings.Contains(v, "@{") || strings.HasPrefix(v, ":") {
					keep(to, v)
					continue
				}
				for _, n := range strings.Split(strings.ReplaceAll(v, "...", ".."), "..") {
					if n != "" {
						keep(to, n)
					}
				}
			}
		}
	}
	plain := func(to *[]string, ws ...shell.Word) {
		for _, w := range ws {
			keep(to, l.wordValues(w)...)
		}
	}
	says := func(flags map[string]shell.Word, names ...string) bool {
		return slices.ContainsFunc(names, func(n string) bool { return given(flags, n) })
	}
	// input is what the command reads when no file is named. Text that stands in
	// the command is there to be read.
	input := func(to *[]string) bool {
		for _, r := range c.Redirs {
			if r.Op == "<" {
				keep(to, shell.Join(g.dirs[0], r.Target.Text))
				return true
			}
		}
		if t := cmp.Or(c.Heredoc, c.Input); t != "" {
			keep(&m.texts, t)
			return true
		}
		return false
	}
	message := func(flags map[string]shell.Word) {
		// Each -m counts, so not from flags.
		for i, a := range g.args {
			if a.Text == "-m" || a.Text == "--message" || strings.HasPrefix(a.Text, "-") && !strings.HasPrefix(a.Text, "--") && strings.HasSuffix(a.Text, "m") {
				if i+1 < len(g.args) {
					keep(&m.texts, g.args[i+1].Text)
				}
			} else if strings.HasPrefix(a.Text, "-") {
				keep(&m.texts, a.Text)
			}
		}
		for _, n := range []string{"-F", "--file"} {
			if w, ok := flags[n]; ok && w.Text != "-" && w.Text != "/dev/stdin" {
				keep(&m.files, shell.Join(g.dirs[0], w.Text))
			} else if ok {
				input(&m.files)
			}
		}
	}
	// What stands behind -- are files.
	args := g.args
	files := false
	if i := slices.IndexFunc(args, func(w shell.Word) bool { return w.Text == "--" }); i >= 0 {
		files = i+1 < len(args)
		args = args[:i]
	}
	switch verb {
	case "add", "stage":
		ops, flags := splitArgs(g.args, []string{"--chmod", "--pathspec-from-file"})
		_, sure := splitArgs(literal(g.args), []string{"--chmod", "--pathspec-from-file"})
		if says(sure, "--dry-run", "-n") && !takenBack(g.args, "--no-d") {
			return
		}
		a := gitAdd{paths: flat(ops), untracked: !says(sure, "-u", "--update") || takenBack(g.args, "--no-u"), force: says(flags, "-f", "--force")}
		if says(flags, "--pathspec-from-file") {
			a.paths = nil
		}
		note(a)
	case "commit":
		ops, flags := splitArgs(g.args, gitCommitValues)
		m.commits = true
		m.amends = m.amends || says(flags, "--amend")
		if says(flags, "-a", "--all", "-i", "--include", "-p", "--patch", "--interactive", "--pathspec-from-file") || len(ops) > 0 {
			a := gitAdd{paths: flat(ops), force: len(ops) > 0}
			if says(flags, "--pathspec-from-file") {
				a.paths = nil
			}
			note(a)
		}
		for _, n := range []string{"-C", "--reuse-message", "-c", "--reedit-message", "--fixup", "--squash"} {
			if w, ok := flags[n]; ok {
				_, of, more := strings.Cut(w.Text, ":") // amend:ID
				if w = (shell.Word{Text: w.Text, Src: w.Src}); more {
					w.Text, w.Src = of, of
				}
				name(&m.names, w)
			}
		}
		message(flags)
	case "am", "apply":
		ops, flags := splitArgs(g.args, []string{"-C", "-p", "--directory", "--exclude", "--include", "--whitespace", "--patch-format"})
		if verb == "apply" && says(flags, "--check", "--stat", "--numstat", "--summary") && !says(flags, "--apply") && !takenBack(g.args, "--no-") {
			return
		}
		m.commits = m.commits || verb == "am"
		for _, w := range ops {
			for _, v := range l.wordValues(w) {
				at := shell.Join(g.dirs[0], v)
				switch {
				case notKnown(v) || l.wrote[path.Base(v)] || v == "-":
					keep(&m.patches, "")
				default:
					keep(&m.patches, at)
				}
			}
		}
		if len(ops) == 0 && (verb == "apply" || !says(flags, "--continue", "-r", "--resolved", "--abort", "--skip", "--quit", "--show-current-patch")) && !input(&m.patches) {
			keep(&m.patches, "")
		}
	case "stash":
		ops, _ := splitArgs(g.args, []string{"-m", "--message"})
		switch {
		case len(ops) == 0 || ops[0].Text == "push" || ops[0].Text == "save":
			m.stashed = true
		case ops[0].Text == "create" || ops[0].Text == "store" || !isLiteral(ops[0]):
			m.odd = true
		case slices.Contains([]string{"pop", "apply", "branch"}, ops[0].Text):
			at := 1
			if ops[0].Text == "branch" {
				at = 2
			}
			if len(ops) <= at {
				keep(&m.names, "refs/stash")
				break
			}
			for _, v := range l.wordValues(ops[at]) {
				if strings.Trim(v, "0123456789") == "" {
					v = "stash@{" + v + "}"
				}
				if m.stashed && strings.Contains(v, "@{") {
					v = "stash@{?}" // the line shifts them
				}
				keep(&m.names, v)
			}
		}
	case "merge", "cherry-pick", "revert":
		ops, flags := splitArgs(args, []string{"-m", "--message", "-F", "--file", "-X", "--strategy-option", "-s", "--strategy", "-S", "--gpg-sign", "--cleanup", "--into-name", "--mainline"})
		name(&m.names, ops...)
		if verb == "merge" {
			message(flags)
			if len(ops) == 0 && !says(flags, "--abort", "--continue", "--quit") {
				keep(&m.names, "@{u}")
			}
		}
	case "rebase":
		ops, flags := splitArgs(args, []string{"-x", "--exec", "--onto", "-s", "--strategy", "-X", "--strategy-option", "-C", "--whitespace", "-S", "--gpg-sign", "--empty"})
		name(&m.names, ops...)
		if w, ok := flags["--onto"]; ok {
			name(&m.names, w)
			m.moved = true
		}
		// It may leave commits out.
		m.moved = m.moved || says(flags, "-i", "--interactive", "--autosquash", "--edit-todo", "--skip")
	case "reset":
		ops, _ := splitArgs(args, []string{"--pathspec-from-file", "-U", "--unified"})
		if len(ops) > 0 {
			name(&m.names, ops[0])
			if len(ops) == 1 && !files {
				name(&m.moves, ops[0])
			}
		}
	case "restore":
		_, flags := splitArgs(args, []string{"-s", "--source", "--conflict", "--pathspec-from-file"})
		for _, n := range []string{"-s", "--source"} {
			if w, ok := flags[n]; ok {
				name(&m.names, w)
			}
		}
	case "checkout", "switch":
		values := []string{"-b", "-B", "-c", "-C", "--create", "--force-create", "--orphan", "--conflict", "--pathspec-from-file"}
		ops, flags := splitArgs(args, values)
		makes := false
		for _, n := range values[:7] {
			if w, ok := flags[n]; ok {
				makes = true
				plain(&m.makes, w)
				m.moved = m.moved || n == "--orphan"
			}
		}
		switch {
		case len(ops) == 0:
		case files || len(ops) > 1 && !makes: // files of a commit
			name(&m.names, ops[0])
		case ops[0].Text == "-" || ops[0].Text == "@{-1}":
			// checkout follows it.
		default:
			name(&m.looked, ops[0])
		}
	case "branch":
		ops, flags := splitArgs(args, []string{"-u", "--set-upstream-to", "--contains", "--no-contains", "--merged", "--no-merged", "--points-at", "--sort", "--format"})
		switch {
		case len(ops) == 0 || says(flags, "-d", "-D", "--delete", "-l", "--list", "-r", "--remotes", "-a", "--all", "-u", "--set-upstream-to", "--unset-upstream", "--contains", "--no-contains", "--merged", "--no-merged", "--points-at", "--edit-description", "--show-current") && !slices.ContainsFunc(args, func(w shell.Word) bool { return reTakenBack.MatchString(w.Text) }):
		case says(flags, "-m", "-M", "--move", "-c", "-C", "--copy"):
			plain(&m.makes, ops[len(ops)-1])
			name(&m.names, ops[:len(ops)-1]...)
		default:
			plain(&m.makes, ops[0])
			name(&m.names, ops[1:]...)
		}
	case "tag":
		ops, flags := splitArgs(args, []string{"-m", "--message", "-F", "--file", "-u", "--local-user", "--cleanup", "--contains", "--no-contains", "--merged", "--no-merged", "--points-at", "--sort", "--format", "--trailer"})
		if len(ops) == 0 || says(flags, "-d", "--delete", "-l", "--list", "-v", "--verify", "--contains", "--no-contains", "--merged", "--no-merged", "--points-at") && !slices.ContainsFunc(args, func(w shell.Word) bool { return reTakenBack.MatchString(w.Text) }) {
			return
		}
		plain(&m.makes, ops[0])
		name(&m.names, ops[1:]...)
		message(flags)
	case "worktree":
		ops, flags := splitArgs(args, []string{"-b", "-B", "--reason"})
		if len(ops) == 0 || ops[0].Text != "add" {
			return
		}
		for _, n := range []string{"-b", "-B"} {
			if w, ok := flags[n]; ok {
				plain(&m.makes, w)
			}
		}
		if len(ops) > 2 {
			name(&m.looked, ops[2])
		} else if len(ops) > 1 && len(flags) == 0 {
			keep(&m.makes, path.Base(ops[1].Text))
		}
	case "pull", "fetch", "clone":
		values := []string{"--upload-pack", "--depth", "-j", "--jobs", "-o", "--server-option", "-s", "--strategy", "-X", "--strategy-option", "--refmap", "--filter", "--deepen", "--shallow-since", "--shallow-exclude", "--negotiation-tip"}
		if verb == "clone" {
			values = gitCloneValues
		}
		ops, flags := splitArgs(g.args, values)
		if says(flags, "--all") {
			keep(&m.from, allRemotes)
		}
		switch {
		case len(ops) > 0 && says(flags, "--multiple"):
			plain(&m.from, ops...)
		case len(ops) > 0 && verb == "clone":
			plain(&m.clones, ops[0])
		case len(ops) > 0:
			plain(&m.from, ops[0])
		case verb != "clone":
			keep(&m.from, "") // the remote of the branch
		}
		for i, w := range ops {
			// git fetch . HEAD:refs/remotes/origin/x makes it look as if the
			// remote had it. A remote's own branches are where they belong.
			_, to, ok := strings.Cut(w.Text, ":")
			if i == 0 || verb == "clone" || !ok || !strings.Contains(to, "remotes/") {
				continue
			}
			own := isLiteral(ops[0]) && isLiteral(w) && strings.HasPrefix(to, "refs/remotes/"+ops[0].Text+"/") && len(g.pairs) == 0
			m.odd = m.odd || !own
		}
		m.odd = m.odd || says(flags, "--refmap")
	case "subtree":
		ops, _ := splitArgs(g.args, []string{"-P", "--prefix", "-m", "--message", "-b", "--branch", "--annotate", "--onto"})
		if len(ops) == 3 && isLiteral(ops[0]) && (ops[0].Text == "add" || ops[0].Text == "pull") {
			plain(&m.from, ops[1]) // like git pull
			break
		}
		m.odd = m.odd || len(ops) == 0 || ops[0].Text != "push"
	case "bisect":
		if len(g.args) == 1 && slices.Contains([]string{"start", "good", "bad", "old", "new", "skip", "reset"}, g.args[0].Text) {
			m.steps = true
			break
		}
		fallthrough
	case "notes":
		w := &m.odd
		if verb == "notes" {
			w = &m.noted
		}
		*w = *w || len(g.args) > 0 && !slices.Contains([]string{"list", "show", "get-ref", "log", "view", "visualize", "terms", "help"}, g.args[0].Text)
	case "commit-tree":
		// To see if a branch was merged as one commit, scripts make one that
		// only git cherry reads.
		m.odd = m.odd || strings.Count(l.src.text, "commit-tree") != len(reCherry.FindAllString(l.src.text, -1))
	case "write-tree", "mktree", "read-tree", "fast-import", "update-ref", "unpack-objects", "index-pack", "filter-branch", "filter-repo":
		m.odd = true
	case "hash-object":
		m.odd = m.odd || slices.ContainsFunc(g.args, func(w shell.Word) bool { return !isLiteral(w) || w.Text == "-w" })
	case "symbolic-ref":
		ops, flags := splitArgs(g.args, []string{"-m"})
		m.odd = m.odd || len(ops) != 1 || !isLiteral(ops[0]) && !oneRef(ops[0]) || says(flags, "-d", "--delete")
	case "replace", "bundle":
		ops, flags := splitArgs(g.args, []string{"--format"})
		quiet := verb == "replace" && (len(ops) == 0 || says(flags, "-l", "--list")) || verb == "bundle" && len(ops) > 0 && slices.Contains([]string{"create", "verify", "list-heads"}, ops[0].Text)
		m.odd = m.odd || !quiet
	case "update-index":
		m.odd = m.odd || slices.ContainsFunc(args, func(w shell.Word) bool {
			t := w.Text
			return !isLiteral(w) || strings.HasPrefix(t, "-") && t != "-q" && t != "--refresh" && t != "--really-refresh" && t != "--ignore-submodules" && t != "--ignore-missing" && t != "--unmerged" && !strings.HasPrefix(t, "--chmod=")
		})
		if ops, _ := splitArgs(args, nil); len(ops) > 0 { // it takes the files as they are now
			note(gitAdd{paths: flat(ops)})
		}
	}
}

// reAsksBranch asks git for the branch that is checked out.
var reAsksBranch = regexp.MustCompile(`^\$\(git (?:branch --show-current|rev-parse (?:(?:--abbrev-ref|--short|--verify|-q) )*(?:HEAD|@)|symbolic-ref (?:(?:-q|--quiet|--short) )*HEAD)(?: 2> ?/dev/null)?\)$`)

// anyCommit stands for a source that need not be a branch: git takes an ID if the
// place to push it to is named.
const anyCommit = "$:"

var (
	reNamesTarget = regexp.MustCompile(`^\+?[^:]*\$V[^:]*:`)
	reFilledIn    = regexp.MustCompile("\\$\\([^()]*\\)|\\$\\{[^{}]*\\}|`[^`]*`|\\$\\w+")
	reTakenBack   = regexp.MustCompile(`^--no-(?:d|l|r|a|sh|e|u|s|v)`)
	reCherry      = regexp.MustCompile(`\bgit cherry "?[\w$/.{}-]+"? "?\$\(git commit-tree\b`)
	reStash       = regexp.MustCompile(`^(?:refs/)?stash(?:[@~^:]|$)`)
	reGitFolders  = regexp.MustCompile(`^GIT_(?:DIR|WORK_TREE|INDEX_FILE|COMMON_DIR|OBJECT_DIRECTORY|ALTERNATE\w*|NAMESPACE|CONFIG(?:_[GPCKV]\w*|_SYSTEM)?|\w*PATHSPECS|ATTR\w*|REPLACE\w*)=`)
)

// outside puts $V in the place of all that is only known when the line runs.
func outside(src string) string {
	for range 8 {
		s := reFilledIn.ReplaceAllString(src, "$$V")
		if s == src {
			break
		}
		src = s
	}
	return src
}

// joined puts words together that the shell splits: in B=x-$(date +%s) and then
// $B, nobody knows where.
func joined(ws []shell.Word) (out []shell.Word) {
	if !slices.ContainsFunc(ws, func(w shell.Word) bool { return strings.Contains(w.Text, "$(") }) {
		return ws
	}
	open := func(s string) int { return strings.Count(s, "(") - strings.Count(s, ")") }
	for i := 0; i < len(ws); i++ {
		w := ws[i]
		if strings.Contains(w.Text, "$(") && open(w.Text) > 0 && !isLiteral(w) {
			j := i + 1
			t := w.Text
			for j < len(ws) && open(t) > 0 {
				t += " " + ws[j].Text
				j++
			}
			if open(t) == 0 {
				w.Text, i = t, j-1
			}
		}
		out = append(out, w)
	}
	return out
}

// maybeLists says that a text may name a list of ignored files or git-lfs. It
// runs on long texts, so without a pattern.
func maybeLists(s string) bool {
	return slices.ContainsFunc([]string{"git", "GIT", "lfs", "exclude", "filter", "find", ".g", ".*", ".?", ".[", ".{", ".$", ".\"", ".'", ".\\"}, func(v string) bool { return strings.Contains(s, v) })
}

// waits says that a text without its quoted parts has a & that is not part of
// && or of a redirection.
func waits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] == '&' && (i == 0 || strings.IndexByte("&<>|", s[i-1]) < 0) && (i+1 == len(s) || s[i+1] != '&' && s[i+1] != '>') {
			return true
		}
	}
	return false
}

// lists follows what shortens a list of ignored files, such as rm .gitignore.
// Adding a name to it does not.
func (l *gitLine) lists(c *shell.Command) {
	if !l.maybeLists {
		return
	}
	name := c.Name()
	args := c.Args
	is := func(w shell.Word) bool {
		b := path.Base(w.Text)
		ok, _ := path.Match(b, ".gitignore")
		// The shell's own * leaves names with a dot out.
		return ok && (strings.HasPrefix(b, ".") || name == "find" && b != "*") || strings.HasSuffix(w.Text, "info/exclude")
	}
	add := func(w shell.Word, text string) {
		at := l.at(shell.Join(c.Folder, w.Text))
		if len(l.made.lists) < maxPlaces {
			l.made.lists = appendUnique(l.made.lists, at+"\x00"+text)
		}
	}
	has := func(vs ...string) bool {
		return slices.ContainsFunc(args, func(w shell.Word) bool { return slices.Contains(vs, w.Text) })
	}
	if setsForAll(c) && slices.ContainsFunc(append(texts(args), c.Assign...), reGitFolders.MatchString) {
		l.made.odd = true
	}
	says := strings.Join(texts(args), " ") + c.Heredoc + c.Input
	l.made.unlfs = l.made.unlfs || reUnLFS.MatchString(says) && !reLFSOnly.MatchString(says) ||
		slices.ContainsFunc(c.Redirs, func(r shell.Redir) bool { return strings.HasPrefix(r.Op, ">") && reUnLFS.MatchString(r.Target.Text) })
	for _, r := range c.Redirs {
		if strings.HasPrefix(r.Op, ">") && is(r.Target) && (r.Op != ">>" || strings.Contains(says, "!") || !slices.Contains([]string{"echo", "printf", "cat"}, name)) {
			text := ""
			if name == "cat" && len(args) == 1 && !strings.ContainsAny(c.Heredoc, "$`") {
				text = c.Heredoc
			}
			add(r.Target, text)
		}
	}
	if len(args) < 2 || slices.Contains([]string{"echo", "printf", "cat", "grep", "rg", "ls", "test", "[", "[[", "head", "tail", "wc", "diff", "touch", "stat", "less", "bat", "code", "cut", "file"}, name) {
		return
	}
	switch name {
	case "git":
		if !has("rm", "mv", "checkout", "restore", "stash", "reset") {
			return
		}
		if has("rm") && has(".", "*", "./", ":/") {
			add(shell.Word{Text: ".git*"}, "") // git rm -r . takes the list too
		}
	case "tee":
		if has("-a") && c.Input != "" && !strings.Contains(c.Input, "!") {
			return
		}
	case "awk":
		if !strings.Contains(says, "inplace") && !strings.Contains(says, ">") && !strings.Contains(says, "system") {
			return
		}
	case "sed":
		if !slices.ContainsFunc(args[1:], func(w shell.Word) bool {
			return !isLiteral(w) || strings.HasPrefix(w.Text, "-") && w.Text != "-n" && w.Text != "-e" && w.Text != "-E"
		}) && !reSedWrites.MatchString(says) {
			return
		}
	case "find":
		if !slices.ContainsFunc(args[1:], func(w shell.Word) bool {
			return !isLiteral(w) || w.Text == "-delete" || strings.HasPrefix(w.Text, "-exec") || strings.HasPrefix(w.Text, "-ok") || strings.HasPrefix(w.Text, "-fprint") || strings.HasPrefix(w.Text, "-fls")
		}) && !strings.Contains(l.src.text, "xargs") {
			return
		}
	case "cp":
		to := args[len(args)-1]
		if isLiteral(to) && !slices.ContainsFunc(args, func(w shell.Word) bool { return strings.HasPrefix(w.Text, "-t") || strings.HasPrefix(w.Text, "--t") }) {
			if is(to) {
				add(to, "")
			} else if slices.ContainsFunc(args[1:], func(w shell.Word) bool { return is(w) || !isLiteral(w) }) {
				add(shell.Word{Text: shell.Join(to.Text, ".gitignore")}, "")
			}
			return
		}
	}
	for _, w := range args[1:] {
		if is(w) {
			add(w, "")
		}
	}
}

var (
	// reUnLFS is what may take a file away from git-lfs.
	reUnLFS     = regexp.MustCompile(`\.gitattr|\.gita?[*?\[]|info/attributes|\bfilter\.|\blfs\b`)
	reLFSOnly   = regexp.MustCompile(`^git (?:-C \S+ )?lfs (?:track|install|pull|fetch|push|ls-files|status|env|version|checkout|locks?|unlock|prune|logs)(?: [^$` + "`" + `;]*)?$|^(?:git add|cat|grep|ls) [^$` + "`" + `>]*$|^git commit `)
	reSedWrites = regexp.MustCompile(`(?:^|[\s;/0-9}])[we](?:\s|$)|/[a-z0-9]*[we][a-z0-9]*(?:\s|$)`)
)

// keepsAll says that every line of the list at p stands in its new text too, and
// that nothing new is taken out of it.
func keepsAll(p, text string) bool {
	if text == "" {
		return false
	}
	if i, err := os.Lstat(p); err != nil || !i.Mode().IsRegular() || i.Size() > 1<<20 {
		return false
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return false
	}
	lines := func(s string) (out []string) {
		for _, v := range strings.Split(s, "\n") {
			if v = strings.TrimRight(v, " \t\r"); v != "" && !strings.HasPrefix(v, "#") {
				out = append(out, v)
			}
		}
		return out
	}
	was, now := lines(string(b)), lines(text)
	return !slices.ContainsFunc(was, func(v string) bool { return !slices.Contains(now, v) }) &&
		!slices.ContainsFunc(now, func(v string) bool { return strings.HasPrefix(v, "!") && !slices.Contains(was, v) }) &&
		(!strings.Contains(text, "!") || slices.Equal(was, now))
}

// sends notes a push from the folder d, to be looked at in the end.
func (l *gitLine) sends(d string, r *gitRepo, to []string, fresh bool, was gitRepo) {
	if !l.e.checksPush(l.st) || l.sent == nil || l.sent.none {
		return
	}
	p := gitPush{repo: *r, dir: l.at(d), to: to, send: *l.sent, made: l.made, fresh: fresh, script: l.script, cmd: l.written}
	p.made.adds = slices.Clone(l.made.adds)
	for _, x := range []*[]string{&p.made.names, &p.made.moves, &p.made.looked, &p.made.makes, &p.made.files, &p.made.patches, &p.made.texts, &p.made.from, &p.made.clones, &p.made.lists} {
		*x = slices.Clone(*x)
	}
	if h := l.heads[l.headAt(d, r)]; h != nil {
		p.branch = h.now
	}
	switch {
	case r.guarded:
		return // as for the owner
	case l.env.git, p.send.hidden:
		p.unread = unreadSettings
	case l.made.odd:
		p.unread = unreadPlumbing
	case l.made.cut:
		p.unread = unreadMany
	case p.send.input:
		p.unread = unreadInput
	case r.getsFromHere(l.made.from), fresh && r.getsFromHere(l.made.clones):
		p.unread = unreadFrom
	case was.nowhere && l.cwd == "":
		return // Claude Code always says where it is
	case was.nowhere:
		p.unread = unreadFolder
	case was.missing && l.at(d) == l.cwd && !l.brought(l.cwd):
		return // no command runs there
	case was.missing && fresh && !l.made.commits:
		return // a clone, sent on as it came
	case was.missing || l.brought(l.at(d)):
		p.unread = unreadNew
	case !r.found && !fresh:
		if !r.broken {
			return // there is nothing to push
		}
		p.unread = "git's settings"
	}
	if len(l.pushes) >= maxPushes {
		l.pushes[maxPushes-1].unread = "more pushes than AIAIOWE looks at in one command"
		return
	}
	if len(p.send.specs) > maxSpecs {
		p.unread, p.send.specs = unreadMany, nil
	}
	p.send.specs = joined(p.send.specs)
	seen := map[string]bool{}
	for i := 0; i < len(p.send.specs); i++ {
		w := p.send.specs[i]
		if k := w.Src + "\x00" + w.Text + "\x00" + strings.Join(w.Values, "\x00") + "\x00" + strings.Join(w.May, "\x00"); w.Text != "tag" {
			if seen[k] {
				continue
			}
			seen[k] = true
		}
		vs := l.anyValues(w)
		if len(vs) == 0 {
			vs = []string{w.Text}
		}
		src := strings.Trim(w.Src, "\"")
		if i := strings.Index(src, "):"); i >= 0 { // and where to
			src = src[:i+1]
		}
		val := ""
		if len(vs) == 1 && p.branch == "" {
			val = vs[0]
			if i := strings.Index(val, "):"); i >= 0 {
				val = val[:i+1]
			}
		}
		if reAsksBranch.MatchString(src) || reAsksBranch.MatchString(val) {
			p.specs = appendUnique(p.specs, "HEAD")
			continue
		}
		if w.Text == "tag" && i+1 < len(p.send.specs) {
			i++
			vs = nil
			for _, v := range l.anyValues(p.send.specs[i]) {
				vs = append(vs, "refs/tags/"+v)
			}
		}
		for _, v := range vs {
			if v == "" || strings.HasPrefix(v, "-") || strings.ContainsAny(v, "$`") && !isLiteral(w) {
				continue
			}
			p.specs = appendUnique(p.specs, v)
		}
		if !isLiteral(w) {
			if reNamesTarget.MatchString(outside(w.Src)) && slices.ContainsFunc(vs, notKnown) {
				p.specs = appendUnique(p.specs, anyCommit) // it may be an ID
				continue
			}
			// How the name starts says which branches it can be. HEAD:$X is HEAD.
			from := strings.Trim(w.Src, "\"")
			from = from[:max(0, strings.IndexAny(from, "$`"))]
			if from, _, ok := strings.Cut(from, ":"); ok {
				if from != "" && from != "+" {
					p.specs = appendUnique(p.specs, from+":x")
				}
			} else {
				p.specs = appendUnique(p.specs, strings.Trim(from, "\"'")+"$")
			}
		}
	}
	p.id = p.key()
	if !slices.ContainsFunc(l.pushes, func(q gitPush) bool { return q.id == p.id }) {
		l.pushes = append(l.pushes, p)
	}
}

// allRemotes stands for every remote that the project has.
const allRemotes = "--all"

// getsFromHere says that one of these places may be a folder on this computer,
// whose commits no remote has.
func (r *gitRepo) getsFromHere(from []string) bool {
	for _, n := range from {
		ns := []string{n}
		if n == "" {
			ns = r.defaults(false)
		} else if n == allRemotes {
			ns = nil
			for _, p := range r.pairs {
				if p.section == "remote" && p.key == "url" {
					ns = appendUnique(ns, p.sub)
				}
			}
		}
		for _, n := range ns {
			for _, u := range append(r.all("remote", n, "url"), n) {
				if u == n && len(r.all("remote", n, "url")) > 0 {
					continue
				}
				if _, _, local, ok := remoteAddress(r.instead(u, "insteadof")); (local || !ok) && u != "origin" && u != "upstream" {
					return true
				}
			}
		}
	}
	return false
}

// pushedFind is a key or password that would be sent.
type pushedFind struct {
	fileSecret
	file   string
	commit string // or "" for one that is still to be made
	other  bool   // another remote has it
	by     string // the script that pushes, or ""
}

func (f pushedFind) text() string {
	where := "the message"
	if f.file != "" {
		where = fmt.Sprintf("%s, line %d", f.file, f.line)
	}
	at := "commit " + f.commit
	switch {
	case f.commit == "":
		at = "not committed yet"
	case f.other:
		at += ", another remote has it already"
	}
	if f.by != "" {
		at += ", pushed by " + f.by
	}
	return fmt.Sprintf("%s in %s  (%s)", f.kind, where, at)
}

// checkPushes looks at what the pushes of one tool call send.
func (e *Engine) checkPushes(st *engineState, r *Result, k *gitLook) {
	if len(k.pushes) == 0 {
		return
	}
	until := time.Now().Add(pushTime)
	var finds []pushedFind
	var unread []string
	var from []gitPush
	for _, p := range k.pushes {
		if k.made.waits { // it may run after what stands behind it
			p.made = k.made
			if p.unread == "" && k.made.odd {
				p.unread = unreadPlumbing
			}
		}
		why := p.unread
		if why == "" {
			type result struct {
				finds []pushedFind
				why   string
			}
			got, ok := onDisk(e, st, filepath.Join(cmp.Or(p.repo.dir, p.dir), "x"), until, func() result {
				s := &pushScan{p: &p, skip: e.SkipScript, until: until, seen: map[string]bool{}}
				why := s.run()
				return result{s.finds, why}
			})
			if why = got.why; !ok {
				why = tooSlow
			}
			for _, f := range got.finds {
				if p.script != "" {
					f.by = path.Base(filepath.ToSlash(p.script))
				}
				finds = append(finds, f)
			}
			if len(got.finds) > 0 {
				from = append(from, p)
			}
		}
		if why != "" {
			unread = appendUnique(unread, why)
			from = append(from, p)
		}
	}
	if len(finds)+len(unread) == 0 {
		return
	}
	e.hit(st, r, SecretInPush)
	h := &r.Hits[slices.IndexFunc(r.Hits, func(h Hit) bool { return h.RuleID == SecretInPush })]
	slices.SortStableFunc(finds, func(a, b pushedFind) int {
		switch {
		case a.sure == b.sure:
			return 0
		case a.sure:
			return -1
		}
		return 1
	})
	sure := len(finds) > 0 && finds[0].sure
	if _, ok := st.overrides[SecretInPush]; !ok && !sure {
		h.Action = min(h.Action, ActionAsk)
	}
	switch {
	case len(finds) == 0:
		h.Shown, h.Advice, h.risk = pushedUnread, pushedSmaller, pushedRisk
	case !sure:
		h.Shown, h.Advice = pushedMaybe, pushedYes
	default:
		h.Shown = pushedReason
	}
	for i, f := range finds {
		if i == maxShownFinds {
			r.found(SecretInPush, Trigger{KindSecret, fmt.Sprintf("%d more", len(finds)-i)})
			break
		}
		r.found(SecretInPush, Trigger{KindSecret, f.text()})
	}
	for _, w := range unread {
		r.found(SecretInPush, Trigger{KindUnread, w})
	}
	for _, p := range from {
		if p.script != "" && p.cmd != nil {
			r.Steps = limitSteps(append(r.Steps, inScript(p.script, explainOne(p.cmd), nil)...))
		}
	}
}

const (
	tooSlow = "more than AIAIOWE can read in the time that it has"
	tooOld  = "older commits, which another remote of this project has already: too many to read in the time that AIAIOWE has"
	tooMuch = "a file that is too large to read, or that holds too many possible keys"
)

// pushScan looks at one push.
type pushScan struct {
	p     *gitPush
	skip  func(string) bool
	until time.Time
	repo  *gitread.Repo
	finds []pushedFind
	seen  map[string]bool // values and files that were looked at
	other bool            // it looks at commits that another remote has
}

var (
	errPatch  = errors.New("a patch can't be read")
	errFolder = errors.New("the files are elsewhere")
)

func whyUnread(err error) string {
	switch {
	case errors.Is(err, errPatch):
		return unreadPatch
	case errors.Is(err, errFolder):
		return unreadSettings
	case err == nil:
		return ""
	case errors.Is(err, gitread.ErrTime):
		return tooSlow
	case errors.Is(err, gitread.ErrBig):
		return tooMuch
	case errors.Is(err, gitread.ErrGuarded):
		return "a folder that AIAIOWE does not open"
	}
	return "a repository in a form that AIAIOWE can't read"
}

func (s *pushScan) run() string {
	r := &s.p.repo
	if !r.found { // git init, git add and git push in one command
		return whyUnread(s.uncommitted("", nil))
	}
	common := commonDir(&gitFiles{left: 2, skip: s.skip}, r.dir, &gitRepo{})
	last := s.setting
	repo, err := gitread.Open(r.dir, common, strings.EqualFold(last("extensions", "objectformat"), "sha256"), last("extensions", "partialclone") != "" || gitOn(last("remote", "promisor")), s.until, s.skip)
	if err != nil {
		return whyUnread(err)
	}
	defer repo.Close()
	s.repo = repo
	refs, err := repo.Refs()
	if err != nil {
		return whyUnread(err)
	}
	tips, maybe, why := s.tips(refs)
	if why != "" {
		return why
	}
	// What the remote has, and what others have.
	var here, there []gitread.OID
	mine := s.remotes()
	for n, id := range refs {
		if rest, ok := strings.CutPrefix(n, "refs/remotes/"); ok {
			if slices.ContainsFunc(mine, func(m string) bool { return strings.HasPrefix(rest, m+"/") }) {
				here = append(here, id)
			} else {
				there = append(there, id)
			}
		}
	}
	all := append(slices.Clone(here), there...)
	// First what no remote has: that is what matters most, if time runs out.
	sent, err := s.commits(tips, all, true)
	if err == nil {
		err = s.uncommitted(common, repo)
	}
	if err == nil && len(maybe) > 0 {
		_, err = s.commits(maybe, append(all, sent...), false)
	}
	if err == nil && (s.p.send.follow || gitOn(last("push", "followtags"))) {
		err = s.tagTexts(refs)
	}
	if err == nil && (s.p.send.subs || slices.Contains([]string{"on-demand", "only"}, last("push", "recursesubmodules")) || gitOn(last("submodule", "recurse"))) {
		if why, e := s.submodules(); why != "" {
			return why
		} else {
			err = e
		}
	}
	if err == nil && len(there) > 0 {
		s.other = true
		if _, err = s.commits(append(tips, maybe...), here, false); errors.Is(err, gitread.ErrTime) {
			why = tooOld
		}
	}
	s.known(here, append(tips, maybe...))
	return cmp.Or(why, whyUnread(err))
}

// setting is the last value of a setting, for any name between the two.
func (s *pushScan) setting(section, key string) (v string) {
	for _, p := range s.p.repo.pairs {
		if p.section == section && p.key == key {
			v = p.value
		}
	}
	return v
}

func gitOn(v string) bool {
	switch strings.ToLower(v) {
	case "", "false", "no", "off", "0":
		return false
	}
	return true
}

// known takes out what the remote has already: a branch that was amended or
// rebased sends its commits again. If time runs out, the finds stay.
func (s *pushScan) known(here, tips []gitread.OID) {
	for _, had := range [][]gitread.OID{tips, nil} {
		if len(here) == 0 || len(s.finds) == 0 {
			return
		}
		cs, err := s.repo.Outgoing(here, had)
		if err != nil {
			return
		}
		read := map[string]bool{}
		for _, c := range cs {
			for _, name := range s.files() {
				text := []byte(nil)
				if name == "" {
					_, m, _ := strings.Cut(string(c.Text), "\n\n")
					text = []byte(m)
				} else if id, err := s.repo.Find(c.Tree, name); err != nil || id == "" || read[name+string(id)] {
					if errors.Is(err, gitread.ErrTime) {
						return
					}
					continue
				} else {
					read[name+string(id)] = true
					if _, text, err = s.repo.Object(id); err != nil {
						if errors.Is(err, gitread.ErrTime) {
							return
						}
						continue
					}
				}
				old := secretsInFile(name, text)
				s.finds = slices.DeleteFunc(s.finds, func(f pushedFind) bool {
					return f.file == name && slices.ContainsFunc(old, func(o fileSecret) bool { return o.value == f.value })
				})
			}
			if len(s.finds) == 0 {
				return
			}
		}
	}
}

// files are those with a find.
func (s *pushScan) files() (out []string) {
	for _, f := range s.finds {
		out = appendUnique(out, f.file)
	}
	return out
}

// tagTexts looks at the messages of all tags: --follow-tags sends those that
// belong to the commits.
func (s *pushScan) tagTexts(refs map[string]gitread.OID) error {
	for n, id := range refs {
		if !strings.HasPrefix(n, "refs/tags/") {
			continue
		}
		kind, b, err := s.repo.Object(id)
		if err != nil && !(errors.Is(err, gitread.ErrMissing) && s.repo.Lazy()) {
			return err
		}
		if kind == "tag" {
			if err := s.text("", b, id.Short(), nil, false, nil); err != nil {
				return err
			}
		}
	}
	return nil
}

// submodules looks at the commits of the submodules that their remotes do not
// have.
func (s *pushScan) submodules() (why string, err error) {
	index, err := s.repo.Index()
	if err != nil {
		return "", err
	}
	const link = 0o160000
	for _, e := range index {
		if e.Mode&0o170000 != link {
			continue
		}
		at := filepath.Join(s.p.repo.top, filepath.FromSlash(e.Path))
		dir := filepath.Join(at, ".git")
		if b, err := s.repo.Work(at, ".git"); err == nil {
			if len(b) == 0 {
				continue // it was not fetched
			}
			to, _ := strings.CutPrefix(strings.TrimSpace(string(b)), "gitdir: ")
			if dir = to; !filepath.IsAbs(to) {
				dir = filepath.Join(at, to)
			}
		} else if fi, err := os.Stat(dir); err != nil || !fi.IsDir() {
			return "a submodule in a form that AIAIOWE can't read", nil
		}
		repo, err := gitread.Open(dir, dir, len(e.ID) == 32, s.repo.Lazy(), s.until, s.skip)
		if err != nil {
			return "", err
		}
		defer repo.Close()
		sub := &pushScan{p: s.p, skip: s.skip, until: s.until, seen: map[string]bool{}, repo: repo}
		refs, err := repo.Refs()
		if err != nil {
			return "", err
		}
		var tips, had []gitread.OID
		for n, id := range refs {
			if strings.HasPrefix(n, "refs/remotes/") {
				had = append(had, id)
			} else if strings.HasPrefix(n, "refs/heads/") {
				tips = append(tips, id)
			}
		}
		if id, ok, err := repo.Head(); err != nil {
			return "", err
		} else if ok {
			tips = append(tips, id)
		}
		if _, err := sub.commits(tips, had, true); err != nil {
			return "", err
		}
		sub.known(had, tips)
		for _, f := range sub.finds {
			f.file = path.Join(e.Path, f.file)
			s.finds = append(s.finds, f)
		}
		if in, err := repo.Index(); err != nil {
			return "", err
		} else if slices.ContainsFunc(in, func(e gitread.Staged) bool { return e.Mode&0o170000 == link }) {
			return unreadSubs, nil
		}
	}
	return "", nil
}

// remotes are the names under which git keeps what the place has that the push
// goes to.
func (s *pushScan) remotes() (out []string) {
	r := &s.p.repo
	to := s.p.to
	if len(to) == 0 {
		to = r.defaults(false)
	}
	same := func(u string) string {
		if h, p, _, ok := remoteAddress(u); ok && h != "" {
			return strings.ToLower(h + "/" + strings.TrimSuffix(strings.Trim(p, "/"), ".git"))
		}
		return u
	}
	for _, t := range to {
		at := map[string]bool{}
		for _, u := range r.addresses(t, false) {
			at[same(u)] = true
		}
		for _, n := range r.remotes() {
			if n == t || slices.ContainsFunc(r.addresses(n, false), func(u string) bool { return at[same(u)] }) {
				out = appendUnique(out, n)
			}
		}
	}
	return out
}

// resolve finds a commit by its name, as git would after the commands of the
// line before the push. gone says that git finds none either.
func (s *pushScan) resolve(n string, refs map[string]gitread.OID) (id gitread.OID, ok, gone bool, err error) {
	on := s.p.branch
	if m := reUpstream.FindStringSubmatch(n); m != nil {
		b := cmp.Or(m[1], on, s.p.repo.branch)
		get := func(key string) string {
			if v := s.p.repo.all("branch", b, key); len(v) > 0 {
				return v[len(v)-1]
			}
			return ""
		}
		remote, merge := get("remote"), get("merge")
		if remote == "" || merge == "" {
			return "", false, true, nil
		}
		if remote != "." {
			merge = "refs/remotes/" + remote + "/" + strings.TrimPrefix(merge, "refs/heads/")
			if _, ok := refs[merge]; !ok {
				return "", false, true, nil
			}
		}
		id, ok, err = s.repo.Resolve(merge + m[2])
		return id, ok, false, err
	}
	if on != "" {
		rest, isHead := strings.CutPrefix(n, "HEAD")
		if !isHead {
			rest, isHead = strings.CutPrefix(n, "@")
		}
		if isHead && strings.HasPrefix(rest, "@{") || isHead && strings.HasPrefix(rest, "{") {
			return "", false, false, nil // the line changed the branch
		}
		if _, there := refs["refs/heads/"+on]; there && isHead && (rest == "" || strings.ContainsAny(rest[:1], "~^")) {
			n = "refs/heads/" + on + rest
		}
	}
	id, ok, err = s.repo.Resolve(n)
	return id, ok, false, err
}

var reUpstream = regexp.MustCompile(`^(.*)@\{(?i:u|upstream|push)\}([~^].*)?$`)

// inGit says that git keeps something under that name.
func (s *pushScan) inGit(n string) bool {
	_, err := os.Lstat(filepath.Join(s.p.repo.dir, filepath.FromSlash(n)))
	return err == nil
}

// isFile says that a word is a file of the project, and no commit.
func (s *pushScan) isFile(n string) bool {
	if strings.ContainsAny(n, ":@") {
		return false
	}
	if strings.ContainsAny(n, "*?[") || n == "." {
		return true
	}
	at := filepath.Join(s.p.dir, filepath.FromSlash(n))
	if _, err := os.Lstat(at); err == nil {
		return true
	}
	rel, err := filepath.Rel(s.p.repo.top, at)
	index, err2 := s.repo.Index()
	rel = filepath.ToSlash(rel)
	return err == nil && err2 == nil && slices.ContainsFunc(index, func(e gitread.Staged) bool { return e.Path == rel || strings.HasPrefix(e.Path, rel+"/") })
}

// tips finds what the push sends. maybe is what the line may add to it, or what
// is sent if a name is only known later. A name that does not lead to a commit
// is never passed over.
func (s *pushScan) tips(refs map[string]gitread.OID) (tips, maybe []gitread.OID, why string) {
	p, m := s.p, &s.p.made
	add := func(to *[]gitread.OID, id gitread.OID) {
		if !slices.Contains(*to, id) {
			*to = append(*to, id)
		}
	}
	under := func(to *[]gitread.OID, start, end string) {
		for n, id := range refs {
			if strings.HasPrefix(n, start) && strings.HasSuffix(n, end) {
				add(to, id)
			}
		}
	}
	on := cmp.Or(p.branch, p.repo.branch)
	now, born, err := s.repo.Head()
	if err != nil {
		return nil, nil, whyUnread(err)
	}
	if id, ok := refs["refs/heads/"+p.branch]; ok && p.branch != "" {
		now, born = id, true
	}
	head := func() {
		if born {
			add(&tips, now)
		}
	}
	// weak is a branch that the line itself moves.
	weak := func(n string) bool {
		n = strings.TrimPrefix(n, "refs/heads/")
		return n != on && slices.Contains(m.makes, strings.TrimPrefix(n, "refs/tags/"))
	}
	start := false // the line makes a branch that is pushed
	specs, all, mirror, tags := p.specs, p.send.all, p.send.mirror, p.send.tags
	if len(specs) == 0 {
		names := p.to
		if len(names) == 0 {
			names = p.repo.defaults(false)
		}
		for _, n := range names {
			specs = append(specs, p.repo.all("remote", n, "push")...)
			v := p.repo.all("remote", n, "mirror")
			mirror = mirror || len(v) > 0 && gitOn(v[len(v)-1])
		}
		if d := p.repo.all("push", "", "default"); len(d) > 0 && d[len(d)-1] == "matching" {
			all = true
		}
		if len(specs) == 0 && !all && !mirror {
			head()
		}
	}
	if (mirror || slices.ContainsFunc(specs, func(v string) bool {
		return strings.Contains(v, "notes") || strings.HasPrefix(strings.TrimPrefix(v, "+"), "refs/*") || strings.HasPrefix(strings.Trim(v, "+\"'"), "$")
	})) && m.noted || mirror && m.stashed {
		return nil, nil, unreadName
	}
	if mirror {
		under(&tips, "refs/", "")
	}
	if all {
		under(&tips, "refs/heads/", "")
	}
	if tags {
		under(&maybe, "refs/tags/", "")
	}
	for _, v := range specs {
		if strings.HasPrefix(v, "^") {
			continue // leaves something out
		}
		v = strings.TrimPrefix(v, "+")
		from := v
		if i := strings.LastIndexByte(v, ':'); i >= 0 { // as git does
			from = v[:i]
			if from == "" && v != ":" {
				continue // deletes
			}
		}
		switch {
		case v == anyCommit:
			return nil, nil, unreadName
		case from == "": // ":" is every branch that both have
			under(&tips, "refs/heads/", "")
		case notKnown(from):
			// It may be any of them. If none holds a key, it does not matter.
			first := from[:max(0, strings.IndexAny(from, "$`\x00{"))]
			if strings.HasPrefix(first, "refs/") {
				under(&maybe, first, "")
				continue
			}
			for _, k := range []string{"refs/heads/", "refs/tags/", "refs/remotes/"} {
				if k != "refs/remotes/" || first != "" {
					under(&maybe, k+first, "")
				}
			}
			start = true
			if first == "" || strings.HasPrefix(on, first) {
				head()
			}
		case strings.Contains(from, "*"):
			a, b, _ := strings.Cut(from, "*")
			under(&tips, a, b)
		default:
			id, ok, gone, err := s.resolve(from, refs)
			switch {
			case err != nil:
				return nil, nil, whyUnread(err)
			case m.stashed && reStash.MatchString(from):
				return nil, nil, unreadName
			case ok && weak(from):
				add(&maybe, id)
				start = true
			case ok:
				add(&tips, id)
			case slices.Contains(m.makes, strings.TrimPrefix(strings.TrimPrefix(from, "refs/tags/"), "refs/heads/")) || strings.TrimPrefix(from, "refs/heads/") == on || slices.ContainsFunc(m.makes, notKnown):
				start = true
				head()
			case (from == "HEAD" || from == "@") && !born:
			case gone:
			case !strings.ContainsAny(from, "@:{~^") && !slices.Contains(ownNames, path.Base(from)) && !(m.stashed && reStash.MatchString(from)) && !reDescribes.MatchString(from) && !s.inGit(from):
				// No branch of that name: git sends nothing.
			default:
				return nil, nil, unreadName
			}
		}
	}
	if m.steps { // to one that leads to these
		under(&maybe, "refs/bisect/", "")
		under(&maybe, "refs/heads/", "")
	}
	moved := m.moved || m.steps
	look := func(n string) string {
		if notKnown(n) {
			under(&maybe, "refs/heads/", "")
			under(&maybe, "refs/tags/", "")
			return ""
		}
		id, ok, gone, err := s.resolve(n, refs)
		switch {
		case err != nil:
			return whyUnread(err)
		case ok:
			add(&maybe, id)
		case gone || n == "refs/stash" || slices.Contains(m.makes, n) || s.isFile(n):
		case len(m.from) > 0 && (n == "FETCH_HEAD" || !strings.ContainsAny(n, "@:{") && !slices.Contains(ownNames, path.Base(n)) && !reDescribes.MatchString(n) && !s.inGit(n)):
			// It comes from the place that the line fetches from.
		default:
			// git checkout x makes the branch x from the one of a remote.
			was := len(maybe)
			for r, id := range refs {
				if rest, ok := strings.CutPrefix(r, "refs/remotes/"); ok {
					if _, b, _ := strings.Cut(rest, "/"); b == n {
						add(&maybe, id)
						was = -1
					}
				}
			}
			if was >= 0 {
				return unreadName
			}
		}
		return ""
	}
	for _, n := range m.names {
		if (n == "refs/stash" || strings.HasPrefix(n, "stash@{")) && !m.commits {
			continue // it is only in the files
		}
		if why := look(n); why != "" {
			return nil, nil, why
		}
	}
	_, there := refs["refs/heads/"+p.branch]
	if start || m.commits || m.odd || len(m.names) > 0 || p.branch == "" || !there {
		for _, n := range m.looked {
			if n == on && there {
				continue
			}
			if why := look(n); why != "" {
				return nil, nil, why
			}
		}
	}
	for _, n := range slices.Concat(m.moves, m.looked) {
		if n == on {
			continue
		}
		if id, ok, _, err := s.resolve(n, refs); err == nil && ok && id != now {
			moved = true
		}
	}
	// What the line replaces may not be sent.
	if i := slices.Index(tips, now); i >= 0 && born && (moved || m.amends) {
		tips = slices.Delete(tips, i, i+1)
		add(&maybe, now)
		if !moved {
			c, err := s.repo.Commit(now)
			if err != nil {
				return nil, nil, whyUnread(err)
			}
			for _, id := range c.Parents {
				add(&tips, id)
			}
		}
	}
	return tips, maybe, ""
}

var (
	ownNames    = []string{"ORIG_HEAD", "FETCH_HEAD", "MERGE_HEAD", "CHERRY_PICK_HEAD", "REVERT_HEAD", "REBASE_HEAD", "BISECT_HEAD", "AUTO_MERGE", "HEAD"}
	reDescribes = regexp.MustCompile(`-g[0-9a-f]{4,}$`)
)

// commits looks at the commits that lead to tips and not to had, and returns
// the tips that are commits.
func (s *pushScan) commits(tips, had []gitread.OID, sure bool) (at []gitread.OID, err error) {
	for _, t := range tips {
		kind, id, tags, err := s.repo.Peel(t)
		if err != nil {
			return at, err
		}
		for _, g := range tags {
			if _, b, err := s.repo.Object(g); err != nil {
				return at, err
			} else if err := s.text("", b, g.Short(), nil, sure, nil); err != nil {
				return at, err
			}
		}
		switch kind {
		case "commit":
			at = append(at, id)
		case "tree":
			if err := s.repo.Changes(id, nil, s.change(id.Short(), "", nil, sure)); err != nil {
				return at, err
			}
		case "blob":
			if err := s.change(id.Short(), "", nil, sure)(gitread.Change{Path: "a file without a name", ID: id}); err != nil {
				return at, err
			}
		}
	}
	cs, err := s.repo.Outgoing(at, had)
	if err != nil {
		return at, err
	}
	for _, c := range cs {
		head, text, _ := strings.Cut(string(c.Text), "\n\n")
		if i := strings.Index(head, "\nmergetag "); i >= 0 { // the message of a merged tag
			text = head[i:] + "\n" + text
		}
		if err := s.text("", []byte(text), c.ID.Short(), nil, sure, nil); err != nil {
			return at, err
		}
		var old []gitread.OID
		for _, p := range c.Parents {
			pc, err := s.repo.Commit(p)
			if err != nil {
				if errors.Is(err, gitread.ErrMissing) && s.repo.Lazy() {
					continue
				}
				return at, err
			}
			old = append(old, pc.Tree)
		}
		if err := s.repo.Changes(c.Tree, old, s.change(c.ID.Short(), c.Tree, old, sure)); err != nil {
			return at, err
		}
	}
	return at, nil
}

// change looks at a file that a commit adds or changes.
func (s *pushScan) change(commit string, tree gitread.OID, old []gitread.OID, sure bool) func(gitread.Change) error {
	return func(c gitread.Change) error {
		if k := "file " + string(c.ID) + path.Base(c.Path); s.seen[k] {
			return nil
		} else {
			s.seen[k] = true
		}
		_, b, err := s.repo.Object(c.ID)
		if errors.Is(err, gitread.ErrMissing) && s.repo.Lazy() {
			return nil // it was left out of the clone, so the remote has it
		}
		if err != nil {
			return err
		}
		return s.text(c.Path, b, commit, c.Old, sure, func(has func([]byte) bool) (bool, error) {
			// Was the file moved here from another place?
			if len(c.Old) > 0 || tree == "" {
				return false, nil
			}
			moved := false
			for _, o := range old {
				err := s.repo.Changes(o, []gitread.OID{tree}, func(was gitread.Change) error {
					if moved {
						return nil
					}
					_, b, err := s.repo.Object(was.ID)
					moved = err == nil && has(b)
					if errors.Is(err, gitread.ErrMissing) {
						return nil
					}
					return err
				})
				if err != nil {
					return false, err
				}
			}
			return moved, nil
		})
	}
}

// reASCIILike are encodings in which a key looks as it does in ASCII, but for
// zeros between the letters.
var reASCIILike = regexp.MustCompile(`(?i)^(?:utf-?(?:8|16|32)|iso-?8859|latin|windows-|cp125|us-ascii|ascii|shift|sjis|euc|gb|big5|koi8)`)

// text looks at one text. old are earlier versions of it: what they hold is not
// new. moved looks for a value in files that went at the same time.
func (s *pushScan) text(file string, b []byte, commit string, old []gitread.OID, sure bool, moved func(has func([]byte) bool) (bool, error)) error {
	fs := secretsInFile(file, b)
	if len(fs) > maxFinds {
		return gitread.ErrBig
	}
	if len(fs) == 0 {
		return nil
	}
	drop := func(b []byte) {
		had := secretsInFile(file, b)
		fs = slices.DeleteFunc(fs, func(f fileSecret) bool {
			return slices.ContainsFunc(had, func(h fileSecret) bool { return h.value == f.value })
		})
	}
	for _, o := range old {
		if _, b, err := s.repo.Object(o); err == nil {
			drop(b)
		} else if !errors.Is(err, gitread.ErrMissing) {
			return err
		}
	}
	if len(fs) > 0 && moved != nil {
		if _, err := moved(func(b []byte) bool { drop(b); return len(fs) == 0 }); err != nil {
			return err
		}
	}
	for _, f := range fs {
		if s.seen["value "+f.value] {
			continue
		}
		s.seen["value "+f.value] = true
		f.sure = f.sure && sure
		s.finds = append(s.finds, pushedFind{fileSecret: f, file: file, commit: commit, other: s.other})
	}
	return nil
}

// uncommitted looks at what the same command commits before it pushes.
func (s *pushScan) uncommitted(common string, repo *gitread.Repo) error {
	m := &s.p.made
	top := s.p.repo.top
	if repo == nil {
		if !m.commits {
			return nil
		}
		top = s.p.dir
		var err error
		if repo, err = gitread.Open(filepath.Join(top, ".git"), filepath.Join(top, ".git"), false, false, s.until, s.skip); err != nil {
			return err
		}
		defer repo.Close()
		s.repo = repo
	}
	for _, t := range m.texts {
		if err := s.text("", []byte(t), "", nil, true, nil); err != nil {
			return err
		}
	}
	if m.commits {
		for _, f := range m.patches {
			p := scriptPath(f, "", s.p.dir)
			if f == "" || p == "" {
				return errPatch
			}
			some := []string{p}
			if strings.ContainsAny(p, "*?[") {
				some, _ = filepath.Glob(p)
			}
			for _, p := range some {
				b, err := repo.Work(filepath.Dir(p), filepath.Base(p))
				if err != nil {
					return err
				}
				if len(b) == 0 {
					return errPatch
				}
				if err := s.text("", b, "", nil, false, nil); err != nil {
					return err
				}
			}
			if len(some) == 0 {
				return errPatch
			}
		}
	}
	for _, f := range m.files {
		if p := scriptPath(f, "", s.p.dir); p != "" {
			b, err := repo.Work(filepath.Dir(p), filepath.Base(p))
			if err != nil {
				return err
			}
			if err := s.text("", b, "", nil, false, nil); err != nil {
				return err
			}
		}
	}
	if !m.commits {
		return nil
	}
	if top == "" {
		top = s.p.dir
	}
	if to := s.setting("core", "worktree"); to != "" {
		if !filepath.IsAbs(to) {
			to = filepath.Join(s.p.repo.dir, to)
		}
		a, err1 := os.Stat(to)
		b, err2 := os.Stat(top)
		if err1 != nil || err2 != nil || !os.SameFile(a, b) {
			return errFolder
		}
	}
	index, err := repo.Index()
	if err != nil {
		return err
	}
	var before []gitread.OID
	head := map[string]gitread.OID{}
	if s.p.repo.found {
		if id, ok, err := repo.Head(); err != nil {
			return err
		} else if ok {
			c, err := repo.Commit(id)
			if err != nil {
				return err
			}
			before = []gitread.OID{c.Tree}
		}
	}
	for _, t := range before {
		if err := repo.Changes(t, nil, func(c gitread.Change) error { head[c.Path] = c.ID; return nil }); err != nil {
			return err
		}
	}
	was := func(p string) (out []gitread.OID) {
		if id, ok := head[p]; ok {
			out = append(out, id)
		}
		return out
	}
	now := make(map[string]bool, len(index))
	for i := range index {
		now[index[i].Path] = true
	}
	// A file that was moved: its old place is in HEAD and not in the index, or
	// not on disk.
	moved := func(p string) func(has func([]byte) bool) (bool, error) {
		return func(has func([]byte) bool) (bool, error) {
			if _, ok := head[p]; ok {
				return false, nil
			}
			for o, id := range head {
				if now[o] {
					if _, err := os.Lstat(filepath.Join(top, filepath.FromSlash(o))); err == nil {
						continue // still there
					}
				}
				if _, b, err := repo.Object(id); err != nil && !errors.Is(err, gitread.ErrMissing) {
					return false, err
				} else if err == nil && has(b) {
					return true, nil
				}
			}
			return false, nil
		}
	}
	for _, f := range index {
		if head[f.Path] == f.ID || f.NotYetAdded || f.Mode&0o170000 == 0o160000 {
			continue
		}
		_, b, err := repo.Object(f.ID)
		if errors.Is(err, gitread.ErrMissing) && repo.Lazy() {
			continue
		}
		if err != nil {
			return err
		}
		if err := s.text(f.Path, b, "", was(f.Path), true, moved(f.Path)); err != nil {
			return err
		}
	}
	set := gitread.Rules{NoCase: gitOn(s.setting("core", "ignorecase")), Sparse: gitOn(s.setting("core", "sparsecheckout"))}
	if homeDir != "" {
		set.Excludes = filepath.Join(homeDir, ".config", "git", "ignore")
		if v := s.p.repo.all("core", "", "excludesfile"); len(v) > 0 {
			set.Excludes = includePath(v[len(v)-1], top)
		}
	}
	relisted := slices.ContainsFunc(m.lists, func(p string) bool {
		p, text, _ := strings.Cut(p, "\x00")
		_, err := os.Lstat(p)
		return err == nil && !keepsAll(p, text) || strings.ContainsAny(p, "*?[") // a new list hides more, not less
	})
	set.Attributes = []string{"/etc/gitattributes", "/usr/local/etc/gitattributes", "/opt/homebrew/etc/gitattributes"}
	if v := s.p.repo.all("core", "", "attributesfile"); len(v) > 0 {
		set.Attributes = append(set.Attributes, includePath(v[len(v)-1], top))
	} else if homeDir != "" {
		set.Attributes = append(set.Attributes, filepath.Join(homeDir, ".config", "git", "attributes"))
	}
	// git-lfs keeps a file out of the commit only if it is set up as it sets
	// itself up. Any other program may let the file through.
	last := func(key string) string {
		if v := s.p.repo.all("filter", "lfs", key); len(v) > 0 {
			return v[len(v)-1]
		}
		return ""
	}
	lfs := !m.unlfs && last("clean") == "git-lfs clean -- %f" && gitOn(last("required")) &&
		slices.Contains([]string{"", "git-lfs filter-process", "git-lfs filter-process --skip"}, last("process"))
	for _, a := range m.adds {
		dir := scriptPath(cmp.Or(a.dir, "."), "", s.p.dir)
		var only []string
		for _, p := range a.paths {
			q := p
			if !filepath.IsAbs(q) {
				q = filepath.Join(dir, filepath.FromSlash(p))
			}
			if real, err := filepath.EvalSymlinks(filepath.Dir(q)); err == nil {
				q = filepath.Join(real, filepath.Base(q))
			}
			rel, err := filepath.Rel(top, q)
			if err != nil || dir == "" || strings.HasPrefix(rel, "..") {
				only = nil // not in this project, or not understood: look at all
				break
			}
			only = append(only, filepath.ToSlash(rel))
		}
		if err := repo.WorkFiles(top, index, only, a.untracked, a.force || relisted, set, func(f gitread.WorkFile) error {
			if f.Link {
				to, err := os.Readlink(filepath.Join(top, filepath.FromSlash(f.Path)))
				if err != nil {
					return gitread.ErrBroken
				}
				return s.text(f.Path, []byte(to), "", was(f.Path), true, nil)
			}
			if f.Filter == "lfs" && lfs && !f.Unclear {
				return nil // only a note of its size and hash goes into git
			}
			b, err := repo.Work(top, f.Path)
			if err != nil {
				return err
			}
			if f.Encoding != "" {
				if !reASCIILike.MatchString(f.Encoding) {
					return gitread.ErrBroken
				}
				b = bytes.ReplaceAll(b, []byte{0}, nil) // UTF-16, near enough
			}
			return s.text(f.Path, b, "", was(f.Path), !f.Filtered && !(relisted && !a.force), moved(f.Path))
		}); err != nil {
			return err
		}
	}
	return nil
}

// oneRef reports "refs/remotes/$remote/HEAD": with the quotes it stays one
// word, and no variable can make an option of it.
func oneRef(w shell.Word) bool {
	return inQuotes(w, '"') && strings.HasPrefix(w.Src, `"refs/`) && !reWordList.MatchString(w.Src)
}
