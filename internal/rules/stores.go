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

// reSecretStore are more files that hold credentials, beside reSecretPath.
var reSecretStore = regexp.MustCompile(`(?:^|[\s"'=/@<>:(,])Cookies\.binarycookies\b|/etc/security/opasswd\b|/etc/spwd\.db\b`)

// reOpenedStore are files that people name all day without showing them, such
// as wg-quick up /etc/wireguard/wg0.conf. They count where a program opens
// them. A whole folder of them counts too.
var reOpenedStore = regexp.MustCompile(`(?:^|[=@:])(?:` +
	`(?:~|\$\{?HOME\}?|/home/[^/\s]+|/Users/[^/\s]+|/root)/\.oci(?:/(?:config|sessions\b.*|\*)?)?` +
	`|/etc/wireguard(?:/(?:[^/]*\.conf|[^/]*\*[^/]*)?)?` +
	`|(?:/var)?/run/secrets/kubernetes\.io/serviceaccount(?:/(?:token|\*)?)?` +
	`|/proc/(?:[^/\s]+|(?:self|\d+)/task/[^/\s]+|thread-self)/(?:environ|mem))$`)

// reAskedStore are those that hold ordinary settings beside the key. People
// look up an address in them, so they ask and are not refused.
// The whole folder does not: some people keep keys in files of their own there.
var reAskedStore = regexp.MustCompile(`^(?:~|\$\{?HOME\}?|/home/[^/\s]+|/Users/[^/\s]+|/root)/\.oci/config$|^/etc/wireguard/[^/*?\[]*\.conf$`)

var (
	// storeReaders show the files they are given, beside opensFiles. A program
	// that we don't know may only use the file, so it is not asked about.
	storeReaders = append([]string{"gawk", "tr", "diff", "jq", "yq", "pr", "rg", "ag", "ack", "fgrep", "zgrep", "ggrep", "look", "expand", "unexpand", "fmt", "batcat", "vimdiff", "sdiff", "colordiff", "iconv", "basenc", "base32", "uuencode", "qrencode", "view", "ed", "ex"}, showFiles...)
	sendTools    = []string{"nc", "ncat", "netcat", "socat", "scp", "sftp", "ssh", "ftp", "telnet", "mail", "mailx", "mutt", "sendmail", "aws", "gcloud", "gsutil", "rclone", "gh", "croc", "wormhole", "s3cmd", "az", "mosquitto_pub", "kubectl", "docker", "podman"}
	reVimRuns    = regexp.MustCompile(`^-(?:e|E|es|Es|s|c.*|S.*|V.*|w.*|W.*)$|^--(?:cmd|batch|eval|script|load)|^\+[^\d]`)
	writesTo     = map[string][]string{"sort": {"-o", "--output"}, "curl": {"-o", "--output"}, "wget": {"-O", "--output-document"}, "openssl": {"-out"}, "iconv": {"-o", "--output"}}
)

const (
	storeReason = "This opens a settings file that holds a private key. If you say yes, the key may be in the agent's conversation, which leaves this computer."
	storeAdvice = "If the agent needs one setting from this file, look it up yourself and pass on that value, not the key."
)

// asksForStores turns a refusal into a question if all that was found is such
// settings, and nothing in the command could send them away. What the policy
// sets for the rule stays.
func (st *engineState) asksForStores(r *Result, cmds []shell.Command) {
	if _, set := st.overrides[SecretPathAccess]; set || slices.ContainsFunc(r.Hits, func(h Hit) bool { return h.RuleID == EgressUpload || h.RuleID == EgressUnknownHost }) ||
		slices.ContainsFunc(cmds, func(c shell.Command) bool {
			return isDownload(&c) || slices.Contains(sendTools, c.Name()) || c.Name() == "git" && c.Has("push") || c.Name() == "rsync" && slices.ContainsFunc(c.Args, func(w shell.Word) bool { return strings.Contains(w.Text, ":") })
		}) {
		return
	}
	for i := range r.Hits {
		h := &r.Hits[i]
		if h.RuleID == SecretPathAccess && h.Action > ActionAsk && len(h.Found) > 0 && len(h.Found) < maxFound && !slices.ContainsFunc(h.Found, func(t Trigger) bool {
			return strings.Contains(t.Text, "..") || !reAskedStore.MatchString(t.Text)
		}) {
			h.Action, h.Shown, h.Advice = ActionAsk, storeReason, storeAdvice
		}
	}
}

// showsStore reports that a program with these words shows, copies or sends
// a file of reOpenedStore.
func showsStore(n string, args []shell.Word) bool {
	has := func(re *regexp.Regexp) bool {
		return slices.ContainsFunc(args, func(w shell.Word) bool { return re.MatchString(w.Text) })
	}
	switch n {
	case "vi", "vim", "nvim", "emacs": // with a command of its own it can print the file
		return has(reVimRuns)
	case "grep", "egrep", "fgrep", "ggrep":
		return !saysOnly(args, reGrepPlain, reGrepQuiet)
	case "rg":
		return !saysOnly(args, reFindPlain, reGrepQuiet)
	case "diff":
		return !saysOnly(args, reDiffPlain, reDiffQuiet)
	case "tee":
		return false
	case "find", "fd": // -exec cat {} +
		i := slices.IndexFunc(args, func(w shell.Word) bool {
			return slices.Contains([]string{"-exec", "-execdir", "-ok", "-okdir", "-x", "-X"}, w.Text)
		})
		if i < 0 {
			return false
		}
		runs := afterWrappers(args[i+1:])
		return len(runs) > 0 && showsStore(path.Base(runs[0].Text), runs[1:])
	}
	if isInterpreter(n) { // a program of the project may only use it
		return has(reGivenCode)
	}
	return opensFiles(n, args) || slices.Contains(storeReaders, n)
}

var reGivenCode = regexp.MustCompile(`^-(?:m|c|e|p|pe|ne|r)$`)

// Options without a value, for the forms that are quiet. One that is missing
// here only leads to a question.
var (
	reGrepPlain  = regexp.MustCompile(`^(?:-[EFGPinsrRwxhHaIzqlLcov]+|--(?:quiet|silent|count|files-with-matches|ignore-case|fixed-strings|extended-regexp|recursive|line-number))$`)
	reFindPlain  = regexp.MustCompile(`^(?:-[inFwsSvqlco]+|--(?:quiet|count|files-with-matches|ignore-case|fixed-strings))$`) // rg, ag, ack
	reGrepQuiet  = regexp.MustCompile(`^(?:-[a-zA-Z]*[qlLc][a-zA-Z]*|--(?:quiet|silent|count|files-with-matches))$`)
	reDiffPlain  = regexp.MustCompile(`^(?:-[qrN]+|--brief)$`)
	reDiffQuiet  = regexp.MustCompile(`^(?:-[rN]*q[rN]*|--brief)$`)
	reTarPlain   = regexp.MustCompile(`^(?:-[vpkzjJf]+|-C|--directory|--strip-components=\d+|--no-same-owner)$`)
	reTarOut     = regexp.MustCompile(`^(?:-?[zjJvpk]*[xt][zjJvpkf]*|--extract|--get|--list)$`)
	reBareOption = regexp.MustCompile(`^-(?:[fsSLkqnv]+|d|a|e|base64|pbkdf2|salt)$`)
)

// saysOnly reports a search or comparison that says yes or no, or counts:
// every option stands in front and is a plain one, and one of them is quiet.
func saysOnly(args []shell.Word, plain, quiet *regexp.Regexp) bool {
	found, rest := false, false
	for _, w := range args {
		switch {
		case !strings.HasPrefix(w.Text, "-"):
			rest = true
		case rest || !plain.MatchString(w.Text):
			return false
		default:
			found = found || quiet.MatchString(w.Text)
		}
	}
	return found
}

// unpacks reports a tar that clearly unpacks or lists.
func unpacks(args []shell.Word) bool {
	out := 0
	for i, w := range args {
		switch t := w.Text; {
		case (i == 0 || strings.HasPrefix(t, "-")) && reTarOut.MatchString(t):
			out++
		case strings.HasPrefix(t, "-") && !reTarPlain.MatchString(t):
			return false
		}
	}
	return out == 1
}

// filesRead leaves out the words that name no file to read, where the form is
// plain: the pattern of a search, and where the result goes.
func filesRead(n string, args []shell.Word) (out []shell.Word) {
	pattern := false
	if re := map[string]*regexp.Regexp{"grep": reGrepPlain, "egrep": reGrepPlain, "fgrep": reGrepPlain, "rg": reFindPlain, "ag": reFindPlain, "ack": reFindPlain}[n]; re != nil {
		pattern = !slices.ContainsFunc(args, func(w shell.Word) bool { return strings.HasPrefix(w.Text, "-") && !re.MatchString(w.Text) })
	}
	into := n == "tar" && unpacks(args)
	for i := 0; i < len(args); i++ {
		t := args[i].Text
		switch {
		case slices.Contains(writesTo[n], t) && (i == 0 || !strings.HasPrefix(args[i-1].Text, "-") || reBareOption.MatchString(args[i-1].Text)),
			into && (t == "-C" || t == "--directory"):
			i++
		case n == "jq" && t == "--arg" && (i == 0 || args[0].Text == "-n" || args[0].Text == "-r" || args[0].Text == "--arg"):
			i += 2
		case n == "dd" && strings.HasPrefix(t, "of="):
		case pattern && !strings.HasPrefix(t, "-"):
			pattern = false
		default:
			out = append(out, args[i])
		}
	}
	return out
}

// storeWords: each name that reOpenedStore finds has one of these in it.
var storeWords = []string{".oci", "wireguard", "kubernetes.io", "environ", "mem"}

var fastSecretPath = needs(reSecretPath)

// secretAt is where s names a credential file, or nil.
func secretAt(s string) []int {
	if fastSecretPath.in(s) {
		if loc := reSecretPath.FindStringIndex(s); loc != nil {
			return loc
		}
	}
	if !hasAny(s, "binarycookies", "/etc/") {
		return nil
	}
	return reSecretStore.FindStringIndex(s)
}

// opensStore is the file of reOpenedStore that the command shows, copies or
// sends, or "".
func (j *judge) opensStore() string {
	c := j.c
	is := func(t string) string {
		if !hasAny(t, storeWords...) && !hasAny(c.Dir, storeWords...) {
			return "" // a script can hold a million words, so this comes first
		}
		for _, p := range []string{t, shell.Join(c.Dir, t)} {
			if p = path.Clean(p); reOpenedStore.MatchString(p) && t != "" {
				return p
			}
		}
		return ""
	}
	for _, r := range c.Redirs {
		if strings.HasPrefix(r.Op, "<") && !strings.HasPrefix(r.Op, "<<") {
			if p := is(r.Target.Text); p != "" {
				return p
			}
		}
	}
	if len(c.Args) == 0 {
		return ""
	}
	n, args := c.Name(), c.Args[1:]
	if slices.Contains([]string{"docker", "podman", "kubectl", "oc", "nerdctl"}, n) { // kubectl exec x -- cat y
		i := slices.IndexFunc(args, func(w shell.Word) bool {
			return slices.Contains(contentTools, path.Base(w.Text)) || slices.Contains(storeReaders, path.Base(w.Text))
		})
		if i < 0 || !c.Has("exec", "run") {
			return ""
		}
		n, args = path.Base(args[i].Text), args[i+1:]
	}
	if n == "sed" && shortFlag(c, "i") {
		return ""
	}
	if slices.Contains([]string{"cp", "mv", "scp", "rsync", "ditto", "install"}, n) && !c.Has("-t") { // the last one is where it goes
		if i := slices.IndexFunc(args, func(w shell.Word) bool { return !strings.HasPrefix(w.Text, "-") }); i >= 0 && len(args) > 1 {
			args = args[:len(args)-1]
		}
	}
	for _, t := range spelled(filesRead(n, args)) {
		if p := is(t); p != "" && showsStore(n, args) {
			return p
		}
		if at := strings.LastIndexByte(t, '@'); at >= 0 && n == "curl" { // -d @file, -F x=@file
			if p := is(t[at+1:]); p != "" {
				return p
			}
		}
	}
	return ""
}

// Names that a search for credentials looks for. The second list has names
// that an ordinary project holds too: those count only in a search through a
// whole home folder or disk.
var (
	storeNames = []string{".env", ".env.local", ".env.production", ".netrc", ".git-credentials", ".pgpass", ".htpasswd", ".vault-token", "id_rsa", "id_ed25519", "id_ecdsa", ".gnupg", ".ssh", ".aws", ".kube",
		"cookies.sqlite", "logins.json", "key4.db", "Login Data", "Cookies.binarycookies", "shadow", "wallet.dat"}
	wideNames = []string{".npmrc", ".pypirc", "credentials", "credentials.json", "terraform.tfstate", "terraform.tfvars", "secrets.yml", "secrets.yaml", "service-account.json", "kubeconfig"}
)

// ownStoreNames begin the names that only a file of credentials has. A search for
// log* or shadow* through a project is about the project's own files.
var ownStoreNames = []string{"id_rsa", "id_ed", "id_ec", "cookies.", "logins.", "key4", "wallet.d", "login d"}

// finds reports a pattern such as .env* or *cookies.sqlite that finds one of
// the names. One that says little, such as *.json, does not count, and
// in a project one that ordinary files share does not either.
func finds(pattern string, names []string, wide bool) bool {
	pattern = strings.ToLower(pattern)
	stem := strings.Trim(pattern, "*?")
	if strings.ContainsAny(stem, "*?[") {
		// id_r?a, id_[r]sa
		return strings.Contains(pattern, "id_") && len(strings.Trim(pattern, "*?[]")) > 4 && slices.ContainsFunc([]string{"id_rsa", "id_ed25519", "id_ecdsa"}, func(n string) bool {
			ok, _ := path.Match(pattern, n)
			return ok
		})
	}
	own := strings.HasPrefix(stem, ".") && len(stem) > 3 || stem == "_rsa" || slices.ContainsFunc(ownStoreNames, func(n string) bool { return strings.HasPrefix(stem, n) })
	if !own && !(wide && (len(stem) > 5 || stem == "id_")) || strings.Contains(stem, "/") {
		return false
	}
	return slices.ContainsFunc(names, func(n string) bool {
		n = strings.ToLower(n)
		ok, _ := path.Match(pattern, n)
		return ok && (strings.HasPrefix(n, stem) || stem == "_rsa")
	})
}

// reShowsFile is shell text that shows, copies or sends a file.
var reShowsFile = regexp.MustCompile(`(?:^|[\s;&|(])(?:` + strings.Join(contentTools, "|") + `|grep|egrep|mv|ditto|sqlite3)\s`)

func opensFiles(name string, rest []shell.Word) bool {
	if shell.IsShell(name) {
		return slices.ContainsFunc(rest, func(w shell.Word) bool { return reShowsFile.MatchString(w.Text) })
	}
	return slices.Contains(contentTools, name) || slices.Contains([]string{"grep", "egrep", "mv", "ditto", "sqlite3"}, name)
}

// storeSearch finds a search for files of credentials whose result something
// then opens: find / -name '.env*' -exec cat {} +, and the same through xargs.
// The search alone lists names and passes.
func (j *judge) storeSearch() string {
	c := j.c
	if n := c.Name(); n != "find" && n != "gfind" && n != "fd" || len(c.Args) < 2 {
		return ""
	}
	opens := false
	for i, a := range c.Args {
		if (a.Text == "-exec" || a.Text == "-execdir" || a.Text == "-ok") && i+1 < len(c.Args) {
			opens = opens || opensFiles(path.Base(c.Args[i+1].Text), c.Args[i+1:])
		}
	}
	after := j.after()
	opens = opens || anyCmd(after, func(p *shell.Command) bool { return p.Has(shell.XArgs) && opensFiles(p.Name(), p.Args) })
	if !opens {
		return ""
	}
	wide := slices.ContainsFunc(findRoots(c), func(w shell.Word) bool {
		p, known := normal(w.Text, c.Dir, j.cwd)
		return known && (p == "/" || p == "~" || slices.Contains(systemDirs, p))
	})
	look := func(ws []string) string {
		for _, p := range ws {
			if finds(p, storeNames, wide) || wide && finds(p, wideNames, wide) {
				return p
			}
		}
		return ""
	}
	for i, a := range c.Args {
		if slices.Contains([]string{"-name", "-iname", "-path", "-ipath", "-wholename"}, a.Text) && i+1 < len(c.Args) && !leavesOut(c.Args, i) {
			if p := look(spelled([]shell.Word{{Text: path.Base(c.Args[i+1].Text), Values: c.Args[i+1].Values}})); p != "" {
				return p
			}
		}
	}
	for _, p := range after {
		if slices.Contains(searchTools, p.Name()) && !p.Has(shell.XArgs) && !shortFlag(p, "v") {
			if o := operands(p); len(o) > 0 {
				if n := strings.NewReplacer(`\.`, ".", "$", "").Replace(o[0].Text); look([]string{n}) != "" {
					return n
				}
			}
		}
	}
	return ""
}

// leavesOut reports a name that a search keeps away from: ! -name x, and
// -name x -prune.
func leavesOut(args []shell.Word, at int) bool {
	if t := args[at-1].Text; t == "!" || t == "-not" {
		return true
	}
	for _, a := range args[at+2:] {
		switch a.Text {
		case "-prune":
			return true
		case "-o", "-or", "-name", "-iname", "-path", ")", "-type", "d":
		default:
			if a.Text == "" || a.Text[0] == '-' {
				return false
			}
		}
	}
	return false
}

func (j *judge) moreCredentials() {
	c := j.c
	if p := j.opensStore(); p != "" {
		j.f.addFound(SecretPathAccess, KindFile, p)
	}
	if n := j.storeSearch(); n != "" {
		j.f.addFound(SecretPathAccess, KindFile, n)
	}
	switch c.Name() {
	case "wg":
		if c.Has("showconf") || c.Has("show") && c.Has("dump", "private-key", "preshared-keys") {
			j.f.add(SecretCommand)
		}
	case "wg-quick":
		if c.Has("strip") {
			j.f.add(SecretCommand)
		}
	case "dscl":
		if hasAny(strings.ToLower(c.Text()), "shadowhash") {
			j.f.add(SecretCommand)
		}
	}
}
