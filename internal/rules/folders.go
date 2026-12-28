// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package rules

import (
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/aiaiowe/sensor/internal/shell"
)

// The rule for credential files looks for a path in the text, such as
// ~/.ssh/id_x. A command that takes the whole folder names no file: tar cz
// ~/.ssh, cp -r ~/.aws, cd ~/.ssh && cat *. This file finds those. Listing the
// folder, making it or changing its mode reads no key and stays as it is.

// keyFolders hold credentials. They count in a home folder only: a project may
// have an .azure or .aws folder of its own. If names is set, only these files
// in it do, and the rest is settings, caches and plug-ins.
var keyFolders = []keyFolderNames{
	{"~/.ssh", nil}, {"~/.gnupg", nil}, {"~/.azure", nil}, {"~/.password-store", nil}, {"~/.config/gcloud", nil}, {"~/.config/op", nil},
	{"~/library/keychains", nil}, {"/library/keychains", nil},
	{"~/.aws", []string{"credentials", "config", "sso"}}, {"~/.kube", []string{"config"}}, {"~/.docker", []string{"config.json"}}, {"~/.config/gh", []string{"hosts.yml"}},
}

// openNames are files in these folders that hold no secret.
var openNames = []string{"config", "known_hosts", "authorized_keys", "allowed_signers", "environment", "rc"}

type keyFolderNames struct {
	path  string
	names []string
}

// opens reports a name, or pattern, below a key folder that finds no secret.
func opens(folder, in string) bool {
	if strings.HasPrefix(in, "!") { // all but these
		return false
	}
	return hasAnySuffix(in, ".pub", ".conf", ".log", ".md") || hasAnyPrefix(in, "readme", "license", ".git/", ".public-keys/") || path.Base(in) == "meta.json" ||
		slices.Contains([]string{".gpg-id", ".gitignore", ".gitattributes", "makefile", "active_config", "trustlist.txt", "sshcontrol", "commandindex.json", "versioncheck.json"}, in) ||
		folder == "~/.ssh" && slices.ContainsFunc(openNames, func(n string) bool { return strings.HasPrefix(in, n) })
}

// folderTake is a command that reads or copies a whole credential folder.
type folderTake struct {
	at     int    // its place in the list of commands
	folder string // as the command names it, or behind cd with its folder
	whole  bool   // the folder, and not one file in it
}

// takesKeyFolders finds the commands that read or copy the content of a
// credential folder that they do not name with a slash behind it.
func takesKeyFolders(cmds []shell.Command, cwd string, until time.Time) (out []folderTake) {
	looks := 0
	judged := map[string]bool{} // a word with many values, which is often there many times
	for i := range cmds {
		if i%16 == 15 && time.Now().After(until) {
			break // the caller says that it took too long
		}
		c := &cmds[i]
		whole := false
		at := func(ws []shell.Word, all bool) string {
			whole = all
			for _, w := range ws {
				key := ""
				if len(w.Values) > 0 {
					if key = fmt.Sprintf("%q %q %t", w.Text, c.Folder, all); judged[key] {
						continue
					}
				}
				f := keyFolder(w, c.Folder, cwd, all)
				if key != "" && f == "" {
					judged[key] = true // the same values each time
				}
				if f != "" && !(all && looksForPublic(c, f)) {
					return f
				}
			}
			return ""
		}
		f := ""
		// $(<key) has no program, and read x < key takes it in.
		if n := c.Name(); n == "" || n == "read" || n == "done" || !slices.Contains(keepsKeys, n) {
			for _, r := range c.Redirs {
				if (r.Op == "<" || r.Op == "<>") && f == "" {
					f = at([]shell.Word{r.Target}, false)
				}
			}
		}
		if len(c.Args) > 0 && f == "" {
			ws, all := folderSources(c)
			f = at(ws, all)
			look := listsOnly(c)
			switch {
			case look:
			case isFinder(c):
				look = true
				if f = at(findRoots(c), true); f == "" {
					f = looksForKeyFolder(c, cwd)
				}
			case c.Name() == "ls":
				look = true
				if ws = operands(c); len(ws) == 0 {
					ws = here
				}
				f = at(ws, true)
			}
			// Each look goes through all commands, so a script with very many
			// of them is taken to hand its files on.
			if f != "" && look {
				if looks++; looks < 100 && !handsOn(cmds, i) {
					f = ""
				}
			}
		}
		if f != "" {
			out = append(out, folderTake{i, hideIn(f, []*shell.Command{c}), whole})
		}
	}
	return out
}

var here = []shell.Word{{Text: "."}}

func isFinder(c *shell.Command) bool {
	return slices.Contains([]string{"find", "gfind", "fd", "fdfind"}, c.Name())
}

// listsOnly reports a search that prints the names of files, or a count.
func listsOnly(c *shell.Command) bool {
	switch n := c.Name(); {
	case slices.Contains(searchTools, n):
		return readSearch(n, c.Args[1:]).namesOnly(strings.HasSuffix(n, "grep"))
	case n == "diff":
		for i := 1; i < len(c.Args) && c.Args[i].Text != "--"; i++ {
			switch t := c.Args[i].Text; {
			case t == "--brief" || len(t) > 1 && t[0] == '-' && t[1] != '-' && strings.Trim(t[1:], "abBdiNqrstTwy") == "" && strings.Contains(t, "q"):
				return true
			case slices.Contains([]string{"-x", "-X", "-I", "-F", "-S", "-U", "-C", "-L", "-W", "--exclude", "--exclude-from", "--ignore-matching-lines", "--label"}, t):
				i++
			case strings.HasPrefix(t, "--") && !strings.Contains(t, "=") && !slices.Contains([]string{"--recursive", "--new-file", "--no-dereference", "--text", "--ignore-all-space", "--ignore-blank-lines"}, t):
				return false // it may take the next word
			}
		}
	}
	return false
}

// keepsKey reports a command that find or xargs may start on a key.
func keepsKey(c *shell.Command) bool {
	n := c.Name()
	if n == "file" && shortFlag(c, "f") || slices.Contains([]string{"file", "wc", "du"}, n) && hasPrefix(c, "--f") {
		return false // it takes the lines of the key for names, and prints them
	}
	return slices.Contains(keepsKeys, n) || listsOnly(c)
}

// keyFolder returns w if it stands for files in a credential folder, or, with
// whole, for the folder itself: ~/.ssh, "$D", ~/.s?h, or . and * after cd ~/.ssh.
// A name after cd is returned with its folder, or as the folder alone if whole.
func keyFolder(w shell.Word, dir, cwd string, whole bool) string {
	for i, t := range append(append([]string{w.Text}, w.Values...), w.May...) {
		if t == "" || strings.Contains(t, "://") {
			continue
		}
		if t == "~+" || strings.HasPrefix(t, "~+/") || strings.HasPrefix(t, "~0/") { // $PWD
			t = "." + t[2:]
		}
		p, known := normal(t, dir, cwd)
		if !known {
			continue
		}
		relative := !strings.ContainsRune("/~$", rune(t[0]))
		for _, f := range keyFolders {
			shown := t
			if relative {
				shown = strings.Replace(f.path, "library/keychains", "Library/Keychains", 1)
				if !whole {
					shown += "/" + strings.TrimPrefix(t, "./")
				}
			}
			in, below := belowFolder(p, f.path)
			if !below || in == "" {
				if below && whole {
					return shown
				}
				continue
			}
			first, _, _ := strings.Cut(in, "/")
			byPattern := p != f.path+"/"+in || (w.Glob || i > 0) && strings.ContainsAny(in, "*?[")
			switch {
			case opens(f.path, in):
			case byPattern && (f.names == nil || slices.ContainsFunc(f.names, func(n string) bool { return globs(first, n) })),
				// cd ~/.aws && cat credentials
				!byPattern && relative && !strings.HasPrefix(t, "-") && !reCount.MatchString(t) && (f.names == nil || slices.Contains(f.names, first)):
				return shown
			}
		}
	}
	return ""
}

// A count, or a place such as 1,1 in sort -k.
var reCount = regexp.MustCompile(`^\+?\d+(?:[.,]\d+)*\w?$`)

// belowFolder returns what p, which may hold patterns, names below folder.
func belowFolder(p, folder string) (string, bool) {
	for {
		want, more, deeper := strings.Cut(folder, "/")
		have, rest, _ := strings.Cut(p, "/")
		if have != want && !(strings.ContainsAny(have, "*?[") && namesFolder(have, want)) {
			return "", false
		}
		if !deeper {
			return rest, true
		}
		folder, p = more, rest
	}
}

var reClass = regexp.MustCompile(`\[\[:[a-z]+:\]\]`)

// globs is path.Match for the patterns of a shell.
func globs(pattern, name string) bool {
	ok, _ := path.Match(strings.ReplaceAll(reClass.ReplaceAllString(pattern, "?"), "[!", "[^"), name)
	return ok
}

// namesFolder reports a pattern that finds the folder by its name, such as
// .s?h. Not .*, which is the whole home folder.
func namesFolder(pattern, name string) bool {
	if strings.Trim(pattern, ".*?") == "" {
		return false
	}
	return globs(pattern, name)
}

var (
	// takeAll read or pack every file name they are given, also a folder.
	takeAll = []string{"7z", "7za", "7zz", "7zr", "rar", "mksquashfs", "genisoimage", "mkisofs", "xorriso", "hdiutil", "gpgtar", "gpg-zip", "borg", "restic", "duplicity", "croc", "wormhole", "magic-wormhole", "compress-archive"}
	// copiers have the target as their last operand.
	copiers = []string{"cp", "gcp", "scp", "rsync", "ditto", "docker", "podman", "kubectl", "oc", "aws", "gsutil", "gcloud", "rclone", "copy-item", "cpi", "copy", "robocopy", "xcopy"}
	// takesAll is what else must be in the arguments before a program takes a
	// folder with all that is in it.
	takesAll = map[string]*regexp.Regexp{
		"cp": reCopiesAll, "gcp": reCopiesAll, "scp": regexp.MustCompile(` -[a-zA-Z0-9]*r`), "copy-item": reRecurse, "cpi": reRecurse, "copy": reRecurse,
		"docker": reCp, "podman": reCp, "kubectl": reCp, "oc": regexp.MustCompile(` (?:cp|rsync) `),
		"aws": regexp.MustCompile(` s3 `), "gsutil": regexp.MustCompile(` (?:cp|rsync|mv) `), "gcloud": regexp.MustCompile(` (?:cp|rsync|mv|scp) `),
		"rclone": regexp.MustCompile(` (?:copy|sync|move|copyto|moveto|bisync) `),
		"7z":     re7z, "7za": re7z, "7zz": re7z, "7zr": re7z, "rar": re7z,
		"hdiutil": regexp.MustCompile(` (?:create|makehybrid) `), "borg": regexp.MustCompile(` create `), "restic": regexp.MustCompile(` backup `), "croc": reSend, "wormhole": reSend, "magic-wormhole": reSend,
	}
	reCopiesAll = regexp.MustCompile(` (?:-[a-zA-Z]*[rRa]|--rec|--arc|--a)`)
	reRecurse   = regexp.MustCompile(`(?i) -r`)
	reCp        = regexp.MustCompile(` cp `)
	reSend      = regexp.MustCompile(` send `)
	re7z        = regexp.MustCompile(` [aum] `)
	rePyModule  = regexp.MustCompile(` -[a-zA-Z]*m ?(?:tarfile|zipfile) (?:.* )?(?:-[a-z]*c|--c[a-z]*) | -[a-zA-Z]*m ?http\.server `)
	reCurlFile  = regexp.MustCompile(`^(?:[@<]|[\w.-]+=?[@<])$`)
	tars        = []string{"tar", "gtar", "bsdtar", "star", "jar"}
	// showFiles print the files that they are given by name.
	showFiles = append([]string{"sort", "uniq", "cut", "nl", "tac", "paste", "rev", "fold", "column", "comm", "join", "split", "bzip2", "xz", "zstd", "install"}, contentTools...)
	// plainFiles are those of them whose operands are files and nothing else.
	plainFiles = []string{"cat", "bat", "head", "tail", "less", "more", "base64", "gbase64", "xxd", "od", "hexdump", "strings", "sort", "nl", "tac", "rev", "gzip", "gc", "get-content", "cut", "uniq", "fold", "paste", "bzip2", "xz", "zstd"}

	// leftOut are options whose value names what is not taken.
	leftOut = []string{"--exclude", "--iexclude", "--exclude-from", "--exclude-dir", "--filter", "--iglob", "--glob", "--ignore-dir"}
	// valued are options with a value in the next word, which is no file to
	// copy and no target. One that is missing here makes a copy into a
	// credential folder look like one out of it.
	valued = map[string][]string{
		"cut": {"-b", "-c", "-d", "-f", "--bytes", "--characters", "--delimiter", "--fields", "--output-delimiter"}, "uniq": {"-f", "-s", "-w", "--skip-fields", "--skip-chars", "--check-chars"}, "fold": {"-w", "--width"}, "paste": {"-d", "--delimiters"},
		"xz": {"-T", "-M", "-S", "-F", "--threads", "--memlimit", "--suffix", "--format"}, "zstd": {"-o", "-D"},
		"cp": {"-S", "--suffix"}, "gcp": {"-S", "--suffix"}, "bat": {"-l", "--language", "-r", "--line-range", "--style", "--theme"},
		"rsync": {"-e", "--rsh", "--chmod", "--chown", "--bwlimit", "--include", "--files-from", "--log-file", "--port", "--timeout", "--partial-dir", "--backup-dir", "--suffix", "--max-size", "--min-size", "--temp-dir", "-T", "-f", "-B", "-M", "--info", "--out-format", "--rsync-path", "--password-file",
			"--block-size", "--contimeout", "--usermap", "--groupmap", "--include-from", "--compress-level", "--compress-choice", "--checksum-choice", "--max-delete", "--modify-window", "--sockopts", "--address", "--log-file-format", "--link-dest", "--compare-dest", "--copy-dest", "--skip-compress", "--iconv", "--protocol"},
		"scp":     {"-i", "-P", "-F", "-o", "-c", "-J", "-l", "-S", "-D", "-X"},
		"kubectl": {"-n", "--namespace", "-c", "--container", "--context", "--kubeconfig", "--cluster", "--user", "-s", "--server", "--token", "--as", "--retries", "--request-timeout"},
		"oc":      {"-n", "--namespace", "-c", "--container", "--context", "--kubeconfig", "--cluster", "--user", "-s", "--server", "--token", "--as", "--retries", "--request-timeout"},
		"aws":     {"--profile", "--region", "--endpoint-url", "--include", "--acl", "--sse", "--sse-kms-key-id", "--storage-class", "--output", "--content-type", "--cache-control", "--metadata", "--ca-bundle"},
		"gcloud":  {"--zone", "--project", "--account", "--configuration", "--region", "--port", "--ssh-key-file", "--scp-flag", "--verbosity", "--impersonate-service-account", "--billing-project"},
		"gsutil":  {"-h", "-o", "-x"},
		"rclone":  {"--transfers", "--checkers", "--config", "--bwlimit", "--include", "--max-age", "--min-age", "--max-size", "--min-size", "--log-file", "--log-level", "--retries", "--backup-dir", "--suffix"},
		"docker":  {"-H", "--host", "--context", "--log-level", "--config"},
		"podman":  {"--connection", "--url", "--log-level"},
	}
)

// folderSources returns the words of c that name what c reads or copies, and
// whether it takes a folder with everything in it.
func folderSources(c *shell.Command) (ws []shell.Word, whole bool) {
	n := c.Name()
	args := c.Args[1:]
	text := " " + c.Text() + " "
	taken := func() bool { re := takesAll[n]; return re == nil || re.MatchString(text) }
	switch {
	case slices.Contains(tars, n):
		return tarSources(args), true
	case n == "zip":
		return zipSources(args), shortFlag(c, "rR") || hasPrefix(c, "--rec")
	case n == "pax":
		return args, shortFlag(c, "w")
	case slices.Contains(takeAll, n):
		if i := slices.IndexFunc(args, func(w shell.Word) bool { return w.Text == "-e" }); i >= 0 && n == "mksquashfs" {
			args = args[:i] // the rest is what it leaves out
		}
		if !taken() {
			return nil, false
		}
		return notLeftOut(n, args), true
	case slices.Contains(copiers, n):
		whole = taken()
		if !whole && !slices.Contains([]string{"cp", "gcp", "scp", "copy-item", "cpi", "copy"}, n) {
			return nil, false // docker ps, kubectl get
		}
		return withoutTarget(n, notLeftOut(n, args)), whole
	case slices.Contains(searchTools, n):
		s := readSearch(n, args)
		if slices.Contains(s.long, "--version") || slices.Contains(s.long, "--help") {
			return nil, false
		}
		ws = s.files
		whole = !strings.HasSuffix(n, "grep") || strings.ContainsAny(s.flags, "rR") || hasPrefix(c, "--rec", "--deref") || strings.Contains(text, "recurse ")
		if whole && len(ws) == 0 && (c.Stage == 0 || strings.HasSuffix(n, "grep")) { // rg reads a pipe
			ws = here
		}
		return ws, whole
	case n == "diff":
		return args, shortFlag(c, "r") || hasPrefix(c, "--rec")
	case n == "git" && c.Has("--no-index"):
		return args, true
	case strings.HasPrefix(n, "python"):
		if !rePyModule.MatchString(text) {
			return nil, false
		}
		if strings.Contains(text, "http.server") {
			if c.Has("--help", "-h") {
				return nil, false
			}
			return served(args), true
		}
		return args, true
	case n == "sed" || n == "awk" || n == "gsed" || n == "gawk":
		return readSearch(n, args).files, false
	case n == "dd":
		for _, w := range args {
			if t, ok := strings.CutPrefix(w.Text, "if="); ok {
				ws = append(ws, shell.Word{Text: t})
			}
		}
		return ws, false
	case n == "curl":
		return curlFiles(args), false
	case slices.Contains(plainFiles, n):
		return skipValues(args, valued[n]), false
	case slices.Contains(showFiles, n):
		for _, w := range args {
			if w.Glob {
				ws = append(ws, w)
			}
		}
		return ws, false
	}
	return nil, false
}

// notLeftOut is args without the names of things that are left out.
func notLeftOut(name string, args []shell.Word) (out []shell.Word) {
	for i := 0; i < len(args); i++ {
		t := args[i].Text
		if t == "--" {
			return append(out, args[i:]...)
		}
		if slices.Contains(leftOut, t) || t == "-e" && name == "borg" {
			i++
			continue
		}
		out = append(out, args[i])
	}
	return out
}

// zipSources leaves out what stands behind -x, up to an @ or the next option.
func zipSources(args []shell.Word) (out []shell.Word) {
	skip := false
	for _, w := range args {
		t := w.Text
		if skip = t == "-x" || t == "--exclude" || skip && t != "@" && !strings.HasPrefix(t, "-"); !skip {
			out = append(out, w)
		}
	}
	return out
}

// withoutTarget leaves out where a copy goes: something may be put into the
// folder.
func withoutTarget(name string, ws []shell.Word) (out []shell.Word) {
	named, options := false, true // cp -t TARGET a b
	gnu := name == "cp" || name == "gcp"
	remote, last := false, "" // the word before
	var behind []bool         // for each in out, that it stands behind an option
	for i := 0; i < len(ws); i++ {
		t := ws[i].Text
		if i > 0 {
			last = ws[i-1].Text
		}
		switch {
		case !options:
			out = append(out, ws[i])
		case t == "--":
			options = false
		case slices.Contains(valued[name], t):
			i++
		case (len(t) > 3 && gnu || len(t) > 1 && slices.Contains([]string{"copy-item", "cpi", "copy"}, name)) && strings.HasPrefix("-destination", strings.ToLower(t)), gnu && (strings.HasPrefix(t, "--t") && !strings.Contains(t, "=") || reTargetNext.MatchString(t)):
			named = true
			i++
		case gnu && (strings.HasPrefix(t, "--t") || reTargetHere.MatchString(t)):
			named = true
		case (name == "robocopy" || name == "xcopy") && reSlashOption.MatchString(t):
		case !strings.HasPrefix(t, "-") && t != shell.XArgs:
			out, behind = append(out, ws[i]), append(behind, strings.HasPrefix(last, "-"))
			remote = remote || !strings.HasPrefix(last, "--") && slices.Contains([]string{"rsync", "docker", "podman", "kubectl", "oc", "aws", "rclone"}, name) && reElsewhere.MatchString(t)
		}
	}
	if !named && len(out) > 1 {
		// From elsewhere to here, and then perhaps the value of an option that
		// is not known here.
		for remote && options && len(out) > 2 && behind[len(out)-1] && !reElsewhere.MatchString(out[len(out)-1].Text) {
			out = out[:len(out)-1]
		}
		out = out[:len(out)-1]
	}
	return out
}

var (
	reTargetNext = regexp.MustCompile(`^-[a-zA-RT-Z]*t$`)
	reTargetHere = regexp.MustCompile(`^-[a-zA-RT-Z]*t.`)
	// /E of robocopy
	reSlashOption = regexp.MustCompile(`^/[a-zA-Z]+(?::.*)?$`)
	// host:path, ns/pod:path, s3://b/k, but not C:\x or ./a:b
	reElsewhere = regexp.MustCompile(`^[^:/.~\\-][^:/]+:|^[^:/.~\\-][^:/]*/[^:/]+:/|^[a-zA-Z]:(?:$|[^\\/])`)
)

// tarSources returns what a tar command packs, each seen from the folder that
// -C moved to.
func tarSources(args []shell.Word) (out []shell.Word) {
	packs := false
	dir := ""
	add := func(w shell.Word) {
		if dir != "" {
			w.Text, w.Values, w.May = shell.Join(dir, w.Text), nil, nil
		}
		out = append(out, w)
	}
	for i := 0; i < len(args); i++ {
		t := args[i].Text
		long, value, joined := strings.Cut(t, "=")
		// GNU tar takes a long option by its first letters.
		is := func(name string, atLeast int) bool { return len(long) >= atLeast && strings.HasPrefix(name, long) }
		switch {
		case is("--create", 4) || is("--append", 4) || is("--update", 4):
			packs = true
		case is("--directory", 4) || long == "--cd":
			if !joined {
				if i++; i < len(args) {
					value = args[i].Text
				}
			}
			dir = shell.Join(dir, value)
		case slices.Contains(leftOut, t):
			i++
		case strings.HasPrefix(t, "--"):
		case i == 0 || strings.HasPrefix(t, "-") && len(t) > 1:
			// czf x.tar, -czf x.tar, -C/dir: a letter that takes a value takes
			// the rest of a word with a dash, or the next word.
			dashed := strings.HasPrefix(t, "-")
			letters := strings.TrimPrefix(t, "-")
			for k, l := range letters {
				packs = packs || strings.ContainsRune("cru", l)
				if !strings.ContainsRune("fCbTXHVKNgIL", l) {
					continue
				}
				var v shell.Word
				if rest := letters[k+1:]; dashed && rest != "" {
					v.Text = rest
				} else if i++; i < len(args) {
					v = args[i]
				}
				if l == 'C' {
					dir = shell.Join(dir, v.Text)
				} else if !strings.ContainsRune("fTX", l) {
					add(v) // not every tar takes a value here
				}
				if dashed {
					break
				}
			}
		default:
			add(args[i])
		}
	}
	if !packs {
		return nil
	}
	return out
}

// looksForKeyFolder returns the credential folder that find looks for by its
// name: find / -name .ssh -exec cp -r {} x. A search that leaves the folder
// out names it too.
func looksForKeyFolder(c *shell.Command, cwd string) string {
	var in []int // of keyFolders
	for i, f := range keyFolders[:4] {
		if f.path != "~/.azure" {
			in = append(in, i)
		}
	}
	for _, w := range findRoots(c) { // a project may have an .aws folder
		if p, _ := normal(w.Text, c.Folder, cwd); slices.Contains([]string{"/", "~", "/home", "/users"}, p) {
			in = append(in, slices.IndexFunc(keyFolders, isKube), slices.IndexFunc(keyFolders, isAWS))
		}
	}
	if ws := operands(c); strings.HasPrefix(c.Name(), "fd") && len(ws) > 0 { // fd PATTERN DIR
		n := strings.ToLower(ws[0].Text)
		for _, k := range in {
			if findsFolder(strings.TrimSuffix(n, "$"), k, true, true) {
				return ws[0].Text
			}
		}
	}
	depth, not := 0, 0 // not is the depth of a group behind !
	for i, a := range c.Args[:len(c.Args)-1] {
		prev := c.Args[max(i-1, 0)].Text
		no := prev == "!" || prev == "-not"
		switch d := parens(a); {
		case d > 0:
			if depth++; no && not == 0 {
				not = depth
			}
		case d < 0:
			if depth == not {
				not = 0
			}
			depth--
		}
		if no || not > 0 || !slices.Contains([]string{"-name", "-iname", "-path", "-ipath", "-wholename", "-iwholename", "-regex", "-iregex"}, a.Text) || pruned(c.Args, i+2) {
			continue
		}
		n := c.Args[i+1].Text
		for _, k := range in {
			if findsFolder(strings.ToLower(n), k, strings.HasSuffix(a.Text, "regex"), !strings.HasSuffix(a.Text, "name") || strings.HasSuffix(a.Text, "wholename")) {
				return n
			}
		}
	}
	return ""
}

func isKube(f keyFolderNames) bool { return f.path == "~/.kube" }
func isAWS(f keyFolderNames) bool  { return f.path == "~/.aws" }

// findsFolder reports that a test of find for pattern n finds keyFolders[k], or
// for a test of the whole path, a file in it that may hold a secret.
func findsFolder(n string, k int, regex, whole bool) bool {
	f := keyFolders[k]
	name := path.Base(f.path)
	if namesFolder(path.Base(n), name) {
		return true
	}
	if !whole {
		return false
	}
	if regex {
		return strings.Contains(strings.NewReplacer(`\`, "", "[", "", "]", "").Replace(n), name)
	}
	parts := strings.Split(n, "/")
	for i, p := range parts[:len(parts)-1] {
		if !namesFolder(p, name) {
			continue
		}
		below := parts[i+1:]
		if len(below) > 1 && below[0] == "*" {
			below = below[1:]
		}
		if !opens(f.path, strings.Join(below, "/")) && (f.names == nil || slices.ContainsFunc(f.names, func(n string) bool { return globs(below[0], n) })) {
			return true
		}
	}
	return false
}

// pruned reports that find passes over what the test before args[at] matched:
// -name .ssh -prune -o. In -name .ssh -prune -exec it is found all the same.
func pruned(args []shell.Word, at int) bool {
	depth := 0
	for _, a := range args[:at] {
		depth += parens(a)
	}
	prune := false
	for _, a := range args[at:] {
		depth += parens(a)
		switch {
		case a.Text == "-prune":
			prune = true
		case isAction(a.Text):
			return false
		case depth <= 0 && (a.Text == "-o" || a.Text == "-or"):
			return prune
		}
	}
	return false
}

func parens(a shell.Word) int {
	switch a.Text {
	case "(", `\(`:
		return 1
	case ")", `\)`:
		return -1
	}
	return 0
}

// isAction reports a word of find that does something with a file. A test
// behind it comes too late to spare the file.
func isAction(t string) bool {
	return t == "-delete" || t == "-ls" || t == "-fls" || hasAnyPrefix(t, "-exec", "-ok", "-print", "-fprint")
}

func hasAnySuffix(t string, ss ...string) bool {
	return slices.ContainsFunc(ss, func(s string) bool { return strings.HasSuffix(t, s) })
}

func hasAnyPrefix(t string, ps ...string) bool {
	return slices.ContainsFunc(ps, func(p string) bool { return strings.HasPrefix(t, p) })
}

// looksForPublic reports a find or grep below folder that takes only public
// keys, or other files by a name that holds no secret.
func looksForPublic(c *shell.Command, folder string) bool {
	f := ""
	if strings.HasSuffix(strings.TrimRight(folder, "/."), ".ssh") {
		f = "~/.ssh"
	}
	if slices.Contains(searchTools, c.Name()) {
		return readSearch(c.Name(), c.Args[1:]).takesOnly(f)
	}
	if strings.HasPrefix(c.Name(), "fd") {
		ws := operands(c)
		if len(ws) > 0 && hasAnySuffix(ws[0].Text, `\.pub$`, `\.pub`) {
			return true
		}
		for i, a := range c.Args[:len(c.Args)-1] {
			if (a.Text == "-e" || a.Text == "--extension") && c.Args[i+1].Text == "pub" {
				return true
			}
		}
		return false
	}
	names := []string(nil) // the files that count in this folder
	p, _ := normal(folder, "", "/")
	if i := slices.IndexFunc(keyFolders, func(f keyFolderNames) bool {
		return f.names != nil && (p == f.path || strings.HasPrefix(p, f.path+"/"))
	}); i >= 0 {
		names = keyFolders[i].names
	}
	if !isFinder(c) || c.Has("-o", "-or", "!", "-not", ",") {
		return false
	}
	for i, a := range c.Args[:len(c.Args)-1] {
		if isAction(a.Text) {
			return false
		}
		n := strings.ToLower(c.Args[i+1].Text)
		if (a.Text == "-name" || a.Text == "-iname") && (opens(f, n) || names != nil && !slices.ContainsFunc(names, func(k string) bool { return k == "sso" || globs(n, k) })) {
			return true
		}
	}
	return false
}

// keepsKeys are programs that find may start on a key: they show or change
// what the folder says of the file, or its sum, and not what is in it.
var keepsKeys = []string{"", "chmod", "chown", "chgrp", "chflags", "chattr", "lsattr", "chcon", "restorecon", "setfacl", "getfacl", "xattr", "ls", "stat", "file", "du", "echo", "printf", "test", "[", "touch", "basename", "dirname", "realpath", "readlink", "rm", "unlink", "shred", "rmdir", "mkdir", "wc",
	"md5", "md5sum", "sha1sum", "sha256sum", "sha512sum", "shasum", "cksum", "b2sum", "ssh-keygen", "ssh-add", "true", "read", "while", "for", "do", "done"}

// namesFiles read the names of their files from their input.
var namesFiles = []string{"cpio", "pax", "tar", "gtar", "bsdtar", "rsync", "zip", "7z", "parallel"}

func w0(ws []shell.Word) string {
	if len(ws) == 0 {
		return ""
	}
	return ws[0].Text
}

// cutsName reports a word such as ${f%x}, which may still be the whole name.
func cutsName(w, name string) bool {
	_, rest, ok := strings.Cut(w, "${"+name)
	return ok && rest != "" && strings.ContainsRune("%#:/^,@[-+=?", rune(rest[0]))
}

// handsOn reports that the find, fd, ls or grep -l at cmds[i] gives its files to a
// program that reads them: with -exec, through xargs, in a loop, or as
// $(find ...).
func handsOn(cmds []shell.Command, i int) bool {
	c := &cmds[i]
	for k, a := range c.Args {
		if !isFinder(c) {
			break
		}
		fd := strings.HasPrefix(c.Name(), "fd")
		t, joined, _ := strings.Cut(a.Text, "=")
		if fd && len(t) > 2 && hasAnyPrefix(t, "-x", "-X") { // fd -xcat
			t, joined = t[:2], t[2:]
		}
		switch t {
		case "-exec", "-execdir", "-ok", "-okdir", "-x", "-X", "--exec", "--exec-batch":
			w := c.Args[k+1:]
			if joined != "" {
				w = append([]shell.Word{{Text: joined}}, w...)
			}
			byXArgs := path.Base(w0(w)) == "xargs" // with -a it reads the key
			if w = shell.Unwrap(w); len(w) == 0 && !byXArgs {
				continue
			}
			if byXArgs {
				return true
			}
			run := &shell.Command{Args: w}
			n := run.Name()
			if !shell.IsShell(n) {
				if !keepsKey(run) {
					return true
				}
				continue
			}
			// What the shell runs is in the list too, as a command of its own.
			for j := i + 1; j < len(cmds) && cmds[j].Depth > c.Depth; j++ {
				if !shell.IsShell(cmds[j].Name()) && !keepsKey(&cmds[j]) || slices.ContainsFunc(cmds[j].Redirs, func(r shell.Redir) bool {
					return strings.HasPrefix(r.Op, "<") && (strings.Contains(r.Target.Text, "$") || r.Target.Text == "{}")
				}) {
					return true
				}
			}
		}
	}
	loops := []string{}
	last := c // of the pipeline
	for j := range cmds {
		if d := &cmds[j]; d.Pipe == c.Pipe && d.Stage > last.Stage {
			last = d
		}
	}
	counted := last != c && last.Name() == "wc" && !last.Has(shell.XArgs)
	for j := range cmds {
		d := &cmds[j]
		if d.Pipe != c.Pipe && len(loops) == 0 && !slices.Contains(d.Subs, c.Pipe) {
			continue
		}
		if d.Pipe == c.Pipe && d.Stage > c.Stage {
			if d.Has(shell.XArgs) && !keepsKey(d) || slices.Contains(namesFiles, d.Name()) || shell.IsShell(d.Name()) && len(operands(d)) == 0 && !shortFlag(d, "c") {
				return true
			}
			if d.Name() == "read" {
				loops = append(loops, "REPLY")
				for _, w := range operands(d) {
					loops = append(loops, strings.TrimPrefix(w.Text, "$"))
				}
			}
		}
		fromHere := !counted && slices.Contains(d.Subs, c.Pipe) && slices.ContainsFunc(d.Args, func(w shell.Word) bool { return strings.Contains(w.Text, "$(") })
		if d.Name() == "for" && fromHere && len(d.Args) > 1 {
			loops = append(loops, d.Args[1].Text)
		}
		searches := slices.Contains(searchTools, d.Name())
		named := func(w shell.Word) bool {
			return slices.ContainsFunc(loops, func(l string) bool {
				return l != "" && (strings.HasSuffix(w.Text, "$"+l) || strings.HasSuffix(w.Text, "${"+l+"}") || cutsName(w.Text, l))
			})
		}
		if slices.ContainsFunc(d.Redirs, func(r shell.Redir) bool { return strings.HasPrefix(r.Op, "<") && named(r.Target) }) {
			return true
		}
		if len(loops) == 0 && !fromHere || !slices.Contains(showFiles, d.Name()) && (!searches || listsOnly(d)) {
			continue
		}
		ws := d.Args
		if searches { // $(ls) may be what it looks for
			ws = readSearch(d.Name(), d.Args[1:]).files
			fromHere = slices.ContainsFunc(ws, func(w shell.Word) bool { return strings.Contains(w.Text, "$(") })
		}
		if fromHere || slices.ContainsFunc(ws, named) {
			return true
		}
	}
	return false
}
