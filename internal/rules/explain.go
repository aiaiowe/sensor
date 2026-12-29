// SPDX-FileCopyrightText: 2026 The AIAIOWE authors
// SPDX-License-Identifier: AGPL-3.0-only

package rules

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	"github.com/aiaiowe/sensor/internal/shell"
)

// A question shows a person what each part of a command does, in plain words
// (docs/explanations.md). The words are fixed text from the tables here and in
// livetable.go, chosen by what the sensor's own shell reader understood. The
// agent's description of the command is never used: an agent that was tricked
// would describe it wrongly. What the tables do not know is said to be unknown.

// Step is one part of a command and what it does. Part is text that the agent
// wrote: clean it before display. Does is ours. Local only.
type Step struct {
	Part, Does string
	In         string // the script that holds it, or "" for the command itself
	sub        bool   // about an option of the step before it
}

const (
	unknownProgram = "AIAIOWE doesn't know this program, so it can't say what this does."
	readScripts    = "Runs a script. AIAIOWE shows the live changes that it knows in it, with the script's name. The script may do more."
	givenValue     = "What the command gives the script, which may change it."
	unknownUse     = "AIAIOWE knows this program, but not what it does here."
	unknownFlags   = "AIAIOWE can't say what this option changes."
	unknownArgs    = "The rest of its input comes from the command before it, so AIAIOWE can't say all that it acts on."
	unknownValue   = "This is only filled in when the command runs, so AIAIOWE can't say what it will be."
	doesRename     = "Can make the name of an account or cluster lead to another one."
	moreSteps      = "There is more in this command than fits here. Read the whole command before you say yes."
	maxSteps       = 8
	maxPart        = 4096
)

// explained are the rules whose questions carry an explanation.
var explained = map[string]bool{BashLiveChange: true, SandboxLeave: true, EgressGitOwner: true, SecretInPush: true, BashCommandOrigin: true}

// Explained reports whether a question about this result shows Steps.
func (r *Result) Explained() bool {
	return len(r.Steps) > 0 && slices.ContainsFunc(r.Hits, func(h Hit) bool { return h.Action == ActionAsk && explained[h.RuleID] })
}

// programs says what a program does, by its name or by its name and the word
// after it. Only what holds for every use of it belongs here.
var programs = map[string]string{
	"source": "Runs the commands of a file in this shell.", ".": "Runs the commands of a file in this shell.",
	"cd": "Moves to another folder.", "pushd": "Moves to another folder.", "popd": "Moves back to the folder before.",
	"echo": "Prints text.", "printf": "Prints text.", "true": "Does nothing.", "sleep": "Waits.", "date": "Prints the date.", "pwd": "Prints the current folder.",
	"export": "Sets a variable for the commands after it.", "set": "Changes how the shell runs the commands after it.", "test": "Checks a condition.", "[": "Checks a condition.", "[[": "Checks a condition.",
	"yes": "Answers yes to every question of the next command.",
	"ls":  "Lists files.", "cat": "Prints files.", "head": "Prints the start of a text.", "tail": "Prints the end of a text.", "wc": "Counts lines or words.",
	"grep": "Keeps the lines that match a pattern.", "rg": "Searches files for a pattern.", "jq": "Picks values out of JSON.", "sort": "Sorts lines.", "uniq": "Drops repeated lines.", "cut": "Keeps a part of each line.", "tr": "Replaces characters.",
	"mkdir": "Creates a folder.", "cp": "Copies files.", "mv": "Moves or renames files.", "rm": "Deletes files.", "touch": "Creates an empty file, or updates its date.",
	"tee": "Writes its input to a file as well.", "envsubst": "Fills variables into a text.",
	"tar": "Packs or unpacks an archive.", "zip": "Packs files into an archive.", "unzip": "Unpacks an archive.",
	"npm ci": "Installs the project's packages, which may run code of their own.", "npm install": "Installs packages, which may run code of their own.", "npm run": "Runs a script from package.json.",
	"npm i": "Installs packages, which may run code of their own.", "npm add": "Installs packages, which may run code of their own.", "npm exec": "Downloads a package if it isn't here yet, and runs it.",
	"npx": "Downloads a package if it isn't here yet, and runs it.", "bunx": "Downloads a package if it isn't here yet, and runs it.", "pnpx": "Downloads a package if it isn't here yet, and runs it.", "uvx": "Downloads a package if it isn't here yet, and runs it.", "pipx run": "Downloads a package if it isn't here yet, and runs it.",
	"pnpm add": "Installs packages, which may run code of their own.", "pnpm dlx": "Downloads a package and runs it.", "yarn add": "Installs packages, which may run code of their own.", "yarn dlx": "Downloads a package and runs it.", "bun add": "Installs packages, which may run code of their own.",
	"pip install": "Installs packages, which may run code of their own.", "pip3 install": "Installs packages, which may run code of their own.", "uv add": "Adds packages to the project and installs them. They may run code of their own.", "uv pip install": "Installs packages, which may run code of their own.", "uv tool install": "Installs a program.", "pipx install": "Installs a program.", "poetry add": "Adds packages to the project and installs them. They may run code of their own.",
	"gem install": "Installs packages, which may run code of their own.", "cargo install": "Downloads a program and builds it, which runs its build code.", "cargo add": "Adds packages to the project.", "go install": "Downloads a program and builds it.", "go get": "Adds packages to the project.", "go run": "Builds a program and runs it, after downloading it if needed.", "brew install": "Installs programs.", "brew tap": "Adds somebody's list of programs to Homebrew.",
	"gh repo clone": "Downloads a repository.", "gh extension install": "Installs an extension of gh, which runs with your GitHub account.",
	"docker build": "Builds a container image.", "docker push": "Uploads a container image to a registry.", "docker login": "Signs in to a container registry.", "docker tag": "Gives a container image another name.",
	"docker ps": "Lists containers.", "docker images": "Lists container images.", "docker logs": "Prints what a container has written.", "docker pull": "Downloads a container image.",
	"docker run": "Starts a container, which runs a program of its image.", "docker exec": "Runs a command in a container.", "docker compose up": "Starts the containers of the project's compose file.", "docker compose logs": "Prints what the containers have written.",
	"gh repo edit": "Changes the settings of a repository on GitHub.", "gh pr view": "Shows a pull request.", "gh pr list": "Lists pull requests.", "gh pr checks": "Shows the checks of a pull request.", "gh pr create": "Opens a pull request, which others can see.", "gh run view": "Shows a workflow run.", "gh run list": "Lists workflow runs.", "gh issue view": "Shows an issue.",
	"git add": "Marks changes for the next commit.", "git commit": "Records changes in git, on this machine.", "git push": "Uploads commits to another repository, with all that they hold. That can start a deploy.", "git remote add": "Saves the address of another repository under a short name. A later push can go there.", "git remote set-url": "Changes where a short name for a repository leads. Later pushes go there.", "git clone": "Downloads a repository.", "git init": "Makes this folder a git repository.", "gh repo create": "Creates a repository online.", "git pull": "Downloads commits and merges them.",
	"git checkout": "Switches to another version of the files.", "git status": "Shows what has changed.", "git diff": "Shows what has changed.", "git log": "Shows earlier commits.",
	"git show": "Shows a commit or a file from git.", "git rev-parse": "Prints a commit's ID, or where the repository is.", "git ls-files": "Lists the files that git knows.", "git blame": "Shows who last changed each line.", "git describe": "Prints the name of the nearest tag.",
	"git fetch": "Downloads commits, and leaves the files as they are.", "git merge": "Merges another branch into this one.", "git rebase": "Puts the commits of this branch on top of others, which rewrites them.", "git cherry-pick": "Copies a commit to this branch.", "git switch": "Switches to another branch.",
	"git restore": "Puts files back as they were in git.", "git rm": "Deletes files and marks that for the next commit.", "git mv": "Renames files in git.",
	"terraform init": "Prepares the folder and downloads providers.", "terraform plan": "Shows what an apply would change.", "terraform validate": "Checks the files for mistakes.", "terraform fmt": "Tidies the layout of the files.",
	"terraform output": "Prints values that the state file holds.", "terraform show": "Shows a plan or the state file.",
	"kubectl get": "Reads from the cluster.", "kubectl describe": "Reads from the cluster.", "kubectl logs": "Reads the logs of a container.", "kubectl diff": "Shows what an apply would change.", "kubectl wait": "Waits for something in the cluster.",
	"kubectl rollout status": "Waits for a rollout to finish.", "kubectl delete pod": "Stops a container. The cluster normally starts a new one.",
	"helm repo": "Changes the list of chart sources on this machine.", "helm dependency": "Downloads the charts that a chart needs.", "helm template": "Prints the files that a chart makes.", "helm list": "Lists installed releases.",
	"kustomize build": "Prints Kubernetes files put together from several others.", "cdk synth": "Builds the CloudFormation template.", "cdk diff": "Shows what a deploy would change.", "sam build": "Builds the app on this machine.",
}

// options says what a flag of a program means, by "program flag", or with
// one or two verbs before the flag where they give it another meaning. Those under
// "" mean the same wherever this file explains them.
var options = map[string]string{
	"terraform -auto-approve": "Doesn't show the changes and wait for a yes first.", "tofu -auto-approve": "Doesn't show the changes and wait for a yes first.", "terragrunt -auto-approve": "Doesn't show the changes and wait for a yes first.",
	"terraform -destroy": "Deletes everything in the state file.", "tofu -destroy": "Deletes everything in the state file.",
	"terraform -target": "Limits the change to one part.", "terraform -replace": "Deletes this and creates it again.", "terraform -lock": "Sets whether a second apply can run at the same time.",
	"terraform -var": "Sets a value for the files.", "terraform -var-file": "Reads values from a file.",
	"terragrunt --terragrunt-non-interactive": "Doesn't ask before it starts.", "terragrunt --non-interactive": "Doesn't ask before it starts.",
	"pulumi --yes": "Doesn't show the changes and wait for a yes first.", "pulumi -y": "Doesn't show the changes and wait for a yes first.", "pulumi --skip-preview": "Doesn't show the changes first.",
	"cdk --require-approval": "Sets when it asks before it widens access. \"never\" means that it doesn't ask.", "cdk --force": "Doesn't ask first.", "cdk --all": "Does this for every stack.", "cdk --hotswap": "Changes running code directly, past CloudFormation.",
	"aws --capabilities": "Lets the template create roles and access rights.", "aws --no-retain-stacks": "Deletes what is in the stacks, not only the record of them.",
	"aws --delete": "Deletes what is at the target but not in the source.", "aws --recursive": "Does this for everything below the path.", "aws --skip-final-snapshot": "Keeps no last backup.", "aws --apply-immediately": "Does it now, not at the next quiet hour.",
	"aws --force-new-deployment": "Restarts it even if nothing has changed.", "aws --template-file": "The template to use.", "aws --template-body": "The template to use.", "aws --change-set-name": "Which prepared change.", "aws --no-cli-pager": "Prints without a pager.",
	"kubectl -f": "The files to use.", "kubectl --filename": "The files to use.", "kubectl -k": "The folder to use.", "kubectl --force": "Deletes it without waiting for it to stop.", "kubectl --replicas": "How many copies. None at all stops it.",
	"kubectl --all": "Does this for everything of that kind.", "kubectl --prune": "Also deletes what the files no longer name.", "kubectl -p": "The change to make.", "kubectl --patch": "The change to make.", "kubectl --ignore-daemonsets": "Goes ahead although some work can't be moved.", "kubectl --delete-emptydir-data": "Deletes temporary data on that server.",
	"kubectl --image": "The container image to run.", "kubectl -l": "Limits this to things with a label.", "kubectl --selector": "Limits this to things with a label.", "kubectl -A": "Does this in every namespace.",
	"helm --install": "Installs it if it isn't there yet.", "helm -i": "Installs it if it isn't there yet.", "helm -f": "Reads settings from a file.", "helm --values": "Reads settings from a file.", "helm --set": "Changes one setting.", "helm --atomic": "Undoes the change if it fails.", "helm --wait": "Waits until it runs.",
	"helm --create-namespace": "Creates the namespace if it isn't there.", "helm --force": "Replaces things where it can't change them.", "helm --version": "Which version.", "helm --timeout": "How long to wait.",
	"sam --no-prompts": "Doesn't ask first.", "sam --no-confirm-changeset": "Doesn't show the changes and wait for a yes first.", "az --yes": "Doesn't ask first.", "az -y": "Doesn't ask first.", "gcloud --quiet": "Doesn't ask first.", "gcloud -q": "Doesn't ask first.",
	"gh repo edit --visibility": "Who can read it. \"public\" means anyone.", "gh repo edit --accept-visibility-change-consequences": "Doesn't ask first.", "gh repo create --push": "Also uploads the commits of this folder.", "gh repo create --source": "The folder whose code the repository is for.", "gh repo create --public": "Anyone can read it.", "gh repo create --private": "Only people who are let in can read it.",
	"git push -u": "Remembers this place for later pushes.", "git push --set-upstream": "Remembers this place for later pushes.", "git push --all": "Uploads every branch.", "git push --mirror": "Uploads every branch and tag, and deletes what is not here.", "git push --tags": "Uploads the tags too.", "git push --force": "Replaces what is there.", "git push -f": "Replaces what is there.", "git push --force-with-lease": "Replaces what is there, unless somebody else changed it.",
	"gh --squash": "Merges as one commit.", "gh --admin": "Skips the checks and reviews that the repository asks for.", "gh --auto": "Merges by itself once the checks pass.", "gh --delete-branch": "Deletes the branch afterwards.",
	"ansible-playbook -i": "The list of servers.", "ansible-playbook --become": "Runs as administrator on the servers.", "ansible-playbook -b": "Runs as administrator on the servers.", "ansible-playbook --tags": "Limits this to some tasks.", "ansible-playbook -e": "Sets values for the playbook.", "ansible-playbook -K": "Asks for the administrator password.",
	"ansible -m": "Which module to run.", "ansible -a": "The command, or the settings of the module.", "ansible -b": "Runs as administrator on the servers.", "ansible --become": "Runs as administrator on the servers.",
	"vercel --prod": "Uses the live site, not a preview.", "netlify --prod": "Uses the live site, not a preview.", "netlify --dir": "The folder to upload.", "firebase --only": "Limits this to some parts.", "wrangler --remote": "Uses the live database, not a copy on this machine.",
	"rm -r": "Also deletes folders and what is in them.", "rm -rf": "Also deletes folders and what is in them, without asking.", "rm -f": "Doesn't ask first.", "docker compose down --volumes": "Also deletes the data volumes.", "docker compose down -v": "Also deletes the data volumes.",
	"docker run -v": "Gives the container a folder of this computer.", "docker run --volume": "Gives the container a folder of this computer.", "docker run --mount": "Gives the container a folder of this computer.", "docker run --rm": "Deletes the container afterwards.", "docker run -d": "Runs in the background.", "docker run -it": "Connects it to this terminal.", "docker run -p": "Opens a port of the container on this computer.", "docker run -e": "Sets a variable in the container.", "docker run --privileged": "Gives the container nearly full control of this computer.",
	"docker exec -it": "Connects it to this terminal.", "docker exec -u": "Which user runs it.", "docker compose -d": "Runs in the background.", "docker compose -f": "The compose file to use.", "docker compose --build": "Builds the images first.", "docker ps -a": "Also lists stopped ones.", "docker logs -f": "Keeps printing new lines.",
}

// explain says what the commands of a line do, in their order.
func explain(cmds []shell.Command) []Step {
	var out []Step
	for i := range cmds {
		c := started(&cmds[i])
		if cmds[i].Again || cmds[i].Redone || len(c.Args) == 0 && len(c.Redirs) == 0 {
			continue
		}
		out = append(out, explainOne(c)...)
	}
	return limitSteps(out)
}

// hideInSteps takes passwords out of the steps. It is slow on long commands,
// so it is done once for a call, and not for each part of it.
func hideInSteps(s []Step) {
	for i := range s {
		p, rest := s[i].Part, ""
		if n := len(p) - maxPart; n > 0 {
			// A notice shows the start and the last 50 characters. The cut may
			// leave a part of a password, so these words stand behind it.
			p, rest = p[:maxPart], fmt.Sprintf(" ... and %d more characters. Read the whole command yourself.", n)
		}
		s[i].Part = strings.ReplaceAll(HidePasswords(p), shell.XArgs, "...") + rest
	}
}

// inScript says that the steps are those of a script.
func inScript(name string, s []Step, fill func(string) string) []Step {
	given := -1 // the step that holds the values, all in one
	var out []Step
	for _, x := range s {
		x.In = name
		if fill != nil && x.Does == unknownValue {
			if v := fill(x.Part); v != "" {
				x.Part, x.Does = x.Part+" = "+v, givenValue
				if given >= 0 {
					out[given].Part += ", " + x.Part
					continue
				}
				given = len(out)
			}
		}
		out = append(out, x)
	}
	return out
}

// nameScripts says of a program that is a script, and was read, that it is one.
// Only if a change was found in it: "nothing found" could sound like "safe".
func (w *scriptWalk) nameScripts(cmds []shell.Command, refs []scriptRef) {
	for _, s := range refs {
		if !w.live[s.path] || s.by >= len(cmds) {
			continue
		}
		c := started(&cmds[s.by])
		part := hideIn(c.Text(), []*shell.Command{c})
		for i := range w.r.Steps {
			if x := &w.r.Steps[i]; x.Does == unknownProgram && x.In == "" && x.Part == part {
				x.Does = readScripts
			}
		}
	}
}

// asked are the steps that the questions about owners and about names from
// outside are for. A few other steps say the same; that does no harm.
var asked = func() map[string]bool {
	m := map[string]bool{}
	for _, c := range []string{"git push", "gh repo create", "gh repo edit", "git remote add", "git remote set-url", "git clone", "git fetch", "git pull", "npx", "npm install", "uv add", "uv tool install", "pnpm dlx",
		"cargo install", "cargo add", "go install", "go run", "brew install", "brew tap", "gh repo clone", "gh extension install"} {
		m[programs[c]] = true
	}
	return m
}()

// orderSteps puts what a question is about first: the dialog of Claude Code
// shows about ten lines and folds the rest.
func (r *Result) orderSteps() {
	if !r.Explained() {
		return
	}
	first := asked
	if slices.ContainsFunc(r.Hits, func(h Hit) bool { return h.RuleID == BashLiveChange }) {
		first = liveText
	}
	// A step that is seen anyway stays where it is.
	if slices.IndexFunc(r.Steps, func(x Step) bool { return first[x.Does] }) > 2 {
		r.Steps = changesFirst(r.Steps, first)
	}
}

// changesFirst moves the parts that change something live to the front, each
// with what is said about its options.
func changesFirst(s []Step, change map[string]bool) []Step {
	var first, rest []Step
	live := false
	for _, x := range s {
		if !x.sub {
			live = change[x.Does]
		}
		if live {
			first = append(first, x)
		} else {
			rest = append(rest, x)
		}
	}
	return append(first, rest...)
}

func limitSteps(s []Step) []Step {
	more := false
	s = slices.DeleteFunc(s, func(x Step) bool {
		more = more || x.Does == moreSteps // from an earlier call
		return x.Does == moreSteps
	})
	if len(s) <= maxSteps && !more {
		return s // in the order in which they run
	}
	s = changesFirst(changesFirst(s, asked), liveText)
	// First one of each kind of live change, so that nothing pushes it out,
	// then the other changes, then the rest, and options we do not know last.
	rank := make([]int, len(s))
	seen := map[string]bool{}
	for i, x := range s {
		switch {
		case x.Does == unknownFlags:
			rank[i] = 3
		case !liveText[x.Does] && !asked[x.Does]:
			rank[i] = 2
		case seen[x.Does]:
			rank[i] = 1
		}
		seen[x.Does] = true
	}
	keep := map[int]bool{}
	for r := range 4 {
		for i := range s {
			if rank[i] == r && len(keep) < maxSteps-1 {
				keep[i] = true
			}
		}
	}
	var out []Step
	for i, x := range s {
		if keep[i] {
			out = append(out, x)
		}
	}
	return append(out, Step{Does: moreSteps})
}

var liveText = func() map[string]bool {
	m := map[string]bool{doesAWSDelete: true, doesAWSChange: true, doesAWSCreate: true, doesAWSOther: true, doesRename: true}
	for _, r := range LiveTable {
		m[r.Does] = true
	}
	return m
}()

func explainOne(c *shell.Command) (out []Step) {
	n := c.Name()
	does, known := whatItDoes(c)
	if len(c.Args) > 0 {
		out = append(out, Step{Part: c.Text(), Does: does})
	}
	if known {
		prog := strings.TrimSuffix(n, ".exe")
		var verbs []string // as in "docker compose down"
		for _, w := range c.Args[1:] {
			if !strings.HasPrefix(w.Text, "-") && len(verbs) < 2 {
				verbs = append(verbs, w.Text)
			}
		}
		verbs = append(verbs, "", "")
		option := func(name string) string {
			return cmp.Or(options[prog+" "+verbs[0]+" "+verbs[1]+" "+name], options[prog+" "+verbs[0]+" "+name], options[prog+" "+name])
		}
		var odd []string
		for i := 1; i < len(c.Args); i++ {
			t := c.Args[i].Text
			switch {
			case t == "--":
				i = len(c.Args)
				continue
			case t == shell.XArgs:
				out = append(out, Step{Part: "xargs", Does: unknownArgs, sub: true})
				continue
			case !strings.HasPrefix(t, "-") || len(t) == 1:
				if strings.ContainsAny(t, "$`") {
					out = append(out, Step{Part: t, Does: unknownValue, sub: true})
				}
				continue
			}
			name, _, given := strings.Cut(t, "=")
			if d := option(name); d != "" {
				out = append(out, Step{Part: t, Does: d, sub: true})
			} else if targetFlags[name] == "" && shortTargets[n][name] == "" && !(n == "aws" && reAWSName.MatchString(name)) && liveTools[n] {
				odd = append(odd, name)
			}
			if !given && (liveValueFlags[name] || option(name) != "") && i+1 < len(c.Args) && !strings.HasPrefix(c.Args[i+1].Text, "-") && strings.ContainsAny(c.Args[i+1].Text, "$`") {
				i++
				out = append(out, Step{Part: c.Args[i].Text, Does: unknownValue, sub: true})
			}
		}
		if len(odd) > 0 {
			out = append(out, Step{Part: strings.Join(odd, ", "), Does: unknownFlags, sub: true})
		}
	}
	for _, r := range c.Redirs {
		if r.Target.Text == "/dev/null" || strings.Contains(r.Op, "&") && len(r.Target.Text) < 3 {
			continue
		}
		switch {
		case strings.Contains(r.Op, ">>"):
			out = append(out, Step{Part: r.Op + " " + r.Target.Text, sub: len(c.Args) > 0, Does: "Adds the output to this file."})
		case strings.Contains(r.Op, ">"):
			out = append(out, Step{Part: r.Op + " " + r.Target.Text, sub: len(c.Args) > 0, Does: "Writes the output to this file, over what is there."})
		}
	}
	// The agent may never have seen what is in a script.
	for i := range out {
		out[i].Part = hideIn(out[i].Part, []*shell.Command{c})
	}
	return out
}

// whatItDoes also reports whether the tables know the command.
func whatItDoes(c *shell.Command) (string, bool) {
	if d, _ := liveEffect(c); d != "" {
		return d, true
	}
	n := c.Name()
	ws, _ := verbWords(c)
	if renamesTarget(c) {
		return doesRename, false
	}
	if (shell.IsShell(n) || startsCode[n]) && len(ws) > 0 && strings.ContainsAny(ws[0], "./") && !(packageRunners[n] && strings.HasPrefix(ws[0], "@")) {
		return "Runs a file with code.", true
	}
	if liveTools[n] && rehearsal(c) {
		return "Only shows what would change, or its help.", false
	}
	if n == "aws" && len(ws) > 1 {
		return "Reads from AWS, or changes only something on this machine.", false
	}
	base := map[string]string{"tofu": "terraform", "oc": "kubectl"}[n]
	if base == "" {
		base = n
	}
	for k := min(2, len(ws)); k >= 0; k-- {
		if d := programs[strings.Join(append([]string{base}, ws[:k]...), " ")]; d != "" {
			return d, true
		}
	}
	if slices.ContainsFunc([]string{"git", "docker", "npm"}, func(s string) bool { return s == n }) || liveTools[n] {
		return unknownUse, false
	}
	if strings.ContainsAny(n, "$`") {
		return unknownValue, false
	}
	return unknownProgram, false
}
