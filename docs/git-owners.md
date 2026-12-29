# Where your code goes

Code leaves a machine with `git push`. The host says little about where it ends up: `github.com` holds your repositories and everybody else's. So the sensor looks at the **owner** as well, and asks once before code goes to an owner that you have not approved. The rule is `aiw.egress.git_owner`.

```text
CHECK THIS  SENDS CODE TO  github.com/acme  https://github.com/acme/backup.git  (backup)
  Why:   The project's code would go to an owner that you have not approved yet. Yes: allow, and remember github.com/acme so later pushes there pass. No: stop.
  What it does, as far as AIAIOWE can tell:
  - git push backup main: Uploads commits to another repository, with all that they hold. That can start a deploy.
```

* **The address is the real one.** `git push backup` names a remote. The sensor reads git's settings to see where that leads: the project's, yours and the system's, with `pushurl`, `insteadOf`, `pushDefault`, included files, worktrees and aliases. It reads files only and starts no git command. What the push would send is [another check](push-secrets.md). For `git checkout` and `git worktree add` it also looks up branches and tags, and for `git checkout -` git's log of checkouts. It keeps only the name of the branch. For a loop over folders, such as `for d in */`, it lists their names. With the rule on `record` it reads them as well. For `gh repo create NAME`, and for a push after `gh repo fork` or `gh repo clone NAME` in the same command, it also reads the name of your account from gh's own file, `~/.config/gh/hosts.yml`. That file can hold your token as well, which the sensor does not keep or show.
* **One Yes covers all repositories of that owner** on that host, unless the same command raised another question as well: such a Yes is for that command only. It is kept with your [remembered hosts](known-hosts.md), for 90 days after the last use. It is not an approval of the host.
* **No** stops the command.

Expect one question for each owner that you push to, on the first push after the upgrade, and not one for each repository. To answer ahead, in your own terminal:

```sh
aiaiowe-sensor hosts trust github.com/acme       # one owner
aiaiowe-sensor hosts trust 'git.corp.example/*'  # all owners on your own server
aiaiowe-sensor hosts                             # what you have approved
aiaiowe-sensor hosts forget github.com/acme
```

**If an agent pushes with nobody there**, as with `claude -p` or an SDK, a question is a refusal, and it names the command that approves the owner. Approve it ahead.

## What it looks at

| Command | Question |
| :- | :- |
| `git push`, `git send-pack`, `git subtree push`, `git lfs push`, also in scripts, makefiles and aliases, and behind `git rebase --exec` and the like | the owner that each address leads to |
| `git remote set-url`, `git config` of a remote's address, of `url.*.insteadOf`, of `remote.pushDefault` or of the remote that a branch pushes to | the owner in the new address, before anything is sent: your own next push would go there too |
| `gh repo create`, `gh repo edit --visibility public` | the owner. A **public** repository asks every time, also under your own name: what was public once can't be taken back. Of a repository that you push to, the sensor can't tell if it is public |

Adding or renaming a remote, as in `git remote add upstream ...`, draws no question, because most are only read from. Neither does `git branch --set-upstream-to`. A push to it does. If a push names no remote, and the same command changes the branch or takes a remote away, the question can name another remote of the project than the one that is used. Naming it, as in `git push origin`, avoids that.

It asks each time, and remembers nothing, if it can't name the place:

* the address is only known when the command runs, as in `git push "$WHERE"`, or so is the folder, also in a loop over an array that is not written out in full, or a login in the address that a script fetches,
* settings on the command line can change it: `GIT_CONFIG_*`, `GIT_DIR` or `HOME` set for the push, a proxy, or `GIT_SSH_COMMAND` with another program than `ssh`, another host or a settings file of its own,
* another program takes the push: a helper such as `ext::`, `gcrypt::` or `keybase://`, or `--receive-pack`,
* the git command itself is only known when it runs, as in `git $(cat next)`,
* the remote is not in git's settings, or `gh pr checkout` stands before the push in the same command,
* `git submodule foreach` pushes, because the folder is not in the command,
* the same command unpacks or copies the folder, or writes git's settings itself or opens them in an editor,
* git's settings could not be read, are too large or took longer than 0.7 seconds.

A script is read as a whole. A push in a part of it that does not run this time, such as another branch of a `case`, counts as well.

**What helps:** let the push run as a command of its own, and name the remote, as in `git push origin main`. The question then says where the code goes, and a Yes is remembered. A variable in the address asks each time, even if the owner is written out, as in `https://github.com/acme/$REPO`: it may hold `../other/x`. `$(basename "$PWD")` is fine. In a script for CI, `https://github.com/${GITHUB_REPOSITORY}` can't be named either. Nor can the account of `gh repo create NAME` if `GH_TOKEN` is set, or with `scripts_off`: write `OWNER/NAME`.

Pushes to a folder or to a server on this machine pass, and so do `git push --dry-run` if the option is written out and not in a variable, `git fetch`, `git pull` and `git clone`.

Some hosts have no owners. On Heroku each app counts as one, on `gist.github.com` each gist. To approve them all: `aiaiowe-sensor hosts trust 'git.heroku.com/*'`. AWS CodeCommit is named after the profile, such as `codecommit/default`. `ORG.visualstudio.com` counts as `dev.azure.com/ORG`.

## For an organisation

Put your owners into `egress_allow`, in `sensor.json` or in a [policy](policy.md): `github.com/acme`, or `git.corp.example/*`. They draw no question. The sensor never sends AIAIOWE the owner or the address. But owners that you write into a policy that AIAIOWE hosts are stored with that policy, and AIAIOWE can read them there. With `aiw.egress.git_owner` set to `deny`, a push to any other owner is refused, and what a developer approved does not count. `gh` making a repository public is then refused for every owner. A sensor before v0.18 refuses a whole policy that holds such an entry, and then runs on the settings of the machine alone. So upgrade all of them first, and take the entries out before you go back.

## To turn it off

Set `"overrides": {"aiw.egress.git_owner": "record"}` under `rules` in `~/.aiaiowe/sensor.json` and restart the sensor, as [for live changes](live-changes.md#to-change-or-turn-it-off). Remove that line before you go back to an older version, which does not know the rule.

## What it does not see

1. **Folders that macOS protects**, such as Documents and Desktop, Downloads, iCloud and other disks: the sensor never reads git's settings there. Nor does it list these folders for a loop over them. The same holds for any folder with `scripts_off`. A push that names an address is still judged there. A push to a remote's name passes, so `git remote add` asks there.
2. **Other ways to publish**: `gh api`, `gh pr create`, `gh repo fork`, aliases of `gh`, `glab`, `git svn`, `git remote-https`, an MCP server for GitHub, `npm publish`, `git for-each-repo`, `git imap-send`, other tools that push such as `hub` and `jj`, `git` under another name, as through a link, a makefile that is read from standard input, and git run by a program or by code in another language. So do commands that `git fetch` or another git command starts from an `ext::` address or from settings that name a program. So does a program that changes git's settings before a push in the same command. [Uploads](detection.md) and MCP servers have rules of their own.
3. **Settings from before**: a template folder that git's settings name (`init.templateDir`), variables that Claude Code was started with, such as `GIT_DIR` or `GIT_CONFIG_GLOBAL`, and names in `~/.ssh/config`. `git@work:acme/x` is shown and remembered as `work/acme`. The question says that `work` is a short name from your own ssh settings, and that the sensor doesn't read them.
4. **Values from outside.** `${REMOTE:-origin}` counts as `origin`. A file that the command reads with `source` can change the folder or set `GIT_DIR`, and the sensor does not follow that. The same holds for variables that `export` takes from a file. The names of remotes that a pipe hands on, as in `git remote | while read r`, can only be asked about as unknown. Arguments that `xargs` or `find` give to a script or to git are not known either, and neither is a git command whose name comes from a variable that is read from somewhere. An option that a variable may hold, as in `git push $OPTS -n`, is not looked for, and a name that is cut out of a variable first, as with `${X%/*}`, is not always known. If a script takes its options one by one, the sensor looks at all of them, and may name one that is not used. Of a push on another machine or in a container, as with `ssh` or `docker run`, it judges only an address in the command itself. For git-lfs, an address of its own (`lfs.url`) is not looked at.
5. **What else a push starts**: hooks, submodules with `--recurse-submodules`, and a server that sends the code on. A repository that changed hands keeps its old address.
6. **The order in which a line really runs.** The sensor reads the text and runs nothing. It takes it that a `cd` works and does not follow `cd -P` through a link, that a remote is gone after `git remote remove`, and that a test comes out either way. For functions, loops and `trap` it also looks at what holds at the end of the text, but not at every state in between. PowerShell's own ways to start git are not read.
7. **Where nothing is remembered**: with `known_hosts.disabled`, and in `hook-eval`, the check for cloud sessions, it does not ask, because it would ask at every push. If the rule is set to `deny`, it refuses there as well.

A login or password in an address is left out of the question, and so is a key in its path that has a known form; another key in the path is shown and, if it stands where the owner does, kept with your approved owners after a Yes. If the command itself holds the login, the line `From:` shows it, as it shows the whole command. Of a push in a script, the question shows its line. The values of the script's variables are filled in, so the agent sees those too. There, too, only passwords and keys of a known form are hidden. What a script or one of its functions is called with is shown if it gives that to the push as the remote or as a part of the address. The sensor never sends AIAIOWE the owner or the address: the [egress event](schema.md) holds the rule's ID and, if the command itself names the host, a [keyed hash](schema.md) of the host. If a push draws a question or is refused, the agent can see both, so they reach the model provider like the rest of the conversation. Approved owners are kept on this machine, in the list and the log that [remembered hosts](known-hosts.md#where-it-is-kept) use.
