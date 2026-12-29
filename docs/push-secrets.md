# Keys and passwords in a push

A key in a commit is a problem from the moment it leaves the machine. Programs search public repositories for keys all the time, and deleting the file later does not help: the old commit still holds it. So before `git push` runs, the sensor reads what the push would send. The rule is `aiw.secret.in_push`.

```text
BLOCKED  SECRET  private key in deploy/id.pem, line 1  (commit 791f5a84)
  Why:   The commits that this push sends hold a key or password. Whoever can read that repository can then use it. Deleting it later does not take it back.
```

* **It names the kind, the file, the line and the commit**, and for a password in `.env` the name of the variable. It never shows, stores or sends the key itself. The agent sees the find too, and so does its model provider, like the rest of the conversation.
* **Only what is new counts.** What the remote has already draws no answer, and neither does a key that an earlier version of the same file held, one in a file that only moved, or one that comes back with a rebased or amended branch. A key that a later commit deletes again does count, because it is still sent.
* **It looks at files, commit messages and tag messages.** If the same command runs `git add` or `git commit` before the push, it looks at the files that would be committed, without those that `.gitignore` leaves out.

## When it refuses, and when it asks

| Answer | When |
| :- | :- |
| **Refuses** | It is sure: a private key that is whole and has no password, an AWS secret key, or a token of a known form that looks random. GitHub and npm tokens hold a checksum, which must fit |
| **Asks** | It may be a real one: a find in a folder for tests, examples, demos or other people's code (`vendor`), a token with a wrong checksum, an AWS key ID alone, a Google API key, a private key with a password, a PGP or PuTTY key, a password in `.env`, `.npmrc`, `.netrc`, `.git-credentials` or `.pgpass`, a key store (`.p12`, `.jks`, `.kdbx`), a commit that another remote of the project has already, a tag or branch that is only known when the command runs, a commit that the same command amends or leaves behind |
| **Asks, with `NOT READ`** | It could not look at everything. The question says why |
| **Nothing** | Values that are clearly made up, such as `AKIAIOSFODNN7EXAMPLE` or `xxxx`, `.env.example`, files that git-crypt or ansible-vault encrypted, `git push --dry-run`, and pushes that only delete |

The known forms are those of AWS, GitHub, GitLab, npm, PyPI, Hugging Face, Docker, Slack, Stripe, SendGrid, OpenAI and Anthropic.

**If an agent pushes with nobody there**, as with `claude -p` or an SDK, a question is a refusal.

## If it is a test key

* **On a question,** say yes.
* **On a refusal,** push it yourself, in your own terminal. After that the remote has it, and the sensor does not stop it there again.

Keys in a folder such as `testdata` only draw a question, never a refusal. A test key in a file whose path does not say so, such as `src/lib.rs`, is refused like a real one. There is no list of allowed keys: such a list would be one more thing that an agent could change.

## If it is a real one

Take it out of every commit that is not pushed yet, not only the newest one, for example with `git rebase -i`. Do that in a command of its own, and push after it: in one command the sensor can't tell what the push will send, and asks. If it was pushed before, or if anybody else could read it, make a new key and switch the old one off.

## What it reads

It reads git's own files in the project: branches, tags, commits, the index, and for a commit in the same command the changed and new files and git's lists of files to ignore (`.gitignore`, `.git/info/exclude`, and your own in `core.excludesFile` or `~/.config/git/ignore`), and git's lists of attributes (`.gitattributes`, `.git/info/attributes`, your own in `core.attributesFile` or `~/.config/git/attributes`, and `gitattributes` of the system). It also opens a file that the command names, wherever it is: a message (`git commit -F`) or a patch (`git am`, `git apply`), and other folders with git objects that the project borrows from. It starts no git command, because git can start other programs that a project's settings name. "The remote has it" means that git noted it at the last fetch or push (`refs/remotes`). The sensor asks no server.

It asks with `NOT READ` if

* the commits took longer than 1.5 seconds to read, or one file is over 64 MB or holds more than 5,000 possible keys,
* the folder is only known when the command runs, or is not there yet,
* `GIT_DIR`, `GIT_WORK_TREE` and the like are set for the push or for a commit before it, or the same command makes commits or branches with git's inner tools, such as `git update-ref`, runs `git bisect` with a commit or `git subtree split`, or gets commits from another folder, as with `git pull ../copy`,
* a setting is given with `--config-env` that may change what is sent, or a branch stands for another name in a circle,
* a commit is named in a way that the sensor can't follow, such as `main@{yesterday}` or `$COMMIT:main`, or a patch can't be found or comes from another program,
* the repository keeps its data in a form that the sensor does not read (`reftable`, a split index, or damaged files).

**The first push of a project with a long history** to a new, empty remote takes longer than 1.5 seconds, and then asks once. Expect it from about 2,000 commits. The same holds for the first push to a fork, or one to a fork that is far behind: a private project that goes to a public place looks the same to the sensor. A push to an address that belongs to no remote asks each time, because git then notes nothing about what is there: `git remote add` helps. `gh pr checkout` of somebody's fork sets such an address.

`git push --tags` in a project with many tags can ask each time as well, because git does not note which tags the remote has. Naming the tag avoids that. In a very large project (tens of thousands of files), `git add -A` in the same command can take too long: name the files, or commit in a command of its own.

**A command that shortens the list of ignored files** and then runs `git add -A` can draw a question about a file that the list leaves out, such as `.env`: the sensor does not work out what the new list says. Change `.gitignore` in a command of its own.

**Lists of attributes with macros (`[attr]`), names in quotes or lines that git can't read**: then the sensor does not rely on them to tell which files go to git-lfs, and reads those files too. A large one can draw a question.

An ordinary push takes the sensor up to 10 milliseconds longer than before (express and mastodon, on Linux). With `git add` and `git commit` in the same command it was 7 and 125 milliseconds.

**Measured on 23 public projects**, with each commit of the main branch judged as one push: of 37,806 pushes in 20 of them, 23 draw a question and none a refusal. In the other three, which are gitleaks, trufflehog and paramiko, test keys are the subject, and 86 of 5,300 draw an answer.

## For an organisation

A [policy](policy.md) can set `aiw.secret.in_push` to `deny`. Then all of the above is refused, also what the sensor could not read and what may only be a test key. Upgrade every sensor first, and take the line out before you go back: a version that does not know the rule refuses the whole policy, and then runs on the settings of the machine alone. `ask` turns the refusals into questions. The [egress event](schema.md) holds the ID of the rule, not the kind of key, the file or the commit. It does not say if a key was found, may be one, or if the sensor could not read everything. Neither does the text in your own logs and SIEM.

## To turn it off

Set `"overrides": {"aiw.secret.in_push": "record"}` under `rules` in `~/.aiaiowe/sensor.json` and restart the sensor, as [for live changes](live-changes.md#to-change-or-turn-it-off). The commits are then still read, and a find is noted on this machine. With `"scripts_off": true` the sensor does not read them at all. Remove the override before you go back to an older version, which does not know the rule.

## What it does not see

1. **Folders that macOS protects**, such as Documents and Desktop, Downloads, iCloud and other disks, and any folder with `scripts_off`. The sensor never opens a repository there, and a push from there draws no answer from this rule.
2. **Keys without a known form**: `password = "..."` in code, a password in the address of a database, names in `.env` that do not say that they hold a secret, a key that is split, encoded or packed into an archive, a Terraform state, and services that are not named above. What git-lfs uploads is not read either, if git-lfs is set up as `git lfs install` does it (otherwise the files are read), nor are the names of files, branches and authors.
3. **What the same command makes just before the push** in a way that the sensor cannot follow: files that a script or program writes, commits, branches and tags that a program makes (`npm version`), a message that a program prints, a value of `filter` in git's settings that changes files on their way into git, what `git pull` and `git fetch` bring from another machine, a list of ignored files or git-lfs settings that change because the command goes to another branch, runs `git stash` or takes changes back, and a folder that stops being a repository of its own because the command removes its `.git`.
4. **Other ways to publish**: `gh api`, `gh pr create`, `gh gist create`, an MCP server for GitHub, `jj`, `hub`, `npm publish`, `docker push`, and the others in [the list for owners](git-owners.md#what-it-does-not-see). [Uploads](detection.md) have a rule of their own.
5. **A push that waits.** The sensor looks when the command starts. If a push waits in the background or behind a `sleep`, commits that another command makes in the meantime are not seen.
6. **A push whose words come whole from a file or program**, as in `git push origin $(cat ref)`. The sensor takes such a word for the name of a branch or tag, and looks at all of them. If it is the ID of a commit that no branch has, the sensor does not see it.
7. **A wrong note about the remote.** The sensor believes `refs/remotes`. If an earlier command changed it by hand, or if a remote was given another address since the last fetch, the sensor can take something for sent that is not.
8. **Your own list of ignored files in `$XDG_CONFIG_HOME`.** The sensor runs in the background and does not see that variable, so it can report a file that git would leave out. Setting `core.excludesFile` avoids that.
