# What a command does, in plain words

A question from the sensor is only useful if you can tell what you say yes to. So a question can carry a short explanation of each part of the command:

```text
What it does, as far as AIAIOWE can tell:
- terraform apply -auto-approve -foo: Changes real infrastructure to match the files: it can create, replace and delete things.
- -auto-approve: Doesn't show the changes and wait for a yes first.
- -foo: AIAIOWE can't say what this option changes.
```

1. **The words are ours.** They are fixed text, chosen by what the sensor's own shell reader made of the command: the same reading that the rules use. The agent's description of its command is not used, because an agent that was tricked would describe it wrongly.
2. **What we don't know, we say.** An unknown program, an option without an entry, a variable that is only filled in when the command runs, input that comes from the command before: each gets a line that says so.
3. **It is short.** At most eight lines. If there is more, the last line says so. If not all parts fit, those that change something come first, one of each kind before the others, so that many harmless parts cannot hide them. If all fit, they stand in the order in which they run, and what is inside a script comes after the parts of the command itself. Passwords and keys of a known form are hidden here and in the target. The command itself is shown as the agent wrote it.

4. **A script is called a script.** If the command runs a script that the sensor has read and that changes something live, those changes are shown with its name (`in deploy.sh: aws s3api put-object ...`). Only the [live changes](live-changes.md) that the sensor knows are listed, and commands that send code to [an owner that you have not approved](git-owners.md). The script may do more: delete files, or start programs that we don't know.
5. **What a script is given is shown.** A script says `--region $3`, and the command that runs it says what `$3` is. The question then shows both, `$3 (given as eu-west-1)`, because the script may still change it, run itself again, or be run a second time in a way we do not see. If we see that the command line or the script could change it, or can't tell what the command gives, it says `$3 (only known when it runs)`. A default inside a makefile is shown even if the command sets another value. All of this is for you to read; no rule uses it.

It explains commands in tables. It does not judge whether a change is a good idea.

Questions about [live changes](live-changes.md) carry an explanation.

## After a block

When the sensor stops a call, you see what was stopped, why, what could have happened and what to do next, all in the sensor's own fixed words. The agent gets the reason and the risk too, and is asked to tell you in a few sentences what it was trying to do and what led it there, such as a file or a page that it read.

The sensor's message comes first and is complete without the agent's. An agent that was tricked may play the risk down, or leave out what tricked it. If the two do not agree, go by the sensor's.

A question works differently: Claude Code shows it to you while the agent waits, so only the sensor's own explanation is there.

A private key file that a command only signs in with (`ssh -i`, `scp`, `sftp`, `rsync -e`, git's ssh command, Ansible's `--private-key`) is refused like any other use of that file, but the text says what is true there: the command does not show the key, it signs in as you. If the sensor sees that the same command also uses the file in another way, or is not sure, you get the text for a key that would be read.

## Tips

A tip is a suggestion next to a command that was **not** stopped. It asks nothing and changes no answer. You see each tip once in a session, and again after the sensor restarts; the agent is not told. `aiaiowe-sensor hook-eval` keeps no state and shows it each time. Tips have no switch of their own. If the command is asked about or stopped for another reason, the tip is part of that message.

There is one, on SSH agent forwarding (`ssh -A`, `ForwardAgent`, also inside a `ProxyCommand` and in the ssh command of git, rsync and Ansible). It lends the keys in your ssh-agent to the server: root there can sign in with them as you while you are connected. To go through a server to another one, `-J` or `-W` without `-A` is enough. With `-W` or `-N`, `-A` lends nothing, and the tip says so.

**What it does not see:** `ForwardAgent yes` in `~/.ssh/config`, `-A` in a script that the command runs, and a tool that starts ssh by itself. A git argument that only talks about it, such as a commit message that begins with `core.sshCommand=ssh -A`, draws the tip too.
