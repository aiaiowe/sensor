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
3. **It is short.** At most eight lines. If there is more, the last line says so. One of each kind of live change comes first, so that many harmless parts cannot hide it. Passwords and keys of a known form are hidden here and in the target. The command itself is shown as the agent wrote it.

It explains commands in tables. It does not judge whether a change is a good idea, and it does not read the files that a command uses.

Questions about [live changes](live-changes.md) carry an explanation.

## After a block

When the sensor stops a call, you see what was stopped, why, what could have happened and what to do next, all in the sensor's own fixed words. The agent gets the reason and the risk too, and is asked to tell you in a few sentences what it was trying to do and what led it there, such as a file or a page that it read.

The sensor's message comes first and is complete without the agent's. An agent that was tricked may play the risk down, or leave out what tricked it. If the two do not agree, go by the sensor's.

A question works differently: Claude Code shows it to you while the agent waits, so only the sensor's own explanation is there.
