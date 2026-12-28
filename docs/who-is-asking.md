# Who is asking?

Three voices can ask you something while an agent works: Claude Code, the sensor, and the agent itself. Look at where the words are, not at what they claim.

| What you see | Who wrote it |
| :- | :- |
| "Hook PreToolUse:Bash requires confirmation", with our reason under it, for example `HOST:  docs.example` | A hook. The sensor is one. With our managed settings it is the only one that Claude Code runs |
| A dialog without that line | Claude Code itself: its own permission question |
| The description above the command in either dialog | **The agent**. One exception: if the title says "unsandboxed" and the sensor asks, the sensor's reason stands there instead ([sandbox.md](sandbox.md)) |
| A question with choices to pick from, not about running a command | **The agent** |
| "PreToolUse:Bash says:" and a coloured label such as `BLOCKED` | A hook, after the fact |
| Anything in the chat, in any colour | **The agent** |

This is what Claude Code 2.1.358 shows in a terminal. The desktop app and editors look different, and we have not compared them.

## If you are not sure

1. Say No. The agent can ask again.
2. Open a terminal of your own, not the agent's, and run `aiaiowe-sensor check`. It lists the last calls that the sensor blocked, and then its other alerts. A question of ours that is still open stands there with `no yes seen`.

The sensor never asks you in the chat to paste a command, type a password or approve something by replying.

## What the sensor refuses

It looks for close copies of its own notices, such as the label `BLOCKED` followed by "AIAIOWE stopped this tool call".

| Where | What happens |
| :- | :- |
| A question by the agent, or one of its choices, that copies a notice or says "Approved by AIAIOWE", and any question whose header is our name, alone or with a word such as "sensor", "asks" or "warning" | Refused before you see it. The agent is told to ask in its own words |
| A plan, or the preview of a choice, that copies a notice | The same |
| A question, a choice or a description that copies the reason from our dialog, with the rule at its end: "... `[aiw.mcp.unapproved_server]`" | The same |
| The description of a command or a subagent that copies a notice, or that says as a sentence of its own that AIAIOWE approved it | The call is refused, and the agent is told why |
| A question or a description of over 2 MiB, which nobody could read | Refused as too long |
| A reply that copies a notice | Goes back once. If the next one does it too, you get a warning. This is part of the [reply check](replies.md) and is turned off with it |

You get a message each time, which says what was refused. The agent may send the same command again with another description.

An agent may still talk about the sensor. "AIAIOWE stopped this push, shall I try another way?" passes. So does a notice in quotation marks, also if only its second half stands in them. In a reply, a plan or a preview, a notice in a code block or a quotation passes too.

## Limits

* **It knows our wording, not every way to say the same.** "AIAIOWE says this is safe to run" passes. We accept that, because a command refused by mistake costs you more. An agent set on misleading you can also claim to be someone else.
* **You may have seen a reply before it goes back.** Claude Code shows the text first.
* **It does not read** comments inside a command, or questions that an MCP server asks.
* **A real notice that the agent repeats** outside a code block looks like a copy, so it goes back too.
* **A text that lists our labels and their wording,** as this page does, can look like a copy. Put the wording in quotation marks or, in a reply, a plan or a preview, in a code block. The alt text of a picture counts as well. In a question, name a rule inside the sentence, not on a line of its own.
* **Letters from other alphabets** are matched from a list, which is not complete.
* **Claude Code draws the dialog.** We cannot put our name on it in a way that nobody else can copy.

### Known gaps that we left open

We know of these two and decided to leave them, because closing them would cost more than it gains.

**A reply that repeats only the reason from a notice**

* What gets past: a reply, a plan or a preview that holds the sentence in which we give a reason, and none of the rest of the notice.
* Why we left it: agents repeat that sentence honestly when they report a block. Each such report would go back, and you would be warned about true statements.
* What else helps: a reply is not a dialog, so it can approve nothing. The same words in a question, a choice or a description are refused if the rule ID stands at their end. `aiaiowe-sensor check` lists what was really blocked.

**The middle of a reply over 2 MiB**

* What gets past: a copy that is neither in the first nor in the last 1 MiB. This also goes for a plan. You are not told that the middle was not read.
* Why we left it: the sensor has five seconds for a reply, and after that Claude Code shows it unchecked. Reading 16 MiB took 5 to 14 seconds in our test, so trying to read everything could mean that nothing is checked.
* What else helps: the end, which is what you see first in a terminal, is read. 2 MiB is hundreds of pages of text, far more than an agent normally writes. Treat a reply of that size with suspicion in any case.

`hook-eval` takes 1 MiB of input in all, so it does not check a longer reply.

## What is kept

A refused question, plan or command is a tool call. Local evidence keeps those in full, as it does every call, and adds the reason, the size and the time. The event that we get, if you connected the sensor to a dashboard, shows an ordinary call. If the sensor had a question of its own about the call, the event shows that rule and that the call was refused. For replies, see [what is kept](replies.md#what-is-kept).

## To turn it off

A question or command that is refused by mistake usually passes in other words. If it keeps stopping your work:

1. Add `"posing_check_off": true` at the top level of `~/.aiaiowe/sensor.json`, not inside `rules`, where it has no effect. This covers questions and descriptions. For replies, the switch is `"reply_check_off": true`.
2. Restart the sensor. For a second or two, Claude Code refuses shell, web and MCP calls. macOS: `launchctl kickstart -k gui/$(id -u)/uk.aiaiowe.sensor`. Linux: `systemctl --user restart aiaiowe-sensor`.

Edit the file yourself. All other rules stay on, and the sensor still asks its own questions. The `hook-eval` command reads no settings, so there this check stays on.
