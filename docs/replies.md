# Replies that a person cannot read

An agent may hand you a command to paste, or a link to click, that is harmless and still impossible to read. An example is an email packed into one line of `%20` and `%0D%0A`. When the agent finishes a reply, the sensor looks at the code and the links in it. If you could not read one of them, the reply goes back to the agent once, with a request to write out what it says, say what it does, and give a plain way to do the same. If the next reply is no better, you get a warning that shows the decoded text.

| Sent back | Example |
| :- | :- |
| Percent-encoded text: 8 or more spaces (16 in a web address, not counting file names), 2 line breaks, or 3 letters or digits, which never need encoding | `mailto:...?body=Hello%2C%0D%0A` |
| Base64 or hexadecimal that decodes to text, or that the command itself decodes | `echo ZWNo... \| base64 -d \| sh` |
| Letters as escape codes | `$'\143\165\162\154'` |
| Invisible characters, and ones that turn the order of the text round | a zero-width space in a command |
| A link that shows one address and opens another | `[https://github.com/a](https://evil.example/a)` |
| An address made to look like another: a host name before the `@`, Cyrillic, Greek, Armenian, Cherokee or full-width letters among Latin ones, or an `xn--` name | `https://github.com@evil.example` |

The encoded form may stay if the reply also shows what it says. The sensor decodes it and compares. A command must be written out exactly, with `(secret)` in place of a password if there is one; for the text in a link or a mail, the words must match. A link that shows another address may stay if the reply names the host that it opens. A comment, a tooltip or a link target does not count, because you do not see it.

A reply that copies a notice from the sensor goes back as well: see [who is asking](who-is-asking.md). A notice in a code block or a quotation may stay.

These stay quiet: commit IDs, SHA-256 values, SSH keys, signatures, certificates, web tokens, search and sign-in links, addresses in other alphabets, file names with spaces, and encoded text in source code (a block marked `go`, `json` and so on, from a list in `internal/readable/markdown.go`; any other name counts as a command). Data that a command decodes and then runs is sent back whatever it looks like.

## Limits

* **You may have seen the first reply.** Claude Code calls the `Stop` hook after it has shown the text. In a thread of a Claude project, a reply is a tool call (`post_message`), and there the first version is stopped before you see it, if the sensor runs on the computer that the thread works on. `hook-eval` on a `PostToolUse` hook for that tool speaks up after the message is out: it asks the agent to correct it, and never blocks.
* **It reads the last message of a turn**, not text between two tool calls, and not what a subagent writes to the main agent.
* **It says that something is hard to read, not that it is dangerous,** and it does not judge readable commands that you are asked to paste.
* **It does not decode everything**: compressed or encrypted data, text spelled backwards or in pieces, short links, and an encoded text in a block marked as source code.
* **A name is not an address.** `[github.com/a](https://example.org)` passes, because Go packages and others are named like that.
* **It sees a text about such tricks as the trick itself,** for example an article on look-alike addresses.
* **An answer that should be encoded** ("give me this in base64", or a script that calls `claude -p`) also goes back once. Turn the check off for that work.
* **A very long reply** (over 1 MiB, or one that takes more than 2 seconds to read) is read in part, and you are told. `hook-eval` does not read replies over 1 MiB.
* **It helps an honest agent to be clear.** An agent set on misleading you can also do that in plain words.
* **A message of a project thread** is checked if you allowed project chat in the installer. If not, the sensor refuses such messages anyway.
* If the sensor is down, the reply stands as it is.

## What is kept

The reply goes to the sensor on this machine and no further. Local evidence keeps the reason, the size in bytes, what the sensor did, the time, the session ID and your user name, not the text. We are sent no event about it. If you connected the sensor to a dashboard, the hourly anchor counts all evidence records, this one included, without saying what they are.

A message in a project thread is a tool call. Local evidence keeps those in full, as before, and the event we get shows an ordinary call, also when the message was sent back.

The message to the agent, which you see too, holds the decoded text. Passwords in web addresses and secrets in a format that the sensor knows are masked in it. Other passwords are not, so take care before you paste such a message elsewhere.

## To turn it off

1. Add `"reply_check_off": true` at the top level of `~/.aiaiowe/sensor.json`, not inside `rules`, where it has no effect.
2. Restart the sensor. For a second or two, Claude Code refuses shell, web and MCP calls. macOS: `launchctl kickstart -k gui/$(id -u)/uk.aiaiowe.sensor`. Linux: `systemctl --user restart aiaiowe-sensor`.

Claude Code still hands replies to the sensor until you next run the installer, but the sensor ignores them. The switch is for the sensor that runs in the background. The `hook-eval` command reads no settings: leave `Stop` and `PostToolUse` out of the hooks that run it.
