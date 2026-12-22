# Ask a contact

The sensor stopped something and you are not sure why. You can show that one call to someone you trust and get their opinion back.

```sh
aiaiowe-sensor ask last          # pick who, read what will be sent, type yes
aiaiowe-sensor answer FILE       # your contact opens the file and replies
aiaiowe-sensor ask reply FILE    # you read their answer beside the block
```

You send the files yourself, by mail or chat. No AIAIOWE server carries or sees them, and nothing about them is in the egress stream. Each file opens for one person only.

An answer is an opinion. The call stays blocked, and nothing on either machine changes.

## Add a contact once

1. Both of you run `aiaiowe-sensor contact card > my.card` and send the card to each other.
2. Both run `aiaiowe-sensor contact add NAME CARDFILE`.
3. On a call, or in person, each reads out the 30 digits printed under their own card, and the other types them in.

The command does not show the digits it expects, so it cannot be waved through without the call. `contact list` shows your contacts. `contact remove NAME` forgets one, and takes away nobody's access to anything.

If a contact gets a new machine they have a new key. It is never accepted as an update: remove the old contact, find out why it changed, and add the new card.

## What is sent

| Sent | Only if you add it | Never |
| :- | :- | :- |
| Rules that fired and their severity | A question, up to 280 characters | Prompts and model output |
| Tool, with the MCP server name | The command, redacted | Contents of files |
| Hosts and packages in the call | The file path, with your home folder as `~` | Working folder, session, transcript |
| Sensor version, operating system | | User, company and computer names, as fields |
| Report ID, date, expiry | | |

Hosts on a private network are sent as `internal-host`. The command is left out unless you say yes to it, and cannot be added if a secret rule fired. Before anything is written you see every field that will leave, laid out as your contact will see it. That list and the format come from the same code, and a test fails if a field is sent but not shown.

**Redaction works on patterns.** It takes out known secret formats, values after password-style options, sign-in names in URLs, mail addresses, home folder names, private hosts, long random-looking strings, and your own user and computer name. It cannot know that `project-falcon` is confidential, or that a public host name belongs to your employer. Read the command before you add it. You cannot take a file back once it is sent.

This is for people, not yet for companies. If the call happened at work, ask a colleague, and follow your employer's rules on sharing.

## Agents are kept out

A contact's text is written by someone else, so an agent that read it could be steered by it (prompt injection).

* The questions are asked on the terminal itself, not on stdin and stdout, so a program that runs these commands can neither answer them nor capture what they print. Without a terminal they stop.
* The agent is denied `ask`, `answer` and `contact` (`aiw.guard.tamper`), also through `script`, `expect`, `tmux` and similar, and denied `~/.aiaiowe/help/` (`aiw.secret.path_access`).
* What you read is quoted: every line starts with a bar, and hidden or look-alike characters are spelled out.

A script the agent writes and runs has your user's rights, and could still open the key file. On Linux the [kernel layer](ebpf.md) reports it, and refuses it once its policy is set to enforce.

## Format

A card is `AIAIOWE CONTACT CARD` in PEM: a 32-byte Ed25519 public key and a 1,216-byte ML-KEM-768 + X25519 public key. The fingerprint is the first 30 bytes of `SHA-256("aiaiowe-help-v0\ncard\n" || card)`, each 5 bytes taken modulo 100,000: 30 digits, about 100 bits.

A message is JSON, `aiaiowe.help.v0` or `aiaiowe.help-answer.v0`. It is signed, padded, then encrypted:

```
signature = Ed25519("aiaiowe-help-v0\n" || SHA-256(recipient card) || body)
plaintext = length (4) || sender public key (32) || signature (64) || body || zeros, to 8,192 bytes
file      = "aiaiowe-help-v0\n" || HPKE-Seal(recipient, info = "aiaiowe-help-v0\n", plaintext)
```

HPKE is RFC 9180 base mode with ML-KEM-768 + X25519, HKDF-SHA256 and ChaCha20-Poly1305, from Go's standard library. Every file is 9,344 bytes, so its size says nothing.

* The signature covers the recipient's card, so a contact cannot pass your report on as if you had sent it to the next person. They can still retype it.
* The sender's key is inside the encryption. The file does not say who made it; the suggested file name holds a report ID and the recipient's name as you wrote it.
* An answer names the report ID and the SHA-256 of the exact report. It is shown only if you asked that person that question in the last 7 days.
* There is no forward secrecy: someone who takes a contact key can open files that person was sent before.

The cryptography has had no outside review yet.

## Where it is kept

`~/.aiaiowe/help/`, files `0600`: `contact.key`, `contacts.json`, and `asked.json` with the reports you sent, which the sensor deletes after 7 days. A report you receive is shown and not stored. The sealed files are yours to delete; they cannot be opened with this command after 7 days, though a modified program could ignore that.
