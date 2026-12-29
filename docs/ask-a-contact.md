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
3. On a call, or in person, each reads out the four words printed under their own card, such as "new england clam chowder", and the other types them in.

The command does not show the words it expects, so it cannot be waved through without the call. The example is refused for every card: "clam" is not on the word list, so no card can have it. `contact list` shows your contacts. `contact remove NAME` forgets one, and takes away nobody's access to anything.

If a contact gets a new machine they have a new key. It is never accepted as an update: remove the old contact, find out why it changed, and add the new card.

## What is sent

| Sent | Only if you add it | Never |
| :- | :- | :- |
| Rules that fired and their severity | A question, up to 280 characters | Prompts and model output |
| Tool, with the MCP server name | The command, redacted | Contents of files |
| Hosts and packages in the call | The file path, with your home folder as `~` | Working folder, session, transcript |
| Sensor version, operating system | | User, company and computer names, as fields |
| Report ID, date, expiry | | |

Hosts on a private network are sent as `internal-host`. The command is left out unless you say yes to it, and cannot be added if the sensor found a secret in it. Before anything is written you see every field that will leave, laid out as your contact will see it. That list and the format come from the same code, and a test fails if a field is sent but not shown.

**Redaction works on patterns.** It takes out known secret formats, values after password-style options, sign-in names in URLs, mail addresses, home folder names, private hosts, long random-looking strings, and your own user and computer name. It cannot know that `project-falcon` is confidential, or that a public host name belongs to your employer. Read the command before you add it. You cannot take a file back once it is sent.

This is for people, not yet for companies. If the call happened at work, ask a colleague, and follow your employer's rules on sharing.

## Agents are kept out

A contact's text is written by someone else, so an agent that read it could be steered by it (prompt injection).

* The questions are asked on the terminal itself, not on stdin and stdout, so a program that runs these commands can neither answer them nor capture what they print. Without a terminal they stop.
* The agent is denied `ask`, `answer` and `contact` (`aiw.guard.tamper`), also through `script`, `expect`, `tmux` and similar, and denied `~/.aiaiowe/help/` (`aiw.secret.path_access`).
* What you read is quoted: every line starts with a bar, and hidden or look-alike characters are spelled out.

A script the agent writes and runs has your user's rights, and could still open the key file. On Linux the [kernel layer](ebpf.md) reports it, and refuses it once its policy is set to enforce.

## Format

A card is `AIAIOWE CONTACT CARD` in PEM: a 32-byte Ed25519 public key and a 1,216-byte ML-KEM-768 + X25519 public key. The words come from the [EFF large word list](https://www.eff.org/deeplinks/2016/07/new-wordlists-random-passphrases) of 7,776, sorted (`internal/words/words.txt`):

```
n     = scrypt(card, salt = "aiaiowe-help-v0\ncard words\n", N = 2^18, r = 8, p = 1), 8 bytes, big-endian
words = list[n mod 7776], list[n / 7776 mod 7776], and so on, four times
```

Only the letters are compared, so capitals, spaces and hyphens do not matter.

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

## Why four words are enough

Someone who can change your mail can swap your card for their own. To get past the call, their card must give the same four words as yours. They cannot choose the words, but they can make keys in private until one fits. That takes about 7,776^4 tries, or 3.7 x 10^15 (52 bits).

With a fast hash that is under a week on one graphics processor (GPU). So each try is made slow and needs 256 MB of memory (scrypt). It costs you about a second. An RTX 4090 manages [7,126 tries a second](https://gist.github.com/Chick3nman/32e662a5bb63bc4f51b847bb422222fd) at 16 MB, so at most 445 at 256 MB: about 260,000 GPU-years on average. This is an estimate for hardware of 2026, and one contact card is used for years.

* **Guessing on the call** is hopeless: one chance in 3.7 x 10^15, with a person listening.
* **Any victim will do:** someone happy to match any one of a thousand people's cards needs a thousandth of the work, about 260 GPU-years.
* **The words come from one card, never both.** Words made from the pair would let someone in the middle change both sides until they agree, which takes about 2^26 tries. Protocols that do use the pair, such as ZRTP, need an extra exchange first to prevent that.

## Where it is kept

`~/.aiaiowe/help/`, files `0600`: `contact.key`, `contacts.json`, and `asked.json` with the reports you sent, which the sensor deletes after 7 days. A report you receive is shown and not stored. The sealed files are yours to delete; they cannot be opened with this command after 7 days, though a modified program could ignore that.
