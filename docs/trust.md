# Verifying the history of `main`

`trustcheck` checks signed history from a genesis commit that you pin, without trusting GitHub. It needs Go, git and OpenSSH's `ssh-keygen`, and a full (not shallow) clone.

```sh
go run ./cmd/trustcheck -repo . -genesis 6deded2f817e5968850f54907b37c6732c8414a16671069a221f1adcc998be45
```

That ID is the genesis commit, signed on 2026-12-19 with the first hardware key. `-head REF` checks something other than `HEAD`.

Do not rely on this page for the ID, or on this clone for the tool: anything in the history you are checking can be altered to pass. Confirm both from another source you trust.

This repository uses SHA-256 object IDs, so a genesis ID is 64 hex characters.

## Four words instead of 64 characters

With `-words`, `trustcheck` and `keyscheck` also print four words for the genesis ID that you gave them:

```
trustcheck: OK: 67 commits verified
genesis words: jiffy molar dyslexic shaking
```

Compare them with the words at <https://aiaiowe.uk/check/>, or with words that someone reads to you. If they match, you used our genesis ID, wherever you copied it from. The trust repository's words are `distant deceit unshipped compost`, but this page is part of what you are checking, so take neither from here.

A tool in an altered clone can print any words it likes. To work them out without it, take the sorted [EFF large word list](https://www.eff.org/deeplinks/2016/07/new-wordlists-random-passphrases) and any scrypt:

```
n     = scrypt(ID as 32 bytes, salt = "aiaiowe genesis words v1\n", N = 2^18, r = 8, p = 1), 8 bytes, big-endian
words = list[n mod 7776], list[n / 7776 mod 7776], and so on, four times
```

A commit with the same words as one of ours would take about 3.7 x 10^15 tries, each slow on purpose: see [why four words are enough](ask-a-contact.md#why-four-words-are-enough). The first few characters of an ID are no such check. A commit that starts with the same four takes less than a second to make.

## Who may sign what

| Commit | Keys accepted, as listed in the first parent of the commit or merge |
| :- | :- |
| On the first-parent chain of `main` | `trust/allowed_signers` only |
| Brought in by a merge (second or later parents) | `trust/allowed_signers` or `trust/agent_signers` |

An agent key can sign work on a branch but can never accept it onto `main`. A change to either file takes effect for later commits only, so no commit can authorise itself. To revoke a key, remove its line. The only signer option allowed is `namespaces`: `valid-before`, `valid-after` and `cert-authority` are rejected, because commit times are chosen by the committer.

## Where the keys come from

[aiaiowe/trust](https://github.com/aiaiowe/trust) is the published list of AIAIOWE keys. Each version has a tag, `keys-v1`, `keys-v2` and so on, signed by a root key. `trust/` here is a copy, so that this history can be checked offline and each commit is judged by the keys of its time.

`keyscheck` verifies the trust repository from its own genesis commit, checks the tag's signature, and fails unless `trust/` lists exactly the same keys:

```sh
git clone https://github.com/aiaiowe/trust.git ../trust
go run ./cmd/keyscheck -repo . -registry ../trust -tag keys-v1 \
  -registry-genesis 7fd191bd8a3c237c9c1ef05b58317c47cda513bc72194501506ada07f676d78a
```

To change keys, publish the new version there first. Then update `trust/` here, and the tag and commit pinned in `ci.yml`, in one pull request merged with a key that is already trusted here.


## Where the checks run

CI runs `trustcheck` on every push to `main`, and `keyscheck` against a pinned version of the keys on every push and pull request. A daily run compares `trust/` with the newest version. The release workflow runs `trustcheck` on the tagged commit, and also requires an annotated tag signed by a key in `trust/allowed_signers`. Someone who can rewrite `main` can remove all of these, so run the checks yourself from a copy you trust.

## What a pass proves

Every commit after genesis on the first-parent chain up to the head was signed with an SSH key that the history already trusted for `main`, and every commit merged in was signed with a key trusted for branches. Each object read matches its ID.

## What it does not prove

* **A stolen trusted key still passes**, including commits it signed before it was removed.
* It does not show that keys are held in hardware, or that the signer touched the device or reviewed the change. That rests on how keys are enrolled.
* It does not show that the head is the latest one: an older or withheld `main` also passes. Compare the head ID with another source.
* Genesis, and history before it, is accepted as it is.
* `keyscheck` cannot tell if GitHub withholds a newer version of the keys. Until `trust/` here is updated, a key revoked in the trust repository still passes `trustcheck`.
* It says nothing about code quality, or whether a release binary was built from this source.
