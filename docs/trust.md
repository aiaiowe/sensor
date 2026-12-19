# Verifying the history of `main`

`trustcheck` checks signed history from a genesis commit that you pin, without trusting GitHub. It needs Go, git and OpenSSH's `ssh-keygen`, and a full (not shallow) clone.

```sh
go run ./cmd/trustcheck -repo . -genesis 6deded2f817e5968850f54907b37c6732c8414a16671069a221f1adcc998be45
```

That ID is the genesis commit, signed on 2026-12-19 with the first hardware key. `-head REF` checks something other than `HEAD`.

Do not rely on this page for the ID, or on this clone for the tool: anything in the history you are checking can be altered to pass. Confirm both from another source you trust.

This repository uses SHA-256 object IDs, so a genesis ID is 64 hex characters.

## Who may sign what

| Commit | Keys accepted, as listed in the first parent of the commit or merge |
| :- | :- |
| On the first-parent chain of `main` | `trust/allowed_signers` only |
| Brought in by a merge (second or later parents) | `trust/allowed_signers` or `trust/agent_signers` |

An agent key can sign work on a branch but can never accept it onto `main`. A change to either file takes effect for later commits only, so no commit can authorise itself. To revoke a key, remove its line. The only signer option allowed is `namespaces`: `valid-before`, `valid-after` and `cert-authority` are rejected, because commit times are chosen by the committer.

## Where it runs

CI runs it on every push to `main`. The release workflow runs it on the tagged commit, and also requires an annotated tag signed by a key in `trust/allowed_signers`. Someone who can rewrite `main` can remove both, so run it yourself from a copy you trust.

## What a pass proves

Every commit after genesis on the first-parent chain up to the head was signed with an SSH key that the history already trusted for `main`, and every commit merged in was signed with a key trusted for branches. Each object read matches its ID.

## What it does not prove

* **A stolen trusted key still passes**, including commits it signed before it was removed.
* It does not show that keys are held in hardware, or that the signer touched the device or reviewed the change. That rests on how keys are enrolled.
* It does not show that the head is the latest one: an older or withheld `main` also passes. Compare the head ID with another source.
* Genesis, and history before it, is accepted as it is.
* It says nothing about code quality, or whether a release binary was built from this source.
