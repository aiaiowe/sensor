# Community transparency log

Every enrolled sensor anchors its evidence log in a shared, append-only
Merkle log once an hour, and checks the log on behalf of everyone else.
The server cannot quietly drop, reorder or rewrite an anchor, or show
different histories to different customers, without a sensor noticing.
Tenants act as each other's witnesses.

The log holds **hashes only**. An anchor is a sensor's evidence-chain head
(a hash of a salted record) and its record count. Nobody, including us,
can read your evidence from it. The count alone says how much there is: a
yes to a new host or to a project's settings has a record of its own, so
with the metrics events we could guess that you gave one, and for which
kind of question, tool and session. Of a host we see only a keyed hash,
never its name. Only leaf hashes are
public; an anchor's content stays with the sensor that wrote it.

## What it proves

* **Your evidence log existed in this state at this hour.** A later edit,
  deletion or truncation of `evidence.jsonl` no longer matches the head that
  was anchored (closes threat T14).
* **We showed everyone the same log.** Each sensor keeps the last
  checkpoint it accepted and refuses to cosign a new one unless the server
  proves it extends the old one. A fork shows up as a split view at the
  first sensor that sees both sides.
* **Completeness.** One anchor per sensor per hour, even when idle, so a
  missing hour is visible.

It does not prove the evidence is true, only that it has not changed since
it was anchored.

## Formats

* **Tree:** RFC 9162 hashing (`SHA-256(0x00 || leaf)`,
  `SHA-256(0x01 || left || right)`), RFC 9162 inclusion and consistency
  proofs.
* **Leaf:** the canonical JSON of an anchor, for example
  `{"v":"aiaiowe.anchor.v1","sensor":"s_…","hour":"2026-12-21T15:00:00Z","head":"<64 hex>","seq":1234}`.
  The server accepts only the canonical encoding and only one anchor per
  sensor per hour; a different anchor for a logged hour is refused.
* **Checkpoint:** [C2SP tlog-checkpoint](https://c2sp.org/tlog-checkpoint)
  in a [C2SP signed note](https://c2sp.org/signed-note), origin
  `metrics.aiaiowe.uk/ce-log/v1`, Ed25519. A new checkpoint every 5
  minutes while the tree grows.
* **Cosignature:** [C2SP tlog-cosignature](https://c2sp.org/tlog-cosignature)
  v1, made with the sensor's enrolment key under the name
  `aiaiowe-witness-<16 hex>`, derived from the key, so it names neither the
  sensor nor the tenant.

## API (metrics server)

| | |
|---|---|
| `GET /log/v1/key` | the log's verifier key (vkey) |
| `GET /log/v1/checkpoint` | latest signed checkpoint |
| `GET /log/v1/checkpoint/cosigned` | newest checkpoint with witness cosignatures, all of them |
| `GET /log/v1/proof/inclusion?index=I&size=N` | `{"proof":[base64…]}` |
| `GET /log/v1/proof/consistency?old=M&size=N` | `{"proof":[base64…]}` |
| `GET /log/v1/leaves?start=S&count=C` | leaf hashes, at most 1024 |
| `POST /v1/log/anchor`, `POST /v1/log/cosign` | sensor only; signed like an egress upload but over `aiaiowe-log-v1\n<sensor>\n<ts>\n<sha256(body)>`, so an upload signature can never be replayed here |

## The witness (sensor)

On whenever the sensor is enrolled (`tlog.disabled` turns it off). Every 5
minutes, `internal/tlog.Witness`:

1. once per hour, anchors the evidence head (after flushing the log to disk);
2. fetches the checkpoint and checks the log's signature, with the key
   pinned in `tlog.log_key`, else the one built into the release
   (`internal/tlog/keys.go`), else, for another log server, the key it saw
   first;
3. checks the checkpoint extends the last one it accepted (consistency
   proof). A smaller tree is a **rollback**, a different root for the same
   size or a failed proof is a **split view**: the witness records the
   finding, **stops cosigning for good**, and tells you to investigate;
4. proves each of its own pending anchors is included and writes a receipt
   (`tlog-receipts.jsonl`: anchor, index, signed checkpoint, proof) that an
   auditor can check offline: `aiaiowe-sensor verify-receipts -config …`;
5. cosigns the checkpoint.

Findings (`aiw.log.split_view`, `aiw.log.rollback`, `aiw.log.key_changed`,
`aiw.log.bad_signature`, `aiw.log.not_included`) go to the local evidence
log and the sensor's error log. They are not in the egress contract yet, so
they do not reach the dashboard or SIEM; that comes with egress v5.

## Check it yourself

`internal/tlog` is the whole verifier and witness: about 1,000 lines, standard library
only, tested against a naive RFC 9162 tree for every size up to 70. The
server's implementation is closed source; it does not need to be trusted,
because every claim it makes is checked by this code.

## Limits (v1)

* The key for `metrics.aiaiowe.uk` is built into the sensor since v0.5.0, so it
  is covered by the release signature. For any other log server it is trust on
  first use unless `tlog.log_key` is set.
* The log key was replaced on 2026-12-22, before launch, because backups held a
  copy of it. The old key (`24060e3c`) verifies old receipts only, up to tree
  size 15. That is a limit, not full protection: whoever holds the old private
  key could still sign a false tree of 15 or fewer entries, so treat an old
  receipt as weaker evidence than a new one. Replacing the key again needs a sensor release: until a sensor has
  it, it reports `aiw.log.bad_signature` and does not cosign.
* Witnesses gossip only through the log server: a server that partitions
  customers for ever, never letting their views meet, is caught only when a
  sensor compares with an outside copy. Planned: publish cosigned
  checkpoints to an independent witness network and to the build log.
* Not yet threshold-encrypted: the evidence itself stays plaintext on the
  developer's machine, as before.
