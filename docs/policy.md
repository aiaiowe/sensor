# Organisation policy (`aiaiowe.policy.v0`)

Status: v0, 2026-12-21. Code: [`internal/orgpolicy`](../internal/orgpolicy), [`internal/mcpcfg`](../internal/mcpcfg). Threats: T61 to T66 in [threat-model.md](threat-model.md).

A paid-tier customer's admins write one policy for their whole firm in the AIAIOWE dashboard. Every sensor in the tenant pulls it, verifies it, and enforces it through its own rules engine and through Claude Code's managed settings. The model follows Google Santa's sync server: the server proposes, the endpoint verifies and enforces.

The format, the verifier and the enforcement are open (this repository). The policy service and editor are part of the hosted product.

## What a policy can say

| Section | Controls | Verbs |
| :- | :- | :- |
| `packages` | npm, PyPI, Go, Cargo and RubyGems packages by name or npm `@scope`, with optional version ranges; `default` for unlisted packages; `intel_exceptions` to lower one intel indicator to `ask` until a date | `deny`, `ask`, `record`, `none` |
| `mcp` | MCP servers by URL glob or exact command line, never by the label a user gave them; `default` for unlisted servers | `deny`, `ask`, `record`, `none` |
| `rules` | `overrides` for sensor rules, `egress_allow`, extra `protected_branches` | as in `sensor.json` |
| `claude_code` | `permissions.deny`, disabling bypass-permissions mode, `strictKnownMarketplaces` | delivered as managed settings |

There is no `allow` verb anywhere. A policy can make the sensor stricter or quieter about what the organisation chose to list; it can never grant a tool permission. `mode: "monitor"` (the default for the first 14 days of a new customer) turns every `deny` and `ask` into `record`, so admins can see what a policy would do before it bites.

Matching rules:

1. The strictest matching entry wins. `default` applies only when no entry matches. An `mcp` section without a `default` leaves the servers it does not list with the sensor's own rule: denied unless it is [the Claude app's own](detection.md#the-claude-apps-own-servers), or the local `mcp_approved` names it (`name`, or `source:name` such as `user:github`, which a repository's server of the same name does not match). So a server list alone can add decisions but never switches that rule off; only an explicit `default` does.
2. A version range is checked only when the command names an exact version. An entry with a range that cannot be checked counts at most as `ask`: the sensor will not deny `npm install foo` because some versions of `foo` are listed.
   A file such as `package.json` often names a range (`^4.17.21`). If that and the entry's range share no version, the entry does not match. If they share some, it counts at most as `ask`.
3. Ranges use `||`, comparators `< <= > >= = == !=` joined by commas or spaces, and `*`. Caret, tilde and `x` wildcards are refused because ecosystems disagree on them. Ordering understands semver pre-releases and PEP 440 `dev`, `a`, `b`, `rc` and `post`.
4. MCP servers are resolved from the label in the hook call to their real URL or command, in Claude Code's order: `managed-mcp.json`, `~/.claude.json` project entry, `.mcp.json` walking up from the working directory, then user scope. A server that cannot be resolved is treated as unlisted. Claude Code's documentation says `serverName` "is not a security control"; this is why.

## Precedence

Highest first:

1. **Floor rules** (destructive Bash, disk wipe, pipe-to-shell, secret paths and secrets in tool input, endpoint redirect and active spoofing). No policy and no local setting can lower them.
2. **Intel and policy rules** (`aiw.intel.*`, `aiw.policy.*`). A policy cannot override these by rule ID; it lowers a single intel `deny` only through `intel_exceptions`, which expire.
3. **The policy's own entries.**
4. **Local `sensor.json`**, which may only tighten once a policy is in force: `egress_allow` comes from the policy alone, protected branches are the union of both, a local override applies only if it is stricter, `scripts_off`, `app_links_off`, `old_images_off`, `outside_text_off` and `own_mcp_servers` are ignored, and local `mcp_approved` names are ignored when the policy sets an `mcp.default`.
5. **A developer's [remembered hosts](known-hosts.md)**, which count only while `aiw.egress.unknown_host` is `ask`: the policy has then left the question to the person. Set it to `deny` and remembered hosts are ignored. The same holds for [owners of repositories](git-owners.md) and `aiw.egress.git_owner`, and for [test targets](live-changes.md#test-accounts-and-clusters) and `aiw.bash.live_change`.

## Trust chain

```
aiaiowe-root-1 (YubiKey, PIN + touch)
  └─ delegation.json        namespace aiaiowe-policy-delegation, serial, expiry, online key list
       └─ policy.json       namespace aiaiowe-policy, signed by an online KMS key
            └─ approvals.json  WebAuthn assertions by the customer's admins (threshold)
```

A policy is used only if all of these hold, checked in this order:

1. The delegation verifies against a root key in `internal/orgpolicy/roots.allowed_signers` (the same keys as the intel roots, a different namespace), is unexpired, and its serial is not lower than the last one accepted.
2. `policy.json` is signed by a key the delegation names.
3. The tenant matches this sensor's `tenant_id`; the policy validates; its lifetime is at most 90 days; its serial is not lower than the last accepted.
4. The admin set matches the one pinned in `state.json` (first use, or `policy.admin_pin` set at install). A policy that changes the admin set needs approvals from the old set **and** the new set.
5. At least `threshold` distinct admin passkeys approved it. Each assertion's challenge is SHA-256 of the exact `policy.json` bytes; it must be type `webauthn.get`, from the pinned origin, not cross-origin, with the pinned RP ID hash and both user-present and user-verified flags. ES256 and EdDSA are accepted.
6. The rules engine accepts it (`rules.CheckPolicy`), for example no override of a floor rule.

So AIAIOWE alone cannot push a policy to a customer: the online key countersigns, but the customer's passkeys decide. A stolen admin passkey alone cannot either: it needs the online signature.

An expired policy is never accepted new. The policy already in force is kept after it expires (marked stale, finding `aiw.policy.stale`) rather than dropping to no policy. A policy that fails any check is discarded with finding `aiw.policy.invalid` and the one in force stays.

When a new policy comes into force, the sensor works out what it changes from the one it replaces, from the signed document itself, and marks every change that lets through something the old policy stopped. The list, the policy's serial and its SHA-256 go to the log, to local evidence (finding `aiw.policy.changed`), and to the person at the machine with their next prompt (weaker changes first, up to 20 lines; evidence has all of them). Policy text in the list is quoted and stripped of control characters. A difference the sensor cannot describe is still reported, as weaker. It is not sent to egress. This does not depend on the policy service describing the policy honestly.

## Sync

```
POST {metrics_url}/v1/policy/sync
X-Aiaiowe-Sensor:    <sensor_id>
X-Aiaiowe-Timestamp: <unix seconds>
X-Aiaiowe-Signature: base64 Ed25519 over
                     "aiaiowe-policy-sync-v1\n<sensor_id>\n<ts>\n<hex sha256(body)>"
{"serial": <serial in force>, "sensor_version": "x.y.z"}
```

Answers: `200` with a bundle `{delegation, delegation_sig, policy, policy_sig, approvals}` (documents base64 so the signed bytes survive), `204` when nothing is newer, `404` when the tenant has no policy. The sensor pulls every `policy.refresh_minutes` (default 5) with up to 10% jitter, using the enrolment key it already has. The service is a courier: everything it sends is verified locally.

On disk (`policy.dir`, default `policy/` beside `sensor.json`):

```
current                    name of the live directory, replaced atomically
state.json                 delegation and policy serials, pinned admin set
policy-<serial>-<random>/  delegation.json(.sig), policy.json(.sig), approvals.json
```

Check a policy by hand:

```
aiaiowe-sensor verify-policy -tenant t_xxxxxxxxxxxxxxxx [-admin-pin <64 hex>] ~/.aiaiowe/policy/policy-7-1a2b3c4d5e6f7a8b
```

## Claude Code delivery (`policyHelper`)

Claude Code runs the program named in the `policyHelper` managed setting at start and every `refreshIntervalMs`. Its output, `{"managedSettings": {...}}`, becomes the session's only managed settings. If the helper exits non-zero, times out, writes more than 1 MiB or writes invalid JSON, Claude Code refuses to start.

The sensor binary acts as the helper when it runs under the name `aiaiowe-policy-helper`, because `policyHelper` takes a path and no arguments. It reads the verified policy from disk (it never talks to the network), merges the organisation keys with the sensor's own hooks, and **always exits 0**: if the config or policy cannot be read or verified it writes the hooks-only settings and a warning on stderr, so a broken policy cannot lock developers out.

Install (macOS or Linux): run the installer once with `-policy-helper`.

```
sh install.sh -policy-helper        # Homebrew: aiaiowe-install -policy-helper
```

It installs the helper at `/usr/local/bin/aiaiowe-policy-helper` and names it in Claude Code's managed settings. Later upgrades and rollbacks replace the helper together with the sensor, after checking that the new one produces valid settings ([upgrade.md](upgrade.md)).

Organisation keys the helper emits: `allowedMcpServers` (by `serverUrl` or `serverCommand`) and `allowManagedMcpServersOnly` when the MCP default is `deny`; `deniedMcpServers`; `permissions.deny`; `disableBypassPermissionsMode`; `strictKnownMarketplaces`. In monitor mode no MCP keys are emitted. A key that would collide with one the sensor sets is refused.

## Egress

Egress schema v5 adds four rule IDs: `aiw.policy.package`, `aiw.policy.package_unlisted`, `aiw.policy.mcp`, `aiw.policy.mcp_unlisted`. Package names, server URLs, commands and the admin's `reason` stay in local evidence; only the rule ID and action cross to the SaaS. The metrics server must accept v5 before sensors are upgraded.

## Known limits

* URL globs compare scheme and host case-insensitively but do not apply default-port equivalence (`https://h` and `https://h:443` differ).
* `${VAR}` in MCP commands is expanded with the sensor's environment, which can differ from the developer's shell.
* A process running as the same user can delete the policy directory and `state.json` (rollback to an earlier policy or to none). This is the same boundary as the intel feed; the kernel layer and managed settings owned by root are the controls.
* Packages are checked in install commands, and in manifests and lockfiles when the agent changes them. [What it does not see](packages.md#what-it-does-not-catch).
