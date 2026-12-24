# Anthropic endpoint checks

Every prompt, file and tool result Claude Code sends goes to `api.anthropic.com`. Whoever answers on that name gets all of it. This check makes sure, from the developer's machine, that it is Anthropic.

It runs inside `aiaiowe-sensor serve` every 15 minutes, and on demand:

```sh
aiaiowe-sensor endpoints -config ~/.aiaiowe/sensor.json        # table
aiaiowe-sensor endpoints -config ~/.aiaiowe/sensor.json -json  # for MDM or scripts
```

The command exits non-zero when a critical finding stands.

## What can redirect Claude Code

| # | Spoof | How it happens | Check | Rule ID |
| :- | :- | :- | :- | :- |
| 1 | Base URL | `ANTHROPIC_BASE_URL` (or the AWS, Bedrock, Vertex, Foundry variants) in the environment or a settings `env` block. One line, no admin rights, and a prompt-injected agent can write it | Environment and `~/.claude/settings.json` plus managed settings are read; a host that is not Anthropic, a published cloud endpoint, or in `approved_gateways`, or a non-HTTPS URL, is reported. The hook rule stops the agent writing one. A project's own settings file is read before each call ([project-settings.md](project-settings.md)) | `aiw.endpoint.base_url_override`, `aiw.endpoint.redirect_attempt` |
| 2 | Hosts file | A line in `/etc/hosts` (Windows: `drivers\etc\hosts`) | Entries for Anthropic names are reported unless they point inside Anthropic's published ranges | `aiw.endpoint.hosts_override` |
| 3 | DNS | A poisoned resolver, a rogue DHCP-assigned DNS server, a hostile Wi-Fi | `api.anthropic.com`, `claude.ai` and `platform.claude.com` must resolve inside Anthropic's published inbound ranges. Every other Anthropic host must not resolve to a private, loopback or phased-out address | `aiw.endpoint.dns_out_of_range` |
| 4 | TLS interception | A root certificate added to the OS store (malware, a "VPN" app, a developer debugging with mitmproxy), or `NODE_TLS_REJECT_UNAUTHORIZED=0` | The chain is fetched the way Claude Code fetches it (through `HTTPS_PROXY` if set) and checked: name, trusted root, and the CA key pins below | `aiw.endpoint.tls_untrusted`, `aiw.endpoint.pin_mismatch`, `aiw.endpoint.ca_changed` |
| 5 | Trust settings | `NODE_EXTRA_CA_CERTS`, `CLAUDE_CODE_CERT_STORE` changed by the agent | Hook rule asks the user first | `aiw.endpoint.redirect_attempt` |

The ranges come from Anthropic's [IP addresses page](https://platform.claude.com/docs/en/api/ip-addresses) (inbound: `160.79.104.0/23`, `153.61.224.0/22`, `2607:6bc0::/48`) and the hosts from the [Claude Code network requirements](https://code.claude.com/docs/en/network-config#network-access-requirements). Both are compiled into the sensor from [`internal/endpoint/anthropic.json`](../internal/endpoint/anthropic.json). The `endpoints-current` workflow compares that file with both pages every day and fails when they differ, so a range change reaches us as a failed check, not as false alarms on customer machines.

## Pinning: CA keys, never the leaf

| Option | Breaks when | Verdict |
| :- | :- | :- |
| Leaf certificate or leaf key | Anthropic renews (every 90 days or less at public CAs, and shortening to 47 days by 2029 under the CA/Browser Forum ballot SC-081) | Rejected. A pin that breaks on a routine renewal is an outage we would cause ourselves |
| **CA key (SPKI of an intermediate or root)** | Anthropic moves to another CA, or the CA rotates its intermediates without keeping the key | **Used.** Survives every renewal. Configure two or more pins (current intermediate plus its root, or two CAs) so one rotation does not trip it |
| Trust on first use (no pins configured) | Never fails closed | **Default.** The sensor remembers the CA keys it saw per host (`endpoint-state.json`, at most 8) and reports `aiw.endpoint.ca_changed` (severity 50, not critical) when a new chain shares none of them |
| Public roots only | Nothing; also catches nothing that is in the OS store | Baseline: always on, as `tls_untrusted` |

Pins use the RFC 7469 / curl `--pinnedpubkey` format, `sha256/BASE64`. Get the current ones from a clean network:

```sh
aiaiowe-sensor endpoints | grep '^ca pin'
# or with openssl, for one certificate in the chain:
openssl s_client -connect api.anthropic.com:443 -servername api.anthropic.com </dev/null 2>/dev/null \
  | openssl x509 -pubkey -noout | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | base64
```

Pins are never the default in a release: AIAIOWE does not publish pins for Anthropic's chain, because we do not control when Anthropic changes CA. A customer who sets `ca_pins` owns that risk, and `ca_changed` in trust-on-first-use mode gives the same signal without the outage.

## Corporate TLS inspection

Many firms (Zscaler, Netskope, Palo Alto) decrypt outbound TLS. To Claude Code that looks exactly like an attack: a different root, trusted because IT put it in the OS store. The check tells the two apart only if you say which root is yours:

```json
"endpoint": {
  "inspection_cas": ["sha256/<your proxy root's SPKI>"]
}
```

A chain through a declared inspection CA is reported as `aiw.endpoint.tls_inspected` (severity 20, informational): it is a fact auditors want recorded, because the proxy vendor can read every prompt. A chain through any other unexpected CA is a spoof. Without `inspection_cas`, the first check records the proxy's root by trust on first use and later changes are reported, so an inspection rollout shows up once as `ca_changed`.

This is the same reason the sensor does not force `CLAUDE_CODE_CERT_STORE=bundled`. Set `"cert_store": "bundled"` only where there is no inspection proxy: managed settings then make Claude Code trust only the Mozilla set it ships with, so a root added to the OS store cannot intercept it at all. Settings precedence: a value already in the environment Claude Code starts with can win over a settings file, which is why the base-URL check also reads the environment.

## Alert or block

`"on_spoof": "alert"` (default) reports findings to evidence, egress and the SIEM. `"on_spoof": "block"` also raises a spoof alarm while any critical finding stands: `UserPromptSubmit` is blocked and `Bash`, `WebFetch`, `WebSearch` and MCP tools are denied with `aiw.endpoint.spoof_active`, so nothing more is typed into a session whose endpoint is wrong. Read and edit tools carry on. The alarm clears at the next clean check. Critical findings: `dns_out_of_range`, `hosts_override`, `tls_untrusted`, `pin_mismatch`.

This blocks at the hook layer; the sensor is not in the network path. It cannot stop a request Claude Code already sent, and it cannot stop a non-Claude process. The egress proxy (Phase 2) will refuse the connection itself.

## Limits

* **Vantage point.** The sensor resolves and connects from its own process. A spoof aimed only at Claude Code's process (a proxy variable set only in its environment, `LD_PRELOAD`, a per-process resolver) is not seen by the periodic check. The settings checks and hook rules cover the common way in; on Linux the kernel layer's connect reports (`aiw.kernel.unaccounted_connect`) are the planned cross-check, matching Claude Code's actual connections against the published ranges.
* **On-path attacker with a publicly trusted certificate** for `api.anthropic.com` (mis-issuance) passes `tls_untrusted`. CA pins or trust on first use catch it unless the attacker used Anthropic's own CA. Certificate Transparency monitoring is the next layer and runs centrally, not on customer machines.
* **Anthropic's own infrastructure changes.** A new range not yet in the manifest raises `dns_out_of_range` on every customer at once. The daily `endpoints-current` check and default `alert` mode limit the blast radius; customers who choose `block` accept it.
* **Claude Platform on AWS and Google Cloud** endpoints resolve into the clouds' own ranges, so only the name and TLS checks apply to them.

## Configuration

```json
"endpoint": {
  "disabled": false,
  "interval_minutes": 15,
  "on_spoof": "alert",
  "ca_pins": [],
  "inspection_cas": [],
  "approved_gateways": [],
  "skip_tls": false,
  "cert_store": ""
}
```

Findings carry the host, address, issuer and file in local evidence only. Egress gets kind `endpoint_check`, the rule ID and an HMAC of the host name (schema v3).
