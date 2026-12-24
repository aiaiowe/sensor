# Contributing

Thanks for looking. Two rules before you open a pull request.

1. **Contributor licence agreement.** AIAIOWE is dual licensed (AGPL-3.0-only and a commercial licence). To keep that possible, every contributor signs the [CLA](CLA.md), which lets AIAIOWE relicense their contribution and promises that the community edition stays AGPL. You sign by adding your line to `.github/cla/signatures.txt` in a commit you authored; the `cla` check on every pull request looks for it. The CLA is a draft pending legal review: until its status notice is removed, outside pull requests are not merged.
2. **Security-critical changes come with their threat-model update.** If your change touches the egress contract, the failure policy, the evidence log or the release chain, update `docs/threat-model.md` and `docs/schema.md` in the same pull request.

Other expectations: Go standard library only (a new dependency needs a threat-model entry), `make test deps-check license-check` passes, `gofmt` clean, and every new Go or shell file starts with the two SPDX lines the others carry. If an AI system helped write the change, say so in the pull request.

How we review our own changes, and when an agent has to stop and ask, is in [docs/reviewing.md](docs/reviewing.md) and [AGENTS.md](AGENTS.md).

Report vulnerabilities privately; see [SECURITY.md](SECURITY.md).
