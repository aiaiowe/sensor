# Contributing

Thanks for looking. Two rules before you open a pull request.

1. **Contributor licence agreement.** AIAIOWE is dual licensed (AGPL-3.0-only and a commercial licence). To keep that possible, every contributor signs a CLA that lets AIAIOWE relicense their contribution. The CLA text is being finalised; until it is published, pull requests from outside contributors cannot be merged.
2. **Security-critical changes come with their threat-model update.** If your change touches the egress contract, the failure policy, the evidence log or the release chain, update `docs/threat-model.md` and `docs/schema.md` in the same pull request.

Other expectations: Go standard library only (a new dependency needs a threat-model entry), `make test deps-check` passes, `gofmt` clean.

Report vulnerabilities privately; see [SECURITY.md](SECURITY.md).
