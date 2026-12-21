# Cutting a release (maintainers)

A release is two signatures by a human with a hardware key, around one CI
build that must reproduce byte for byte.

1. **Tag.** On an up-to-date `main`: `git tag -s vX.Y.Z -m vX.Y.Z && git push origin vX.Y.Z`
   (root key, PIN and touch).
2. **CI builds a draft.** `release.yml` checks signed history and the signed
   tag, builds every platform twice (`repro-check`), signs `SHA256SUMS`
   keylessly with Sigstore, attaches build provenance, and creates a
   **draft** release with the binaries, `install.sh`, `uninstall.sh`,
   `SHA256SUMS` and the Sigstore bundle.
3. **Maintainer rebuilds and signs.** `release/sign-release.sh vX.Y.Z`
   downloads the draft, re-checks the tag signature, rebuilds the tag in a
   clean worktree, refuses to go on unless the local `SHA256SUMS` equals
   CI's, then signs it with the root key (`ssh-keygen -Y sign -n
   aiaiowe-release`, PIN and touch), uploads `SHA256SUMS.sig` and publishes.

`install.sh` trusts only `SHA256SUMS.sig`. A compromised CI run can make a
draft but cannot publish an installable release, and a compromised
maintainer machine cannot sign bytes that differ from CI's public build
without the mismatch being visible in the Sigstore log.

Key rotation: `release/release_signers` and the copy embedded in
`install.sh` must equal the root keys in `trust/allowed_signers`
(`go test ./release/` fails otherwise). Rotate them in the same pull request
as `trust/`.
