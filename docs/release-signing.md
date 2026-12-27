# Release and rules signing

Kunato verifies two kinds of detached minisign signatures with public keys
embedded in the binary:

| Artifact | Signature | Verified by |
| --- | --- | --- |
| `dist/rules.yaml` | `dist/rules.yaml.minisig` | `rules_update` (daemon and `kunato update-rules`) |
| `install.sh` | `install.sh.minisig` | `kunato upgrade` before the script runs as root |
| `SHA256SUMS` | `SHA256SUMS.minisig` | `kunato upgrade`/the installer when they check downloads |

The trust store lives in `src/trust.rs`. Signing keys never enter the
repository, the build, or CI.

| Key id | Purpose | Added |
| --- | --- | --- |
| `20760B594385E3BB` | release assets | 2026-11-01 |
| `173A1541FCAE2A26` | managed rules | 2026-11-01 |

Both keys are password-protected and live under `~/.config/kunato/keys` on the
signing machine. Record a key id here when a key is added or retired.

## Why minisign

Minisign produces a small Ed25519 signature file next to the artifact, has an
offline-friendly CLI, and allows the verifier to be a few hundred lines with
`aws-lc-rs` (already a dependency). Ed25519 keeps the implementation simple; the
trade-off is that a key file exists on the signing machine while a signature is
being produced (see "Limits" below).

Both variants minisign produces are accepted: plain Ed25519 over the file
(`Ed`) and the prehashed form (`ED`). `minisign -S` uses the prehashed form by
default, hashing the artifact with BLAKE2b-512 first; the digest is implemented
in-tree because `aws-lc-rs` does not expose it. When a signature carries a trusted
comment, its global signature is verified too: rule updates use the signed
timestamp to reject a replay of an older rule set, and `kunato upgrade` verifies
the signed `release:<tag> file:<asset>` binding and timestamp against the target
tag resolved from `SHA256SUMS` (enforcing anti-downgrade even on default
`latest` upgrades unless `--allow-downgrade` is given), then fetches
`install.sh` from that pinned tag URL and passes `--version <tag>`. A release
installer must consume the `KUNATO_VERIFIED_SHA256SUMS` handoff;
`kunato upgrade` refuses a historical installer that would re-download checksums
from the same origin instead.

## Generate the keys

Install the CLI first (Ubuntu/Debian):

```sh
sudo apt-get update
sudo apt-get install -y minisign
```

Then create the key pairs:

```sh
scripts/generate-signing-keys.sh          # ~/.config/kunato/keys
```

This creates `release.key`/`release.pub` and `rules.key`/`rules.pub`, each
protected by its own passphrase. Keep the private keys out of the repository
and back them up (see [Backups](#backups)); only the public keys are pasted into
`src/trust.rs`:

```rust
pub const RELEASE_KEYS: &[&str] = &["untrusted comment: minisign public key ...\nRWQ..."];
pub const RULES_KEYS: &[&str] = &["untrusted comment: minisign public key ...\nRWQ..."];
```

Rebuild after editing the lists. While a list is empty the corresponding check
is skipped with a warning; once a key is listed, a missing or invalid signature
fails closed (the current rules are kept and
`kunato_rules_signature_failure_total` is incremented).

List the **current and the next** key in each array so rotation works without a
window in which old installs reject new signatures.

## Sign

Rules (daily, after `scripts/update-dist-rules.sh`):

```sh
scripts/sign-artifact.sh ~/.config/kunato/keys/rules.key dist/rules.yaml
git add dist/rules.yaml dist/rules.yaml.minisig
```

Release (manual, at release time):

```sh
scripts/sign-artifact.sh ~/.config/kunato/keys/release.key install.sh
scripts/sign-artifact.sh ~/.config/kunato/keys/release.key SHA256SUMS
gh release upload vX.Y.Z install.sh.minisig SHA256SUMS.minisig
```

`dist/rules.yaml.minisig` must be committed together with the rule set: the
updater fetches `<rules url>.minisig` and verifies it over the downloaded bytes.

## Repository protections

- `Protect Main Branch` ruleset: blocks deletion and non-fast-forward updates
  of `main`; direct pushes are still allowed so the scheduled workflow can
  publish rules.
- `Protect release tags` ruleset: blocks deletion and movement of `v*` tags.
- `.github/CODEOWNERS` marks the workflows, signing scripts, `src/signing.rs`,
  and `src/trust.rs` for maintainer review. Review cannot be *required* while
  the repository is owned by a single user: GitHub rejects the GitHub Actions
  app as a bypass actor for user-owned repositories, and without a bypass a
  PR-only rule would block the unattended nightly push. Enforcing review needs
  either a second reviewer account (and a manual daily approval) or a
  credential-based bypass that defeats the purpose for that credential.
- The `rules-signing` environment only permits deployments from `main`, so a
  workflow on another branch cannot read the signing secrets.

## Continuous integration

The daily CVE workflow signs the regenerated rule set itself. The rules signing
key (and only that key) is stored in the `rules-signing` GitHub environment:

| Secret | Contents |
| --- | --- |
| `RULES_SIGNING_KEY` | the password-protected minisign secret key file |
| `RULES_SIGNING_PASSPHRASE` | its passphrase |

The job installs `minisign`, writes the key to `$RUNNER_TEMP` with mode `0600`,
pipes the passphrase on stdin (minisign falls back to stdin when there is no
terminal), signs `dist/rules.yaml`, and shreds the key in an `EXIT` trap. It
signs only when `dist/rules.yaml` changed; otherwise the committed signature is
kept. The job then verifies the signature it wrote against the embedded rules
key, so an unsigned or stale rule set fails before anything is pushed. The
`verify` job does not run `the_committed_rules_signature_is_valid`: it
necessarily holds a regenerated, unsigned candidate, so that test would fail for
every changed rule set before the policy and black-box gates run. The test still
runs in normal CI on the committed pair.

Build and test steps run in a separate read-only `verify` job. The signing job
runs only the checkout, artifact download, regeneration, policy check, minisign,
and the scoped commit; it has no cargo command, so a dependency build script
cannot write a file that the `git add` would inherit. It stages only the rule
artifact and corpus paths, fails on any other tracked or untracked change, and
accepts only a byte-prefix append to `blocked.txt` and `allowed.txt` (a byte
comparison against `HEAD`, so a diff git classifies as binary cannot hide a
deletion). The black-box suite runs
against the exact `dist/rules.yaml` that is signed, and
`scripts/check-rules-policy.py` rejects an enabled ALLOW category and every
rule-level ALLOW; a disabled ALLOW category needs a reviewed entry in
`.github/rules-policy-allowlist`. The policy gate also rejects a file whose
line model the runtime parser does not share: only LF/CRLF and ASCII
indentation are accepted, so a Unicode line separator, Unicode whitespace, or a
bare carriage return cannot move a category across the scan. Signing happens
only after those gates pass.

`scripts/check-rules-config-unchanged.py` requires every line outside the
categories block of `rules.example.yaml` to stay byte-identical to `HEAD`. The
agent may author rules, but a runtime setting such as `sandbox: { mode: off }`
or `protection.enabled: false` must not ride along with a signed rule set.

The environment has no protection rules so the scheduled run stays unattended.
The compensating controls are: repository write access, required review for
`.github/workflows/**` via CODEOWNERS, SHA-pinned actions, the smallest workflow
permissions, and push notifications for `main`.

**Residual risk:** anyone who can write to the repository and modify a workflow
can make the job sign arbitrary rule sets. Rotate the key on any suspicion:
generate a new pair, add its public key to `RULES_KEYS`, release, update both
secrets, and remove the old key after installs have upgraded. A key change makes
installs older than that release stop receiving rules (they keep their current
set), so announce the rotation with the release.

## Rotation

1. Generate the next key pair and add its public key to the matching list.
2. Release a binary containing both keys.
3. Sign with the new key (and, during the transition, both keys) until installs
   on the previous release have had time to upgrade.
4. Remove the retired key from the list in a later release; record its key id in
   the release notes.

## Backups

The private keys are passphrase-protected, so a stolen backup is not directly
usable, but a lost key cannot be recovered from GitHub (environment secrets are
write-only). Follow [signing-key-backup.md](signing-key-backup.md) for the
archive command, the three storage locations, the yearly restore test, and the
rotation rules.

## Release checklist

A release that ships a binary with embedded keys must publish signatures, or
installs on that binary will refuse to upgrade (a missing signature is a hard
failure when keys are configured):

1. `scripts/sign-artifact.sh ~/.config/kunato/keys/rules.key dist/rules.yaml`
   and commit `dist/rules.yaml.minisig` (before or with the rules change).
2. After the release workflow publishes the assets, sign and upload the two
   release signatures. `install.sh` and `SHA256SUMS` are **release assets**, not
   repository files (`scripts/install.sh` is the source of the first; the
   second is built by the workflow), so the helper reads `install.sh` from the
   tag and downloads `SHA256SUMS`:
   ```sh
   scripts/sign-release.sh vX.Y.Z
   ```
   The Release workflow attests `SHA256SUMS` with GitHub build provenance
   (`actions/attest-build-provenance`). The signer resolves the tag commit via
   `git rev-parse --verify "${tag}^{commit}"`, runs
   `gh attestation verify SHA256SUMS --repo <owner>/<repo>` pinned with
   `--signer-workflow <owner>/<repo>/.github/workflows/release.yml`,
   `--source-ref refs/tags/<tag>`, `--source-digest <commit>`, and
   `--deny-self-hosted-runners`, and refuses to sign when the checksum file was
   not produced by that exact tag's release workflow; it also validates the
   file's shape (64-digit digests and
   `kunato-vX.Y.Z-<target>-unknown-linux-musl.tar.gz` names) before signing each
   asset with a release-bound trusted comment
   (`release:vX.Y.Z file:<asset> timestamp:...`). `--allow-unattested` exists
   only for a historical release that predates the attestation, and still
   applies the shape checks.
   The manual equivalent, in a scratch directory, must run the same
   verification:
   ```sh
   dir=$(mktemp -d)
   commit=$(git rev-parse --verify "vX.Y.Z^{commit}")
   git show vX.Y.Z:scripts/install.sh >"$dir/install.sh"
   gh release download vX.Y.Z --pattern SHA256SUMS --dir "$dir"
   gh attestation verify "$dir/SHA256SUMS" --repo hiroeorz/kunato \
     --signer-workflow hiroeorz/kunato/.github/workflows/release.yml \
     --source-ref refs/tags/vX.Y.Z --source-digest "$commit" \
     --deny-self-hosted-runners
   scripts/sign-artifact.sh ~/.config/kunato/keys/release.key "$dir/install.sh" \
     "release:vX.Y.Z file:install.sh"
   scripts/sign-artifact.sh ~/.config/kunato/keys/release.key "$dir/SHA256SUMS" \
     "release:vX.Y.Z file:SHA256SUMS"
   gh release upload vX.Y.Z "$dir/install.sh.minisig" "$dir/SHA256SUMS.minisig"
   ```
3. Sanity-check with the new binary: `kunato update-rules --config ...` against
   the published rules must report the signature as valid.

## Limits

- A freshly installed host still trusts TLS for the first `curl | sudo sh`;
  there is no verifier to bootstrap with. The signature protects upgrades and
  rule updates, not the very first download.
- `install.sh` cannot verify signatures without a Kunato binary; when it is
  re-run on an existing install it can use that binary, otherwise it relies on
  TLS and the checksum.
- Minisign has no token or agent support, so the key is in memory for the
  moment a signature is produced. Keep the signing machine minimal and sign
  only what is about to be published.
- A rules URL that uses plain HTTP (only accepted for loopback, the documented
  development path) requires `rules_update.allow_unsigned: true`, skips the
  signature check, and logs every unsigned install; without the opt-in the
  configuration is rejected. HTTPS rules URLs enforce the signature. An
  unsigned update never clears an existing signed-timestamp replay floor.
