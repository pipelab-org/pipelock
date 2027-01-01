# `pipelock update`

Update Pipelock to the latest verified release (alias: `pipelock upgrade`).

`pipelock update` checks GitHub Releases for a newer build, downloads the
archive for the current OS/architecture, verifies it, and replaces
the running binary in place using the platform procedure below. The previous binary is saved next to the new one
as `<binary>.bak` so a bad update can be rolled back.

The command is **fail-closed**: any failure in the verification chain aborts
the update and leaves the installed binary untouched.

## Usage

```bash
pipelock update              # interactive update to the latest release
pipelock update --check      # report current vs latest; change nothing
pipelock update --yes        # update without the confirmation prompt
pipelock update --version v3.1.0   # install a specific release tag
pipelock update --rollback   # restore the previous binary from <binary>.bak
pipelock update --json       # machine-readable status
pipelock update --insecure-skip-signature   # deprecated no-op (native signature verification is always required)
```

## Flags

| Flag | Description |
|------|-------------|
| `--check` | Report the current and latest versions and whether an update is available. Makes no changes. Exits 0 on a successful check. |
| `--version <vX.Y.Z>` | Target a specific release tag instead of the latest. |
| `--yes`, `-y` | Skip the interactive confirmation prompt. |
| `--rollback` | Restore the previous binary from the `.bak` backup saved by a prior update. |
| `--json` | Emit machine-readable JSON status (consistent with `doctor` / `keys`). |
| `--insecure-skip-signature` | **Deprecated no-op**, kept for backward compatibility. Native Ed25519 verification of the signed release manifest is always required; this flag no longer relaxes any check. |

## Preview builds

A Stable install follows Stable releases only. It is never offered a [Preview](../guides/preview-builds.md), and naming one with `--version` stops with a link to the guide. Stable binaries don't trust the Preview key, so they couldn't install it anyway.

An install that is already a Preview follows whichever is newest, the next Preview or a Stable release, and trusts both keys. Human output labels versions `(Preview)` or `(Stable)`. Other prereleases named with `--version` show `(Prerelease)`. Once it installs a Stable release it is a Stable install again.

## Verification chain

Every step below must succeed; **any failure aborts the update with the
installed binary unchanged**:

1. **Resolve the release.** Fetch `releases/latest` (or `releases/tags/<tag>`
   with `--version`) from the GitHub API for `luckyPipewrench/pipelock`. A
   Preview without `--version` reads the release list and takes the newest
   Preview or Stable release instead. The
   HTTP client honors `HTTPS_PROXY` / `HTTP_PROXY` from the environment, so the
   updater works inside a contained Pipelock deployment.
2. **Publisher authenticity (native, mandatory).** Download the signed release
   manifest (`release.json` + `release.json.sig`) and verify its Ed25519
   signature against the release keyring embedded in the running binary at build
   time (`RELEASE_KEYRING_HEX`). This check is **always required** and runs
   **before** any download is trusted; a missing, malformed, or wrong-key
   signature aborts the update. The manifest's tag must also match the resolved
   release.

   A build that carries post-quantum release keys needs a second signature
   too, described in [Post-quantum release signatures](#post-quantum-release-signatures).
3. **Integrity, anchored by the signed manifest.** Download `checksums.txt` and
   require it to agree with the digests in the verified manifest; download the
   release archive (`pipelock_<version>_<os>_<arch>.tar.gz`, or `.zip` on
   Windows), compute its SHA256, and require an **exact match** to the entry in
   `checksums.txt`. Any mismatch aborts the update.
4. **Optional cosign cross-check.** If a `cosign` binary is on `PATH`, also run
   `cosign verify-blob` against `checksums.txt.sig`/`checksums.txt.pem`, pinned
   to the GitHub Actions OIDC issuer
   (`https://token.actions.githubusercontent.com`) and the release workflow
   identity for the target tag. Two exact identities are accepted: the
   `luckyPipewrench/pipelock` release workflow and the same workflow under
   `pipelab-org/pipelock`, where the repository is moving. A Preview tag accepts
   only `pipelab-org/pipelock`'s Preview workflow on `main`. No pattern is
   accepted. If cosign is present and rejects the signature under every
   accepted identity, the update **aborts**. If cosign
   is **absent**, this step is skipped — it is a secondary ecosystem check, not
   the publisher-authentication path, so its absence is **not** a bypass (native
   verification in step 2 already proved authenticity).
5. **Extract.** Extract only the `pipelock` binary from the archive into a temp
   file in the **same directory** as the target binary (so the final rename is
   atomic on one filesystem). Archive entries are validated: any entry with a
   `..` traversal segment or an absolute path is rejected (zip-slip /
   tar-traversal protection).
6. **Install.** Back up the current binary to `<binary>.bak` (overwriting any
   prior backup), then install the verified temp binary. Once the backup is
   copied, it contains the binary from this attempt even if replacement fails;
   the older backup is no longer retained. Verification failures, a busy update
   lock, and retained recovery state are rejected before this backup rotation.
   On Linux and macOS, renaming over a running executable is allowed, and a
   failed rename leaves the original untouched.

   Update, rollback, and cleanup share an exclusive lock; an update that
   encounters a busy lock stops before changing the binary or its backup. The
   `<binary>.pipelock-update.lock` file remains between runs and must not be
   deleted while a command is running. On Linux and macOS, a filesystem
   that doesn't support locks doesn't stop an update, so run only one at a time
   there.

   Windows cannot delete a running executable but can rename it. There the
   updater moves the running image into a recovery directory named
   `<binary>.pipelock-update`, then moves the verified binary into place. These
   are two renames, not one atomic step. If the second fails, the original is
   moved back; the error states whether the original is intact, restored, or
   needs manual recovery and where the saved image is. The next start of the
   new binary removes the recovery directory once it can prove it holds only
   the files the updater recorded; anything else is kept, with a warning. If
   the process or machine stops between the two renames, the binary is missing:
   move `previous.exe` from the recovery directory back, or copy `<binary>.bak`
   into place.
   A retained recovery directory blocks the next update before it changes
   `<binary>.bak`. Rollback can reuse a valid retained directory when the backup
   matches the recorded original. It keeps `previous.exe` and moves the updated
   image to the fixed `replaced.exe` slot before restoring the backup. Both
   images may stay mapped by running processes; neither is overwritten. Repeated
   rollback uses the same state. Cleanup verifies both images against the
   original record; later startups retry after the processes exit. Malformed records,
   changed images, or unknown entries block rollback and remain for inspection.
   If rollback stops between its two renames, restore `replaced.exe` to the
   missing binary path to keep the updated version, or copy `<binary>.bak` to
   restore the original. After confirming the installed binary works, stop
   processes still running either saved image before removing the directory;
   Windows won't delete an image while a process maps it. `<binary>.bak` is
   never touched by cleanup.

### Authenticity model (native vs cosign)

Publisher authenticity is proven by the **native Ed25519 verification of the
signed release manifest** (step 2), which is mandatory and needs no external
tools — the trusted public keyring is embedded in the binary at build time. The
`cosign` cross-check (step 4) is an **optional** secondary ecosystem signal: if
`cosign` is present it must pass, and if it is absent it is simply skipped.
Cosign absence is **not** a downgrade and **not** a bypass, because native
verification has already authenticated the release before any binary is touched.

The `--insecure-skip-signature` flag is a **deprecated no-op** retained only for
backward compatibility; it does not relax native verification or any other
check.

`pipelock version` reports whether the embedded release keyring is usable. `available (embedded keyring)` means every key parses; it doesn't prove the binary is official or that a particular release will verify. An absent or malformed keyring is reported as unavailable. `pipelock --version` prints the short version line.

Source builds without embedded release verification keys cannot authenticate an update and are refused. Install an official release, or update manually after verifying the release archive using the [download and attestation verification instructions in the README](../../README.md#quick-start). Custom builds that embed a valid keyring can verify releases signed by those keys. A malformed keyring is always rejected; neither an optional cosign check nor a checksum replaces native release-manifest verification in `pipelock update`.

> **Upgrading from a pre-3.0.0 binary:** releases before 3.0.0 used a
> cosign-only verification path and had no embedded release keyring, so a stock
> pre-3.0.0 binary running `pipelock update` follows that older path. The
> mandatory native-manifest verification described here applies once you are
> running 3.0.0 or later.

## Post-quantum release signatures

A future quantum computer could forge Ed25519 signatures. A build can carry a
second set of keys, for ML-DSA-87 ([FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)),
and then needs both signatures on every release. If either one is missing or
wrong, the update stops and the installed binary stays as it was.

`pipelock version` prints `post-quantum release signature: required (ML-DSA-87)`
on a build that does this. If it prints `unavailable` there, the build's ML-DSA
keys are damaged and updates are refused. A build that prints no such line checks
only the Ed25519 signature. `--json` reports the check as `mldsa_signature_verified`.

- The installed binary decides. A downloaded release can't turn the check off.
- The second signature is its own file, `release.json.mldsa`. Older versions
  ignore it, so they can still update.
- A build that needs both signatures can't use `--version` to install a release
  that has only one. Use `--rollback`, or install that release by hand.

An install that needs both signatures keeps a small file beside the binary,
`<binary>.pipelock-trust.json`. It holds the newest version the install has
accepted and any release keys that were withdrawn. The file matters after a
rollback, because the older binary may still trust a withdrawn key:

- A withdrawn key stays refused.
- `pipelock update` won't pick a release older than one already accepted. If you
  want that release, name it with `--version`. It still needs both signatures.
- If the file is damaged, updates stop and the message names it. Restore it, or
  delete it to go back to the keys built into the binary. `--rollback` still
  works.

Withdrawn keys are listed in the signed `release.json`. An install learns about
one when it verifies a Stable release that lists it, so an install that never
updates never hears. A Preview release can't withdraw a key.

Rolling back to a build that checks only Ed25519 gives up the second check until
the next update. The command warns when that may be the case.

## Rollback

`pipelock update --rollback` restores `<binary>.bak` over the current binary
using the same replacement as an update (the Windows recovery directory
applies here too). If no backup exists, it reports a clear error.

## Privileged install paths

Before making any change, the updater checks that the target binary's
**directory** can accept the temp-write-and-rename it uses to apply the update.
It probes the directory because that is what the atomic replace actually
requires; a writable binary in a non-writable directory could not be replaced
anyway. If Pipelock is installed to a root-owned location (for example
`/usr/local/bin`), the update aborts early with a message to re-run with
appropriate privileges (for example via `sudo`). This permission check happens
before installation starts.

## Unsupported platforms

If there is no published archive for the current OS/architecture, the command
reports a clear error and makes no changes. Supported targets follow the release
matrix (Linux and macOS on amd64/arm64; Windows archives are `.zip`).
