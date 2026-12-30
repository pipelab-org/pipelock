# Self-Update Signing Key Custody

Pipelock self-update verification requires a native signed `release.json`
manifest before any downloaded binary is installed. That preserves offline
Ed25519 verification on the client. The remaining release-risk decision is
where the `release.json` private signing key lives.

## Decision

Option A is chosen and implemented for v2.8: CI builds artifacts and publishes
an unsigned `release.json`; the release owner signs that exact manifest offline
and uploads `release.json.sig` as a release asset.

`RELEASE_KEYRING_HEX` remains in CI because it is the public Ed25519 verification
keyring embedded into release binaries. The private manifest signing key is not
referenced by the release workflow.

Development builds of `main` take the same public keys from
[`scripts/public-keys.json`](../../scripts/public-keys.json), because their
workflow also runs on pull requests and reads no secrets. When a public key
changes, change it there too. The release and Preview workflows stop while the
two differ.

## Current Signing Custody

The private manifest signing key is kept off persistent host storage and loaded
only for the signing operation. This limits persistence but is not an air gap:
a compromised signing host could still access key material while it is in use.
A non-exportable hardware-backed key is the preferred next hardening step; the
current signer can read key material from standard input so it does not appear
in the process argument list.

## Preview Key Custody

[Preview builds](../guides/preview-builds.md) are signed by a different key. It is
held by GitHub Actions in the `preview-release` environment, which accepts only
`main`, so Previews can go out without a person signing each one.

That makes it easier to steal than the Stable key, so it is worth less:

- Stable binaries embed only the Stable keyring. They refuse anything the
  Preview key signed, even when the user names the tag.
- Preview binaries embed the Preview key and then the Stable keyring, so a Preview
  can move to a Stable release. They accept a Stable version only when a Stable key
  signed it.
- The Preview workflow stops if the Stable keyring contains the Preview key, or if
  the Stable keyring accepts the Preview's signature.

Someone who stole the Preview key and could also publish a release here could
offer a bad Preview to Preview users. They could not reach Stable users.

GitHub has no token that can edit only some releases, so the publish job's token
could also change a Stable release's files or which release is latest. Stable
installs would refuse altered files, but downloads could be disrupted. The job
runs only on `main`, after every check, and holds the token for a few minutes.

If it may have leaked:

1. Set the repository variable `PREVIEW_CHANNEL` to `off`.
2. Cancel any Preview run in progress. One that already started publishing doesn't
   read the variable again.
3. Delete the Previews the key signed.
4. Tell Preview users to reinstall from a Stable release and delete the
   `.bak` file next to it. An installed Preview keeps trusting the old key until it
   is replaced, and `pipelock update --rollback` would bring it back.
5. Make a new key. Replace both `PREVIEW_SIGNING_KEY_HEX` in the `preview-release`
   environment and the first key in the repository secret `PREVIEW_KEYRING_HEX`
   before switching the channel back on. Until then new Previews would still trust
   the old one.

## Signing Runbook

1. Download `release.json` from the draft GitHub release. If signing happens on
   a separate offline machine, transfer the manifest there. Only public bytes
   need to cross the boundary: `release.json` in and `release.json.sig` out.

2. Load the release signing key using the designated custody procedure. Remove
   access to it as soon as signing finishes.

3. Sign the manifest:

   ```bash
   read -rsp 'release Ed25519 seed/private key hex: ' PIPELOCK_RELEASE_PRIVATE_KEY_HEX
   echo
   printf '%s\n' "$PIPELOCK_RELEASE_PRIVATE_KEY_HEX" | \
     go run ./cmd/pipelock-release-manifest \
       -sign-only \
       -manifest ./release.json \
       -private-key-stdin
   unset PIPELOCK_RELEASE_PRIVATE_KEY_HEX
   ```

4. If signing happened on a separate offline machine, transfer the generated
   `release.json.sig` off it on removable media. Upload the signature from a
   networked machine to the same release assets as `release.json`.

5. Confirm the release contains both files:

   ```bash
   VERSION="$(jq -er '.tag' release.json)"
   gh release view "$VERSION" --json assets --jq '.assets[].name' | sort
   ```

The client verification path is unchanged: `pipelock update` downloads
`release.json` and `release.json.sig`, verifies the Ed25519 signature against
the embedded public keyring, then checks the archive hash pinned inside the
signed manifest. A release without `release.json.sig` fails closed.
