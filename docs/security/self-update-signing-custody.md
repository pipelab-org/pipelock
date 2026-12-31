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

## Post-Quantum Release Signature

The client can require a second release signature made with ML-DSA-87. It turns
on when [`internal/release/mldsa_keys.txt`](../../internal/release/mldsa_keys.txt)
lists the keys. It's empty today, because the keys haven't been made. Every build
compiles that file in, so changing a key takes a reviewed commit, and nobody can
switch the check off from the repository settings. The release checks read the
same file. Once it lists keys, they refuse to publish a release without the
second signature.

`release.json` and `release.json.sig` keep their format, because installed
clients accept nothing else. The second signature goes in `release.json.mldsa`.
Each line is `ml-dsa-87:<SHA-256 of the raw public key>:<base64 signature>`. The
signature covers the exact bytes of `release.json` with the FIPS 204 context
string `pipelock release manifest v1`. A file holds up to four lines, so an old,
a new and a recovery key can sign the same release. A client needs a valid line
from one key it trusts.

Before the keys are listed, the release workflow has to publish
`release.json.mldsa`, and both of its promotion checks have to download it. They
fetch only `release.json` and `release.json.sig` today, so they would refuse the
first release that needs both signatures.

Turning it on takes one bridge release. It's signed with Ed25519 as usual, so
every existing install accepts it, and its binary carries the new keyring. From
then on that install needs both signatures. Sign the bridge release with both
keys too, so the same binary can verify it. An install that skips the bridge
still accepts later releases on the Ed25519 signature alone, and picks up the
requirement when it installs one.

Keep a recovery key pair, one Ed25519 and one ML-DSA-87, apart from the routine
pair and list both pairs in the keyrings from the bridge release on. A client
can't learn a key that wasn't in the build it's running.

### Withdrawing A Key

1. Remove the key from `internal/release/mldsa_keys.txt`, or from the Ed25519
   keyring.
2. Add its ID to `cmd/pipelock-release-manifest/revoked_keys.txt`. Get the ID
   with `pipelock-release-manifest -key-id-of <public hex>`. Never remove a line.
   The tool refuses to generate or verify a release that lists a key as withdrawn
   and still embeds it.
3. Sign with the recovery pair, or with a routine key that existing installs
   already trust. A client refuses a release signed only by a key it withdraws.

Installs that haven't updated keep trusting the key. If both algorithms' routine
keys are stolen, whoever has them can sign a release those installs accept, so
publish the recovery release quickly. If only one is stolen, it isn't enough.

### Signing

```bash
pipelock-release-manifest -sign-mldsa -manifest ./release.json -private-key-stdin
```

The key is the 32-byte seed in hex, read only from standard input.
`-gen-mldsa-key` makes a pair. Run it only where the private half will stay.

If the private keys live in a hardware module or a key service, the tool can
prepare the input and check the result:

```bash
pipelock-release-manifest -prepare-signing DIR -manifest ./release.json -mldsa-public-hex HEX
# Sign DIR/ed25519-message.bin with pure Ed25519 into DIR/ed25519-signature.bin.
# Sign DIR/mldsa-mu.bin with ML-DSA-87 as an external mu into DIR/mldsa-signature.bin.
pipelock-release-manifest -attach-signatures DIR -manifest ./release.json -mldsa-public-hex HEX
```

`mldsa-mu.bin` is the 64-byte message representative from FIPS 204. It includes
the context string, so the signer doesn't need to support one. Nothing is written
unless both signatures verify.

## Checking A Release By Hand

`pipelock update` checks the release signatures itself. For other installs, use
`scripts/verify-release.sh` from a checkout of a commit you trust:

```bash
VERSION="$(gh release view --repo pipelab-org/pipelock --json tagName --jq .tagName)"
gh release download "$VERSION" --repo pipelab-org/pipelock --dir release \
  --pattern 'release.json*' --pattern checksums.txt --pattern '*_linux_amd64.tar.gz'
scripts/verify-release.sh --tag "$VERSION" --dir release \
  --file "release/pipelock_${VERSION#v}_linux_amd64.tar.gz"
```

- `--file` checks a release file.
- `--binary` checks an installed executable, however it got there. The Homebrew
  formula and the container images carry the same executables as the archives.
- `--oci` checks a container image or the Helm chart by digest. Pin that digest
  in `image.digest` for the Helm chart. The release workflow doesn't put registry
  digests in `release.json` yet, so this check isn't available for current
  releases. Use the attestation commands in the [README](../../README.md) for
  those.

Older releases don't list executables either, so only `--file` works for them.
The script exits 3 when a release doesn't list what you asked about. The last line of output names the signatures that were checked.

The GitHub Action runs the same script on the archive before unpacking it, with
the keys from the action's own checkout. Pin the action to a commit to decide
which keys it trusts. A wrong or missing signature is always an error. The action
warns and goes on when the runner's OpenSSL can't make a check, or when the
workflow names a version from before signed manifests or a prerelease. Set
`require-signature: true` to make those errors too. If `latest` turns out to name a
prerelease or a version from before signed manifests, the action always stops. A
runner that can't make the check only gets the warning, with `latest` too.

Homebrew and container clients don't run this check themselves. GitHub, Homebrew
and Sigstore choose their own algorithms, and their signatures are separate from
this one.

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
