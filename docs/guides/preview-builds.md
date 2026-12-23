# Preview builds

> **A Preview is a test build, not a Stable release.** It may change or break. Keep your Stable copy, and don't make a Preview your only protection.

A Preview is a build of `main` that you can try before the next Stable release. It goes through the same CI, platform runs and receipt check as a release. Previews are on the [releases page](https://github.com/pipelab-org/pipelock/releases), titled "Preview" and marked "Pre-release". If none are listed, none have been published yet.

Previews are named after the next patch version and the time of the commit: `vX.Y.Z-preview.YYYYMMDDHHMM`, in UTC. The Stable release that follows may have a different number.

## Who gets one

Only people who install one on purpose. `pipelock update` on a Stable install never offers a Preview. Homebrew, container tags, the Helm chart, the GitHub Action's default version and GitHub's "latest release" all stay on Stable.

A Stable install won't download a Preview, even if you name one with `--version`. The two are signed by different keys. See [signing key custody](../security/self-update-signing-custody.md#preview-key-custody).

## Try one

Install it beside your Stable copy, under its own name, so you always know which one you're running and going back is easy. On Linux amd64, with `cosign` and the GitHub CLI installed:

```bash
TAG=vX.Y.Z-preview.YYYYMMDDHHMM   # one from the releases page
FILE="pipelock_${TAG#v}_linux_amd64.tar.gz"
mkdir pipelock-preview && cd pipelock-preview &&
gh release download "$TAG" --repo pipelab-org/pipelock \
  --pattern "$FILE" --pattern 'checksums.txt*' &&
cosign verify-blob checksums.txt \
  --signature checksums.txt.sig --certificate checksums.txt.pem \
  --certificate-identity https://github.com/pipelab-org/pipelock/.github/workflows/preview.yaml@refs/heads/main \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com &&
grep -F "  $FILE" checksums.txt | sha256sum --check &&
tar -xzf "$FILE" pipelock &&
mv pipelock pipelock-preview &&
./pipelock-preview version
```

The second line of the output says `channel: Preview`. A Stable build has no channel line.

Each step runs only if the one before it passed. If a check fails, nothing is unpacked, so don't unpack it by hand.

## Keep it current

```bash
./pipelock-preview update
```

A Preview moves to whichever is newest: the next Preview, or a Stable release. It names the channel before asking you to confirm. Once it installs a Stable release it is a Stable install, whatever the file is called, and stops seeing Previews.

## Go back

`./pipelock-preview update --rollback` restores the saved binary. If you just moved from Preview to Stable, this puts you back on Preview. Run `./pipelock-preview version` to check. Releases before v2.8.0 lack the update command, so follow the manual recovery instructions printed during the downgrade. To leave Previews, use your Stable binary again, or name a Stable release:

```bash
./pipelock-preview update --version vX.Y.Z
```

Report problems in a [GitHub issue](https://github.com/pipelab-org/pipelock/issues) with the output of `./pipelock-preview version`. Report security problems [privately](../../SECURITY.md).
