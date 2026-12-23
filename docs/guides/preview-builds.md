# Preview builds

A Preview is a build of `main` that you can try before the next Stable release. It goes through the same CI, platform runs and receipt check as a release, but it is not a Stable release: features may change, and it may break.

> Public Previews are not switched on yet. Until the first one appears on the [releases page](https://github.com/pipelab-org/pipelock/releases) marked "Pre-release", there is nothing to install.

Previews are named after the next patch version and the time of the commit: `vX.Y.Z-preview.YYYYMMDDHHMM`, in UTC. The Stable release that follows may have a different number.

## Who gets one

Only people who install one on purpose. `pipelock update` on a Stable install never offers a Preview. Homebrew, container tags, the Helm chart, the GitHub Action's default version and GitHub's "latest release" all stay on Stable.

A Stable install also refuses a Preview you name with `--version`, because the two are signed by different keys. See [signing key custody](../security/self-update-signing-custody.md#preview-key-custody).

## Try one

Install it next to your Stable binary, so going back is easy. On Linux amd64, with `cosign` and the GitHub CLI installed:

```bash
TAG=vX.Y.Z-preview.YYYYMMDDHHMM   # one from the releases page
mkdir pipelock-preview && cd pipelock-preview
gh release download "$TAG" --repo pipelab-org/pipelock \
  --pattern '*_linux_amd64.tar.gz' --pattern 'checksums.txt*'

cosign verify-blob checksums.txt \
  --signature checksums.txt.sig --certificate checksums.txt.pem \
  --certificate-identity https://github.com/pipelab-org/pipelock/.github/workflows/preview.yaml@refs/heads/main \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
sha256sum --check --ignore-missing checksums.txt

tar -xzf "pipelock_${TAG#v}_linux_amd64.tar.gz" pipelock
./pipelock version
```

Stop if either check fails.

## Keep it current

```bash
./pipelock update
```

A Preview moves to whichever is newest: the next Preview, or a Stable release. When it installs a Stable release it becomes a Stable install and stops seeing Previews.

## Go back

`./pipelock update --rollback` returns to the build you had before the last update. To leave Previews, use your Stable binary again, or name a Stable release:

```bash
./pipelock update --version vX.Y.Z
```

Report problems in a [GitHub issue](https://github.com/pipelab-org/pipelock/issues) with the output of `pipelock version`. Report security problems [privately](../../SECURITY.md).
