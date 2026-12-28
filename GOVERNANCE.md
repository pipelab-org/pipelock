# Governance

## Project Leadership

Pipelock is maintained by Joshua Waldrep ([@luckyPipewrench](https://github.com/luckyPipewrench)).

## Decision-Making

This is a single-project-lead project. Joshua Waldrep makes final decisions on:

- Feature direction and roadmap priorities
- Release timing and versioning
- Dependency additions
- Security policy and vulnerability response
- Contribution acceptance

## Contributions

All changes to `main` go through pull requests. Outside contributions need human maintainer approval. For routine maintainer-authored work, the project can assign an independent automated reviewer. For security-sensitive changes, a human must review and approve the latest revision in addition to the independent review. The [review standard](CONTRIBUTING.md#review-standard) also covers project bots and changes that require the project lead's approval.

All [required checks](CONTRIBUTING.md#ci-checks) must pass and all review threads must be resolved. The merge queue squash-merges changes.

The [project charter](CHARTER.md) describes maintainer roles and the public comment process for breaking changes to the receipt format.

## Releases

Pipelock follows [Semantic Versioning](https://semver.org/). A Stable version tag starts the [release workflow](.github/workflows/release.yaml). It builds and checks the artifacts. Publication requires verification of the offline signature on the release manifest. Only the newest Stable release updates Homebrew and the `latest` container tag.

The [Preview workflow](.github/workflows/preview.yaml) builds opt-in prereleases from `main` with a separate signing key. [Preview builds](docs/guides/preview-builds.md) leave Stable installs and distribution channels unchanged.

## Security

Vulnerabilities are reported through [GitHub Security Advisories](https://github.com/pipelab-org/pipelock/security/advisories/new) and handled per the timeline in [SECURITY.md](SECURITY.md).

### Repository Access

Accounts with write or administrative repository access, or access to private
vulnerability reports, must use two-factor authentication. SMS alone does not
satisfy this policy; acceptable methods are passkeys, hardware security keys,
TOTP authenticator applications, or GitHub Mobile. Privileged access must be
removed if the account no longer maintains an acceptable second factor.

## Continuity

Repository admin access is shared with at least one trusted continuity
administrator so the project can continue accepting contributions, triaging
issues, and cutting releases if the project lead is unavailable. Continuity or
review access does not by itself make that person a Pipelab employee,
representative, or project decision-maker.

## Contact

- **Security issues:** [GitHub Security Advisories](https://github.com/pipelab-org/pipelock/security/advisories/new)
- **Bugs and features:** [GitHub Issues](https://github.com/pipelab-org/pipelock/issues)
- **General questions:** [GitHub Discussions](https://github.com/pipelab-org/pipelock/discussions)
