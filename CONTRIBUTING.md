# Contributing to Pipelock

Pipelock checks traffic routed through it for secret leaks, blocked destinations and tool rules you set. For a change to those checks, explain which traffic Pipelock can inspect and how to reproduce the result.

See [Governance](GOVERNANCE.md) for who decides on changes and the [project charter](CHARTER.md) for the license promise and public discussion process. Report suspected vulnerabilities [privately](SECURITY.md#vulnerability-reporting).

## Prerequisites

- Go 1.26+ (`go version`)
- [golangci-lint](https://golangci-lint.run/welcome/install/) at the exact version pinned in [CI](.github/workflows/ci.yaml); run `make check-lint-version` to check your installation
- Python 3 with `venv` support and the [hash-pinned script dependencies](.github/requirements-scripts-test.txt)
- [ripgrep](https://github.com/BurntSushi/ripgrep) (`rg`) for `make docs-check`
- Optional: [pre-commit](https://pre-commit.com/) for local Git hooks

`make fmt` uses golangci-lint's bundled gofumpt formatter. You don't need a separate gofumpt installation.

From the repository root, create and activate a virtual environment, install the pinned dependencies, and check that `python3` can import PyYAML.

```bash
python3 -m venv "$HOME/.venvs/pipelock"
source "$HOME/.venvs/pipelock/bin/activate"
python3 -m pip install --require-hashes -r .github/requirements-scripts-test.txt
python3 -c "import yaml"
```

In a new shell, run the `source` command again before `make check-lint-version`.

## Quick Start

```bash
git clone https://github.com/pipelab-org/pipelock.git
cd pipelock
make build
./pipelock --version
# pipelock version <version>
```

`make build` writes the binary to `./pipelock` in the repository root. A bare `pipelock` may run another copy from `PATH`.

## Development Workflow

1. For an outside contribution, fork the repository and clone your fork. The Quick Start above clones the upstream repository for a local build.
2. Create a branch from current `main`. In a fork, run `git remote add upstream https://github.com/pipelab-org/pipelock.git` once. Run `git fetch upstream main` before branching from `upstream/main`.
3. Add tests for changed behavior. Update the affected guides and examples in the same PR. Breaking changes to the receipt format follow the [charter's public proposal process](CHARTER.md#decisions).
4. Run the [pre-commit checklist](#pre-commit-checklist).
5. Open a pull request against `main` in `pipelab-org/pipelock`.

Branch naming:
- `feat/` for new features
- `fix/` for bug fixes
- `chore/` for maintenance
- `docs/` for documentation

### Pre-Commit Checklist

Run `make preflight` to select checks for your changes against `origin/main`. In a fork, run `git fetch upstream main` and set `export PIPELOCK_PREFLIGHT_BASE=upstream/main` in the shell you use for preflight and pushes.

To see the plan without running it, use `python3 scripts/ci_preflight.py --dry-run`. For Go changes, preflight selects vet and lint checks for the open source and enterprise builds, including cross-platform vet checks. It runs race tests for selected small packages. In the heavy trees below it only compiles the tests, so run the relevant race tests yourself. For Markdown changes, preflight runs `make docs-check`.

Most packages are quick, so run the whole package with `-race`. For a change confined to `internal/gitprotect`:

```bash
go test -race -count=1 ./internal/gitprotect
go test -race -count=1 -tags enterprise ./internal/gitprotect
golangci-lint run --new-from-rev=HEAD ./...
golangci-lint run --build-tags enterprise --new-from-rev=HEAD ./...
```

The heavy trees CI splits across shards (`HEAVY_TREES` in `scripts/ci_test_packages.py`: `internal/proxy`, `internal/scanner`, `internal/mcp` and `internal/cli/runtime`) take many minutes to race as a whole. In those trees, select the tests for the touched behavior with `-run` and race that selection. If you changed code that runs concurrently, include the tests that exercise it, not only the tests you edited:

```bash
go test -race -count=1 -run 'TestRedirect' ./internal/proxy
go test -race -count=1 -tags enterprise -run 'TestRedirect' ./internal/proxy
```

Don't race a whole heavy tree locally. Choose the packages and tests for your change. For workflow, script or documentation changes, run the relevant policy checks instead of unrelated Go tests. See [Pull Requests](#pull-requests) for the checks CI runs.

Full-repository checks are optional locally. `make test` races the heavy trees too, so it takes a long time and needs a machine with plenty of memory:

```bash
make test
make test-sharded-enterprise
golangci-lint run ./...
golangci-lint run --build-tags enterprise ./...
```

### Optional Git hooks

```bash
pre-commit install
make install-hooks
```

`make install-hooks` installs the [pre-push hook](scripts/git-pre-push.sh) and a fallback driver for older branches. The hook checks each distinct commit tip ahead of the base in a clean temporary worktree. It skips deletions and tips already in the base. Changes you haven't committed can't fix a failing push.

The [installer](scripts/install-git-hooks.sh) preserves an existing hook and passes it the original input and arguments after preflight succeeds. If you use `core.hooksPath`, follow the wrapper instructions it prints. If you also install `pre-commit install --hook-type pre-push` for dependency, secret and large-file checks, rerun `make install-hooks` afterward to reconcile the wrappers.

### Native Go fuzzing

`make fuzz` runs the targets in [`.github/fuzz-targets.json`](.github/fuzz-targets.json) for 30 seconds each. Add new native Go fuzz functions to that manifest; `python3 -m unittest scripts.test_go_fuzz_workflow` checks that every function is listed and that the Makefile and workflow use the same list.

The advisory pull-request workflow runs each target in a separate job on Go 1.27, because Go 1.26's fuzzer can report a clean run as failed when `-fuzztime` expires ([go.dev/issue/75804](https://go.dev/issue/75804)). Use Go 1.27 or later to reproduce CI results. Each job starts from each target's `f.Add` seeds (plus any package-relative `testdata/fuzz/<target>/` corpus if checked in; none are checked in today), with fresh Go cache storage and no downloads from earlier runs. Any failure of the fuzz step, including a crash, fails the job; the job then uploads the target's `testdata/fuzz` directory for debugging when Go wrote a failing input there (a crash on an `f.Add` seed writes none). Debug artifacts are never restored as input, and newly discovered interesting inputs do not persist between CI runs. This uses Go's native fuzz engine without libFuzzer or sanitizer instrumentation.

## Pull Requests

Search the open PRs first, and fix one problem per PR. Describe the problem, what changed and how you tested it. Include the commands, observed results and any limits on what you checked. Address review feedback before merge. For security-sensitive work, record the human review and the disposition of each finding in the [PR template](.github/PULL_REQUEST_TEMPLATE.md).

### Review Standard

Every change to `main` goes through a pull request. Review and approval apply to the latest revision. Neither the author nor the person who pushed that revision can serve as its independent reviewer.

- **Outside contributions** need approval from a human maintainer responsible for the code. If a maintainer adds changes, those changes need independent review too.
- **Routine maintainer-authored changes** need independent review. An assigned automated reviewer can perform that review without a second human. Routine bot comments alone don't count.
- **Project automation.** Routine PRs from project bots such as Renovate need independent review, just like routine maintainer changes. The project can omit that review for a verified update limited to the commit SHA of a GitHub Actions `uses` entry in `.github/workflows/`. The action source, inputs, permissions and workflow behavior must stay the same. Security-sensitive changes still follow the rule below.
- **Security-sensitive changes** need independent review. A human must review and approve the latest revision, regardless of who wrote it. The [project lead](GOVERNANCE.md#decision-making) must authorize the merge for changes that could affect security protections, repository permissions, required CI gates or release signing. That decision doesn't replace independent review.

GitHub dismisses stale approvals after a push. Every PR must satisfy branch protections, including passing checks and resolved review threads. Follow the project's review standard even when GitHub doesn't prompt for approval. The merge queue checks the proposed result and squash-merges accepted changes.

Reviewers check:

- whether the change is useful, scoped, and compatible with documented behavior;
- correctness at normal, boundary, malformed, concurrent, and failure inputs;
- fail-open versus fail-closed behavior at security boundaries;
- tests for changed behavior and regression coverage for fixed defects;
- documentation and example-config accuracy, including transport-specific limits;
- secret handling, authorization, path/network trust boundaries, and dependency risk;
- backward compatibility, operator lifecycle, and recovery behavior where applicable.

Before approving, make sure you can explain the behavior and verify security claims against code or a reproduction. Required tests and checks must pass. Resolve all blocking feedback before merge.

### CI checks

The required checks are **security-scan**, **test (1.26)**, **test (1.27)**, **test-macos**, **lint**, **build**, **govulncheck** and **codeql**. The Pipelock CI Summary is advisory.

- **Pull requests.** On Go 1.26, CI runs the open source and enterprise suites without the race detector. Go can reuse cached results for unchanged inputs. A separate job races changed tests and a sample of affected tests in the same package within a time budget. Some edited tests can go unraced. Go 1.27 runs the replay tests and adds both race suites for [toolchain changes](scripts/ci_go_toolchain.py).
- **Documentation.** The [workflow](.github/workflows/ci.yaml) can skip build, platform, lint and test jobs for Markdown changes outside Go packages, fixtures, `.github/` and `sdk/` when Go code doesn't name the files. Security scanning, policy checks, config-example validation and replay tests still run.
- **After merge.** Pushes to `main` run the full Go 1.26 race suites. Starting another run, even for an older commit, can cancel a run in progress. CI reruns failed race tests to classify the failure. A passing retry doesn't turn the original job green. The [nightly flake search](.github/workflows/ci-flake-hunter.yaml) repeats tests and the [weekly timing check](.github/workflows/ci-shard-drift.yaml) flags slow tests and overloaded shards.
- **Releases.** Use a successful `main` CI run for the exact candidate commit. Separately, the [release workflow](.github/workflows/release.yaml) runs the race suites on both Go versions. It can run a shorter set only if a full [Release tests](.github/workflows/release-tests.yaml) run on that commit meets the [reuse criteria](scripts/release_test_plan.py).

#### Check a main build yourself

Pipelock builds are reproducible. A successful `main` run uploads a small `accepted-<commit>` artifact. Its `manifest.json` has the SHA-256 of every file that run built and tested. To check one on Linux or macOS, use the Go version named in the manifest and the GoReleaser version pinned in the [workflow](.github/workflows/ci.yaml). Work in a clean checkout. The commands run in a subshell, so they stop at the first failure and leave your own shell alone:

```bash
RUN=<run ID>; COMMIT=<full commit ID>
(
  set -euo pipefail
  unset GOFLAGS GOAMD64 GOARM64 GOEXPERIMENT
  gh run download "$RUN" --repo pipelab-org/pipelock --name "accepted-$COMMIT" --dir ../accepted
  git checkout --detach "$COMMIT"
  PIPELOCK_SNAPSHOT_VERSION="$(jq -er .version ../accepted/manifest.json)"
  GOVERSION="$(go env GOVERSION)"
  public_keys="$(python3 scripts/public_keys.py env)"
  export PIPELOCK_SNAPSHOT_VERSION GOVERSION
  while IFS= read -r line; do export "${line?}"; done <<< "$public_keys"
  goreleaser build --snapshot --clean --id pipelock --single-target
  python3 -c 'import hashlib, sys; print("built   " + hashlib.sha256(open(sys.argv[1], "rb").read()).hexdigest())' dist/pipelock_*/pipelock
  jq -r --arg os "$(go env GOOS)" --arg arch "$(go env GOARCH)" \
    '.files[] | select(.id == "pipelock" and .goos == $os and .goarch == $arch) | "accepted " + .sha256' ../accepted/manifest.json
)
```

The two digests should match. Take the version from the manifest, because the commit's own version changes once it has a release tag.

For changes to Go tests or fixtures, CI also publishes a report comparing selected tests against the base. It highlights skips and removed tests. A single observation can reflect a flaky test or a changed dependency. Build failures, timeouts and tests that already pass on the base don't count as evidence. The report doesn't gate merging.

## Testing

### Requirements

- Use `-race -count=1` for local race tests. See the [pre-commit checklist](#pre-commit-checklist) for test selection.
- Target **95%+ coverage** on new code where it adds meaningful behavioral or security checks (`make test-cover` for local report); Codecov patch/project checks are optional diagnostics, not required merge gates, so do not pad tests solely for coverage numbers
- Table-driven tests where there are 3+ cases

### Patterns

Unit tests can skip DNS-based destination checks while keeping the core checks for literal IP addresses.

```go
cfg := config.Defaults()
cfg.Internal = nil // disables configured DNS SSRF checks; the literal-IP core floor stays active
```

CLI tests capture output via `SetOut`, never `os.Pipe`:

```go
var buf strings.Builder
cmd.SetOut(&buf)
```

Build fake credentials at runtime to avoid gitleaks false positives:

```go
key := "sk-ant-" + "api03-" + "XXXXXXXXXXXX"
```

### Benchmarks

```bash
make bench
```

See [docs/benchmarks.md](docs/benchmarks.md) for methodology and results.

## Code Style

- **gofumpt** formatting, not just gofmt (CI enforces this)
- Error wrapping: `fmt.Errorf("context: %w", err)`
- No stutter: `proxy.Option` not `proxy.ProxyOption`
- `cmd.OutOrStdout()` for CLI output, `cmd.ErrOrStderr()` for diagnostics
- File permissions: `0o600` not `0600`
- HTTP methods: `http.MethodGet` not `"GET"`
- Source files need copyright and license headers. Use Apache-2.0 for core sources; files under `enterprise/` or with the `enterprise` build tag need the Elastic License 2.0 notice and Elastic-2.0 SPDX identifier, including integration files under `cmd/` and `internal/`. Run `make source-header-check` to verify them.
- Run `make docs-check` for documentation accuracy and local links.
- See [.golangci.yml](.golangci.yml) for the enabled linters and exclusions

## Python dependencies

Python tooling and verification use hash-pinned lockfiles at `.github/requirements-scripts-test.txt`, `sdk/verifiers/python/requirements.txt`, `sdk/conformance/pyverify-requirements.txt` and `testdata/python_verifier_fixture/requirements.txt`.

Generated Python lockfiles use exact `==` versions and `--hash` entries. Source manifests (`.in` files) may use version ranges.

Exact versions and hashes make installs reproducible and let `pip install --require-hashes` reject missing pins or unexpected distributions. Exact pins also let dependency scanners assess the selected version rather than a range.

The lockfile pattern, modeled on `.github/requirements-scripts-test.txt`:

```text
package==X.Y.Z \
    --hash=sha256:<hash-1> \
    --hash=sha256:<hash-2>
```

For larger sets of deps with transitive resolution (e.g. the verifier
fixture), use `pip-compile` from `pip-tools` with a source `.in` file.
See `testdata/python_verifier_fixture/README.md` for the regen
command.

[Renovate](renovate.json) groups routine non-major updates weekly after a 10-day waiting period. Vulnerability alerts skip that delay. Dependency PRs follow the same [review standard](#review-standard).

The [Python pin check](scripts/check-python-pins.sh) checks exact versions and hashes in tracked files named `requirements.txt` or `requirements-*.txt`. The [verifier workflow](.github/workflows/verifiers.yaml) separately installs `sdk/conformance/pyverify-requirements.txt` with `--require-hashes`.

## Building

```bash
make build    # Build with version metadata
make test     # Run tests
make lint     # Lint
make docker   # Build Docker image
make reproducible-build-check # Compare two byte-identical OSS builds
```

See [Reproducible Builds](docs/reproducible-builds.md) for the fixed inputs,
release integration, and the exact scope of the reproducibility claim.

## Project Structure

```text
cmd/pipelock/          CLI entry point
internal/
  cli/                 Cobra commands (run, check, reload, report, tls, mcp, audit, generate, ...)
  config/              YAML config loading, validation, defaults, hot-reload (fsnotify)
  scanner/             Ordered URL scanning pipeline + response wording rules
  audit/               Structured JSON audit logging (zerolog) + event emission dispatch
  proxy/               HTTP proxy: fetch, forward (CONNECT), WebSocket, TLS interception
  certgen/             ECDSA P-256 CA + leaf certificate generation, cache
  mcp/                 MCP proxy + bidirectional scanning + tool drift + chains
  report/              HTML/JSON audit report generation from JSONL event logs
  killswitch/          Emergency deny-all (7 sources) + port-isolated API
  emit/                Event emission (webhook + syslog + OTLP sinks)
  metrics/             Prometheus metrics + JSON stats endpoint
  normalize/           Unicode normalization (NFKC, confusables, combining marks)
  integrity/           File integrity monitoring (SHA256 manifests)
  signing/             Ed25519 key management, file signing, signature verification
  gitprotect/          Git diff scanning for secrets
  projectscan/         Project directory scanner for audit command
  receipt/             Action receipt signing + hash-chained evidence
  receiptcontent/      Typed receipt content projections and exact clean-text caching
  recorder/            Durable append tickets, run history and parallel group lifecycle
  addressprotect/      Blockchain address validation and poisoning detection
  seedprotect/         BIP-39 seed phrase detection (dictionary, checksum)
  shield/              Airlock, browser shield, posture capsule
  rules/               Community rule bundle loading, verification, and CLI
enterprise/            Paid features (ELv2, see enterprise/LICENSE)
configs/               7 preset config files (balanced, strict, audit, claude-code, cursor, generic-agent, hostile-model)
docs/                  Guides, OWASP mapping, comparison
```

Go unit and integration tests live alongside their packages (`*_test.go`) with package-local `testdata/` fixtures. Other top-level directories include `sdk/` (reference verifiers and conformance vectors), `schemas/`, `charts/`, `examples/`, `deploy/`, `bench/` (in-repo overhead harness), `benchmark/` (Gauntlet CI pins), `test/` (manual integration/conformance rigs and standalone WebSocket probe helper), `testdata/` (Python golden-vector fixture), `scripts/`, and `tools/`.

## Architecture

See [Architecture in AGENTS.md](AGENTS.md#architecture) for the scanner pipeline, MCP proxy, configuration reload behavior, and coding conventions.

## Adding Features

### New CLI command

1. Add the command to the appropriate `internal/cli/` subpackage, following nearby Cobra command constructors.
2. Register the constructor in `rootCmd()` in `internal/cli/root.go`. Enterprise commands use the existing `RegisterCommand` integration.
3. Add tests beside the implementation and cover command output through Cobra's configured writers.

### New scanner layer

1. Add the check function in `internal/scanner/`
2. Wire into `Scanner.Scan()` pipeline
3. Add metrics counter in `internal/metrics/`
4. Add audit event in `internal/audit/`
5. Add benchmarks in `internal/scanner/scanner_bench_test.go`

### New DLP pattern

1. Add the pattern to the canonical list in `internal/config/dlp_patterns.go`
2. Add URL and text test cases in `internal/scanner/scanner_test.go` and `internal/scanner/text_dlp_test.go`
3. Run `go generate ./internal/config` to regenerate preset patterns in `configs/` and check the generated diff

## Dependencies

Pipelock keeps its direct dependency set intentionally small. Any new dependency must be justified in the PR description. We prefer the standard library.

## Security

- **Vulnerabilities**: Report via [GitHub Security Advisories](https://github.com/pipelab-org/pipelock/security/advisories/new). Keep reports out of public issues
- **Preserve capability separation:** give the proxy only the environment and file access its configured functions need. Leak detection may retain selected environment and configured secret-file values in memory; treat those values as sensitive.
- **Don't bypass fail-closed defaults:** if in doubt, block
- See [SECURITY.md](SECURITY.md) for the full policy

## Reporting Issues

- **Security issues**: See [SECURITY.md](SECURITY.md)
- **Bugs**: Open a GitHub issue with steps to reproduce. Remove credentials and private data from examples, logs and screenshots.
- **Features**: Open a GitHub issue describing the use case
- **Suspected scanner bypasses**: Report privately using [SECURITY.md](SECURITY.md#vulnerability-reporting); don't open a public issue.
- **Questions and community discussion**: Join the Discord community at https://discord.gg/badNfhGKTc

## Contributor License Agreement

We use a [Contributor License Agreement](https://cla-assistant.io/pipelab-org/pipelock) (CLA) for all contributions. Follow the signing instructions on your first PR. We start reviewing and running CI after you sign. If the check stays pending, make sure your commits use an email linked to your GitHub account.

The CLA is based on the [Apache Individual Contributor License Agreement](https://www.apache.org/licenses/icla.pdf). It grants the project the right to use your contribution under the project's license terms while you retain ownership of your work.

## License

Pipelock uses two licenses:

- **Apache License 2.0** for the core (files without the `enterprise` build tag)
- **Elastic License 2.0 (ELv2)** for paid features (files with the `//go:build enterprise` build tag, primarily in `enterprise/` with integration code in `cmd/` and `internal/`)

By contributing to the core, you agree that your contributions will be licensed under the [Apache License 2.0](LICENSE). Contributions to enterprise-licensed code are licensed under the [Elastic License 2.0](enterprise/LICENSE).

Each file's license is indicated by its header. When in doubt, check the file's build tag and license notice.
