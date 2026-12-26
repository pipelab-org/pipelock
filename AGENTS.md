# AGENTS.md - Pipelock Contributor Guide

Pipelock is an agent firewall: a network and tool proxy that mediates AI-agent HTTP, WebSocket, and MCP traffic and checks it for secret exfiltration, SSRF, operator tool rules, and changed tool definitions. Built-in prompt-injection wording rules are opt-in. Proxy scanning covers traffic routed through Pipelock. On supported Linux setups, `pipelock contain` can also block direct egress using a private network namespace, nftables, and managed identities when configured and its live restrictions are verified. This does not provide automatic whole-host coverage; filesystem confinement is a separate setting. Configured MCP upstreams are an exception to private-address SSRF blocking: local/private servers are allowed, but cloud metadata endpoints remain blocked.

## Quick Reference

| Item | Value |
|------|-------|
| Module | `github.com/luckyPipewrench/pipelock` |
| Go | 1.26+; CI tests Go 1.26 and 1.27 |
| License | Apache 2.0 core; ELv2 under `enterprise/` and in `enterprise` build-tagged integration files |
| Binary | Single Go binary; size varies by OS, build tags, and release flags |
| Dependencies | See `go.mod`. Run `make stats` before citing the current direct-dependency count. |

<!-- BEGIN capability-manifest (generated; run go generate ./internal/capabilitymanifest) -->

## Capability surface

The code-checked capability manifest is docs/security/capability-manifest.json. It lists the operator entry point and license gate for each surface below. Free means no license feature is required.

| Capability | Access | Operator entry point | Platform or deployment qualifier |
|---|---|---|---|
| HTTP, WebSocket, and proxy mediation | Free | pipelock run | Applies only to traffic routed through Pipelock. The MCP child proxy uses cooperative environment settings. Direct agent egress needs containment or network policy. |
| MCP proxy scanning | Free | pipelock mcp proxy | Applies only to MCP transports that run through the Pipelock proxy. |
| Signed action receipts | Free | flight_recorder |  |
| Host containment for agent processes | Free | pipelock contain | Kernel-enforced containment requires Linux, a private network namespace, nftables, and the managed identities. The recommended unprivileged systemd service emits signed pre-launch posture from a root signer that verifies its own managed namespace, live runtime mounts, and proxy doorway; contain run signs a host-side preflight and can emit a signed post-session workspace statement. It detects and reports Git and agent or editor control-path changes at session end with an independent observation budget. Read-write grants permit modifications. Use an isolated agent-owned clone and reviewed bundle transfer to protect the operator Git directory. Filesystem confinement is a separate containment.filesystem.mode setting. enforce hides the host filesystem with ProtectSystem=strict and ProtectHome=tmpfs and binds the agent home plus unexpired workspace grants. Every managed launch configures masks for host /run and /dev/shm and binds only the namespace identity under /run; systemd may add its own read-only, empty mount-propagation directory at /run/systemd/incoming. A visible service unit identity also permits exactly its root-owned, read-only tmpfs or ramfs credentials store under a private /run/credentials mask; only inspectable regular files and no nested mounts are accepted. Service-user-owned credential stores remain refused. The signer observes its own systemd-built twin mount namespace, so its runtime mount claim is a construction claim. The check detects a device that also appears in PID 1's mount table. It misses sharing visible only in another mount namespace, and a bind whose source was unmounted after binding. Omitted or off otherwise retains host filesystem visibility. A process that can create a user namespace can remount, same-uid /proc stays visible, private /tmp is shared with the network-namespace anchor and its forwarders, and operator-written units are left unchanged. |
| Single-agent process sandbox | Free | pipelock sandbox | Kernel isolation requires Linux user namespaces. Without them, best-effort network isolation only sets HTTP(S)_PROXY; seccomp adds restrictions only on linux/amd64. Unix socket isolation uses Landlock ABI 9 for pathname sockets and ABI 6 for abstract sockets; older linux/amd64 kernels deny Unix socket creation and datagram socketpairs in the workload while retaining connected stream and sequenced-packet pairs and the proxy bridge. |
| Cooperative command launch | Free | pipelock exec | Steers cooperative Unix and Windows clients through a running proxy; programs can ignore environment settings. Use contain or sandbox for operating-system enforcement. |
| Global canary tokens | Free | canary_tokens |  |
| Named agent profiles | Pro | agents.<profile> |  |
| Per-agent sandbox overrides | Pro | agents.<profile>.sandbox |  |
| Per-agent crypto address allowlists | Pro | agents.<profile>.allowed_addresses |  |
| Read-only operator dashboard | Pro or Enterprise | pipelock dashboard serve |  |
| Full assessment artifacts | Assess | pipelock assess finalize |  |
| Conductor fleet coordination | Enterprise | pipelock conductor serve |  |
| Per-agent coverage certificates | Pro | pipelock dashboard coverage-cert generate |  |
| Exemption lifecycle records | Pro | pipelock dashboard exemption list |  |
| Legal-hold metadata | Pro | pipelock dashboard legal-hold list |  |
| Fleet audit sink | Enterprise | pipelock fleet-sink |  |
| Fleet receipt reports | Enterprise | pipelock conductor fleet report |  |
| Emergency kill switch | Free | kill_switch |  |
| Rule bundles | Free | rules |  |
| Adaptive enforcement | Free | adaptive_enforcement |  |
| TLS interception | Free | tls_interception | Requires a configured local CA that the intercepted client trusts; passthrough traffic remains encrypted and cannot be body-scanned. |
| A2A protocol scanning | Free | a2a_scanning | Applies to A2A traffic carried on Pipelock's supported forward-proxy and MCP HTTP paths. |
| Browser shield | Free | browser_shield | Applies only to supported browser response traffic that flows through Pipelock. JavaScript responses are scanned but not rewritten. |
| Offline receipt verification | Free | pipelock verify-receipt |  |
| Verdict explanations | Free | pipelock explain |  |
| Deployment diagnostics | Free | pipelock doctor |  |

<!-- END capability-manifest -->

## Build, Test, Lint

```bash
make build          # Compile with version ldflags
make test           # Run the OSS race suite as sequential CI-shaped shards
make test-cover     # Write coverage.html
make lint           # Check linter version, run vet, lint, and test-stability checks
make preflight      # Diff-aware local vet, cross-target vet, lint, race, and policy checks
make bench          # Scanner and MCP benchmarks
make fmt            # gofumpt via the pinned golangci-lint formatter
make vet            # Static analysis
make tidy-check     # Verify go.mod/go.sum
make docker         # Docker image
make stats          # Canonical local stats for docs
```

Before committing, run the tests for the changed behavior in both build modes (add `-tags enterprise` for the second), plus `golangci-lint run --new-from-rev=HEAD ./...` with and without `--build-tags enterprise`. Small packages run whole with `go test -race -count=1`. In the heavy trees listed in `HEAVY_TREES` in `scripts/ci_test_packages.py` (`internal/proxy`, `internal/scanner`, `internal/mcp`, `internal/cli/runtime`), select the touched tests with `-run`, including tests that exercise changed concurrent code, and race only that selection. Pull request CI runs every test without `-race` and races the changed test functions while its time budget lasts; the full race suites run on `main`. For workflow, script or documentation changes, run the relevant policy checks instead. The [pre-commit checklist](CONTRIBUTING.md#pre-commit-checklist) owns the details and optional full-repository checks; [Pull Requests](CONTRIBUTING.md#pull-requests) describes CI.

## Architecture

Capability separation limits the proxy's access to the agent's environment and files. Pipelock mediates network traffic and should run with only the access its configured functions need. When enabled, leak detection reads selected values from the proxy process environment and any configured `dlp.secrets_file`, retaining them in memory for matching. Treat the proxy process and those inputs as sensitive.

Three proxy modes share the main listener:

- **Fetch** (`/fetch?url=...`): fetches a URL, extracts text, and applies the wording rules that are on.
- **Forward proxy** (`CONNECT` and absolute-URI): standard HTTP proxy mode; hostnames enter the scanner pipeline.
- **WebSocket** (`/ws?url=...`): bidirectional frame scanning, header DLP, and fragment reassembly.

### Package Roles And Area-To-Doc Map

Read the owning document before changing a subsystem or inventing a new abstraction. Canonical domain vocabulary lives in [docs/glossary/GLOSSARY-MAP.md](docs/glossary/GLOSSARY-MAP.md).

| Area | Owning packages | Authoritative doc |
|------|-----------------|-------------------|
| Proxy modes and transports | `internal/proxy/` | [docs/guides/transport-modes.md](docs/guides/transport-modes.md) |
| Scanner pipeline and DLP | `internal/scanner/`, `internal/redact/` | [docs/security-assurance.md](docs/security-assurance.md), [docs/guides/redaction.md](docs/guides/redaction.md) |
| MCP mediation and tool security | `internal/mcp/`, `internal/cli/runtime/mcp.go` | [docs/configuration.md](docs/configuration.md) |
| Config schema and hot reload | `internal/config/schema.go`, `internal/config/reloadwarn.go` | [docs/configuration.md](docs/configuration.md) |
| Kill switch and containment | `internal/killswitch/`, `internal/cli/contain/`, `internal/sandbox/` | [docs/security/capability-manifest.json](docs/security/capability-manifest.json), [docs/contain-cli.md](docs/contain-cli.md), [docs/guides/sandbox.md](docs/guides/sandbox.md) |
| Receipts, flight recorder, and verifiers | `internal/recorder/`, `internal/receipt/`, `sdk/verifiers/`, `sdk/receipt-v3/` | [docs/evidence/README.md](docs/evidence/README.md), [docs/receipts/versioning.md](docs/receipts/versioning.md) |
| Rule bundles and tiers | `internal/rules/` | [docs/rules.md](docs/rules.md) |
| Conductor and enterprise surfaces | `enterprise/` | [docs/guides/conductor.md](docs/guides/conductor.md) |

### Scanner Pipeline

`internal/scanner/scanner.go` is the source of truth. Max URL length is checked before parsing. After parsing and hostname canonicalization, URL scanning currently runs:

1. Scheme (`http`/`https`)
2. CRLF injection
3. Path traversal
4. Strict-mode allowlist
5. Domain blocklist
6. Core SSRF literal-IP floor, including private and metadata IP literals
7. SigV4 presigned-URL credential carve-out
8. Core DLP immutable floor
9. DLP (74 built-in credential patterns + checksum validators + env/file leak detection)
10. Path entropy analysis (also runs query entropy; final filenames may discount a repeated SemVer or score package versions separately)
11. Subdomain entropy analysis
12. Nested URL destinations in query parameters (allowlist, blocklist, SSRF on URL-shaped values)
13. SSRF / DNS resolution for private IPs, metadata, and rebinding
14. Rate limiting
15. Data budget
16. Final context check

Nested destinations sit after every check that needs no network and before the
first that does. A check that can time out must not run ahead of one that cannot,
or a slow resolver decides the request before the content findings are made.

Core and configured DLP run before DNS resolution; SSRF/DNS runs after them. `cfg.Internal = nil` disables DNS-based configured SSRF checks, not the literal-IP core SSRF floor.

### MCP Proxy

`pipelock mcp proxy` wraps MCP servers with bidirectional scanning. Runtime modes in `internal/cli/runtime/mcp.go` are:

- Subprocess stdio: `pipelock mcp proxy -- COMMAND`
- Stdio-to-HTTP upstream: `--upstream http://...` or `--upstream https://...`
- Stdio-to-WebSocket upstream: `--upstream ws://...` or `--upstream wss://...`
- HTTP reverse proxy: `--listen ADDR --upstream http://...`

MCP scanning layers include response scanning, input scanning (`mcp_input_scanning`), tool scanning (`mcp_tool_scanning`), tool policy (`mcp_tool_policy`), chain detection (`tool_chain_detection`), session binding (`mcp_session_binding`), binary integrity, provenance, media policy, taint, redaction, and contracts where configured.

Configured MCP upstream dialing uses the cloud metadata floor in `internal/mcp/upstream_dial.go`. It permits local/private MCP servers; it doesn't apply the full private-address SSRF policy used for agent-chosen destinations.

### Config And Runtime

`internal/config/schema.go` is the authoritative list of top-level YAML fields and action constants. Config loads from YAML; hot reload uses fsnotify plus SIGHUP with atomic swaps of config, scanner, and session state. Kill switch runtime activation state persists across reloads.

The kill switch controller in `internal/killswitch/killswitch.go` OR-composes seven activation sources: config, API, remote kill, stale bundle, uncertain Conductor apply, SIGUSR1, and sentinel file. Any active source denies traffic. Endpoint and IP exemptions apply only on the HTTP front door (`IsActiveHTTP`, `IsActiveForIP`); MCP, reverse-proxy and relay paths call `IsActive`/`IsActiveMCP` and ignore them, and IP allowlist exemptions do not apply during uncertain Conductor apply.

Webhook, syslog, and OTLP sinks queue events for asynchronous delivery without blocking on network output. Syslog supports UDP and TCP. Event severity is defined by event type, while configuration controls emission thresholds.

## Testing

- Local validation: follow the [pre-commit checklist](CONTRIBUTING.md#pre-commit-checklist).
- Coverage target for new code: 95%, including error paths, where it adds meaningful behavioral or security checks; Codecov is an optional diagnostic check, not a required merge gate.
- Test-count command: `go test -v ./... 2>&1 | grep -c -- '--- PASS:'`
- Synchronization uses channels or poll-with-deadline, not `time.Sleep`.
- Network tests bind `:0` and read back the selected address; fixed ports are checked by `scripts/check-test-stability.sh`.
- Never close a `:0` listener and keep using its address: the kernel can hand that port to the next listener. For an address that must be known before the bind, or must refuse connections, use `internal/testport`.
- Security-sensitive boolean defaults need tests for omitted, YAML null/blank, explicit false, explicit true, reload with change, and reload without change.
- Transport claims need coverage for each applicable surface: fetch, forward proxy, CONNECT, WebSocket, MCP stdio, MCP HTTP/SSE. Document transport-specific exceptions.
- Hot-reload tests cover first load, first reload, unrelated reload, downgrade/revocation, stale cached state, and preservation of runtime security state.

### Test Patterns

```go
cfg := config.Defaults()
cfg.Internal = nil                    // avoids DNS SSRF in unit tests; core literal-IP floor remains
cmd.SetOut(&buf)                      // CLI output capture
httptest.NewServer(handler)           // proxy tests with configured SSRF disabled
prometheus.NewRegistry()              // metrics isolation per test
net.ListenConfig{}.Listen(ctx, ...)   // free port binding
```

## Linter Pitfalls

| Linter | Rule | Fix |
|--------|------|-----|
| errorlint | `err == ErrFoo` | `errors.Is(err, ErrFoo)` |
| staticcheck | QF1012 | `fmt.Fprintf(w, ...)` instead of `w.WriteString(fmt.Sprintf(...))` |
| gosec | G101 | Build fake credentials at runtime from split strings |
| errcheck | ignored error | `_ = fn()` or `_, _ = w.Write(b)` for intentional ignores |
| errcheck | fmt output | `_, _ = fmt.Fprintf(w, ...)` for command output |
| usestdlibvars | `"GET"` | `http.MethodGet` |
| goconst | repeated string | Extract a named `const` |
| gosec | G301 | `0o750` for directories |
| gosec | G302/G306 | `0o600` for files |
| gosec | G304 | `filepath.Clean(path)`; validate containment across trust boundaries |
| noctx | bare listener | `net.ListenConfig{}.Listen(ctx, ...)` |
| unparam | unused param | `_` prefix |
| gofumpt | formatting | `make fmt` (uses the pinned formatter) |

## Non-Obvious Task Traps

- Adding a DLP pattern touches URL tests (`scanner_test.go`), text tests (`text_dlp_test.go`), preset YAML in `configs/`, and docs if default counts change.
- Transport or security behavior changes need parity tests across applicable surfaces and exploit-style regression cases.
- Example config snippets are executable claims; render and validate Helm/YAML examples instead of prose-checking them.
- Stateful security features need create, rotate, revoke, recover, and inspect/approve coverage.
- Changing rule-bundle fields or a format version in `internal/rules` also changes the contract that `pipelock-rules` publishes; see [Bundle format contract](docs/rules.md#bundle-format-contract).
- **Hit-every-surface check:** receipt format changes must stay in sync across `cmd/pipelock-verifier/`, Go, Python (`sdk/verifiers/python/`), Rust (`sdk/verifiers/rust/`), TypeScript (`sdk/verifiers/ts/`), WASM verifiers, and `docs/security/receipt-readers.json`; config schema changes must stay in sync across `internal/config/schema.go`, presets in `configs/`, and `docs/configuration.md`; capability changes must regenerate `docs/security/capability-manifest.json` and `AGENTS.md` (`go generate ./internal/capabilitymanifest`).

## Code Style

- Format with gofumpt.
- Follow [Code Style](CONTRIBUTING.md#code-style) for source license headers and the `make source-header-check` and `make docs-check` policy checks.
- Wrap errors as `fmt.Errorf("context: %w", err)`.
- Prefer table-driven tests with `t.Run`.
- Avoid stuttered exported names.
- Use shared helpers when duplicated paths have the same security meaning.
- File permissions are `0o600`; directory permissions are `0o750`.
- CLI output goes through `cmd.OutOrStdout()` / `cmd.SetOut(&buf)`.
- Prefer existing constants such as `config.Action*`, `config.Mode*`, and `config.Severity*`.
- Functions with more than six parameters use an options struct; new behavior should not extend long parameter lists.
- Public code, comments, tests, fixtures, and docs use neutral placeholder domains such as `api.vendor.example`.

## CI And Releases

Public CI includes test, lint, build, vulnerability scan, CodeQL, Pipelock self-scan, platform smoke tests, and release/hardening checks. Release tags (`v*`) run GoReleaser for binaries, container images, and package metadata.

See [CONTRIBUTING.md](CONTRIBUTING.md) for the full contributor guide. PRs are squash-merged.

## Security

Report vulnerabilities privately through [GitHub Security Advisories](https://github.com/pipelab-org/pipelock/security/advisories). See [SECURITY.md](SECURITY.md) for the reporting policy.
