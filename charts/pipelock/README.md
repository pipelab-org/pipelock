# Pipelock Helm chart

Pipelock is an agent firewall: a network proxy that sits between AI agents and the internet and checks HTTP, WebSocket, and MCP traffic that is routed through it for credential leaks, blocked destinations, and tool rules you set. It doesn't detect prompt injection. Phrase rules are opt-in. This chart deploys the proxy by default and also supports Enterprise Conductor, standalone fleet-sink, and Conductor follower topologies.

## TL;DR

```bash
helm install pipelock oci://ghcr.io/pipelab-org/charts/pipelock
```

The chart is published as an OCI artifact to the same registry as the images it deploys, so there is no repository to add. Installing a specific revision takes `--version`, which selects the chart version; Pipelock intentionally keeps that version equal to its release version. To install from a checkout instead, point Helm at the directory: `helm install pipelock ./charts/pipelock`.

For this release, images and charts use the `pipelab-org` namespace. Update explicit repository overrides and registry policies, and select a matching image digest if your values pin one. Historical releases retain their original addresses. Read the [upgrade guide](https://github.com/pipelab-org/pipelock/blob/main/docs/guides/upgrading-to-3.8.md) before replacing an existing deployment.

Pipelock runs as a non-root container with a read-only root filesystem, drops all Linux capabilities, and binds the standard Pipelock proxy on port 8888.

### Proxy state

Proxy mode mounts a writable `emptyDir` named `pipelock-state` at `/var/lib/pipelock/home`. A dedicated `<fullname>-state-env` ConfigMap supplies the fallback `HOME=/var/lib/pipelock/home` through the first `envFrom` source. Cookie state uses `$HOME/.local/state`; the private home also holds other HOME-based metadata, such as license warning state under `$HOME/.pipelock/state`. The root filesystem stays read-only, including the rest of `/var/lib/pipelock`: Conductor follower state without persistence, recorder evidence and other paths there still need their own volumes and fail at startup without one. Kubernetes preserves this state across container restarts within the same Pod, but removes it on Pod replacement. Replicas have separate evidence; this isn't durable cross-Pod or shared cross-replica storage.

Existing `HOME` and `XDG_STATE_HOME` settings in `extraEnvFrom` retain precedence. Pipelock selects `XDG_STATE_HOME` first, otherwise `$HOME/.local/state`. The fallback sets no XDG variable, so an operator HOME keeps selecting its existing state directory. Operator ConfigMaps and Secrets follow the default source in their supplied order. [Kubernetes uses the last `envFrom` source for duplicate keys, and explicit `env` entries take precedence over all `envFrom` sources](https://kubernetes.io/docs/reference/kubernetes-api/workload-resources/pod-v1/). Keep the corresponding writable storage in `extraVolumes` and `extraVolumeMounts`. The default private-home volume remains when the override arrives through `extraEnvFrom`; the chart can't inspect external ConfigMaps or Secrets at render time. Sources that don't define a state home leave the writable default in effect.

An explicit `HOME` or `XDG_STATE_HOME` in `extraEnv` suppresses the default state ConfigMap, volume, and mount, including when it uses `valueFrom`. This also lets you reuse the `pipelock-state` volume name or `/var/lib/pipelock/home` mount path with your own storage. Without that explicit override, the chart rejects collisions with those defaults at render time. Mount evidence storage only in the proxy, never in an agent workload. Conductor and fleet-sink modes use their own storage settings.

### Chart version and Pipelock version

`version` and `appVersion` both equal the Pipelock release. The release gate enforces the invariant because OCI registries address a chart by `version`; allowing it to lag would replace an existing version with a chart that deploys a different Pipelock release.

Enterprise examples:

```bash
helm install pipelock-conductor ./charts/pipelock -f charts/pipelock/examples/values-enterprise-conductor.yaml
helm install pipelock-follower ./charts/pipelock -f charts/pipelock/examples/values-enterprise-follower.yaml --set replicaCount=1
helm install pipelock-fleet-sink ./charts/pipelock -f charts/pipelock/examples/values-enterprise-devfleet.yaml
```

The follower example sets two replicas on a single identity and audit queue.
Keep the single-writer override above on upgrade. Use separate releases with
distinct identities, keys and volumes for more followers. Preserve the recorder
files before replacing a pod (`recorder-evidence` uses `emptyDir`) and stop
the previous writer before starting its replacement.

## Values

The chart is configured by passing values to `helm install -f values.yaml`. The most commonly used values are listed below. See [`values.yaml`](values.yaml) for the full set.

### Image

| Key | Default | Description |
|---|---|---|
| `image.repository` | `ghcr.io/pipelab-org/pipelock` | Image repository |
| `image.tag` | `""` | Tag used when `image.digest` is empty. Falls through to `.Chart.AppVersion` if also empty. |
| `image.digest` | `""` | Optional multi-arch manifest digest. When set, the chart renders `repository@digest` for pinning |
| `image.pullPolicy` | `IfNotPresent` | Image pull policy |

> **Upgrading from chart 0.2.0:** the default `image.digest` was cleared, so the chart now follows `.Chart.AppVersion` by default instead of a pinned digest. Set `image.digest` explicitly in your values if you need an immutable image reference.

### Ports

| Key | Default | Description |
|---|---|---|
| `service.port` | `8888` | Main proxy port (HTTP, MCP, fetch, WebSocket) |
| `service.mcpPort` | `8889` | MCP HTTP listener port. Only opened when `mcp.enabled=true` and `mcp.upstream` is set. |
| `service.metricsPort` | `9091` | Prometheus metrics |
| `service.adminPort` | `9090` | Authenticated admin API (`pipelock adaptive`, `pipelock session`). Only opened when `adminApi.enabled=true`. |

### Deployment mode

| Key | Default | Description |
|---|---|---|
| `mode` | `proxy` | Topology to render: `proxy`, `conductor`, or `fleetSink` |
| `conductorFollower.enabled` | `false` | Enables follower-side Conductor polling/audit wiring while staying in `mode: proxy` |

The default `proxy` mode runs `pipelock run`. `conductor` mode runs the verified Enterprise entrypoint `pipelock conductor serve` with separate follower mTLS and probe Services. `fleetSink` mode runs the standalone `pipelock fleet-sink` server; it is intentionally separate because the binary exposes independent listener, storage, auth, and mTLS flags.

### Health probes

Liveness and readiness probes hit `/health`, backed by the subsystem watchdog. The endpoint returns 503 when scanner, config, kill switch, session, or watchdog liveness fails — Kubernetes will restart the pod automatically.

| Key | Default | Description |
|---|---|---|
| `livenessProbe.httpGet.path` | `/health` | Probe path |
| `livenessProbe.periodSeconds` | `30` | Probe interval |
| `livenessProbe.failureThreshold` | `3` | Failures before restart |
| `readinessProbe.httpGet.path` | `/health` | Probe path |
| `readinessProbe.periodSeconds` | `10` | Probe interval |
| `readinessProbe.failureThreshold` | `2` | Failures before pod is marked unready |

### License (Pro / Enterprise)

Community installs do not need a license. Pro features (per-agent profiles, CIDR matching, budgets) require a signed token.

| Key | Default | Description |
|---|---|---|
| `license.enabled` | `false` | Mount the license token from a Secret |
| `license.existingSecret` | `""` | Name of the Kubernetes Secret holding the token |
| `license.secretKey` | `license.token` | Key within the Secret |
| `license.mountPath` | `/etc/pipelock/license` | Where the Secret is mounted in the pod |

When enabled, the chart sets `PIPELOCK_LICENSE_KEY` from the same Secret and renders `license_file` to the mounted Secret path.

Enterprise server modes use the license Secret as `PIPELOCK_LICENSE_KEY` because the current server commands do not accept a license-file flag. Conductor publisher, auditor, admin, reader, TLS, mTLS, trust roster, and CRL inputs are mounted as Secret files and never templated as plaintext values.

### Enterprise Conductor

| Key | Default | Description |
|---|---|---|
| `conductor.service.port` | `8895` | Follower mTLS API listener |
| `conductor.service.probePort` | `9092` | Plain HTTP health/readiness/metrics probe listener |
| `conductor.orgID` | `""` | Required organization scope shared by publisher, auditor, and admin bearer credentials |
| `conductor.fleetID` | `""` | Optional fleet scope shared by publisher, auditor, and admin bearer credentials; empty covers every fleet in `conductor.orgID` |
| `conductor.tls.serverSecretRef.name` | `""` | Existing TLS Secret with `tls.crt` and `tls.key` |
| `conductor.tls.clientCASecretRef.name` | `""` | Existing Secret with the follower client CA bundle |
| `conductor.tokens.publisher.secretRef.name` | `""` | Existing Secret for publisher bearer token file |
| `conductor.tokens.auditor.secretRef.name` | `""` | Existing Secret for auditor bearer token file |
| `conductor.tokens.admin.secretRef.name` | `""` | Existing Secret for admin bearer token file |
| `conductor.persistence.size` | `20Gi` | PVC size for policy and audit state |

### Enterprise follower

| Key | Default | Description |
|---|---|---|
| `conductorFollower.conductorURL` | `""` | HTTPS URL of the Conductor follower API |
| `conductorFollower.serverCASecretRef.name` | `""` | Existing Secret containing the Conductor server CA |
| `conductorFollower.clientSecretRef.name` | `""` | Existing Kubernetes TLS Secret for follower mTLS client identity; must contain `tls.crt` and `tls.key`, mounted at `client_cert_path` and `client_key_path` |
| `conductorFollower.trustRosterSecretRef.name` | `""` | Existing Secret containing the signed trust roster |
| `conductorFollower.auditQueueKeyringSecretRef.name` | `""` | Existing Secret containing the audit-queue encryption keyring; mounted separately from the queue PVC |
| `conductorFollower.persistence.bundleCache.enabled` | `false` | PVC for signed policy bundle cache |
| `conductorFollower.persistence.auditQueue.enabled` | `false` | PVC for durable audit queue |

The follower audit queue is single-writer. Pipelock uses an advisory lock for
one host / local-filesystem scope, but it is not a distributed lock for shared
RWX, network, or overlay PVCs. Use ReadWriteOnce storage, leader election, or a
separate audit queue per pod when running multiple followers.
Records on that PVC are encrypted; the keyring Secret is mandatory for
followers and must not be stored on the queue PVC.

### Fleet sink

| Key | Default | Description |
|---|---|---|
| `fleetSink.service.port` | `8894` | Audit sink listener |
| `fleetSink.service.probePort` | `9093` | Plain HTTP health probe listener |
| `fleetSink.tls.serverSecretRef.name` | `""` | Existing TLS Secret with `tls.crt` and `tls.key` |
| `fleetSink.tls.clientCASecretRef.name` | `""` | Existing Secret with follower client CA bundle |
| `fleetSink.readerToken.secretRef.name` | `""` | Existing Secret for audit query reader token file |
| `fleetSink.persistence.size` | `20Gi` | PVC size for audit store |

### Sentry

| Key | Default | Description |
|---|---|---|
| `sentry.enabled` | `false` | Set `SENTRY_DSN` env from a Secret |
| `sentry.dsnSecretRef.name` | `""` | Secret name |
| `sentry.dsnSecretRef.key` | `dsn` | Key within the Secret |

### Admin API

| Key | Default | Description |
|---|---|---|
| `adminApi.enabled` | `false` | Open the admin port for `pipelock adaptive` / `pipelock session` |
| `adminApi.tokenSecretRef.name` | `""` | Secret holding the bearer token. Required for authentication. |
| `adminApi.tokenSecretRef.key` | `token` | Key within the Secret |

When enabled, the chart sets `kill_switch.api_listen` in the generated pipelock.yaml and sources the bearer token from `PIPELOCK_KILLSWITCH_API_TOKEN`.

### MCP sidecar

| Key | Default | Description |
|---|---|---|
| `mcp.enabled` | `false` | Run as MCP HTTP listener bridging to `mcp.upstream` |
| `mcp.upstream` | `""` | Upstream MCP server URL |
| `mcp.listen` | `0.0.0.0:8889` | Listen address inside the pod |
| `mcp.authTokenFile` | `""` | Mounted bearer-token file used to authenticate the listener; recommended for every non-loopback listener |
| `mcp.allowUnauthenticated` | `false` | Explicitly acknowledge an unauthenticated listener; accepted only when the chart NetworkPolicy is enabled |
| `mcp.allowedOrigins` | `[]` | Exact browser Origins allowed to call the listener |

The port in `mcp.listen` must match `service.mcpPort`; the chart rejects a
render that would expose a Service port where Pipelock is not listening.

### Network policy

| Key | Default | Description |
|---|---|---|
| `networkPolicy.enabled` | `false` | Apply a default-deny NetworkPolicy with explicit egress for DNS, 80, and 443 |
| `networkPolicy.preset` | `dev` | Preset: `dev`, `restricted`, or `airgapped` |
| `networkPolicy.ingress` | `[]` | Full Kubernetes ingress rules override |
| `networkPolicy.egress` | `[]` | Full Kubernetes egress rules override |

Enterprise modes require `networkPolicy.enabled=true`. Use `networkPolicy.ingress` and `networkPolicy.egress` to name the allowed namespaces and pod selectors for followers, operators, DNS, KMS/HSM signing, and other deployment-local dependencies. The chart makes complete mediation deployable, but mediation completeness remains deployment-enforced: agents must not have a path around their local Pipelock follower.

`podMonitor.enabled` is supported for proxy and Conductor modes. The standalone fleet-sink server exposes `/health` but not a Prometheus metrics endpoint, so the chart rejects `podMonitor.enabled=true` in `mode: fleetSink`.

### Resources and memory

| Key | Default | Description |
|---|---|---|
| `resources.requests.cpu` | `25m` | CPU the scheduler reserves per replica |
| `resources.requests.memory` | `160Mi` | Memory the scheduler reserves per replica |
| `resources.limits.cpu` | `200m` | CPU cap per replica |
| `resources.limits.memory` | `256Mi` | Memory cap per replica; the container is OOM-killed above it |

These defaults come from enforced-limit load tests with receipts required and small requests. Working memory was a median 133-147 MiB at 1-4 clients, so each replica reserves 160Mi; three replicas reserve 480Mi of node memory. Peaks reached 194 MiB at 64 clients. At a 128 MiB limit the proxy was OOM-killed within its first requests and lost receipts.

**Large responses take turns.** Scanning a response needs far more memory than the response itself, so the proxy scans large ones in turn to limit memory use. Several at once are slower, and one that waits longer than `fetch_proxy.timeout_seconds` is refused with HTTP 503. The limit is soft, and one very large response can still need more than a small container has. If agents often fetch large responses in parallel, raise `resources.limits.memory` or lower `pipelock.fetch_proxy.max_response_mb`. See [Deployment sizing](../../docs/performance.md#deployment-sizing).

### High availability

| Key | Default | Description |
|---|---|---|
| `replicaCount` | `1` | Number of replicas |
| `podDisruptionBudget.enabled` | `false` | Apply a PodDisruptionBudget |
| `podDisruptionBudget.minAvailable` | `1` | Minimum replicas available during voluntary disruption |
| `topologySpreadConstraints` | `[]` | Spread replicas across zones / hosts |
| `priorityClassName` | `""` | PriorityClass for the pod |
| `terminationGracePeriodSeconds` | `600` | Seconds between SIGTERM and SIGKILL for the proxy pod; covers the receipt-group close at shutdown (Kubernetes default is 30; `null` leaves that default) |

### Pipelock configuration

The `.Values.pipelock` block is rendered into a ConfigMap as `pipelock.yaml` and mounted at `/etc/pipelock/pipelock.yaml` in `mode: proxy`. Any supported config section can be set under this key. See the [Pipelock learn guide](https://pipelab.org/learn/) for the full schema and [`values.yaml`](values.yaml) comments for common sections.

The chart automatically templates these into the config and they should not be set in `.Values.pipelock`:

- `fetch_proxy.listen` (from `service.port`)
- `metrics_listen` (from `service.metricsPort`)
- `kill_switch.api_listen` (from `service.adminPort` when `adminApi.enabled`)
- `license_file` (from `license.existingSecret`)

## Examples

See [`examples/`](examples/) for ready-to-use values configurations:

- `values-pro.yaml` — Licensed per-agent profile example with optional admin API and Sentry Secret wiring
- `values-mcp-sidecar.yaml` — MCP HTTP listener bridging to an upstream MCP server
- `values-ha.yaml` — 3 replicas, PodDisruptionBudget, topology spread, NetworkPolicy
- `values-enterprise-conductor.yaml` — Conductor control plane with separate follower and probe Services
- `values-enterprise-follower.yaml` — Follower proxy with Conductor mTLS, trust roster, bundle cache, and durable audit queue
- `values-enterprise-devfleet.yaml` — Standalone fleet-sink development deployment

### Validating examples locally

Each example is an executable claim: render it and validate the embedded config
rather than reading it. `helm lint` checks chart wiring; `pipelock check`
validates the rendered `pipelock.yaml`. The `extract_cfg` helper below uses
`awk` to pull the `pipelock.yaml` key out of the rendered `ConfigMap`.

```bash
# Helper: extract the embedded pipelock.yaml from a rendered example to a file.
extract_cfg() {  # usage: extract_cfg <example.yaml> <out.yaml>
  helm template t charts/pipelock -f "$1" | awk '
    /^  pipelock.yaml: \|/ { in_cfg=1; next }
    in_cfg && /^    / { sub(/^    /, ""); print; next }
    in_cfg && !/^    / { exit }
  ' > "$2"
}

# Lint + render every example; validate the embedded proxy config when present.
for f in charts/pipelock/examples/*.yaml; do
  helm lint charts/pipelock -f "$f"
  extract_cfg "$f" /tmp/rendered-pipelock.yaml
  [ -s /tmp/rendered-pipelock.yaml ] && pipelock check --config /tmp/rendered-pipelock.yaml
done
```

`values-enterprise-conductor.yaml` and `values-enterprise-devfleet.yaml` render
in flag-driven modes (`conductor` / `fleetSink`) and carry **no** proxy
`ConfigMap`, so there is no `pipelock.yaml` to `pipelock check` — validate those
by `helm lint` + `helm template` rendering alone.

Two examples reference deployment-time Secrets that are **absent on a laptop**,
so a naive local `pipelock check` reports a failure that is environmental, not a
config-shape bug — at deploy time the chart mounts those Secrets:

- `values-enterprise-follower.yaml` and `values-pro.yaml` set
  `license_file: /etc/pipelock/license/license.token` (the mounted Enterprise
  license Secret), and the follower example also references a license CRL.
- `values-pro.yaml` enables `adminApi`, which renders
  `kill_switch.api_listen` and wires `PIPELOCK_KILLSWITCH_API_TOKEN` from a
  Secret into the Deployment.

To reproduce a clean local check for those two, supply stand-ins for exactly the
deploy-time inputs the chart provides (a 0600 license file and the kill-switch
token env var) — do **not** weaken the examples:

```bash
# Stub the license file the Secret would mount (0600, or pipelock rejects it).
printf 'stub\n' > /tmp/license.token && chmod 600 /tmp/license.token

# Render, repoint the license path at the stub, and check with the admin token set.
extract_cfg charts/pipelock/examples/values-pro.yaml /tmp/rendered-pipelock.yaml
sed -i 's#/etc/pipelock/license/license.token#/tmp/license.token#' /tmp/rendered-pipelock.yaml
PIPELOCK_KILLSWITCH_API_TOKEN=stub-admin-token \
  pipelock check --config /tmp/rendered-pipelock.yaml
# → Config validation: OK   (Mode: strict)
```

(The follower example additionally references
`license_crl_file: /etc/pipelock/license-crl/license.crl`; stub that path the
same way. On a non-embedded local build `pipelock check` also prints a
`no license public key` warning, which is expected and not a validation error.)

## See also

- [Pipelock docs](https://pipelab.org/learn/)
- [Audit Packet schema](https://github.com/luckyPipewrench/pipelock/tree/main/sdk/audit-packet)
- [pipelock-verifier CLI](https://github.com/luckyPipewrench/pipelock/tree/main/cmd/pipelock-verifier)
