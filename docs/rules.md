# Community Rules

Pipelock ships with built-in DLP patterns and tool scanning. Community rule bundles add detections that ship on a faster cadence than the core binary. Wording rules built into Pipelock or in official `pipelock-*` bundles are [opt-in](guides/upgrading-wording-rules.md); wording rules from other publishers' bundles don't need that opt-in. They run once the bundle is installed and passes its signature, trust and version checks, while the scanner they belong to is on: `response_scanning` for injection rules and `mcp_tool_scanning` for tool-poison rules. `prompt_injection_detection.enabled: false` turns them off.

## Installing a Bundle

```bash
# Install the official community bundle (requires network access)
pipelock rules install pipelock-community

# Install from a third-party HTTPS source
pipelock rules install --source https://example.com/my-bundle/bundle.yaml my-bundle

# Install from a local path (signature verification skipped)
pipelock rules install --path /path/to/bundle/ --allow-unsigned
```

By default, Pipelock uses `$XDG_DATA_HOME/pipelock/rules/` when `XDG_DATA_HOME` is absolute. Otherwise it uses `.local/share/pipelock/rules/` under your home directory.

For a custom location, use the same absolute path for `--rules-dir` during installation and `rules.rules_dir` in the proxy config. Pipelock reads `~` literally in YAML. A relative path depends on the directory where the client starts the proxy.

> **Note:** Official bundle verification works in source builds because the official rules signing public key is compiled into the source. Release binaries additionally embed the rules keyring via ldflags. Use `trusted_keys` for third-party bundles signed by keys outside the official keyring.

## Installing a bundle through a Pipelock proxy

You can skip this section unless a wording rule is on: the built-in ones, which are off by default, or a rule from your config or an installed bundle. With none on, response scanning doesn't refuse a bundle for its wording. The `strict` and `hostile-model` presets still refuse the download until the registry host is in `api_allowlist`, whatever this section says. A rules bundle is a list of detection patterns, so its contents can match a wording rule that is on. If `pipelock rules install` runs behind a Pipelock proxy where one matches, that proxy can refuse to release the bundle. When it is refused, the install fails with a 403 and the command names the block-reason headers it saw without claiming to know who sent them:

```
HTTP GET https://pipelab.org/rules/pipelock-community/bundle.yaml: status 403: the response carries Pipelock block-reason headers (reason=prompt_injection, layer=response_scan), which points to a Pipelock proxy in front of this fetch refusing to release the bundle rather than the registry being down; any server can send these headers, so confirm the refusal in that proxy's log
```

If you see that refusal, the fix belongs in the **proxy's** config, not in the rules directory on the machine running the install. Name the exact artifact under `response_scanning.authenticated_artifacts`:

```yaml
response_scanning:
  authenticated_artifacts:
    - host: "pipelab.org"
      path: "/rules/pipelock-community/bundle.yaml"
      bundle_name: "pipelock-community"
```

`bundle_name` must equal the `name` field inside that bundle; the proxy refuses the artifact if they disagree, so the entry cannot be pointed at a different bundle later served from the same path.

This is not a destination exemption and it does not turn scanning off for the host. The proxy buffers that one response, fetches the signature files itself with fresh requests, and verifies the Ed25519 signature and any required ML-DSA companion against its embedded official keyring. It releases the body only if the signer is in the official tier and the bundle's name matches. Request-side DLP still applies. An artifact that is unsigned, signed by a third party or answered with a redirect is refused. The entry doesn't cover any other host, path, method or port, or a URL with a query string or userinfo. Those requests aren't refused by this check; they get the usual response scanning. Only wording matching on the verified artifact is skipped. Setting `rules.trust_embedded_keys: false` sends these responses through normal scanning.

No entry ships enabled in any preset. A standing exception to wording checks is the operator's decision to make, and an operator who never installs a rules bundle should not be carrying one.

## Updating and Removing

```bash
# Update to the latest version
pipelock rules update pipelock-community

# List installed bundles
pipelock rules list

# Show diff between installed and available versions
pipelock rules diff pipelock-community

# Remove a bundle
pipelock rules remove pipelock-community
```

## Status

```bash
pipelock rules status
```

Reports the overall health of the rules stack: the core tier built into the binary (and whether its response rules are off), the standard-tier source and pattern counts, every installed bundle's tier/version/rule counts/signed status, and any errors or warnings from the last load. Returns non-zero when any bundle has an error, including an unknown required feature or a signature failure. See [Degraded Bundle State](#degraded-bundle-state) for startup behavior.

Add `--json` for machine-readable output suitable for piping into dashboards or CI checks. `built_in_wording_active` says whether the config asks for the built-in wording rules. `core.response` counts the core response rules in the binary either way:

```bash
pipelock rules status --json | jq '.healthy'
```

## Tiers

Version 2 bundles declare a `tier`: `standard`, `community`, or `pro`. Version 1 bundles don't require this field. The declared tier doesn't prove who signed a bundle. Pipelock verifies the signer against the enabled embedded keyring and the operator's `trusted_keys`.

| Tier | Current behavior |
|------|------------------|
| `standard` | Accepted as a v2 tier declaration. An operator-trusted third-party signer can use it. Runtime loading rejects it if a configured tier-to-key binding excludes that signer. Replacing compiled standard patterns requires the reserved bundle name `pipelock-standard` and an enabled official signer. |
| `community` | Accepted as a v2 tier declaration. The official `pipelock-community` bundle uses the official signing key, but other bundles can use this declaration with an operator-trusted signer. |
| `pro` | Accepted as a v2 tier declaration. Current install and load paths don't require a paid license or a dedicated pro signing key. Signature, compatibility, and freshness checks still apply. Runtime loading also applies configured tier-to-key bindings. |

A bundle can't replace or disable the core rules. Core DLP always runs. Core response rules are wording rules, and like the standard ones they're off unless the config [asks for them](guides/upgrading-wording-rules.md). Standard DLP patterns, and standard response patterns when those rules are on, normally come from the binary's compiled defaults. A successfully loaded, officially signed `pipelock-standard` bundle replaces compiled standard patterns for each surface where it supplies active rules. A surface with no active rules from that bundle keeps its compiled fallback. Setting `dlp.include_defaults: false` or `response_scanning.include_defaults: false` disables that surface's standard defaults and standard-bundle patterns. `pipelock rules status` reports the selected sources in `standard_dlp_source` and `standard_response_source`.

Other bundle names add patterns without replacing the core or the selected standard source. Declaring `tier: standard` under another name doesn't grant replacement behavior.

When `pipelock-standard` is selected as the standard DLP source, Pipelock warns about each compiled standard DLP name for which the bundle supplies no active rule. The warning lists those names in sorted order, including names whose bundle rules were filtered out by settings such as `rules.disabled`, `rules.min_confidence`, or `rules.include_experimental`. A local override can still supply a listed name.

## RequiredFeatures

A bundle declares the engine features its rules need. Unknown features block the bundle at load time with a clear error:

```yaml
format_version: 2
name: my-company-rules
version: "2026.03.1"
tier: community
required_features:
  - dlp           # built-in DLP scanner
  - checksum      # post-match checksum validators (luhn, mod97, aba, wif, xprv, dea, npi)
  - response      # response scanning
rules:
  # ...
```

Valid feature names are 1-64 lowercase alphanumeric characters with underscores. When an older pipelock binary encounters a bundle that requires a feature it doesn't support, the bundle fails to load rather than silently dropping the feature-dependent rules. This prevents detection drift between the bundle author's expectations and the running binary.

## Core SSRF Literal

The immutable core scanner includes private-IP literal enforcement — it blocks literal RFC 1918 ranges, loopback, link-local, and cloud metadata addresses regardless of bundle tier or scanner configuration. This is a separate layer from the standard SSRF scanner and cannot be disabled wholesale. It honors `ssrf.ip_allowlist` for ordinary private and loopback addresses, but cloud-metadata, link-local, and multicast addresses are a non-overridable deny: no allowlist entry exempts them, and an entry that overlaps one is rejected at config load.

If you need to reach a private IP for legitimate internal use, do not disable pipelock — add the narrowest possible range (ideally a single `/32`) to `ssrf.ip_allowlist`, use `trusted_domains` for hostname-based internal services whose DNS you control, or scope pipelock to a narrower set of agents. There is no supported way to allow access to a cloud-metadata endpoint.

## How Rules Are Loaded

At startup, pipelock scans the rules directory for installed bundles. Eligible rules from each bundle are added to these scanners:

- **DLP rules** are added to the DLP pattern list alongside built-in patterns
- **Injection rules** are added to the response scanning pattern list
- **Tool-poison rules** are added to the tool description scanner

Bundles other than the officially signed `pipelock-standard` bundle add patterns alongside the configured built-in patterns. The standard bundle follows the per-surface replacement rules described under [Tiers](#tiers).

### Version-gate outcomes

| Bundle check | Outcome |
|---|---|
| The running build version cannot be proven against `min_pipelock` | Warn and load the bundle by default. Set `rules.allow_unversioned_bundle_load: false` to refuse it. |
| A released running version is below `min_pipelock` | Refuse the bundle. |
| The bundle format is incompatible | Refuse the bundle. |

During a rolling upgrade, set `allow_unversioned_bundle_load` explicitly on every instance. A binary from before this behavior treats an omitted value as refuse, so an omitted setting reads differently across a mixed fleet and the effective policy hash differs with it.

## Configuration

```yaml
# pipelock.yaml
rules:
  min_confidence: medium                    # skip experimental rules (low confidence)
  include_experimental: false               # default: only stable rules are active
  allow_degraded: false                     # strict mode refuses installed-bundle integrity failures
  trust_embedded_keys: true                 # default: trust the compiled official rules keyring
  # trusted_keys:                           # additional trusted public keys (beyond embedded keyring)
  #   - name: "vendor-security"
  #     public_key: "64-char-hex-encoded-ed25519-public-key"
```

## Degraded Bundle State

Pipelock separates rule-bundle load failures into two operator classes:

- **Integrity failures:** bad signatures, missing or mismatched `bundle.lock`, bundle hash mismatch, malformed installed bundle content, expired bundles, signer/tier mismatch, and freshness rollback state tampering.
- **Availability failures:** missing optional rules directory, bundle file read/stat failures, freshness lock failures, or a bundle that requires a newer engine feature.

In `mode: strict`, an integrity failure for an installed bundle refuses proxy startup, denies Claude Code, Cursor and Hermes hook calls, and fails `mcp scan` unless `rules.allow_degraded: true` is explicitly set. The error names the bundle and class so the operator can verify or reinstall the bundle before retrying. Availability failures keep the process available but mark the bundle state degraded.

In non-strict modes, Pipelock starts with the remaining rules but emits a structured `rule_bundle_degraded` audit event and a startup warning. `/stats` reports degraded bundle count and names under `rule_bundles`; `/metrics` exposes `pipelock_rule_bundles_degraded`.

On hot reload, a clean deletion of a previously live bundle is treated as a coverage drop. Strict mode rejects that reload and keeps the running config unless `rules.allow_degraded: true` is set on the candidate config. Non-strict modes allow the reload but emit a warning and audit event naming the bundle and pattern count dropped.

`rules.allow_degraded` is an emergency override, not a normal operating mode. Use it only after confirming the bundle store is intentionally unavailable or after choosing to continue while restoring bundle integrity.

## Trust Model

Bundles are Ed25519-signed YAML files. Pipelock checks the signature against a trusted key before loading rules. A trusted signer with an ML-DSA pin must also provide a valid ML-DSA-87 signature over the same bytes.

### Official bundles

Official bundles (like `pipelock-community`) are signed with the production key compiled into the source and also embedded in release binaries at build time. No additional configuration is needed.

A valid signature establishes that the bundle bytes were signed by a trusted key; it doesn't establish that they're the newest published bytes. The first successful install is trust on first use for freshness. For `format_version: 2`, the first accepted monotonic version establishes a local rollback floor for that tier and bundle name. When staging an installation or changed update, Pipelock rejects a monotonic version below the saved floor and checks expiry. Runtime loading applies those checks too. A same-version, same-digest update reports "already up to date" without rechecking freshness when the installed companion needs no change. Run `pipelock rules verify` to check installed signatures. Pipelock also records the highest accepted format by bundle name and checks it during staging and loading, preventing a return to v1 after v2 has been accepted.

Version 1 bundles don't receive the v2 monotonic-version or expiry checks. Install and update still reject a CalVer older than the currently installed version. That comparison doesn't preserve the highest version after the installed bundle is removed. Removing a bundle leaves saved v2 freshness history intact.

Deleting one freshness-state copy can cause Pipelock to restore it from the other copy. Missing state with a surviving freshness context is an error. After verifying the installed bundles, use `pipelock rules reset-freshness` for intentional recovery. Reset rebuilds floors from the installed bundles and discards higher historical values that are no longer represented there.

Private-root-only operators can set `rules.trust_embedded_keys: false` to remove the compiled official keyring from bundle verification. In that mode, bundles must be signed by `rules.trusted_keys`; unsigned local bundles are rejected, and strict mode treats non-matching installed bundles as integrity failures unless the operator explicitly enables `rules.allow_degraded`.

### Third-party bundles

Organizations can create and sign their own bundles. Add their public key to `trusted_keys` in your config. Pipelock verifies third-party signatures the same way it verifies official ones.

### ML-DSA rollout

Official ML-DSA enforcement starts with a Pipelock release that embeds official ML-DSA public keys. Before shipping that release, issue the keys, re-sign the official bundles, and publish their companion files. A build with an empty official ML-DSA keyring still uses Ed25519 for official bundles.

After upgrading to a build with official pins, run `pipelock rules update` to fetch and install the companions. An update can add or repair a companion even if the bundle version and manifest are identical. A missing or invalid required companion is treated as an integrity failure. Strict mode refuses startup unless you explicitly allow degraded protection. Other modes report degraded protection and load the remaining bundles.

For a third-party signer, set `rules.trusted_keys[].mldsa_public_key` to the signer's raw ML-DSA-87 public key in hex once its companion is available. Pipelock then requires both signatures from the pinned keys. A pin on a key the build already trusts applies too. Removing the pin on reload is reported as a security downgrade.

### Unsigned bundles

The `--allow-unsigned` flag skips signature verification during install. Use this only for local testing. Unsigned bundles log a warning at startup.

### Bundle keyring separated from the license key

As of v2.5.0 the bundle-signing keyring is stored and loaded independently from the license key. Rotating one does not force rotating the other. The migration is automatic on first load; bundles signed under the prior layout verify unchanged. Operators running a custom `trusted_keys` list are unaffected.

## Multi-bundle layout

The `pipelock-rules` repo uses separate directories so bundles can be signed and versioned independently. The installed directory is keyed by bundle name. For v2 bundles, freshness counters are keyed by tier and name, and install rejects a tier change for an already installed v2 name. Install the bundles you need side by side. Bundle names other than `pipelock-standard` add rules to the configured policy:

```bash
pipelock rules install pipelock-community
pipelock rules install --source https://example.com/finance-pii/bundle.yaml finance-pii
```

`pipelock rules list` shows the installed bundles and their versions, counts, and declared tiers. Version 1 bundles may have no declared tier. Rules in different bundles use namespaced identifiers so matching rule IDs don't replace each other. Identical regexes in different bundles remain separate loaded patterns. Reloading the same bundle replaces its previously merged patterns rather than appending a second copy.

The official registry also publishes the independently versioned
`healthcare-phi-pii` community bundle for regex-detectable healthcare and
financial identifiers.

## Bundle format contract

The published bundles and the reader in this repository share one format contract, and the [`pipelock-rules`](https://github.com/pipelab-org/pipelock-rules) repository owns the published side:

- [`compatibility/contract.yaml`](https://github.com/pipelab-org/pipelock-rules/blob/main/compatibility/contract.yaml) pins each format version to its JSON schema digest, and records each published bundle's digest, `min_pipelock` and the newest Pipelock release it was tested with.
- [`compatibility/pipelock-rules-format-v1.schema.json`](https://github.com/pipelab-org/pipelock-rules/blob/main/compatibility/pipelock-rules-format-v1.schema.json) is the schema for `format_version: 1`.
- [`scripts/check-compatibility-contract.py`](https://github.com/pipelab-org/pipelock-rules/blob/main/scripts/check-compatibility-contract.py) validates the contract against the exact published bytes.

On this side, the bundle fields are read in `internal/rules` (the `Bundle` type in `internal/rules/bundle.go`, loaded by `internal/rules/loader.go`). A change to which fields the loader accepts, or to a format version's meaning, needs a matching update to that contract. Check it before changing either side.

Publish the original `bundle.yaml.sig` (base64 Ed25519) beside `bundle.yaml`. Put ML-DSA signatures in the additional `bundle.yaml.sig.mldsa` file at the same origin and path prefix. Each line is `ml-dsa-87:<sha256-of-raw-public-key>:<base64-signature>`. The ML-DSA context is `pipelock rules bundle v1`, and both algorithms sign the exact `bundle.yaml` bytes. The companion accepts up to four signatures within 32 KiB so publishers can include signatures from old and new keys during rotation.

Installers and readers that predate ML-DSA continue to use the YAML and Ed25519 signature. The optional `mldsa_signer_id` in `bundle.lock` records the verified companion signer for provenance. Published keys and locally configured pins govern verification. Older readers ignore the new lock field. Finish or recover any in-progress bundle update with the same Pipelock version before downgrading the binary.

## Verifying Signatures

```bash
# Re-verify all installed bundles against the configured trust policy
pipelock rules verify
```

## Creating Your Own Bundle

A bundle is a single YAML file with a header and a list of rules:

```yaml
format_version: 2
name: my-company-rules
version: "2026.04.1"
author: vendor-security
description: "Internal detection patterns for Vendor Corp"
min_pipelock: "2.2.0"
tier: community
key_id: "d1517306bb5a0e596b5f5de996cec329e3980cc0f3dbc6a252c661d1c49f023a"
monotonic_version: 1
published_at: "2026-04-16T00:00:00Z"
expires_at: "2027-04-16T00:00:00Z"
required_features:
  - dlp

rules:
  - id: dlp-internal-api-key
    type: dlp
    status: stable
    name: "Vendor Internal API Key"
    description: "Detects Vendor Corp internal API keys"
    severity: critical
    confidence: high
    pattern:
      regex: 'vendor_[a-zA-Z0-9]{32}'
```

DLP rules may set `pattern.validator` to `luhn`, `mod97`, `aba`, `wif`, `xprv`,
`dea`, or `npi` when the identifier carries that checksum. Pipelock applies the
validator after a regex match, so malformed lookalikes do not become DLP
findings. Bundle authors should declare `required_features: ["checksum"]` and
set `min_pipelock` to the oldest Pipelock release whose rule-bundle loader
supports the specific validator value used. An older loader refuses the whole
bundle at parse time, before it reads `min_pipelock` or `required_features`,
and `required_features` cannot gate `dea` or `npi` because older loaders
already know `checksum`. See [Validated Patterns](configuration.md#validated-patterns)
for what each validator receives and what a checksum does not prove.

`format_version: 1` bundles still load for backwards compatibility, but new bundles should use `format_version: 2` so they can declare `tier`, `required_features`, and freshness metadata. The v2 validation also requires `key_id`, `monotonic_version`, `published_at`, and `expires_at`. `key_id` is the signing public key as 64 lowercase hex characters, and an install fails with `key_id must not be empty for v2+ bundles` without it. The value in the example is a placeholder; [Signing your bundle](#signing-your-bundle) shows how to get yours.

### Rule types

| Type | `type` value | Merged with |
|------|-------------|-------------|
| DLP pattern | `dlp` | `dlp.patterns` |
| Injection pattern | `injection` | `response_scanning.patterns` |
| Tool poison pattern | `tool-poison` | `mcp_tool_scanning` descriptions |

Every bundle rule matches regardless of case. Pipelock adds `(?i)` to a rule regex that doesn't already turn it on, for all three rule types. For an injection rule that opens with a flag group such as `(?s)`, `i` joins that group (`(?is)`), and a leading group that clears it, such as `(?-i)`, is kept as written. Wrap a span in `(?-i:...)` when it must match exact case.

Tool-poison rules with `scan_field: description` scan the tool's `description` and `description` fields nested in its input schema. Built-in scanning still covers every other agent-visible tool field, but those fields do not trigger description-scoped bundle rules.

Every tool-poison rule is a phrase rule, whichever field it reads (`description` or the tool `name`). Official `pipelock-*` bundle wording rules, including these, run only when [`prompt_injection_detection`](configuration.md#prompt-injection-wording-detection) asks for the built-in rules. A bundle from any other publisher is one you chose, and its rules run with your policy. `enabled: false` skips every wording rule, including yours and those from any bundle. `action: warn` logs a warning and delivers the listing. A match never latches hostile session taint.

Bundle rules are deny-only. A `pattern.exempt_domains` field is accepted for compatibility but ignored, and the loader reports a warning naming the rule when it sees one. Configure exemptions in the local Pipelock config instead.

### Machine-readable reader contract

A release-stamped Pipelock binary can export the rule-bundle contract it enforces:

```bash
pipelock rules schema > pipelock-rule-schema.json
```

The JSON records the exact Pipelock version and source revision, accepted bundle formats, YAML fields,
enum values, rule types, type-specific pattern fields, merge targets, and bundle action semantics. The
command refuses to produce an unversioned contract when the build can't report its source revision.
Consumers should pin output from an exact Pipelock artifact by digest instead of fetching a moving
release during ordinary pull-request checks.

### Signing your bundle

```bash
# Generate a keypair for your organization
pipelock keygen my-org

# Print the public key as 64-character hex
tail -n 1 ~/.pipelock/agents/my-org/id_ed25519.pub | base64 -d | od -An -vtx1 | tr -d ' \n'; echo

# Put that hex in the bundle's key_id, then sign the bundle (uses the keystore at ~/.pipelock/)
pipelock sign bundle.yaml --agent my-org

# Distribute: bundle.yaml + bundle.yaml.sig + your public key hex
```

`pipelock keygen` writes the public key file as two lines: a `pipelock-ed25519-public-v1` header and the key in base64. Both `key_id` and `trusted_keys[].public_key` take the hex form of the same key, and Pipelock doesn't convert the base64 for you: a base64 value in `trusted_keys` is rejected at config load with `public_key must be exactly 64 hex chars`. The `key_id` must match the key that signed the bundle, otherwise the install fails with a `key_id mismatch` error. Set `key_id` before you run `pipelock sign`, because the signature covers the whole file.

Users add your public key to their `trusted_keys` config to verify your bundles:

```yaml
rules:
  trusted_keys:
    - name: "my-org"
      public_key: "d1517306bb5a0e596b5f5de996cec329e3980cc0f3dbc6a252c661d1c49f023a"
```

To publish an ML-DSA companion, generate a separate seed file and give the printed public hex to your users. Keep the seed file private.

```bash
pipelock signing key generate-mldsa --purpose rules-official-signing --out rules.mldsa.key
pipelock sign bundle.yaml --agent my-org --rules-mldsa-key rules.mldsa.key
```

Distribute `bundle.yaml.sig.mldsa` alongside the original two files. For key rotation, sign the same manifest once per ML-DSA key. The signing command appends each key's signature or replaces that key's previous signature. When the manifest changes, start a fresh companion and sign with each key needed for the new manifest.

## Hosting

The official community bundle is hosted at `pipelab.org/rules/`. The `pipelock rules install` command fetches from this URL by default. Self-hosted bundles can be served from any HTTPS endpoint using the `--source` flag.

## Version Format

Bundles use CalVer: `YYYY.MM.patch` (e.g., `2026.03.1`). The `min_pipelock` field ensures compatibility with the installed binary version.
