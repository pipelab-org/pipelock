# TLS Interception Setup Guide

Pipelock can intercept CONNECT tunnel traffic by performing a TLS MITM: it terminates TLS with the client using a forged certificate, scans the decrypted request and response, then forwards to the upstream server over a separate TLS connection. This closes the body-blindness gap that exists with opaque CONNECT tunnels.

Without TLS interception, Pipelock can enforce controls on CONNECT metadata and tunnel accounting, including handshake-header DLP when header scanning is enabled. It cannot inspect the encrypted HTTPS content. Interception exposes the inner request and response to the configured DLP and response scanners; the controls available without it are listed below.

## What is enforced when interception is off

An HTTPS request through a CONNECT tunnel is encrypted end to end, so with interception disabled Pipelock sees the CONNECT host and handshake, but cannot read the inner request path, query, body, or response. For HTTPS traffic in that mode:

- **Enforced (from CONNECT metadata or tunnel accounting):** destination allowlist/blocklist, SSRF on the CONNECT host, URL DLP/entropy checks that apply to the CONNECT host, connection rate limits, data budget, CONNECT handshake-header DLP, kill switch, and receipt gates. A `request_policy` or contract rule is enforced only to the extent it matches CONNECT metadata (the synthetic `https://host/`); any rule that matches inner HTTPS method, path, query, headers, or body requires interception.
- **Not applied to the encrypted HTTPS content:** path/query entropy, body DLP, `request_body_scanning`, and `response_scanning`. These operate on plaintext the proxy never sees for HTTPS, so they silently do not inspect HTTPS request paths, bodies, or responses.

This is expected behavior, not a bypass: tunnel-level controls still apply, but HTTPS content visibility does not exist unless Pipelock terminates TLS. Plaintext HTTP through the forward proxy is unaffected (its full URL and body are visible, so all scanners apply).

When the forward proxy accepts CONNECT tunnels and interception is off, `pipelock run` prints this advisory at startup and on hot reload:

```text
WARNING: tls_interception: HTTPS tunnel contents are not decrypted, so Pipelock cannot check what is sent or received inside. It still checks tunnel setup and applies tunnel limits. For details, run pipelock doctor with the same config.
```

Enable interception (below) to scan HTTPS content, or accept tunnel-level-only HTTPS content visibility as a deliberate posture.

## Quick Start

For a new setup, let `init` do it. It creates a new CA in its own `pipelock-ca-…` folder beside the config and turns inspection on. It never uses a CA that is already there, and it never deletes one. `pipelock exec` offers the CA to the program it starts, but a program can ignore the setting and then fail to open HTTPS sites. The system trust store isn't changed:

```bash
pipelock init --inspect-https --output ./pipelock.yaml
pipelock run --config ./pipelock.yaml
pipelock exec --config ./pipelock.yaml -- YOUR-AGENT    # in a second window
```

The config directory must be on a filesystem that supports hard links. If CA creation fails because the filesystem doesn't support them, use `--output` to choose another location. A failed setup can leave an unused CA directory behind.

To add inspection to an existing config, or to trust the CA system-wide, follow the manual steps. If the config already has a `tls_interception` section, edit that section instead of appending another one:

```bash
# 1. Generate a CA
pipelock tls init

# 2. Trust it (prints platform-specific instructions)
pipelock tls install-ca

# 3. Enable in config
cat >> pipelock.yaml << 'EOF'
tls_interception:
  enabled: true
EOF

# 4. Run
pipelock run --config pipelock.yaml
```

With inspection on, `fetch_proxy.monitoring.max_requests_per_minute` counts each request inside HTTPS, and one web page can make hundreds. A config made before this version may still say 60 or 120, which leaves large pages incomplete. Raise it or set it to `unlimited`; see [what the request limit counts](../configuration.md#what-the-request-limit-counts).

`pipelock sandbox` and `pipelock guard` also use `tls_interception` for HTTPS traffic through their proxy. They load the CA before launching the workload and stop if the CA can't be loaded. The workload must trust that CA, as in [Step 2](#step-2-trust-the-ca), or its HTTPS clients reject the intercepted certificates. Restart the command after changing the TLS interception settings or CA files.

## Step 1: Generate the CA

```bash
pipelock tls init
```

This creates two files in your pipelock home directory: `~/.pipelock/` by default, or the `--home <dir>` or `PIPELOCK_HOME` directory when either is set:
- `ca.pem`: the CA certificate (share this, it's public)
- `ca-key.pem`: the CA private key (protect this, `0600` permissions)

`pipelock run` and `pipelock check` resolve the default CA path the same way, so the proxy loads the CA that `tls init` wrote as long as both commands use the same `--home` or `PIPELOCK_HOME`. If the resolved home has no CA but `~/.pipelock` does (for example you set `--home`/`PIPELOCK_HOME` after already running `tls init` once), startup refuses rather than silently loading the older CA; the error names both directories and suggests setting `tls_interception.ca_cert`/`ca_key` to keep using the older CA, or running `pipelock tls init` with the new home. The examples below assume the plain `~/.pipelock` default.

Options:

| Flag | Default | Description |
|------|---------|-------------|
| `--out` | pipelock home (`--home`, `PIPELOCK_HOME`, or `~/.pipelock`) | Output directory |
| `--org` | `Pipelock` | Organization name in certificate subject |
| `--validity` | `87600h` (10 years) | How long the CA is valid |
| `--force` | `false` | Overwrite existing files |

Custom output directory:

```bash
pipelock tls init --out /etc/pipelock/tls --org "My Company"
```

If using a custom directory, set `ca_cert` and `ca_key` in your config:

```yaml
tls_interception:
  enabled: true
  ca_cert: /etc/pipelock/tls/ca.pem
  ca_key: /etc/pipelock/tls/ca-key.pem
```

> **Use `pipelock tls init` — don't hand-mint the CA with openssl RSA.** Pipelock's CA loader (`certgen.LoadCA`) calls `x509.ParseECPrivateKey` on the key file, so it requires an ECDSA private key (any curve the `crypto/ecdsa` package accepts — P-224, P-256, P-384, P-521). RSA and Ed25519 CA keys are rejected at startup with `load TLS CA: parse ec private key` and pipelock exits rather than run without interception. `pipelock tls init` generates a P-256 ECDSA CA, which is what end-entity certs pipelock mints at runtime also use; if you need an org-rooted CA chain, an ECDSA intermediate (e.g. `openssl ecparam -name prime256v1`) signed from your root will load. End-entity certs for your upstream servers signed by this CA can be RSA without issue — the ECDSA constraint is only on the CA key itself.

## Step 2: Trust the CA

The agent (or whatever makes HTTPS connections through pipelock) must trust the CA certificate. Otherwise TLS handshakes fail with certificate verification errors.

### System Trust Store

```bash
pipelock tls install-ca
```

This prints platform-specific instructions. You still need to run the commands it shows.

**Linux (Debian/Ubuntu):**
```bash
sudo cp ~/.pipelock/ca.pem /usr/local/share/ca-certificates/pipelock-ca.crt
sudo update-ca-certificates
```

**Linux (RHEL/Fedora):**
```bash
sudo cp ~/.pipelock/ca.pem /etc/pki/ca-trust/source/anchors/pipelock-ca.crt
sudo update-ca-trust extract
```

**macOS:**
```bash
sudo security add-trusted-cert -d -r trustRoot \
  -k /Library/Keychains/System.keychain ~/.pipelock/ca.pem
```

**Windows (elevated Command Prompt):**
```cmd
certutil -addstore -f "ROOT" %USERPROFILE%\.pipelock\ca.pem
```

### Per-Application Trust

Some tools ignore the system trust store. Set the CA path explicitly:

**Chrome and Chromium on Linux**, including browsers started by Playwright or Puppeteer. Run these commands as the browser user.
```bash
nssdb="$HOME/.pki/nssdb"
if [ ! -f "$nssdb/cert9.db" ] && [ -f "$HOME/.local/share/pki/nssdb/cert9.db" ]; then
  nssdb="$HOME/.local/share/pki/nssdb"
fi
mkdir -p "$nssdb"
certutil -d "sql:$nssdb" -A -t C,, -n "Pipelock CA" -i ~/.pipelock/ca.pem
```

Restart the browser after importing the CA. Chromium 146 and newer default to `~/.local/share/pki/nssdb` and prefer an existing `~/.pki/nssdb` database. The commands use the existing database when there is one. `certutil` is in `libnss3-tools` on Debian and Ubuntu, `nss-tools` on Red Hat-family distributions, `mozilla-nss-tools` on openSUSE, and `nss` on Arch. `pipelock contain install` imports the CA for the contained agent. See the [Chromium certificate management guide](https://chromium.googlesource.com/chromium/src/+/main/docs/linux/cert_management.md).

**Node.js / npm:**
```bash
export NODE_EXTRA_CA_CERTS=~/.pipelock/ca.pem
```

**Python (requests/httpx):**
```bash
export REQUESTS_CA_BUNDLE=~/.pipelock/ca.pem
export SSL_CERT_FILE=~/.pipelock/ca.pem
```

**Go:**
```bash
export SSL_CERT_FILE=~/.pipelock/ca.pem
```

**curl:**
```bash
curl --cacert ~/.pipelock/ca.pem https://example.com
# Or set globally:
export CURL_CA_BUNDLE=~/.pipelock/ca.pem
```

## Step 3: Configure

Minimal config:

```yaml
tls_interception:
  enabled: true
```

Full options:

```yaml
tls_interception:
  enabled: true
  ca_cert: ""                    # default: <pipelock home>/ca.pem (--home, PIPELOCK_HOME, or ~/.pipelock)
  ca_key: ""                     # default: <pipelock home>/ca-key.pem (same precedence)
  max_response_bytes: 5242880    # 5MB, block responses larger than this
  passthrough_domains:           # bypass interception for these domains
    - "*.pinned-service.com"
    - "api.payment-provider.com"
```

### Passthrough Domains

Some services use certificate pinning or mutual TLS that breaks under interception. Add them to `passthrough_domains`:

```yaml
tls_interception:
  enabled: true
  passthrough_domains:
    - "*.apple.com"              # Apple services pin certificates
    - "mtls.internal.corp.com"   # mTLS endpoint
```

Passthrough connections are spliced (bidirectional byte copy) without decryption. Hostname-level scanning (blocklist, SSRF, SNI verification) still applies.

Supports exact match (`api.example.com`) and wildcard prefix (`*.example.com` matches `sub.example.com` and `deep.sub.example.com`, but not the apex `example.com`). Entries must be ASCII hostnames with no whitespace and at most one trailing dot. A wildcard over any public suffix (`*.com`, `*.co.uk`, `*.github.io`, `*.s3.amazonaws.com`) is refused at load; list exact hosts instead (`mybucket.s3.amazonaws.com`), or keep intercepting that traffic with a trusted local CA.

### Fail-Closed Behavior

TLS interception is fail-closed:
- Compressed responses Pipelock cannot decode (anything other than single-layer gzip or deflate): blocked (scanning would be bypassed)
- Responses larger than `max_response_bytes`: blocked
- TLS handshake failures: connection closed
- Certificate generation errors: connection closed

## Verifying It Works

```bash
# Start pipelock with TLS interception
pipelock run --config pipelock.yaml &

# Test through the proxy (should succeed)
HTTPS_PROXY=http://127.0.0.1:8888 curl -s https://example.com

# Test DLP through CONNECT tunnel with a fake AWS key (should be blocked)
FAKE_KEY="AKIA""IOSFODNN7EXAMPLE"
HTTPS_PROXY=http://127.0.0.1:8888 \
  curl -s "https://httpbin.org/post" \
  -d "token=${FAKE_KEY}"
```

Check the pipelock logs (stderr) for scan results.

## Post-Quantum Key Exchange

An inspected connection is two TLS connections, one from the client to Pipelock and one from Pipelock to the site. Each negotiates its own keys. Pipelock offers the hybrid X25519MLKEM768 exchange on both, and uses it when the other end supports it too. That protects recorded traffic from being decrypted later by a quantum computer.

If the client or the site doesn't support it, that connection uses a classical exchange. Pipelock doesn't refuse it. A site that only supports TLS 1.2 always gets a classical exchange. Certificates, including the ones Pipelock generates, still use classical signatures.

## Troubleshooting

### "certificate signed by unknown authority"

The agent doesn't trust the pipelock CA. Either:
1. Install the CA in the system trust store (Step 2)
2. Set the per-application CA env var (see above)
3. Add the domain to `passthrough_domains` if you can't modify the client

### "x509: certificate is valid for X, not Y"

The hostname in the request doesn't match what pipelock generated. This usually means a DNS or proxy misconfiguration. Check that `HTTPS_PROXY` is set correctly and the target hostname resolves properly.

### Compressed response blocked

Pipelock decodes a single-layer gzip or deflate response and scans it normally. It blocks a response during interception when it can't decode it: the upstream sent an encoding Pipelock cannot decode, such as `br` or `zstd`, or a stacked or malformed body. Pipelock's transport sets `Accept-Encoding: identity` to request uncompressed responses, but some servers ignore this.

If you trust the domain, add it to `passthrough_domains`.

### Performance

TLS interception adds latency for the MITM handshake. Pipelock mitigates this with:
- Connection pooling (shared `http.Transport` reuses TCP+TLS connections)
- Bounded certificate cache (avoids regenerating leaf certs for repeated hosts)
- ECDSA P-256 keys (faster than RSA for signing)

For high-throughput environments, consider using passthrough for trusted high-volume domains.

## Windows certificate revocation checking

Windows Schannel/CryptoAPI clients, including built-in `curl.exe`, Git for Windows
using Schannel, winget, and WinHTTP/.NET clients with revocation checking enabled,
need a revocation source for intercepted leaf certificates. Without one they can
report `CRYPT_E_NO_REVOCATION_CHECK` even when the CA is trusted or passed with
`--cacert`.

When interception is enabled, Pipelock advertises an HTTP CRL distribution point
in new leaf certificates. The main listener serves an empty, CA-signed DER CRL at
`/.well-known/pipelock/ca.crl` for GET and HEAD. The CRL is valid for 24 hours and
refreshes one hour before expiry; HTTP responses permit caching for one hour.
This supports certificate revocation checking compatibility for short-lived
interception leaves. It is not a service for revoking individual certificates.

The default URL uses the bound main listener address and actual port. Wildcard
addresses (`0.0.0.0` or `::`) become `127.0.0.1`. For a local proxy, Windows can
retrieve this loopback URL directly through WinHTTP, which normally bypasses
proxies for loopback. An absolute-form proxy request to the listener's own
loopback address and port at exactly this path is also answered locally. Other
self-target paths and ports retain normal proxy handling and SSRF restrictions.

For remote clients, wildcard or loopback defaults are not reachable on the proxy
host. Configure an HTTP URL that the client can reach, routing it to the CRL
endpoint on that same proxy instance:

```yaml
tls_interception:
  enabled: true
  crl_url: "http://proxy.vendor.example:8888/.well-known/pipelock/ca.crl"
```

Only ASCII `http://` URLs are accepted (percent-encode non-ASCII path text): HTTPS could require another certificate
revocation check while retrieving the revocation list. Credentials and fragments
are not accepted. `crl_url: "off"` omits the leaf distribution point and restores
the previous certificate shape; Windows clients requiring revocation checks may
then refuse these certificates. Omitted, null, and empty values use the default.
OpenSSL, Go, Node, and Python clients do not normally fetch this CRL automatically.

CAs generated by `pipelock tls init` permit CRL signing. If an imported CA lacks
that key usage, Pipelock omits the distribution point and logs one warning per
proxy process. Generate and distribute a replacement CA to enable compatibility.
An unrelated hot reload retains the CRL cache; changing `crl_url` invalidates
cached leaves. Replacing the CA switches the responder to the new issuer, so
clients must trust that issuer and establish new TLS connections. The endpoint
returns 404 when interception is disabled or the CA cannot sign CRLs, and 405 for
methods other than GET and HEAD. Existing kill-switch enforcement also applies.

With the local CA available, a Windows smoke request needs no revocation override:

```powershell
curl.exe --proxy http://127.0.0.1:8888 --cacert "$env:USERPROFILE\.pipelock\ca.pem" https://example.com/
```
