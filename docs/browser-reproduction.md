# Portable synthetic browser reproduction

This is a diagnostic harness for the shipped Pipelock proxy and sandbox. It
uses a generated application, generated JavaScript, synthetic login values,
and new disposable browser profiles. It never visits a production site or
reads an existing profile. No third-party bundle is checked in.

## Repository mechanisms and ownership

- `pipelock sandbox --strict` uses the existing user/network namespace, Unix
  proxy bridge, Landlock, seccomp and descendant cleanup. It does not require
  root, nftables or systemd. See [sandbox launch posture](guides/sandbox.md).
- `pipelock contain` is a different deployment: dedicated identities, systemd
  namespace/doorway units, nftables, proxy/CA environment and a managed display.
  See [contain CLI](contain-cli.md). The [contained browser check](#contained-browser-check)
  installs it for real on a disposable machine. The other modes never touch it.
- Exact `dns.host_overrides` plus `trusted_domains` is the documented synthetic
  fixture route. The strict proxy allowlist contains only the fixture hostname.
  The raw loopback address and a second forbidden hostname remain blocked.
- The repository viewer is a Unix-socket RFB relay, with peer identity checks,
  view/input separation, a viewer cap and a renewable control lease. The contained
  browser check exercises it with a small built-in VNC client. noVNC assets and the
  `agent-browser` daemon are not shipped or tested here.
- `scripts/ci_process_supervisor.py` owns/reaps runner child processes. Both
  stdout and stderr are continuously drained with bounded retained tails.
  TERM/INT to the runner requests orderly teardown at safe checkpoints;
  interrupted runs remain failed. SIGKILL cannot run Python cleanup handlers.

The default command requires the real strict sandbox. A failed launch remains
failed/refused. The runner never retries with best-effort, disables Chromium's
sandbox, changes host policy, installs dependencies or loads credentials.

### Current strict Chromium compatibility limit

The standalone `sandbox --strict` launch is currently unsupported for Chromium
with Chromium's own sandbox enabled. It maps the workload to UID 0 in its user
namespace, which Chromium rejects, and its unchanged seccomp policy denies the
nested namespace operations Chromium's sandbox needs. A host satisfying the
kernel prerequisites below does not remove these conflicts. Native Node thread
compatibility does not establish Chromium compatibility. Do not disable either
sandbox or relax namespace policy to make this diagnostic pass.

`pipelock contain run` uses a dedicated nonroot identity and a managed network
namespace, so Chromium runs there with its own sandbox on. The
[contained browser check](#contained-browser-check) tests that path. The default
strict run remains a failure diagnostic, not a supported browser acceptance command.

## Prerequisites and fresh setup

Use a clean public-repository checkout and an explicitly built candidate binary.
Requirements are Linux, Python 3.10+, Node 22+ with no npm dependencies, and a
system Chromium executable. Record exact versions rather than using unpinned
`latest` installs. Go 1.26+ is required to build Pipelock. The cloud environment
setup should install pinned versions from official distribution/vendor sources;
the harness intentionally performs no installation itself.

A saved coding environment must contain only this public repository and these
public dependencies. It needs no production secrets, workstation mounts,
existing browser profiles or private operational directories. Run capability
checks again in each environment: matching packages do not establish matching
kernel permissions. Strict runtime additionally needs Landlock, unprivileged
user/network/mount namespaces, permitted Unix sockets, seccomp and subreaping. The repository process
supervisor also needs `/proc/self/task/<pid>/children`; the harness refuses
long-lived child launch if that cleanup facility is absent.

```bash
make build
PIPELOCK_BROWSER_TEST_BIN="$PWD/pipelock" \
  python3 -m unittest discover -s scripts/e2e/browser_repro -p 'test_*.py'
node --check scripts/e2e/browser_repro/driver.mjs
node --test scripts/e2e/browser_repro/test_contracts.mjs
```

These commands validate the build and harness components, including real CLI
startup and refusal of an occupied healthy listener. Without
`PIPELOCK_BROWSER_TEST_BIN`, those CLI integration tests report an explicit skip.
They do not establish browser or containment acceptance. The default browser
run (`python3 scripts/e2e/browser_repro/run.py --pipelock ./pipelock --output
/tmp/browser-repro-strict`) currently encounters the strict compatibility limit
above and must not be requested as a passing acceptance rerun.

The output directory must not already exist. `--node` and `--chromium` accept
explicit executable paths. The selected Node command is queried for its actual
`process.execPath` in the isolated environment, so a version-manager launcher
is not mistaken for the runtime. Node 22+ and a native Linux executable are
required. That runtime is copied into the already granted disposable workspace;
its content hash and copied executable identity are checked. No extra host
directory read grant is added. A launcher that cannot resolve Node without its
usual home/configuration must be replaced with an explicit native `--node` path.
The runtime must use system libraries available under the normal sandbox policy.
A runtime needing additional private dependencies is unsupported rather than a
reason to broaden access. The browser profile and synthetic state are created
in that fresh workspace. Removal requires verified local process cleanup and
successful evidence saves. Incomplete cleanup or an evidence-save failure keeps
the workspace and reports its path. An incomplete summary is saved before removal;
the terminal summary can claim completion only after required cleanup succeeds.
The executable identity probes run before containment; they do not establish
strict Node or browser compatibility. The unchanged strict launch and cleanup
assertions must still complete on the acceptance host.

When strict launch is unavailable, an operator may explicitly run the separate
proxy diagnostic below. This is **not Pipelock kernel containment**, even when
Chromium itself starts successfully. The [contained browser check](#contained-browser-check)
tests containment.

```bash
python3 scripts/e2e/browser_repro/run.py --mode proxy-only \
  --pipelock ./pipelock --output /tmp/browser-repro-proxy
```

The proxy-only mode leaves Chromium's own sandbox enabled and does not claim
that raw direct egress is blocked. It binds a temporary proxy and fixture only
to loopback. The runner selects a random nonzero high port without probing or
prebinding it, because file-backed CLI configuration rejects port zero. Only
the candidate proxy binds that port. The runner requires its exact requested
address in that invocation's complete JSON startup record before checking
health. An occupied port fails the run; randomness is not proof of availability
or ownership. Missing, mismatched, ambiguous or truncated startup evidence also
fails; an existing daemon's healthy endpoint cannot substitute for it.

Keep `TMPDIR` short. Chromium puts a Unix socket under it and exits with `Socket
path too long` otherwise; the message is in `browser.json`.

## Contained browser check

`scripts/e2e/browser_repro/contained.py` answers one question on a real machine:
can an agent use an ordinary browser inside `pipelock contain`, and can its
operator see and control that browser, without weakening containment? It takes
about a minute, and needs root because it performs a real installation.

Run it only on a fresh disposable VM or hosted CI runner. It checks common Pipelock paths and account names before it starts, then rolls back its installation when it finishes.

```bash
make build
sudo install -m 0755 pipelock /opt/pipelock-under-test
sudo python3 scripts/e2e/browser_repro/contained.py --disposable-machine \
  --pipelock /opt/pipelock-under-test --node "$(node -p process.execPath)" \
  --chromium /opt/google/chrome/chrome --output /var/tmp/contained-browser
```

It needs the [contain installation prerequisites](contain-cli.md), TigerVNC's
Xvnc, `openssl`, Node 22+ and Chrome or Chromium. The contained account must be
able to run all three programs, so keep them out of a private home directory. On
Ubuntu 23.10 and later, a browser outside the packaged path also needs an AppArmor
profile that allows user namespaces, or it exits with `No usable sandbox!` whether
or not Pipelock is installed. The Google Chrome package ships one. See the
[Chromium instructions](https://chromium.googlesource.com/chromium/src/+/main/docs/security/apparmor-userns-restrictions.md).
Never answer that error with `--no-sandbox`.

The runner requires each of these observations.

| Check | What has to happen |
|---|---|
| `installed_first` | Keys and a CA generated in the operator's home, then the documented `contain install` with HTTPS inspection, a display and a viewer. Every `contain verify` probe passes, with none skipped or off |
| `installed_again` | The same with a new CA, replacing the first one. Every probe still passes, and install restarted the proxy to load the new CA |
| `browser` | Chromium with its own sandbox and a visible window loads pages, takes input, signs in to a generated form, downloads a file, restarts with its profile, and recovers from failed requests. It gets no proxy flag: the launch environment alone routes it. Headed runs on the bare `Xvnc` display pass `--window-position=0,0`, `--disable-gpu`, `--disable-backgrounding-occluded-windows`, `--disable-renderer-backgrounding`, and `--disable-background-timer-throttling` (recorded in `browser.json`), which `pipelock contain` doesn't inject into agent browsers. A direct connection to the fixture fails, and a synthetic secret, another host and a raw address are refused |
| `browser_https` | The same browser uses the installed Pipelock CA for inspected HTTPS over HTTP/2. Declared resources load. Altered, secret-bearing or undeclared requests are refused |
| `operator_view_only` | `pipelock contain view` shows the page. The fixture records no click or key from the view-only connection during the observation window |
| `operator_control` | With `--control`, both reach the page, and a second controller is refused |
| `agent_reads_operator_input` | The agent starts a form field, the operator adds a random word to it through `contain view --control`, and the agent reads both back from the same page. Only the viewer client is given the word |
| `operator_reconnect` | Control works again after a disconnect |
| `viewer_refuses_other_users` | Root, another account and the contained agent can't attach |
| `containment_after` | Every probe still passes after all of that |
| `evidence` | The audit log records the canary refusal, browser results match the fixture and proxy evidence, and the sealed receipt chain verifies offline against the public key saved at setup |
| `removed` | `contain rollback --keep-data=false` succeeds and the checked installation paths and accounts are gone |

The fixture counts the input events and requests that reach it. The browser driver reads the field from the page, and the runner compares it with the text it sent through the viewer. `summary.json` holds the result next to each command's output, screenshots, receipts and the browser reports. `--keep` leaves containment installed for debugging.

The [Browser acceptance](../.github/workflows/browser-acceptance.yaml) workflow
runs this check, and the proxy-only runs above, on a new hosted machine.

It doesn't cover public sites, a real login, a real VNC program, `agent-browser`,
default-flag headed Chromium rendering on a GPU-less `Xvnc` display (the headed
harness explicitly passes software-compositing and anti-throttling flags), or
distributions other than the one it runs on.

## What the runner observes

The generated app loads roughly 2 MB of readable, deterministic JavaScript,
then a delayed script and API. The visible `ready` state requires all three and
rendered data. `--bundle-bytes` controls the target size (4 KiB–8 MB); size
policy can legitimately refuse a large response and is never relaxed by the
runner. `generated_bundle(size, marker=True)` appends the inert literal
`BROWSER_REPRO_RESPONSE_MARKER` for scanner-owner custom-rule benchmarks.

The matrix includes:

- Fresh-profile cold navigation, verified browser-cache warm navigation,
  a separate reload, and a deliberately delayed API
- Visible data completion, actual CDP keyboard/pointer input, count state,
  viewport/screen dimensions, bounded requestAnimationFrame samples and PNGs
- Intended HTTP 503, truncated API and deliberately pending API; the latter
  remains `expected_pending` after its observation window, never application PASS
- A downloaded file whose contents match what the fixture sent
- Synthetic login, redirect, persistent cookie and independently seeded storage
  across an actual browser process restart, plus a cleared-cookie redirect back to login
- Exact-host mediated positive control, forbidden-host and literal-loopback
  refusal, outbound synthetic canary refusal, and a benign response marker
  matched by the shipped System Override rule
- In standalone strict and contained modes: distinct network namespace
  and direct failure against the parent's witnessed, owned loopback endpoint.
  This direct-endpoint check probes no outside target

The parent fixture counts corroborate that outbound refusals never arrived,
that the response marker did arrive before response scanning, and that each
intended error/pending endpoint was actually requested. A refused connection
without a parent witness and a namespace observation is not containment proof.

## Evidence and interpretation

This section describes `run.py`. Its summary identifies candidate/harness, generated
fixture and configuration hashes, scope and cleanup witnesses, checkout SHA, tracked
diff hash and dirty status.
The checkout SHA does not cryptographically prove the supplied binary was built
from it; retain the separate build log and commit identity.

A failed or interrupted run reports containment as `not_established`, even if
earlier namespace or lifecycle observations succeeded. Those observations stay
in the report for diagnosis; a later fixture, cleanup or cancellation failure
invalidates the runner's aggregate success. Proxy-only runs retain their explicit
`not_tested_proxy_only` label and never establish containment.

JSON publication prepares a private temporary file in the same directory,
completes its write, flush and close, then atomically replaces the destination.
An initial write or replacement failure leaves any previously saved summary
unchanged.
Cancellation is checked after workspace cleanup, before terminal publication and
once after publication returns. This last check is the completion boundary. A
cancellation observed during publication removes that invocation's newly saved
positive summary before attempting one failed replacement; existing failure
records remain available. If removal itself is denied, the runner exits with an
error and warns that `summary.json` may retain stale completion. Acceptance
requires a successful runner exit as well as its complete, matching summary.

The runner reads child artifacts through bounded, descriptor-relative opens
that refuse symlinks in any path component, nonregular files, multiple hard
links and unexpected file owners. A valid `browser.json` is at most 2 MiB and is
preserved byte-for-byte. Screenshot collection reads only `cold.png`, `warm.png`,
`reload.png` and `delayed.png`, at most 8 MiB each, and checks the PNG signature.
Other workspace files cannot expand the retained artifact set. These checks
protect artifact ingestion; they do not establish rendered-pixel acceptance.

`browser.json` separates request TTFB/body completion, navigation-to-ready,
application readiness, input round-trip and render frame samples. Request
latency includes proxy and origin work; it is not scanner-only CPU time. Run
scanner profiling/benchmarks separately under an uncontended CPU window.
`fixture.json` contains bounded route timing tails and arrival counts. Request
URLs, cookies and submitted values are not logged by the fixture.
After a driver launch attempt, the runner tries to save these counts even when
local process cleanup fails. The summary keeps driver wait errors and reports
secondary fixture-save errors separately; failed evidence saving retains scratch.
Earlier setup failures may not produce `fixture.json`.
Anonymous authentication counts separately witness one accepted login,
authenticated account requests before and after restart, and unauthenticated
account requests before login and after cookie clearing. Those witnesses are
required alongside the browser's form/data assertions.

## Scanner-only baseline and candidate comparison

Freeze the generated fixture once and keep its manifest with the run outputs:

```bash
python3 scripts/e2e/browser_repro/fixture.py --output /tmp/browser-repro-fixtures
PIPELOCK_BROWSER_REPRO_BENCH_DIR=/tmp/browser-repro-fixtures GOMAXPROCS=4 \
  go test ./internal/scanner -run '^$' \
  -bench '^BenchmarkResponseBrowserFixture$' -benchmem -benchtime=1x -count=5 \
  -cpuprofile=/tmp/browser-repro-candidate.cpu
```

Run the same benchmark source on the baseline and candidate, with the same
fixture directory and Go version, sequentially on an uncontended CPU. If the
baseline predates this benchmark, copy only
`internal/scanner/response_browser_bench_test.go` into a separate clean baseline
worktree; record that benchmark-only delta and its hash. Record both source
revisions, binary/build identity, fixture hashes, CPU limit and raw samples
outside the checkout. Generated logs, profiles, screenshots and run outputs are
diagnostic evidence, not source files to commit.

The clean cold case uses a new target for every scan, including repeated
benchmark runs, so it cannot accidentally measure the existing verdict cache.
The warm case deliberately primes that cache. The marked file adds only the
inert `BROWSER_REPRO_RESPONSE_MARKER`, with a dedicated configured rule; its
verdict must contain exactly that finding. Marked results are not cached.

The request-local large-response memo reuses empty raw pattern results for
identical text with the same matching semantics. For a decoded view, it can
also use an empty result from an earlier view when it proves that any new
match must fall inside the regions it rescans. It never shares positive
findings, suppression, observations, attribution or span data. Its bounds and
fallback paths are separate from the existing cross-request clean-verdict cache.

The canary control is independent of `dlp.scan_env` and a secrets file: a
configured canary must be checked even when both discovered secret lists are
empty. That intentional detection repair is distinct from response-result
parity checks.

`status: complete` means the planned assertions completed. Expected application
errors/pending states stay individually labelled; completion does not establish
production usability. `fail` means an assertion or lifecycle failed. `refused`
is reserved for a recognized strict-launch refusal. Missing, ambiguous or
incomplete evidence never becomes a pass. The harness verifies PNG structure
and dimensions; visually inspect captured pixels before making display claims.

The truncated API control expects Pipelock's HTTP 403 `parse_error` refusal,
corroborated by browser response metadata and the fixture's arrival witness.
A generic 403 or an unrelated fetch failure does not satisfy it. Unexpected
application-scenario failures are retained while later independent scenarios
continue; any retained failure prevents overall completion. Login readiness
checks the actual synthetic form and its origin rather than inferring state
from a URL alone. Forward-proxy redirects are returned to the browser, which
owns the fixture's original `303` login flow and session cookie. Authenticated
account data, profile restart and cleared-cookie recovery must all be observed;
a login form or a successful submission alone is not authentication acceptance.

The standalone sandbox currently uses a no-op structured audit logger. Its
configured logging settings do not create structured proxy audit evidence;
use the launch stderr, observed responses and fixture counts. Retained process
logs are capped at 4 MiB per stream with total byte counts and truncation
flags. Browser request histories are bounded per route and retain no bodies.

## Known coverage limits

A proxy-only result makes no containment, viewer, `agent-browser`, third-party
authentication or production claim. The contained browser check adds containment,
inspected HTTPS and the operator viewer on generated pages. Neither reproduces
`agent-browser` daemon behavior, undrained Chromium stderr in another program, noVNC
startup or styling, rendering differences between connected and disconnected
viewers, or a public site's own bot checks.

For a change to the browser path, run the check that covers it and record what you
could not run. Use only generated data and a fresh profile. Don't add an exemption
or disable a detector to improve a timing. Don't attribute a noVNC or `agent-browser`
failure to Pipelock unless one of these checks shows it.

A fresh independent review should answer ten questions: Are build identities
bound? Are all inputs generated? Is route enforcement preserved? Is containment
observed rather than inferred? Are negative controls attributed? Can errors or
pending work appear ready? Are profiles truly fresh/persistent as claimed? Are
logs and cleanup bounded/verified? Are scanner/network/render/input timings
separate? Are unsupported integrations and local acceptance gaps explicit?

## TLS/CDN resource scenario (opt-in, proxy-only)

`run.py --mode proxy-only --scenario tls-resource` runs real Chromium against
three generated HTTPS origins on loopback: a page, a CDN that serves a hashed
script, stylesheet and image the page declares, and a third origin. Pipelock
decrypts the traffic with a CA made by `pipelock tls init`, trusted only in a
throwaway NSS database under the runner workspace; no live trust store is
touched and no certificate error is ignored. Entropy, DLP, rate and budget
settings are the defaults. A pass needs the rendered page, the browser's own
network outcomes, the fixture's arrival counts and signed receipts to agree,
with the copied recorder verified using `--whole-recorder --require-seal`,
and the negative probes (altered path, query, body, onward third-origin path)
to be refused for the named layer. It makes no containment claim and is a
generated fixture, not public-site acceptance. `--tls-http1` forces HTTP/1.1
as a labelled diagnostic (the browser default is h2); `--tls-large-html` pads
the declaring page by `--bundle-bytes`, declarations first. Needs `certutil`
and `openssl`.
