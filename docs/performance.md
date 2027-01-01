# Performance

Pipelock's request-side URL scanner adds microseconds of overhead in the
benchmarks below. The proxy is generally I/O bound while waiting for upstream
responses. Response scanning and MCP scanning on large payloads can use
measurable CPU at high throughput (see tables below).

The scanner and MCP latency tables use medians from three runs on an AMD Ryzen 7 7800X3D (8 cores / 16 threads), Linux/amd64, at released v3.6.0 commit `3e868ac5d` with Go 1.26.8 and `GOMAXPROCS=4`. The standard `make bench` run used Go's default one-second benchmark target and `-count=3`. A few heavy cases still have high variance: the 256KiB uniform-filler clean case completed only three iterations per sample, and the 20-query URL case completed five or six. Fixture-backed browser and saved JavaScript bundle benchmarks were skipped because they need generated input directories. Response scanning evaluates patterns in parallel, so its figures depend on the CPUs available. This refresh covers scanner and MCP Go benchmarks only. Unicode normalization, the multi-core scaling curves, concurrent scaling, HTTP proxy overhead, CPU-at-scale estimates, and deployment sizing below remain historical or guidance and weren't recalculated for v3.6.0. Run `make bench` to measure your hardware. See [benchmarks.md](benchmarks.md) for the raw ns/op data and full run details.

## Required-receipt workload

The released 3.7.0 binary's million-request run sustained 333 requests/s with eight chains and required receipts, with zero missing of 5,855,850 expected receipt records and a valid signed group. It used an 8-CPU quota on a 6-core/12-thread i7-10750H. The [measurement table](benchmarks.md#million-request-receipt-run) includes latency, calibration, the measured binary's identity and the narrower receipt detection boundary. It is separate from the historical scanner microbenchmarks below.

## Scanning Latency (single request)

Throughput in these tables is the reciprocal of latency for requests handled one after another. It is not a one-core capacity figure: the measurements had four CPUs available, and response and MCP scanning evaluate their patterns in parallel. See the concurrent scaling section for multi-request throughput.

### URL Scanning (fetch/forward proxy hot path)

Ordered URL pipeline: length and parsing checks, scheme, CRLF injection, path
traversal, allowlist/blocklist policy, immutable SSRF and DLP floors, configured
DLP, path and subdomain entropy, DNS SSRF/rebinding, rate limit, data budget,
and final context checks.

| Operation | Latency | Throughput (one request at a time) |
|-----------|---------|--------------------:|
| Allowed URL (DNS SSRF, rate limit and data budget off) | ~25 μs | ~40,000/sec |
| Blocklist block (early exit) | ~2.6 μs | ~381,000/sec |
| DLP pattern match (65 patterns, pre-filtered) | ~12 μs | ~82,000/sec |
| DLP pre-filter only (clean text, two small allocations) | ~0.58 μs | ~1,729,000/sec |
| Entropy detection | ~46 μs | ~21,700/sec |
| URL rejected by length check | ~140 ns | ~7,128,000/sec |
| Complex URL (ports, query params) | ~158 μs | ~6,300/sec |

The `BenchmarkScan_ManyQueryParamsAllowed` case uses a clean allowed URL with 20 query parameters, forcing all DLP passes to complete. It measured ~206 ms and allocated ~43.5 MB. This is a deliberately heavy stress case, not a typical URL scan. Each sample completed only five or six iterations.

### Canary Text Scanning

| Operation | Latency | Throughput (one request at a time) |
|-----------|---------|------------------------------------:|
| Ordinary clean text with a canary configured | ~21 μs | ~47,700/sec |
| Nested-encoded payload | ~36 μs | ~27,800/sec |

An earlier interleaved comparison measured clean-text canary scanning about 54% slower than v3.5.0 in the release-candidate comparison. This v3.6.0 run didn't include a v3.5.0 control, so it reports the released build's cost but doesn't remeasure that percentage.

### MCP Scanning (tool call/response inspection)

JSON-RPC parsing + text extraction + phrase matching with the built-in rules on.

| Operation | Latency | Throughput (one request at a time) |
|-----------|---------|--------------------:|
| Clean tool response | ~197 μs | ~5,100/sec |
| Injection detected (early exit) | ~155 μs | ~6,500/sec |
| Text extraction | ~6.6 μs | ~152,000/sec |

### Response Scanning (built-in phrase rules on fetched content)

Pattern matching against the 34 built-in phrase rules v3.6.0 ran by default, on
fetched page content. Later releases leave these rules
[off unless you ask for them](guides/upgrading-wording-rules.md).

| Operation | Latency | Throughput (one request at a time) |
|-----------|---------|--------------------:|
| Short clean text (~90B) | ~69 μs | ~14,400/sec |
| 10KB clean text | ~4.0 ms | ~250/sec |
| Injection detected (early exit) | ~73 μs | ~13,800/sec |
| State/control clean | ~406 μs | ~2,500/sec |
| State/control match | ~290 μs | ~3,400/sec |

The current run also tested clean and injected bodies at 64KiB and 256KiB. Latency ranged from about 17.6ms to 112.6ms for 64KiB and 66.0ms to 439.8ms for 256KiB, depending on content shape and injection position. The 256KiB uniform-filler clean case completed only three iterations per sample. See [benchmarks.md](benchmarks.md) for each case. The earlier keyword pre-filter percentage comparisons and content-size tiering proposal are historical notes, not conclusions from this release-tag run.

### Supporting Operations

The Unicode measurements are historical Go 1.25 results; Unicode normalization wasn't included in the v3.6.0 scanner/MCP run.

| Operation | Latency |
|-----------|---------|
| Unicode normalization (DLP mode, historical) | ~1.1 μs |
| Unicode normalization (matching mode, historical) | ~1.3 μs |
| Unicode normalization (tool text mode, historical) | ~2.1 μs |
| Shannon entropy calculation | ~2.2 μs |
| Domain matching (exact) | ~2.4 ns |
| Domain matching (wildcard) | ~43 ns |

## Concurrent Scaling

The scanner's core detection pipeline (scheme, blocklist, DLP, entropy, SSRF) is stateless per request with no shared mutable state. Config reads use atomic pointer swap. Rate limiting and data budget tracking use per-scanner mutexes, but these are low-contention (one lock acquisition per request). Benchmarks below are run with rate limiting and data budget disabled to isolate scanning throughput.

### Parallel throughput (`b.RunParallel`)

The v3.6.0 tagged run includes parallel samples at `GOMAXPROCS=4`, but not the full CPU-count sweep below. For example, `Parallel_URLScan` measured ~48.9 μs/op (~20,500 ops/sec), `Parallel_ResponseScan` ~20.4 μs/op (~49,100 ops/sec), and `Parallel_MCPScanClean` ~53.5 μs/op (~18,700 ops/sec). These are concurrent `b.RunParallel` samples; they are not the one-request-at-a-time figures in the earlier tables. The 1/2/4/8/16 CPU scaling curves below remain historical and were not refreshed for v3.6.0.

**URL Scanning:**

| GOMAXPROCS | ns/op | Throughput | Scaling vs 1 |
|-----------:|------:|----------:|---------:|
| 1 | 87,503 | 11,400/sec | 1.0x |
| 2 | 43,870 | 22,800/sec | 2.0x |
| 4 | 21,309 | 46,900/sec | 4.1x |
| 8 | 15,060 | 66,400/sec | 5.8x |
| 16 | 13,417 | 74,500/sec | 6.5x |

**DLP Block (early exit):**

| GOMAXPROCS | ns/op | Throughput | Scaling vs 1 |
|-----------:|------:|----------:|---------:|
| 1 | 5,793 | 172,600/sec | 1.0x |
| 2 | 2,881 | 347,100/sec | 2.0x |
| 4 | 1,473 | 678,900/sec | 3.9x |
| 8 | 1,031 | 970,000/sec | 5.6x |
| 16 | 869 | 1,150,700/sec | 6.7x |

**Response Scanning (short content):**

| GOMAXPROCS | ns/op | Throughput | Scaling vs 1 |
|-----------:|------:|----------:|---------:|
| 1 | 129,955 | 7,700/sec | 1.0x |
| 2 | 67,390 | 14,800/sec | 1.9x |
| 4 | 35,491 | 28,200/sec | 3.7x |
| 8 | 25,390 | 39,400/sec | 5.1x |
| 16 | 18,250 | 54,800/sec | 7.1x |

**Response Scanning (10KB content):**

| GOMAXPROCS | ns/op | Throughput | Scaling vs 1 |
|-----------:|------:|----------:|---------:|
| 1 | 16,203,683 | 62/sec | 1.0x |
| 2 | 8,245,280 | 121/sec | 2.0x |
| 4 | 4,158,378 | 240/sec | 3.9x |
| 8 | 2,566,365 | 390/sec | 6.3x |
| 16 | 2,460,095 | 407/sec | 6.6x |

**MCP Scanning (clean response):**

| GOMAXPROCS | ns/op | Throughput | Scaling vs 1 |
|-----------:|------:|----------:|---------:|
| 1 | 127,944 | 7,800/sec | 1.0x |
| 4 | 33,450 | 29,900/sec | 3.8x |
| 8 | 20,312 | 49,200/sec | 6.3x |
| 16 | 17,482 | 57,200/sec | 7.3x |

**Blocklist (early exit):**

| GOMAXPROCS | ns/op | Throughput | Scaling vs 1 |
|-----------:|------:|----------:|---------:|
| 1 | 2,059 | 485,700/sec | 1.0x |
| 2 | 1,005 | 995,000/sec | 2.0x |
| 4 | 529 | 1,890,400/sec | 3.9x |
| 8 | 369 | 2,710,000/sec | 5.6x |
| 16 | 325 | 3,076,900/sec | 6.3x |

### Concurrent throughput scaling (goroutine ramp)

Sustained 2-second runs at increasing goroutine counts. Measures total operations completed, not per-goroutine latency.

**URL Scan:**

| Goroutines | Ops/sec | Scaling |
|-----------:|--------:|--------:|
| 1 | 19,466 | 1.0x |
| 2 | 37,122 | 1.9x |
| 4 | 67,722 | 3.5x |
| 8 | 106,321 | 5.5x |
| 16 | 121,337 | 6.2x |
| 32 | 115,875 | 6.0x |
| 64 | 123,959 | 6.4x |

**Response Scan:**

| Goroutines | Ops/sec | Scaling |
|-----------:|--------:|--------:|
| 1 | 8,284 | 1.0x |
| 2 | 16,135 | 1.9x |
| 4 | 31,417 | 3.8x |
| 8 | 52,405 | 6.3x |
| 16 | 62,776 | 7.6x |
| 32 | 66,575 | 8.0x |
| 64 | 65,470 | 7.9x |

**The pattern:** near-linear scaling up to physical core count (8), small gains from hyperthreading (16), then plateau. No degradation past core count. Adding more concurrent agents doesn't slow anything down, you just stop getting additional throughput once all cores are saturated.

### HTTP Proxy Overhead (historical)

These Go 1.25 results were measured with [hey](https://github.com/rakyll/hey) against the running proxy. They weren't rerun in the v3.6.0 scanner/MCP benchmark run.

| Concurrency | Requests | Req/sec | P50 | P99 |
|------------:|--------:|--------:|----:|----:|
| 50 | 2,000 | 43,474 | 0.5 ms | 18.5 ms |
| 200 | 10,000 | 102,600 | 0.7 ms | 23.2 ms |
| 500 | 20,000 | 97,268 | 2.0 ms | 51.9 ms |

This measures HTTP accept/parse/route/respond overhead. Actual scanning latency adds the per-operation costs from the tables above.

## CPU Cost at Scale (historical)

These estimates predate the v3.6.0 release-tag run. They cover scanning overhead only, not network I/O, and were not recalculated here.

### Request-side scanning (URL + MCP)

| Request rate | CPU (URL scan) | CPU (MCP scan) |
|-------------|---------------:|---------------:|
| 100/sec | 0.9% of 1 core | 1.3% of 1 core |
| 1,000/sec | 8.8% of 1 core | 12.8% of 1 core |
| 10,000/sec | 88% of 1 core | 1.3 cores |
| 100,000/sec | 8.8 cores | 12.8 cores |

### Response-side scanning

| Request rate | CPU (short ~90B) | CPU (10KB content) |
|-------------|---------------:|---------------:|
| 100/sec | 1.3% of 1 core | 1.6 cores |
| 1,000/sec | 13.0% of 1 core | 16.2 cores |

Response scanning is the most CPU-intensive path. At high throughput with large payloads, it dominates. For request-side scanning only, 1,000 requests per second uses less than 15% of a single CPU core. Network latency (waiting for upstream HTTP responses) dominates total request time by orders of magnitude.

## Deployment Sizing

### Memory with receipts on

These figures come from enforced-limit load tests with required receipts, default detection, and one receipt chain: a proxy limited by its container cgroup (swap off) on a Ryzen 7 5800 host, driven with small forward HTTP requests. Memory includes the Go runtime, receipt content scanning, and page cache charged to the container.

| Situation | Measured memory |
|---|---|
| Startup, before traffic | 60-100 MiB |
| 1 client, working memory | median 133 MiB, p90 139 MiB |
| 4 clients, working memory | median 147 MiB, p90 154 MiB |
| Peak, 1-16 clients | 135-177 MiB |
| Peak, 64 clients or 8 chains | 180-196 MiB |

For the Helm chart, start with at least a 256Mi limit and a 160Mi request. With receipts off, the same 16-client load peaked at 116 MiB. In the earlier 128 MiB test the kernel killed the proxy during the first requests and receipts were lost.

#### Large buffered responses

Scanning a large response needs far more memory than the response itself, so `pipelock run` uses a memory limit to make large responses take turns.

- If you set `GOMEMLIMIT`, that value is used. Otherwise, on Linux, the proxy checks its cgroup and parents under `/sys/fs/cgroup`, takes the smallest limit it finds and leaves some room outside the Go heap: a quarter of the limit up to 64 MiB, or 10% if that's more. The room is mostly for kernel socket buffers, which count against a container. Startup prints the limit in use.
- With no limit set, nothing queues. `GOMEMLIMIT=off` also turns queueing off, for responses and for request bodies.
- A standalone `pipelock mcp proxy` doesn't read the cgroup limit or queue responses.

Fetch, forward, intercepted CONNECT and reverse proxy responses share the queue. The first 64 KiB of a response never waits. Beyond that:

- **Arriving:** the ordinary read is charged as its buffer capacity grows. Smaller reads that fit can pass larger ones, and buffers up to 1 MiB keep a quarter of the read allowance to themselves, so slow large downloads leave room for ordinary pages. If every large response is waiting for more space, the oldest continues outside the allowance until it finishes. Structured and size-exempt continuations reserve an estimate for incoming bytes and keep their own quotas.
- **Scanning:** once the body is complete, its scan is charged 12 bytes for each body byte. Scans queue in the order they request space, and one that is larger than the whole allowance runs alone.

Memory admission uses `fetch_proxy.timeout_seconds` as a waiting budget and can end sooner at the upstream request deadline. Admission timeout returns HTTP 503 and a `response_memory` block receipt when recording is enabled. The upstream has already answered by then, so the retry hint is `transient` only for GET, HEAD, OPTIONS and TRACE, and `none` for other methods. The body stays charged during delivery. When only the start of a passthrough download is buffered, its charge ends once that start is sent. On listeners without a server write timeout, `forward_proxy.idle_timeout_seconds` bounds each blocked write of up to 8 KiB while the charge is held. The reverse proxy listener uses its own fixed limits instead: 30 seconds for each write of up to 1 MiB and 10 minutes per response. Response size limits and size exemptions are unchanged. Responses streamed without buffering and buffering for authenticated-artifact verification are outside this queue.

We measured a Linux/amd64 development build on December 23, 2026 with Go 1.27.4 on a 12-thread Core i7-10750H, default detection, required receipts and swap off. The table shows the slowest of the concurrent 9 MiB text responses, in seconds. Every response matched the original.

| Memory limit | Path | 1 request | 4 | 8 | 16 |
|---|---|---:|---:|---:|---:|
| 256 MiB | Fetch | 0.43 | 1.65 | 3.59 | 7.54 |
| 256 MiB | Forward | 0.37 | 1.49 | 3.33 | 6.59 |
| 512 MiB | Fetch | 0.44 | 0.87 | 1.72 | 3.61 |
| 512 MiB | Forward | 0.35 | 0.80 | 1.61 | 3.51 |

Before this change, four concurrent 9 MiB responses got the proxy killed at 256 MiB. While one 3 MiB response arrived over 15 seconds, twenty 100 KB pages each finished in under a second.

These results cover this workload only. Memory peaked at 229 MiB under the 256 MiB limit and 466 MiB under 512 MiB. Go's memory limit is soft, and one very large scan can still exceed a small container. Give the proxy more memory if you raise the response size limits or run many agents through it.

### CPU

The rows below are older rules of thumb for CPU only; they predate receipt content scanning, which is now most of the per-request cost when receipts are required. With required receipts on two CPUs, the measured load above sustained about 3.5-5 requests per second, with 0.3 seconds median added latency for a single client.

| Deployment | Expected load | CPU recommendation |
|------------|--------------|-------------------|
| Single developer (local proxy) | 1-10 req/sec | Any (negligible overhead) |
| Team sidecar (per-agent) | 10-100 req/sec | 0.1 CPU |
| Shared proxy (small org) | 100-1,000 req/sec | 0.5 CPU |
| Platform deployment | 10,000+ req/sec | 2+ CPU |

### Binary size

A Linux/amd64 OSS build from commit `23bb3f4a8`, built with Go 1.25.10 and `CGO_ENABLED=0 make build`, measured 32,759,992 bytes (31.2 MiB). The Makefile uses `-trimpath` and strips symbols with `-s -w`; `file pipelock` reported a statically linked executable. This measurement excludes the `enterprise` build tag. Size varies with the source revision, Go version, target platform, build tags, and linker flags.

To measure your build from the repository root:

```bash
CGO_ENABLED=0 make build
go version
file pipelock
wc -c < pipelock
```

### Large request bodies

Scanning a request body holds roughly 15 to 80 times its size while it runs, depending on the content. Under a memory limit, `pipelock run` therefore makes large request bodies take turns too. They have their own line, so an upload never holds up a response, and a quarter of the room is kept for ordinary requests.

- Bodies up to 64 KiB never wait. Others wait until there is room or the client gives up.
- When collecting garbage can no longer bring memory under the cgroup limit less the same room, the proxy stops the largest scan and refuses that request with a 403 and the reason `request body is too large to scan within the proxy's memory limit`. The body isn't forwarded, in audit mode either. Before this change the kernel could kill the whole proxy.
- A lower `GOMEMLIMIT` makes bodies take turns sooner but never refuses one. Go treats it as a target and may use more.
- Without a memory limit nothing changes.

Measured December 24, 2026 on a build of this change, on a shared 12-thread workstation, one run per row unless noted. Without this change, the first, second and fourth of these rows ended with the proxy killed. One proxy with the balanced preset ran in a real cgroup, with random (incompressible) images and videos:

| Upload | Memory limit | Result | Peak |
|---|---|---|---|
| Eight 380 KB images at once | 256 MiB | delivered | 193 MiB |
| Four 1 MB JSON bodies at once | 256 MiB | delivered | 190 MiB |
| One 2 MB video, six runs | 256 MiB | delivered | 196 MiB |
| One 4.9 MB video | 256 MiB | refused | 207 MiB |
| Three 4.9 MB videos at once, twelve runs | 256 MiB | refused | 243 MiB |
| One 4.9 MB video | 512 MiB | delivered | 446 MiB |

While uploads were in progress, 100 KB requests kept being answered, the slowest in 1.4 seconds. This is a safety net and not a guarantee: Go's limit is soft, and a stopped scan can still grow for a moment. Bodies are also read into memory before they wait for a turn: twenty 4.9 MB videos at once left the proxy running at 256 MiB, but 45 at once, about 220 MB of uploads, got it killed with or without this change. For uploads around 5 MB, the size tested here, allow at least 512 MiB. These measurements don't establish how much memory you need for requests near the current 16 MiB limit. Large scans are also slow: a 2 MB video took 15 to 20 seconds on the test machine, so several at once can outlast a client's timeout.

## Design Decisions That Affect Performance

**Early exit on block.** Blocked URLs short-circuit at the first failing layer. Blocklist hits measured ~2.6μs in the v3.6.0 run. DLP matches exit before DNS resolution.

**Pre-DNS checks.** CRLF injection, path traversal, allowlist, blocklist, and DLP checks all execute before any network call. This prevents secret exfiltration via DNS queries and keeps the fast path fast.

**Stateless detection pipeline.** Each scan allocates its own working state. The core detection layers (scheme through SSRF) have no shared mutable state, enabling linear scaling with cores. Rate limiting and data budget use per-scanner mutexes but are low-contention.

**Fire-and-forget event emission.** Webhook events use an async buffered channel. Syslog is UDP. Neither blocks the scanning pipeline.

**Atomic config reload.** Hot-reload swaps the entire scanner via `atomic.Pointer`, so scanning never blocks on config changes.

## Reproducing These Numbers

```bash
# Released-tag scanner and MCP benchmark suite
GOMAXPROCS=4 make bench

# Parallel scaling (URL scanner)
go test -run '^$' -bench=BenchmarkParallel -benchtime=3s -cpu=1,2,4,8,16 ./internal/scanner/

# Parallel scaling (MCP scanner)
go test -run '^$' -bench=BenchmarkParallel -benchtime=3s -cpu=1,4,8,16 ./internal/mcp/

# Concurrent throughput scaling test (~28s)
PIPELOCK_BENCH_SCALING=1 go test -v -run=TestConcurrentThroughputScaling ./internal/scanner/

# HTTP proxy overhead (requires running pipelock instance)
hey -n 10000 -c 200 http://localhost:8888/health
```
