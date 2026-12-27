# SSE Streaming and Inline Response Scanning

Pipelock streams Server-Sent Event (SSE) responses inline while scanning
each event and a bounded rolling cross-event tail for DLP patterns and for
wording rules that are on. Clean events flush immediately so token-by-token
LLM chat UX is preserved. A blocking finding terminates the stream.

Before v2.3.0, only A2A streams received inline scanning. Generic
`text/event-stream` responses (OpenAI chat completions, Anthropic
messages, OpenAI-compatible gateways, any MCP HTTP/SSE server) were buffered before
scanning, which broke streaming UX and capped response size at 1 MB in
the reverse proxy. v2.3.0 generalizes the streaming scan path to every
`text/event-stream` response across the forward proxy, TLS interception,
and reverse proxy.

## What gets scanned

Each SSE event is parsed per the WHATWG Server-Sent Events spec. Scanning
runs on the canonical event text, which includes the `data:` payload
plus the `event:`, `id:`, and `retry:` metadata fields:

- DLP patterns. Ordinary buffered web response bodies don't get these secret checks.
- Wording rules that are on. The built-in phrase list (jailbreak phrases,
  instruction overrides, credential solicitation, covert action directives,
  CJK phrases) is off unless the config asks for it
- Cross-event DLP, and wording rules that are on, split across sequential
  `data:` events

When `taint.enabled` is true, which is the default, stream findings also count
toward the session's taint record. Crypto-address protection isn't applied to
these streams; it checks what the agent sends.

Unknown fields and lines without a `:` delimiter are ignored by the
parser rather than terminating the stream, matching the WHATWG SSE
spec's forgiving parse rules.

Comment lines (`:` prefix) and keepalives are **dropped** before the
event is forwarded to the client. They are protocol metadata that the
spec specifically excludes from event delivery, so they are never
exposed to client code. The scanner neither inspects them nor re-emits
them. This is consistent with the WHATWG spec and intentional so an
upstream cannot smuggle bytes through comments.

## What is rejected fail-closed

- Compressed SSE streams. Any `Content-Encoding` other than `identity`
  is blocked with a receipt before any bytes are forwarded. This
  prevents scanner bypass by requesting gzip/br/deflate SSE.
- Events over `max_event_bytes` and events with invalid UTF-8 are withheld.
  Block mode ends the stream. Warn mode drops the event and continues if the
  reader parsed it. A read error, including an event over the reader's hard
  size limit, ends the stream in either mode.

## Configuration

SSE streaming scanning lives under `response_scanning.sse_streaming`:

```yaml
response_scanning:
  sse_streaming:
    enabled: true            # default true
    action: block            # block | warn, default block
    max_event_bytes: 65536   # 64 KiB per event, default 65536
```

| Field | Default | Description |
|-------|---------|-------------|
| `enabled` | `true` | Enable generic SSE streaming scan. When disabled, generic events stream through with flushing and without a body scan. A2A scanning is controlled by `a2a_scanning.enabled`. |
| `action` | `block` | `block` terminates the stream on a blocking finding and emits a block receipt when a recorder is configured. `warn` logs the finding and forwards a well-formed event within the size limit after inspection completes. On a host in `response_scanning.exempt_domains`, wording matches in generic streams are logged and forwarded even in block mode. Blocking secret findings still follow the SSE action. A2A streams use their own scanner and are outside this exemption. |
| `max_event_bytes` | `65536` | Per-event `data:`-payload ceiling. It measures only the bytes from joined `data:` lines; `event:`, `id:`, and `retry:` metadata are excluded. Exceeding this is treated as a finding. LLM token events are typically small; 64 KiB is a conservative default for most streaming providers. Raise it if a provider emits larger single events (batched deltas, full response chunks). The SSE reader also hard-bounds any single event's cumulative `data:` payload at the 10 MB transport ceiling, so values above 10 MB do not take effect. |

## Transport coverage

| Transport | Before v2.3.0 | From v2.3.0 |
|-----------|---------------|-------------|
| Forward proxy + TLS interception | A2A-only streaming; generic SSE buffered | All `text/event-stream` streamed and scanned |
| TLS-intercepted CONNECT | A2A-only streaming; generic SSE buffered | All `text/event-stream` streamed and scanned |
| Reverse proxy | No streaming path; all responses buffered at 1 MB | All `text/event-stream` streamed and scanned; non-SSE responses continue to use the buffered path |
| A2A | Already streamed with field-aware walker + cross-event rolling-tail detection | Unchanged; generic SSE now also has rolling-tail detection |

## Known limitations

- **Cross-event findings arrive when the later event completes the match.** Earlier events have already been forwarded and cannot be retracted; block mode stops the completing event.
- **Cross-event detection is bounded by a fixed-size rolling tail.** Fragments
  of a split payload are joined only while they fall within the tail window;
  payloads separated by more intervening bytes than the tail holds are not
  joined for cross-event scanning. Each event is still scanned individually,
  and contiguous splits across several adjacent events are caught as the tail
  accumulates. This matches the A2A scanner's rolling-tail ceiling.
- **Per-account proxy overrides in clients can bypass pipelock.** If an
  upstream client sets its own proxy (not through `HTTPS_PROXY`), it
  may route around pipelock entirely. Configure clients to honor the
  system proxy env vars.
- **SSE comment lines are not scanned.** Generic SSE scanning inspects the
  `data:` payload plus `event:`, `id:`, and `retry:` metadata fields. Comment
  lines are protocol keep-alives and are not exposed to clients as event data.
- **Receipt failures after response start cannot unsend bytes.** Pipelock
  still blocks before forwarding when a required pre-forward receipt cannot be
  emitted. Once a streaming response has sent its first byte, a later receipt
  write failure cannot be taken back from the client; the stream is terminated
  and audited best-effort.

## See also

- [SSE streaming example](../../examples/sse-streaming-scan/README.md) for runnable streaming scan cases
- [Response scanning configuration](../configuration.md#response-scanning)
- [Mediation envelope](./mediation-envelope.md) (signed proof of each
  scanning decision, including SSE stream terminations)
- [Receipt transports](./receipt-transports.md)
