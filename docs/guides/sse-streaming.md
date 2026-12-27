# SSE Streaming and Inline Response Scanning

Pipelock streams Server-Sent Event (SSE) responses inline while scanning
each event and a bounded rolling cross-event tail for DLP patterns and for
wording rules that are on. In block mode, Pipelock holds recent events briefly.
If a later event completes a blocking match while the earlier events are
still pending, Pipelock drops them all and ends the stream.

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
| `action` | `block` | `block` holds recent events, drops pending events on a blocking finding, ends the stream and emits a block receipt when a recorder is configured. `warn` logs the finding and forwards a well-formed event within the size limit after inspection completes. On a host in `response_scanning.exempt_domains`, wording matches in generic streams are logged and forwarded even in block mode. Blocking secret findings still follow the SSE action. A2A streams use their own scanner and are outside this exemption. |
| `max_event_bytes` | `65536` | Per-event `data:`-payload ceiling. It measures only the bytes from joined `data:` lines; `event:`, `id:`, and `retry:` metadata are excluded. Exceeding this is treated as a finding. LLM token events are typically small; 64 KiB is a conservative default for most streaming providers. Raise it if a provider emits larger single events (batched deltas, full response chunks). The SSE reader also hard-bounds any single event's cumulative `data:` payload at the 10 MB transport ceiling, so values above 10 MB do not take effect. |

## Block-mode holdback

In block mode, Pipelock scans an event as soon as it arrives and then holds it
until one of these happens:

- About 4 KiB of later event text has followed it.
- Pipelock has spent 2 seconds waiting for more data from the upstream since
  the event was held. Time spent scanning does not count.
- The stream ends cleanly. Pipelock then delivers everything it still holds.

If the pending data and metadata would exceed 10 MiB, Pipelock ends the stream
with a scan error and drops the pending events. A repeated event ID counts
once for consecutive events that share it.

If a later event completes a blocking match first, Pipelock terminates the stream and
the held events are never delivered. The same happens when an event exceeds a
size limit, the request is canceled, the upstream connection breaks, or the
stream ends inside an event that has no closing blank line. An upstream that
ends its streams that way loses the end of its reply in block mode, and a short
reply can be lost entirely.

Block mode delivers text behind the upstream. The delay depends on how fast
the provider sends event text and how long scanning and delivery take. If the
upstream waits for a client reply before proceeding, the holdback can add a
wait at each such step.

To turn the holdback off, set `action: warn`. Events are then delivered as soon
as they are scanned, and findings from the configured patterns are logged
instead of stopping the stream. An event that is over the size limit or isn't
valid UTF-8 is still dropped. The same holdback applies to A2A streams on the forward and TLS-intercepted HTTP proxy
unless `a2a_scanning.action`, `response_scanning.action` and
`response_scanning.sse_streaming.action` are all `warn`. A response section that
is disabled does not count. With the default actions, A2A streams are held. For A2A, most findings still stop delivery of the matching event and end the stream even in `warn` mode. The reverse proxy uses the generic SSE scanner and
`response_scanning.sse_streaming.action`.

## Transport coverage

| Transport | Before v2.3.0 | From v2.3.0 |
|-----------|---------------|-------------|
| Forward proxy + TLS interception | A2A-only streaming; generic SSE buffered | All `text/event-stream` streamed and scanned |
| TLS-intercepted CONNECT | A2A-only streaming; generic SSE buffered | All `text/event-stream` streamed and scanned |
| Reverse proxy | No streaming path; all responses buffered at 1 MB | All `text/event-stream` streamed and scanned; non-SSE responses continue to use the buffered path |
| A2A | Already streamed with field-aware walker + cross-event rolling-tail detection | Unchanged; generic SSE now also has rolling-tail detection |

The holdback is part of the HTTP proxy SSE response scanner. The MCP proxy
scans JSON-RPC messages separately, including when they arrive over SSE.
WebSocket frames and stdio messages do not use this SSE holdback.

## Known limitations

- **HTTP/1.0 clients can miss an interrupted stream.** The forward proxy
  removes the upstream `Content-Length` because scanning can change the
  size of an event or drop comment lines. HTTP/1.0 uses the connection
  close to mark the end of that response. A blocked stream can therefore
  look complete even when the proxy discarded pending events. If your
  client needs the full reply, check for the provider's completion event
  before treating the reply as complete.
- **The holdback is limited, so part of a split value can still be delivered.**
  Pipelock can't take back an event it has delivered. Block mode stops the event
  that completes a blocking match. An earlier event can already have been
  delivered after 2 seconds of total upstream wait across one or more reads
  or after about 4 KiB of later event text. Providers that wrap every token in a large JSON event reach 4 KiB after a few dozen tokens, so
  the start of a long value can be delivered. Similarly, per-field JSON
  scanning tracks each JSON path separately, so unrelated text in other fields
  can age an earlier event past the 4 KiB aggregate holdback window before a
  later event completes a match on that field. Warn mode holds nothing back.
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
