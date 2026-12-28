<!--
Copyright 2026 Josh Waldrep
SPDX-License-Identifier: Apache-2.0
-->

# Media policy

The media policy controls how pipelock handles media responses (image, audio,
video Content-Type). Pipelock is not a multimodal inspector -- it cannot detect
instructions embedded in pixels, audio frames, or video. Instead, the media
policy refuses audio and video by default, checks that an image is the format it
claims, enforces size limits, and emits exposure events for downstream taint
systems. Allowed raster images reach the agent unchanged unless you turn on metadata
removal.

## When to use

The media policy is enabled by default. You only need to
configure it explicitly when:

- You want to allow audio or video (both stripped by default).
- You want to allow fewer image types, or one that isn't on the default list.
- You need to raise or lower the image size limit (default 5 MiB).
- You want metadata removed from the JPEG and PNG images an agent receives.
- You want to turn off media exposure event emission.

## Configuration

```yaml
media_policy:
  enabled: true
  strip_images: false
  strip_audio: true
  strip_video: true
  allowed_image_types:
    - image/png
    - image/jpeg
    - image/webp
    - image/avif
    - image/gif
    - image/x-icon
    - image/vnd.microsoft.icon
  strip_image_metadata: false
  deliver_checked_svg: true
  max_image_bytes: 5242880
  log_media_exposure: true
```

Omitting a field produces its default. You only need to set fields you want to
change.

### Minimal config (accept all defaults)

```yaml
# media_policy section omitted entirely -- defaults apply:
# - enabled: true
# - strip_audio: true, strip_video: true
# - allowed images: PNG, JPEG, WebP, AVIF, GIF, icons, delivered unchanged
# - max_image_bytes: 5 MiB
# - exposure events emitted
```

### Fewer image types, metadata removed

The `strict` preset uses this rule. It was the default before metadata removal
became optional.

```yaml
media_policy:
  allowed_image_types:
    - image/png
    - image/jpeg
  strip_image_metadata: true
  deliver_checked_svg: false
```

### Upgrading

The defaults come from the installed version, so a config that leaves these
fields out delivers more after an upgrade. To keep the earlier rule for raster
images, set `allowed_image_types` and `strip_image_metadata` as above before you
upgrade. Versions without `deliver_checked_svg` refuse a config that names it.
Add that field once the new version is installed but before you start it, and
remove it before you downgrade.

In a Conductor fleet, make these changes in each follower's own config file. A
follower always uses its own `media_policy` and ignores that section of a policy
bundle, so a bundle can't restore the earlier rule. An older follower also
refuses a bundle that names `deliver_checked_svg`, so leave it out of bundles. If
the active bundle already names it, publish a replacement without it and confirm
the follower has activated that one before you downgrade. Otherwise the older
version won't start.

### Strict config (no media at all)

```yaml
media_policy:
  strip_images: true
  strip_audio: true
  strip_video: true
```

## Field reference

| Field | Default (omitted) | Description |
|-------|-------------------|-------------|
| `enabled` | `true` | Master switch. When false, media passes through unchanged. |
| `strip_images` | `false` | Reject all `image/*` responses. |
| `strip_audio` | `true` | Reject all `audio/*` responses. |
| `strip_video` | `true` | Reject all `video/*` responses. |
| `allowed_image_types` | PNG, JPEG, WebP, AVIF, GIF, icons | Image types allowed when `strip_images` is false. |
| `strip_image_metadata` | `false` | Remove the JPEG metadata segments and PNG chunks listed below. |
| `deliver_checked_svg` | `true` | Deliver an SVG that passes the SVG check when Browser Shield isn't handling the host. |
| `max_image_bytes` | `5242880` (5 MiB) | Reject images larger than this before any parsing. |
| `log_media_exposure` | `true` | Emit `media_exposure` events for allowed media. |

## Repeated Content-Type values

An HTTP response can declare its type more than once, in repeated
`Content-Type` headers or a comma-separated list. Pipelock reads them with the
Fetch standard's rule that browsers use: entries that don't parse and `*/*` are
skipped, and the last valid entry becomes the declared type that media policy
starts from. The body's leading bytes can still change that type, as described
under [Exposure events](#exposure-events). Where Pipelock would otherwise skip
text scanning for a binary media body, it does so only when every valid entry
names the same type. A response whose entries disagree stays on the scanned
path.

## Image type checks

A body declared as one of the default image types must start like that format, or
like another image format you allow. Text, HTML, audio or video under an image
label is refused. This checks the header, not the whole file. When the bytes are
a different allowed format, Pipelock corrects the declared type.

When prompt-injection wording rules are on, Pipelock also reads the text in an
image, including JPEG application segments and PNG text fields, and applies the
response action to a match. The reverse proxy reads images up to
`max_image_bytes`; with media policy off, it reads images up to 1 MiB and passes
larger ones unread. Unpacking a PNG's compressed text may add up to 64 KiB, or
the file's own size if that's larger. Pipelock refuses a PNG that goes past that,
because it can't read all of the text.
WebSocket binary frames aren't read for wording.

## Image metadata stripping

This is off by default. Turn it on with `strip_image_metadata: true` if a tool in
your workflow reads image metadata and you don't want the agent to receive it.
Know what it does and doesn't do:

- It only changes images the agent receives. It doesn't stop a secret from
  leaving in an upload; [request body
  scanning](../configuration.md#request-body-scanning) covers that.
- It can change how a picture looks. A photo that relies on its EXIF rotation tag
  appears unrotated, and one with a color profile can look different.
- It changes the file, so a checksum or signature over the original no longer
  matches.
- It covers JPEG and PNG only.

Pipelock removes whole metadata segments. It never decodes and re-encodes pixel
data.

### JPEG

Strips these marker segments:

- **APP1** (0xE1): EXIF metadata, XMP sidecar data
- **APP2** (0xE2): ICC color profiles, FlashPix metadata
- **APP13** (0xED): IPTC/IIM metadata, Photoshop resource blocks

Preserves APP0 (JFIF header) because some viewers require it. All other
markers (SOF, DHT, DQT, SOS, RST, EOI) pass through unchanged. Entropy-coded
scan data is copied byte-for-byte.

If bytes appear after the canonical JPEG EOI marker, metadata stripping truncates
the response at EOI and forwards the cleaned image instead of failing closed.

### PNG

Strips these chunk types:

- **tEXt**: Latin-1 text metadata
- **iTXt**: International UTF-8 text metadata
- **zTXt**: Compressed Latin-1 text metadata
- **eXIf**: EXIF metadata container (PNG 1.5+)

All other chunks (IHDR, PLTE, tRNS, IDAT, IEND) pass through with their
original CRCs intact.

If bytes appear after the canonical PNG IEND chunk, metadata stripping truncates
the response at IEND and forwards the cleaned image instead of failing closed.

### Other formats

Metadata removal doesn't change WebP, AVIF, GIF or icons. To limit allowed images
to the formats it parses, set `allowed_image_types` to JPEG and PNG. It removes
the segments and chunks listed above; other metadata can remain.

## SVG active content hardening

SVG (`image/svg+xml`) is never in the allowed image types list. SVG is active
content, not a static image.

On fetch, forward, TLS-intercepted CONNECT and reverse proxy responses declared as SVG, Pipelock parses the whole document and refuses an SVG that contains:

- `<script>`, `<foreignObject>` or an embedded frame, under any namespace prefix
- `on*` event handler attributes (`onload`, `onclick`, `onerror`, etc.)
- A reference that fetches something outside the document
- An animation that changes anything other than the drawing
- Markup it can't parse, or a document encoding other than UTF-8 or UTF-16

When Browser Shield isn't handling the host, an SVG that passes is delivered byte for byte. Its HTTP charset, if it has one, must be UTF-8 or UTF-16, or `us-ascii`, `iso-8859-1`, `windows-1252` or an alias of them for a plain ASCII file. This check doesn't change web pages. When Browser Shield handles the host, it can rewrite the SVG and removes hidden `<text>` elements. A passing SVG can still contain text, as a web page can.

To refuse SVG unless Browser Shield handles it, set
`deliver_checked_svg: false`. The [full rules](../configuration.md#svg-active-content-hardening)
list every refused construct.

## MCP tool-result media

Media policy also enforces on MCP tool results. MCP servers can return base64 payloads in the `data`, `blob`, or `raw` fields of a tool-result `content` block.

Pipelock applies the HTTP media rules when the block declares an `image/*`, `audio/*`, or `video/*` MIME type, or when the decoded bytes match a supported media header.

All three payload slots are evaluated. A malicious tool result can't stash blocked media in `blob` while keeping a benign value in `data`. Pure-media tool results (no `text` blocks) go directly to media policy and aren't fed as raw text into response text scanning. Pipelock checks the decoded bytes even when the server labels them as generic or non-media content. It validates the complete format header before overriding that label, so ordinary text that starts with a short media prefix isn't treated as media.

For a recognized media payload, Pipelock reads runs of readable text out of the decoded bytes and scans that text in place of the base64. A payload with no readable text stays out of text scanning. This is byte-level text recovery, not OCR or speech recognition, so it doesn't find instructions drawn in pixels or spoken in audio.

Text recovered from media shares one inspection budget across the whole response: 10 MiB, the MCP message size limit, counted over every field and payload together. A response that runs past it is refused as an incomplete scan, even when the configured response action is `warn`, `strip`, or `ask`. `max_image_bytes` is a separate limit on each image and doesn't change this budget. If a server hits it, return fewer or smaller media payloads per response.

Blocked MCP media returns a media-policy-specific JSON-RPC error to the client (distinct from the response-scan block response) so operators can tell the two enforcement paths apart.

## Decompression bomb protection

The `max_image_bytes` limit is checked on the raw response body before any
parsing begins. This prevents malicious images that decompress to gigabytes
from consuming memory. The default 5 MiB limit handles most legitimate
images. Raise it if your agents work with high-resolution photography or
medical imaging.

## Exposure events

When `log_media_exposure` is true (default), pipelock emits a
`media_exposure` event for every allowed media response. These events feed
into the taint/authority policy system as exposure signals. A downstream
system can use them to escalate scanning when an agent has recently consumed
rich media before attempting a sensitive action.

The event's `content_type` is one of a fixed set of labels, so an upstream
server can't write arbitrary text into the audit log. Common image, audio, and
video types keep their own names. Any other type is recorded as
`image/unknown`, `audio/unknown`, `video/unknown`, or `unknown`. The label only
describes the event: enforcement uses the full effective type, not the label.
That type is the declared one unless the body starts with a recognized header
for a media format the declaration doesn't name. Only that leading header is
checked to choose the type; it doesn't validate the rest of the body. For
example, a body starting with a JPEG header served as `text/html` is handled
as `image/jpeg`, and a body declared as one default image type that starts with
another allowed image format's header is handled as that format. The label comes from
the same effective type, and an `unknown` label doesn't mean the media was
allowed.

## Validation rules

- `allowed_image_types` entries must be `image/*` media types with a concrete
  subtype (no wildcards, no whitespace, no nested slashes).
- `image/svg+xml` is rejected in `allowed_image_types`.
- `max_image_bytes` must be non-negative (0 means use the default).
- Validation runs even when `enabled` is false, so toggling the feature on
  via hot-reload cannot introduce malformed values.

## See also

- [MCP media policy example](../../examples/mcp-media-policy/README.md) for runnable media allow and block cases
- [Configuration reference](../configuration.md#media-policy-v21) for all fields
- [Bypass resistance](../bypass-resistance.md) for steganography limitations
- [Attacks blocked](../attacks-blocked.md) for SVG and media attack examples
