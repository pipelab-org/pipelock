// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/luckyPipewrench/pipelock/internal/ceereason"

	"github.com/luckyPipewrench/pipelock/internal/audit"
	"github.com/luckyPipewrench/pipelock/internal/capture"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/decide"
	"github.com/luckyPipewrench/pipelock/internal/egressobserve"
	"github.com/luckyPipewrench/pipelock/internal/envelope"
	"github.com/luckyPipewrench/pipelock/internal/extract"
	"github.com/luckyPipewrench/pipelock/internal/identitykey"
	"github.com/luckyPipewrench/pipelock/internal/metrics"
	"github.com/luckyPipewrench/pipelock/internal/responseencoding"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
	"github.com/luckyPipewrench/pipelock/internal/session"
)

// CeeSessionKey builds a consistent session identity for cross-request
// exfiltration detection. Exported for use by the session reset admin API.
//
// This is the RAW constructor: it trusts the agent string as given and always
// namespaces a named agent ahead of the client IP. Request handlers that
// accumulate CEE state must NOT use it; they build the partition-resistant key
// via ceeSessionKey, which folds attacker-controlled agent identities into the
// client IP. The admin reset path does not clear a single CeeSessionKey either,
// because the live path may have folded the name: it clears the full candidate
// set (see ResetCEEState). CeeSessionKey remains the source of truth only for
// the capture recorder directory name, which wants a stable per-agent label.
func CeeSessionKey(agent, clientIP string) string {
	return identitykey.ForAgentAndClient(agent, clientIP)
}

// ceeKeyAgent returns the agent-identity component that is safe to use for
// namespacing CEE accumulation buckets (entropy tracker and fragment buffer).
//
// The X-Pipelock-Agent header and ?agent= query parameter are self-declared
// and therefore attacker-controllable. If the agent name narrows the CEE
// bucket below the client IP, an attacker can rotate the identifier per
// request, sending each fragment of a split secret (or each high-entropy
// payload) under a different agent name, so no single bucket ever holds two
// fragments or exceeds the entropy budget. The secret then leaks split across
// per-agent buckets. This is the "session-key partitioning" bypass.
//
// The client IP (RemoteAddr, with forwarded-header spoofing stripped on
// egress) is the only trustworthy anchor. The agent name is trustworthy ONLY
// when it is NOT attacker-variable:
//   - ActorAuthBound: identity injected by infrastructure via a spoof-proof
//     per-listener context override; the caller cannot change it.
//   - ActorAuthConfigDefault: a single fixed value from config; constant per
//     deployment, so it cannot be used to partition.
//
// ActorAuthMatched and ActorAuthSelfDeclared both originate from the request
// header/query (matched merely means the supplied name equals a configured
// profile, but it is still attacker-supplied), so they are folded to the empty
// agent and the bucket key collapses to the client IP. Operators who need
// spoof-proof per-agent CEE separation use per-listener binding
// (ActorAuthBound), not header-based identity.
func ceeKeyAgent(agent string, auth envelope.ActorAuth) string {
	return identitykey.CEESafeAgent(agent, auth)
}

// ceeSessionKey builds the partition-resistant CEE accumulation key. Untrusted
// (attacker-variable) agent identities collapse to the client IP so a rotating
// agent identifier cannot split a secret across buckets. See ceeKeyAgent.
func ceeSessionKey(cfg *config.Config, agent, clientIP string, auth envelope.ActorAuth) string {
	return sessionKeyFor(cfg, agent, clientIP, auth)
}

// maxCaptureSessionKeyLen aliases the writer-side ceiling so the
// proxy-side sanitization decision and the writer-side reason metric stay
// in lockstep. Source of truth: capture.MaxSessionKeyLen.
const maxCaptureSessionKeyLen = capture.MaxSessionKeyLen

// captureSessionKey returns the CEE session identity when it is safe to use as
// a recorder directory name. Self-declared agent names are untrusted, so unsafe
// or overlength keys are mapped to a bounded hash instead of being dropped by
// the writer.
func captureSessionKey(agent, clientIP string) string {
	safe, _ := captureSessionKeyAndOriginal(agent, clientIP)
	return safe
}

// captureSessionKeyAndOriginal returns the safe directory-name session key and
// the original logical key. When the two differ, the safe value was derived
// via SHA-256 to escape an unsafe or overlength input. Capture call sites
// stamp the original into the record so audit/incident response can map an
// opaque "capture-<hex>" directory back to its self-attested agent identity.
func captureSessionKeyAndOriginal(agent, clientIP string) (safe, original string) {
	key := CeeSessionKey(agent, clientIP)
	if key == "" {
		key = agentAnonymous
	}
	// Invalid UTF-8 is hashed too: the key names the capture session, and the
	// recorder refuses a session id that JSON cannot store byte for byte.
	if strings.ContainsAny(key, `/\`) || strings.Contains(key, "..") || len(key) > maxCaptureSessionKeyLen || !utf8.ValidString(key) {
		sum := sha256.Sum256([]byte(key))
		return "capture-" + hex.EncodeToString(sum[:]), key
	}
	return key, key
}

// captureSessionKeyOriginal returns the unsanitized logical session key when
// the safe directory-name key was derived via hashing, and the empty string
// otherwise. Capture call sites assign the result to record.SessionIDOriginal
// (omitempty), so on the clean path no IP-bearing identity leaks into every
// capture record; the field appears only when a sanitized "capture-<hex>"
// directory needs an audit trail back to its raw logical key.
func captureSessionKeyOriginal(agent, clientIP string) string {
	safe, original := captureSessionKeyAndOriginal(agent, clientIP)
	if safe == original {
		return ""
	}
	return original
}

// ResetCEEState clears entropy and fragment state for a session identity.
//
// The live forward/MCP paths write CEE state under identitykey.CEESafeKey,
// which folds a self-declared or matched agent name down to the client IP and
// keeps only a bound or config-default name. The admin reset is keyed by the
// stored adaptive session key, which does not carry the grade, so it cannot
// know which of those two shapes holds this session's state. Clearing
// every candidate key (identitykey.CEECandidateKeys, built through the same
// CEESafeKey helper the live path uses) closes that gap: reset can never target
// a key the live path would not have produced, and it fails safe by clearing
// more state rather than leaving evidence behind. The folded (IP-only) key is
// the shared bucket self-declared agents already accumulate into, so clearing it
// on any reset for that IP is consistent with the folding contract.
//
// Entropy tracker: clears each candidate base key.
// Fragment buffer: clears every stream (raw, keys, path, and the JSON body
// bucket family) for each candidate, so an operator reset leaves no accumulated
// fragment state behind on any of them.
// Safe to call with nil trackers (CEE disabled).
func ResetCEEState(agent, clientIP string, et *scanner.EntropyTracker, fb *scanner.FragmentBuffer) {
	for _, identity := range identitykey.CEECandidateIdentities(agent, clientIP) {
		if et != nil {
			et.Delete(identity)
		}
		if fb != nil {
			fb.Delete(identity.Stream(""))
			for _, suffix := range ceeFragmentStreamSuffixes {
				fb.Delete(identity.Stream(suffix))
			}
			// The JSON body streams are key + "|body-json|" + bucket. The
			// "|body-json|" delimiter after the full session key means this
			// prefix cannot reach another session whose key is a textual
			// prefix of this one (for example 10.0.0.5 vs 10.0.0.50): agent
			// names cannot contain "|", so no base key is a structural prefix
			// of another base key's body-json namespace.
			fb.DeletePrefix(identity.Stream(ceeJSONBodyStreamPrefix))
		}
	}
}

// CEE fragment streams are buffered separately so unrelated text cannot
// interrupt a reassembled secret. Each stream is the base session key plus its
// suffix. ceeFragmentStreamSuffixes lists every non-base stream so an operator
// reset clears all of them; a new stream must be added here as well.
const (
	ceeStreamKeysSuffix     = "|keys"
	ceeStreamPathSuffix     = "|path"
	ceeJSONBodyStreamPrefix = "|body-json|"
)

var ceeFragmentStreamSuffixes = []string{ceeStreamKeysSuffix, ceeStreamPathSuffix}

// ceePathPayload carries parsed path segments plus the bounded-parser result.
// A path deeper than scanner.MaxPathPositions must be denied before forwarding:
// silently ignoring the tail would let it bypass cross-request inspection.
type ceePathPayload struct {
	segments      [][]byte
	depthExceeded bool
}

// maxCEEBodyRead limits the body bytes read for CEE payload extraction.
// Larger bodies are unlikely to be fragment-based exfiltration attempts.
const maxCEEBodyRead = 65536 // 64KB

const (
	ceeJSONBodyMaxDepth     = extract.DefaultJSONLeafMaxDepth
	ceeJSONBodyMaxPathBytes = extract.DefaultJSONLeafMaxPathBytes
	// ceeJSONBodyBucketCount bounds JSON leaf state to 4096 streams per
	// logical session. At the 64 KiB per-stream cap that is at most 256 MiB
	// for one active session. Those buckets share one global ledger slot
	// with the session's raw, key, and path streams; max_sessions counts
	// identities, not buckets.
	ceeJSONBodyBucketCount = 4096
)

type ceeOutboundPayloads struct {
	// outbound preserves the raw CEE input for entropy accounting and the
	// legacy all-body fragment stream. JSON body streams supplement it; they do
	// not replace it, so a residual unpartitioned path still has raw inspection.
	outbound             []byte
	bodyFragmentPayloads map[string][]byte
	bodyFragmentLeaves   map[string][]ceeJSONLeaf
	partitionReason      string
}

// ceeJSONLeaf is one scalar JSON value plus the path identity that must stay
// contiguous across requests. Several leaves share a bucket. Scanning the
// bucket's concatenated bytes lets a sibling value sit between two halves of
// a secret, which is a missed detection.
type ceeJSONLeaf struct {
	Continuity []byte
	Value      []byte
}

func (p ceeOutboundPayloads) inspectionMode() string {
	partitions := len(p.bodyFragmentPayloads)
	for _, key := range ceeCodingStreams {
		if _, ok := p.bodyFragmentPayloads[key]; ok {
			partitions--
		}
	}
	if p.partitionReason != "" || partitions == 0 {
		return "raw"
	}
	return "partitioned"
}

// addCodingExtra adds bytes to one of the reserved coding streams.
func (p *ceeOutboundPayloads) addCodingExtra(name string, extra []byte) {
	if len(extra) == 0 {
		return
	}
	if p.bodyFragmentPayloads == nil {
		p.bodyFragmentPayloads = make(map[string][]byte, len(ceeCodingStreams))
	}
	p.bodyFragmentPayloads[name] = append(p.bodyFragmentPayloads[name], extra...)
}

// addValidatedCodingStamp records the gzip modification time of a body that
// another reader already decoded and validated as a single member. That
// reader hands cross-request detection only the decoded text, and the
// timestamp is the one sender-chosen header field such a body can still
// carry, so it is taken from the bytes as sent.
func (p *ceeOutboundPayloads) addValidatedCodingStamp(header http.Header, wire []byte) {
	coding, err := responseencoding.ParseRequestCoding(header.Values("Content-Encoding"))
	if err != nil || (coding != "gzip" && coding != "x-gzip") {
		return
	}
	p.addCodingExtra(ceeCodingStampStream, gzipMemberStamp(wire))
}

// gzipMemberStamp returns the four modification-time bytes of the gzip member
// that starts at member, or nil when they are zero or absent.
func gzipMemberStamp(member []byte) []byte {
	if len(member) < 8 || bytes.Equal(member[4:8], []byte{0, 0, 0, 0}) {
		return nil
	}
	return member[4:8]
}

// Reserved body stream names for the parts of a compressed body that are not
// its decoded text. JSON partitions are named by bucket number, so these
// cannot collide with one.
const (
	ceeCodingFieldsStream = "coding-fields"
	ceeCodingRestStream   = "coding-rest"
	ceeCodingStampStream  = "coding-stamp"
)

var ceeCodingStreams = []string{ceeCodingFieldsStream, ceeCodingRestStream, ceeCodingStampStream}

const (
	ceeJSONPartitionReasonMalformed  = "malformed"
	ceeJSONPartitionReasonIncomplete = "incomplete"
	ceeJSONPartitionReasonUnkeyed    = "unkeyed"
)

// queryParamPayload extracts query values from a URL in wire order (the order
// tokens appear in RawQuery). For key=value pairs, only the value is extracted.
// Bare tokens (no '=') are included in full because an agent can embed secret
// fragments as valueless query params (e.g. ?AKIA + IOSFODNN7EXAMPLE).
//
// Keys are intentionally excluded from the output because including them
// (e.g. "data=AKIA" + "data=IOSF") would break fragment reconstruction by
// inserting non-secret text ("data=") between value fragments. Secrets embedded
// in key names are caught by per-request DLP, which scans the full URL on every
// individual request. CEE fragment reconstruction only needs contiguous values.
func queryParamPayload(u *url.URL) []byte {
	raw := u.RawQuery
	if raw == "" {
		return nil
	}
	var buf bytes.Buffer
	for raw != "" {
		var pair string
		if idx := strings.IndexByte(raw, '&'); idx >= 0 {
			pair, raw = raw[:idx], raw[idx+1:]
		} else {
			pair, raw = raw, ""
		}
		if pair == "" {
			continue
		}
		// For key=value: extract only the value (contiguous across requests).
		// For bare items (no '='): include the entire item.
		var val string
		if eqIdx := strings.IndexByte(pair, '='); eqIdx >= 0 {
			val = pair[eqIdx+1:]
		} else {
			val = pair
		}
		if val == "" {
			continue
		}
		decoded, err := url.QueryUnescape(val)
		if err != nil {
			decoded = val
		}
		buf.WriteString(decoded)
	}
	if buf.Len() == 0 {
		return nil
	}
	return buf.Bytes()
}

// queryParamKeys extracts query parameter keys (names) from a URL in wire
// order. For key=value pairs, only the key is extracted. Bare tokens (no '=')
// are excluded (they are already covered by queryParamPayload as full tokens).
// Used as a second fragment stream so secrets split across parameter names
// (e.g. ?AKIA=1 then ?IOSFODNN7EXAMPLE=2) are reconstructed and DLP-scanned.
func queryParamKeys(u *url.URL) []byte {
	raw := u.RawQuery
	if raw == "" {
		return nil
	}
	var buf bytes.Buffer
	for raw != "" {
		var pair string
		if idx := strings.IndexByte(raw, '&'); idx >= 0 {
			pair, raw = raw[:idx], raw[idx+1:]
		} else {
			pair, raw = raw, ""
		}
		if pair == "" {
			continue
		}
		// For key=value: extract only the key.
		// Bare tokens (no '='): skip (handled by queryParamPayload).
		eqIdx := strings.IndexByte(pair, '=')
		if eqIdx < 0 {
			continue
		}
		key := pair[:eqIdx]
		if key == "" {
			continue
		}
		decoded, err := url.QueryUnescape(key)
		if err != nil {
			decoded = key
		}
		buf.WriteString(decoded)
	}
	if buf.Len() == 0 {
		return nil
	}
	return buf.Bytes()
}

// urlPayload extracts query parameter values in wire order from a parsed URL.
// Path components are excluded here and carried by pathSegments instead, on a
// separate fragment stream: concatenating whole paths into this stream would
// interleave static route text between the halves of a split secret and would
// spend the per-session byte cap on requests that carry no data.
// Used by the fetch handler where the request body is always empty (GET-only).
func urlPayload(u *url.URL) []byte {
	return queryParamPayload(u)
}

// pathSegments splits a URL path into decoded, non-empty segments in wire
// order. It stops after scanner.MaxPathPositions segments without allocating a
// slice for the remainder. The returned depth flag makes the CEE admission
// fail closed rather than silently leaving a secret-bearing tail uninspected.
//
// CEE reassembles only equal absolute positions across requests. A fragment
// that shifts from one position to another is deliberately not joined: there
// is no route-independent ordering proof that it belongs in the same stream.
func pathSegments(u *url.URL) *ceePathPayload {
	if u == nil {
		return nil
	}
	// Split the ESCAPED path, then decode each segment. u.Path is already
	// percent-decoded, so splitting it treats an encoded slash as a separator:
	// "/upload/value%2Ftail" would become three positions when the wire carried
	// two, shifting every later position and breaking reassembly against the
	// same route seen without the escape.
	raw := u.EscapedPath()
	if raw == "" {
		raw = u.RawPath
	}
	if raw == "" {
		raw = u.Path
	}
	if raw == "" || raw == "/" {
		return nil
	}
	payload := &ceePathPayload{}
	for raw != "" {
		part := raw
		if slash := strings.IndexByte(raw, '/'); slash >= 0 {
			part, raw = raw[:slash], raw[slash+1:]
		} else {
			raw = ""
		}
		if part == "" {
			continue
		}
		if len(payload.segments) == scanner.MaxPathPositions {
			payload.depthExceeded = true
			break
		}
		// Decode after splitting so an encoded slash stays inside its segment.
		decoded, err := url.PathUnescape(part)
		if err != nil {
			decoded = part
		}
		payload.segments = append(payload.segments, []byte(decoded))
	}
	if len(payload.segments) == 0 && !payload.depthExceeded {
		return nil
	}
	return payload
}

// ceeEntropyExempt returns true if the target URL's hostname matches any
// domain in the exempt list. Uses scanner.MatchDomain for consistent
// wildcard behavior (trailing-dot normalization, *.example.com also
// matches example.com itself, IP exact match only).
func ceeEntropyExempt(targetURL string, exemptDomains []string) bool {
	if len(exemptDomains) == 0 {
		return false
	}
	parsed, err := url.Parse(targetURL)
	if err != nil {
		return false
	}
	host := parsed.Hostname()
	for _, d := range exemptDomains {
		if scanner.MatchDomain(host, d) {
			return true
		}
	}
	return false
}

// extractOutboundPayloads extracts the outbound data visible to the proxy for
// entropy measurement and fragment buffering. Includes query parameter values
// in wire order and request body content. The URL path is excluded here and
// carried separately by pathSegments, so static route text cannot interleave
// with this stream. Re-wraps r.Body after reading so downstream handlers can
// still consume it. When partitionJSON is false the caller wants only the raw
// outbound stream; the body-json partition fields stay empty.
// callWithInspectedBody presents inspected bytes to fn, then restores the
// body that will be forwarded. Cross-request entropy reads r.Body, and a
// decoded content coding must be measured without replacing the compressed
// bytes the upstream receives.
func callWithInspectedBody(r *http.Request, inspected []byte, fn func()) {
	prevBody := r.Body
	prevLen := r.ContentLength
	prevGet := r.GetBody
	held := inspected
	if held == nil {
		held = []byte{}
	}
	r.Body = io.NopCloser(bytes.NewReader(held))
	r.ContentLength = int64(len(held))
	r.GetBody = func() (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(held)), nil
	}
	// The inspected view is already decoded, so it is presented without the
	// content coding. The header is restored with the forwarded body.
	prevCoding, hadCoding := r.Header["Content-Encoding"]
	delete(r.Header, "Content-Encoding")
	defer func() {
		r.Body = prevBody
		r.ContentLength = prevLen
		r.GetBody = prevGet
		if hadCoding {
			r.Header["Content-Encoding"] = prevCoding
		}
	}()
	fn()
}

func extractOutboundPayloads(r *http.Request, partitionJSON bool, sessionKey string, partitionKey []byte) ceeOutboundPayloads {
	var parts []string
	result := ceeOutboundPayloads{}

	// Query parameter values in wire order for accurate fragment reconstruction.
	if qp := queryParamPayload(r.URL); len(qp) > 0 {
		parts = append(parts, string(qp))
	}

	// Request body (limited read to bound memory). Re-wrap after reading
	// so the forwarded request still has body data for the upstream.
	// Preserve the original closer so downstream cleanup still closes the
	// real request body (io.NopCloser would drop it, leaking resources).
	if r.Body != nil && r.ContentLength != 0 {
		origBody := r.Body
		limited := io.LimitReader(origBody, maxCEEBodyRead)
		bodyBytes, err := io.ReadAll(limited)
		if err == nil && len(bodyBytes) > 0 {
			// The forwarded bytes stay as read. What is inspected is the
			// text a receiver can recover when the body carries a supported
			// content coding.
			text, extras := ceeInspectedBody(r.Header, bodyBytes)
			parts = append(parts, string(text))
			if partitionJSON {
				result.bodyFragmentLeaves, result.partitionReason = jsonBodyFragmentLeaves(r.Header.Get("Content-Type"), text, sessionKey, partitionKey)
				result.bodyFragmentPayloads = concatCEEJSONLeaves(result.bodyFragmentLeaves)
			}
			// Bytes a sender controls must not sit inside the decoded text,
			// where they could separate two halves of a split value. Each
			// kind is its own stream: charged to the entropy budget, and
			// reassembled on its own when fragment reassembly is on.
			for name, extra := range extras {
				result.addCodingExtra(name, extra)
			}
		}
		// Concatenate read bytes with any remaining body data beyond the limit.
		r.Body = struct {
			io.Reader
			io.Closer
		}{
			Reader: io.MultiReader(bytes.NewReader(bodyBytes), origBody),
			Closer: origBody,
		}
	}

	result.outbound = []byte(strings.Join(parts, ""))
	return result
}

// ceeInspectedBody splits a request body read up to maxCEEBodyRead into what
// cross-request detection inspects. text is the body a receiver reads.
// Identity, an unsupported or stacked coding, and a body that does not start
// a supported stream return the bytes as read as text and no extras.
//
// A single gzip, x-gzip, or deflate coding returns the decoded text, bounded
// by the same limit. Every gzip member is decoded, since a receiver may read
// them all, and their text is kept contiguous so a value split across members
// or across requests still lines up.
//
// Nothing on this path validated the body, so the rest of what a sender
// controls is returned as extras, keyed by stream name, and never mixed into
// text or into each other:
//
//   - ceeCodingFieldsStream: each gzip member's file name, comment and extra
//     field.
//   - ceeCodingStampStream: each gzip member's modification time, when set.
//   - ceeCodingRestStream: what was not cleanly decoded. After a clean stream
//     that is the bytes that follow it. When decoding fails or stops at the
//     limit, the decoder may have read ahead, so it is the whole body as read.
//     Those bytes count toward the entropy budget. Text past the limit is not
//     reassembled across requests, the same as an identity body past
//     maxCEEBodyRead.
//
// A clean single stream with no header fields has no extras.
//
// Detection only: this never refuses a request.
func ceeInspectedBody(header http.Header, wire []byte) (text []byte, extras map[string][]byte) {
	coding, err := responseencoding.ParseRequestCoding(header.Values("Content-Encoding"))
	if err != nil || coding == "" {
		return wire, nil
	}
	src := bytes.NewReader(wire)
	dec, err := responseencoding.NewDecoder(coding, src)
	if err != nil {
		return wire, nil
	}
	defer func() { _ = dec.Close() }()
	var fields, stamps []byte
	finish := func(rest []byte) ([]byte, map[string][]byte) {
		for name, extra := range map[string][]byte{ceeCodingFieldsStream: fields, ceeCodingStampStream: stamps, ceeCodingRestStream: rest} {
			if len(extra) == 0 {
				continue
			}
			if extras == nil {
				extras = make(map[string][]byte, 3)
			}
			extras[name] = extra
		}
		return text, extras
	}
	gz, isGzip := dec.(*gzip.Reader)
	memberStart := 0
	for {
		if isGzip {
			// One member at a time, so each member's header is seen.
			gz.Multistream(false)
			fields = append(fields, gz.Name...)
			fields = append(fields, gz.Comment...)
			fields = append(fields, gz.Extra...)
			stamps = append(stamps, gzipMemberStamp(wire[memberStart:])...)
		}
		room := maxCEEBodyRead - len(text)
		decoded, readErr := io.ReadAll(io.LimitReader(dec, int64(room)))
		text = append(text, decoded...)
		if readErr != nil || len(decoded) == room {
			return finish(wire)
		}
		// bytes.Reader is read byte by byte by the decoder, so after a clean
		// member what is left is exactly what follows it.
		rest := wire[len(wire)-src.Len():]
		// Reading the next header consumes input, so rest is taken first.
		if len(rest) == 0 || !isGzip || gz.Reset(src) != nil {
			return finish(rest)
		}
		memberStart = len(wire) - len(rest)
	}
}

// jsonBodyFragmentPayloads partitions a JSON request body into keyed, fixed-
// cardinality buckets. Parsed leaves are retained even when the document is
// malformed; omitting them would drop the only stream that can join a split
// separated by unrelated padding. The raw outbound stream is still scanned
// alongside these buckets. reason is set when the partition is missing or
// incomplete so callers can emit an operator-visible counter.
func jsonBodyFragmentPayloads(contentType string, body []byte, sessionKey string, partitionKey []byte) (map[string][]byte, string) {
	leaves, reason := jsonBodyFragmentLeaves(contentType, body, sessionKey, partitionKey)
	return concatCEEJSONLeaves(leaves), reason
}

func jsonBodyFragmentLeaves(contentType string, body []byte, sessionKey string, partitionKey []byte) (map[string][]ceeJSONLeaf, string) {
	mediaType, _, err := mime.ParseMediaType(contentType)
	if err != nil {
		// An unparseable content type is a shortfall, not an inapplicable media
		// type: the body may well be JSON that this request will not partition,
		// and reporting nothing would make that invisible. A cleanly parsed
		// non-JSON type below is genuinely out of scope and stays silent.
		return nil, ceeJSONPartitionReasonMalformed
	}
	if mediaType != contentTypeJSON && !strings.HasSuffix(mediaType, "+json") {
		return nil, ""
	}
	if len(partitionKey) == 0 {
		return nil, ceeJSONPartitionReasonUnkeyed
	}
	leaves, valid := extract.JSONLeafBucketLeaves(body, extract.JSONLeafLimits{
		MaxDepth: ceeJSONBodyMaxDepth, MaxPathBytes: ceeJSONBodyMaxPathBytes,
	}, ceeJSONBodyBucketCount, ceeJSONBodyPartitionKey(partitionKey, sessionKey))
	converted := ceeLeavesFromExtract(leaves)
	if valid {
		return converted, ""
	}
	if len(converted) == 0 {
		return nil, ceeJSONPartitionReasonMalformed
	}
	return converted, ceeJSONPartitionReasonIncomplete
}

func ceeLeavesFromExtract(leaves map[string][]extract.JSONBucketLeaf) map[string][]ceeJSONLeaf {
	if len(leaves) == 0 {
		return nil
	}
	out := make(map[string][]ceeJSONLeaf, len(leaves))
	for bucket, items := range leaves {
		converted := make([]ceeJSONLeaf, 0, len(items))
		for _, item := range items {
			if len(item.Value) == 0 {
				continue
			}
			converted = append(converted, ceeJSONLeaf{Continuity: item.Continuity, Value: item.Value})
		}
		if len(converted) > 0 {
			out[bucket] = converted
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func concatCEEJSONLeaves(leaves map[string][]ceeJSONLeaf) map[string][]byte {
	if len(leaves) == 0 {
		return nil
	}
	out := make(map[string][]byte, len(leaves))
	for bucket, items := range leaves {
		var buf []byte
		for _, item := range items {
			buf = append(buf, item.Value...)
		}
		out[bucket] = buf
	}
	return out
}

func ceeJSONBodyPartitionKey(partitionKey []byte, sessionKey string) []byte {
	mac := hmac.New(sha256.New, partitionKey)
	_, _ = mac.Write([]byte(sessionKey))
	return mac.Sum(nil)
}

func ceeJSONBodyPartitioningEnabled(cfg *config.Config) bool {
	return cfg != nil && cfg.CrossRequestDetection.Enabled && cfg.CrossRequestDetection.FragmentReassembly.Enabled
}

func ceeJSONBodyFragmentSessionKey(sessionKey, bucket string) string {
	return sessionKey + ceeJSONBodyStreamPrefix + bucket
}

func sortedCEEBodyBuckets(payloads map[string][]byte, leaves map[string][]ceeJSONLeaf) []string {
	seen := make(map[string]struct{}, len(payloads)+len(leaves))
	paths := make([]string, 0, len(payloads)+len(leaves))
	for path := range payloads {
		seen[path] = struct{}{}
		paths = append(paths, path)
	}
	for path := range leaves {
		if _, ok := seen[path]; ok {
			continue
		}
		paths = append(paths, path)
	}
	sort.Strings(paths)
	return paths
}

func sortedCEEJSONBodyPayloadPaths(payloads map[string][]byte) []string {
	paths := make([]string, 0, len(payloads))
	for path := range payloads {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	return paths
}

// ceeEffectiveConfig returns a copy of the CEE config with actions downgraded
// to warn when global enforcement is disabled. This ensures ceeAdmit uses
// LogAnomaly (not LogBlocked) in detect-only mode, keeping the audit log
// consistent with the actual traffic decision.
func ceeEffectiveConfig(ceeCfg config.CrossRequestDetection, enforcing bool) config.CrossRequestDetection {
	if !enforcing {
		ceeCfg.Action = config.ActionWarn
		ceeCfg.EntropyBudget.Action = config.ActionWarn
	}
	return ceeCfg
}

// ceeResult holds the outcome of a CEE admission check.
type ceeResult struct {
	Blocked bool
	Reason  string
	// BlockKind is the stable machine token identifying why CEE denied the
	// request, or the matched DLP pattern name for a fragment match. Client
	// reasons are deliberately neutral prose, so signed receipts key on this
	// field instead: a receipt whose Pattern held a sentence carried no
	// queryable evidence of which control fired.
	BlockKind   string
	EntropyHit  bool // entropy budget exceeded (for metrics/audit; score-neutral)
	FragmentHit bool // fragment DLP match (for metrics/signals)
}

// CEE block kinds and client reasons come from the shared package so the
// MCP transport and this one cannot drift apart.
const (
	ceeBlockKindEntropyBudget   = ceereason.KindEntropyBudget
	ceeBlockKindInspectionDepth = ceereason.KindInspectionDepth
	ceeBlockKindSessionCapacity = ceereason.KindSessionCapacity
	ceeBlockKindOwnerMismatch   = ceereason.KindOwnerMismatch
)

// ceeReceiptPattern is the receipt Pattern field for a CEE denial. It prefers
// the stable block kind and falls back to the reason only if a future block
// site forgets to set one, so a receipt is never empty.
func ceeReceiptPattern(res ceeResult) string {
	if res.BlockKind != "" {
		return res.BlockKind
	}
	return res.Reason
}

// ceeAdmit runs cross-request exfiltration detection on outbound payload data.
// It checks entropy budget and fragment reassembly DLP, returning a ceeResult
// indicating whether the request should be blocked. Callers are responsible for
// writing the HTTP response and recording metrics/signals based on the result.
//
// Three fragment streams are scanned independently:
//   - outbound (values + bare tokens + body): reconstructs secrets split
//     across parameter values or request bodies
//   - keyPayload (query parameter names only): reconstructs secrets split across
//     parameter names (e.g. ?AKIA=1 then ?IOSFODNN7EXAMPLE=2)
//   - pathPayload (absolute URL path positions): reconstructs path fragments
//     without repeated static route text interrupting the dynamic position
//
// Parameters:
//   - sessionKey: the session identity from CeeSessionKey()
//   - outbound: payload bytes (query values + bare tokens + body)
//   - keyPayload: query parameter keys only (nil for WebSocket/MCP)
//   - targetURL: the destination URL (for audit logging)
//   - ceeCfg: cross-request detection config section
//   - et: entropy tracker (may be nil if budget tracking disabled)
//   - fb: fragment buffer (may be nil if fragment reassembly disabled)
//   - sc: scanner for DLP pattern matching in fragment buffer
//   - logger: audit logger for event recording
//   - m: metrics recorder
//
// ceeAdmitOptions groups the admission inputs. A positional list this long
// invites argument-order errors, and every added stream lengthened it further
// (see the options-struct convention in CLAUDE.md).
type ceeAdmitOptions struct {
	ActorAuth envelope.ActorAuth
	// IdentityConfig supplies default_agent_identity for the state projection
	// (stateIdentity). It is the full config rather than Config, which is only
	// the cross-request section.
	IdentityConfig       *config.Config
	Outbound             []byte
	BodyFragmentPayloads map[string][]byte
	BodyFragmentLeaves   map[string][]ceeJSONLeaf
	PartitionReason      string
	KeyPayload           []byte
	PathPayload          *ceePathPayload
	TargetURL            string
	Agent                string
	ClientIP             string
	RequestID            string
	Config               config.CrossRequestDetection
	Entropy              *scanner.EntropyTracker
	Fragments            *scanner.FragmentBuffer
	Scanner              *scanner.Scanner
	Logger               *audit.Logger
	Metrics              *metrics.Metrics
}

func ceeAdmit(ctx context.Context, opts ceeAdmitOptions) ceeResult {
	identity := newCEEIdentity(opts.IdentityConfig, opts.Agent, opts.ClientIP, opts.ActorAuth)
	sessionKey := identity.Key()
	outbound, bodyFragmentPayloads, keyPayload := opts.Outbound, opts.BodyFragmentPayloads, opts.KeyPayload
	pathPayload := opts.PathPayload
	targetURL, agent := opts.TargetURL, opts.Agent
	clientIP, requestID := opts.ClientIP, opts.RequestID
	ceeCfg := opts.Config
	et, fb, sc := opts.Entropy, opts.Fragments, opts.Scanner
	logger, m := opts.Logger, opts.Metrics
	// The parts of a compressed body outside its decoded text are inspected
	// and charged like the text, including when the text itself is empty.
	var codingExtras [][]byte
	for _, name := range ceeCodingStreams {
		if extra := bodyFragmentPayloads[name]; len(extra) > 0 {
			codingExtras = append(codingExtras, extra)
		}
	}
	hasCodingExtras := len(codingExtras) > 0
	if len(outbound) == 0 && len(keyPayload) == 0 && !hasCodingExtras && (pathPayload == nil || (len(pathPayload.segments) == 0 && !pathPayload.depthExceeded)) {
		if opts.PartitionReason != "" {
			m.RecordCrossRequestJSONPartitionFallback(opts.PartitionReason)
		}
		return ceeResult{}
	}

	var result ceeResult
	if opts.PartitionReason != "" {
		m.RecordCrossRequestJSONPartitionFallback(opts.PartitionReason)
	}

	// Entropy budget check (values + bare tokens + body + keys).
	// Skip recording for exempt domains (e.g. API polling endpoints with
	// tokens in URLs that would exhaust the budget on normal traffic).
	entropyExempt := ceeEntropyExempt(targetURL, append(append([]string(nil), ceeCfg.EntropyBudget.ExemptDomains...), config.ShippedChallengeProviderHosts()...))
	if et != nil && ceeCfg.EntropyBudget.Enabled && !entropyExempt && (len(outbound) > 0 || len(keyPayload) > 0 || hasCodingExtras) {
		if len(outbound) > 0 {
			et.Record(identity, outbound)
		}
		for _, extra := range codingExtras {
			et.Record(identity, extra)
		}
		if len(keyPayload) > 0 {
			et.Record(identity, keyPayload)
		}
		if et.BudgetExceeded(identity) {
			result.EntropyHit = true
			m.RecordCrossRequestEntropyExceeded()
			detail := fmt.Sprintf("entropy budget exceeded: %.0f/%.0f bits",
				et.CurrentUsage(identity), et.Budget())
			actx := newHTTPAuditContext(ctx, logger, httpAuditEvent{Method: "CEE", TargetURL: targetURL, ClientIP: clientIP, RequestID: requestID, Agent: agent})
			if ceeCfg.EntropyBudget.Action == config.ActionBlock {
				logger.LogBlocked(actx, "cross_request_entropy", detail)
				result.Blocked = true
				result.Reason = ceereason.ClientEntropyBudget
				result.BlockKind = ceeBlockKindEntropyBudget
				return result
			}
			logger.LogAnomaly(actx, "cross_request_entropy", detail, 0)
		}
	}

	// Depth enforcement is INDEPENDENT of fragment reassembly. A path deeper
	// than the cap cannot be fully represented, so forwarding it merely because
	// reassembly is disabled or unavailable would forward an uninspected
	// request: a fail-open in the one direction this stream exists to close.
	if pathPayload != nil && pathPayload.depthExceeded {
		m.BeginEgressCheck().Finish(metrics.EgressUnverified)
		m.RecordCrossRequestPathDepthExceeded()
		detail := fmt.Sprintf("URL path exceeds CEE depth cap (%d segments); request cannot be safely inspected",
			scanner.MaxPathPositions)
		actx := newHTTPAuditContext(ctx, logger, httpAuditEvent{Method: "CEE", TargetURL: targetURL, ClientIP: clientIP, RequestID: requestID, Agent: agent})
		logger.LogBlocked(actx, "cross_request_path_depth", detail)
		result.Blocked = true
		result.FragmentHit = true
		result.Reason = ceereason.ClientInspectionDepth
		result.BlockKind = ceeBlockKindInspectionDepth
		return result
	}

	// Fragment reassembly DLP check (legacy raw, body fields, keys, paths).
	sctx := ceeStreamContext{
		SessionKey: sessionKey,
		Identity:   identity,
		TargetURL:  targetURL, Agent: agent, ClientIP: clientIP, RequestID: requestID,
		Config: ceeCfg, Fragments: fb, Scanner: sc, Logger: logger, Metrics: m,
	}
	if fb != nil && ceeCfg.FragmentReassembly.Enabled {
		// Stream 1: values + bare tokens + body.
		if res := ceeFragmentScan(ctx, sessionKey, outbound, sctx); res != nil {
			result.FragmentHit = true
			if res.Blocked {
				result.Blocked = true
				result.Reason = res.Reason
				result.BlockKind = res.BlockKind
				return result
			}
		}

		// JSON body leaves share a fixed number of buckets. Each leaf keeps its
		// own path identity inside that bucket. Concatenating the bucket would
		// let a sibling field land between two halves of a split secret.
		bodyAppends := make([]scanner.FragmentAppend, 0, len(bodyFragmentPayloads)+len(opts.BodyFragmentLeaves))
		for _, path := range sortedCEEBodyBuckets(bodyFragmentPayloads, opts.BodyFragmentLeaves) {
			appendItem := scanner.FragmentAppend{
				Group:  identity.Stream(ceeJSONBodyStreamPrefix),
				Stream: identity.Stream(strings.TrimPrefix(ceeJSONBodyFragmentSessionKey(sessionKey, path), sessionKey)),
			}
			if leaves := opts.BodyFragmentLeaves[path]; len(leaves) > 0 {
				pieces := make([]scanner.FragmentPiece, 0, len(leaves))
				for _, leaf := range leaves {
					if len(leaf.Value) == 0 {
						continue
					}
					pieces = append(pieces, scanner.FragmentPiece{Continuity: leaf.Continuity, Data: leaf.Value})
				}
				if len(pieces) == 0 {
					continue
				}
				appendItem.Pieces = pieces
			} else if len(bodyFragmentPayloads[path]) > 0 {
				appendItem.Payload = bodyFragmentPayloads[path]
			} else {
				continue
			}
			bodyAppends = append(bodyAppends, appendItem)
		}
		var batchCheck metrics.EgressCheck
		if len(bodyAppends) > 0 {
			batchCheck = m.BeginEgressCheck()
		}
		appendResult, bodyMatches := fb.AppendAndScanOwnedBatch(ctx, identity, bodyAppends, sc)
		batchCheck.Finish(egressobserve.Fragments(appendResult, bodyMatches, len(bodyAppends), sc == nil))
		if appendResult.Refused() {
			return *ceeFragmentEvaluate(ctx, appendResult, nil, sctx)
		}
		for _, matches := range bodyMatches {
			if res := ceeFragmentEvaluate(ctx, scanner.FragmentAppendResult{}, matches, sctx); res != nil {
				result.FragmentHit = true
				if res.Blocked {
					result.Blocked = true
					result.Reason = res.Reason
					result.BlockKind = res.BlockKind
					return result
				}
			}
		}

		// Stream 2: query parameter keys (separate buffer, catches secrets
		// split across param names like ?AKIA=1 then ?IOSFODNN7EXAMPLE=2).
		if len(keyPayload) > 0 {
			keySessionKey := sessionKey + ceeStreamKeysSuffix
			if res := ceeFragmentScan(ctx, keySessionKey, keyPayload, sctx); res != nil {
				result.FragmentHit = true
				if res.Blocked {
					result.Blocked = true
					result.Reason = res.Reason
					result.BlockKind = res.BlockKind
					return result
				}
			}
		}

		// Stream 3: URL path positions. Static route positions contribute once;
		// a position that varies keeps every value in arrival order.
		if pathPayload != nil && (len(pathPayload.segments) > 0 || pathPayload.depthExceeded) {
			pathSessionKey := sessionKey + ceeStreamPathSuffix
			if res := ceeFragmentScanSegments(ctx, pathSessionKey, pathPayload, sctx); res != nil {
				result.FragmentHit = true
				if res.Blocked {
					result.Blocked = true
					result.Reason = res.Reason
					result.BlockKind = res.BlockKind
					return result
				}
			}
		}
	}

	return result
}

// ceeFragmentScan appends data to a fragment buffer stream and scans for DLP
// matches. Returns non-nil result if a match is found (blocked or warned).
// ceeStreamContext carries the per-request identifiers and collaborators that
// every fragment stream needs. It exists so adding a stream does not lengthen
// three positional signatures again (CLAUDE.md options-struct convention).
type ceeStreamContext struct {
	SessionKey string
	Identity   identitykey.CEEIdentity
	TargetURL  string
	Agent      string
	ClientIP   string
	RequestID  string
	Config     config.CrossRequestDetection
	Fragments  *scanner.FragmentBuffer
	Scanner    *scanner.Scanner
	Logger     *audit.Logger
	Metrics    *metrics.Metrics
}

func ceeFragmentScan(ctx context.Context, bufferKey string, data []byte, sctx ceeStreamContext) *ceeResult {
	return ceeFragmentScanInGroup(ctx, bufferKey, "", data, sctx)
}

// ceeFragmentScanInGroup is ceeFragmentScan for a stream whose cardinality the
// request body controls. An empty group means the stream is one of the fixed
// classes (raw body, query keys) and keeps the plain per-stream cap.
func ceeFragmentScanInGroup(ctx context.Context, bufferKey, group string, data []byte, sctx ceeStreamContext) *ceeResult {
	fb := sctx.Fragments
	if len(data) == 0 {
		return nil
	}
	if group == "" {
		group = bufferKey
	}
	stream := sctx.Identity.Stream(strings.TrimPrefix(bufferKey, sctx.SessionKey))
	budget := sctx.Identity.Stream(strings.TrimPrefix(group, sctx.SessionKey))
	fragmentCheck := sctx.Metrics.BeginEgressCheck()
	appendResult, matches := fb.AppendAndScanOwnedInGroup(ctx, sctx.Identity, budget, stream, data, sctx.Scanner)
	fragmentCheck.Finish(egressobserve.Fragments(appendResult, [][]scanner.DLPMatch{matches}, 1, sctx.Scanner == nil))
	return ceeFragmentEvaluate(ctx, appendResult, matches, sctx)
}

// ceeFragmentScanSegments is ceeFragmentScan for a position-aware path stream.
// Static positions contribute once; changing positions retain every later
// value, including repeats, so priming cannot suppress a completing suffix.
func ceeFragmentScanSegments(ctx context.Context, bufferKey string, payload *ceePathPayload, sctx ceeStreamContext) *ceeResult {
	fb := sctx.Fragments
	if payload == nil {
		return nil
	}
	// Over-depth paths are denied earlier in ceeAdmit, before the
	// fragment-reassembly gate, so they never reach this point.
	stream := sctx.Identity.Stream(strings.TrimPrefix(bufferKey, sctx.SessionKey))
	fragmentCheck := sctx.Metrics.BeginEgressCheck()
	appendResult, matches := fb.AppendAndScanPathSegmentsOwned(ctx, sctx.Identity, stream, payload.segments, sctx.Scanner)
	fragmentCheck.Finish(egressobserve.Fragments(appendResult, [][]scanner.DLPMatch{matches}, 1, sctx.Scanner == nil))
	return ceeFragmentEvaluate(ctx, appendResult, matches, sctx)
}

// ceeFragmentEvaluate turns an append outcome into a CEE result: it fails
// closed on capacity exhaustion and reports DLP matches from the pre-eviction
// snapshot. Shared so every fragment stream reports identically.
func ceeFragmentEvaluate(ctx context.Context, appendResult scanner.FragmentAppendResult, matches []scanner.DLPMatch, sctx ceeStreamContext) *ceeResult {
	targetURL, agent := sctx.TargetURL, sctx.Agent
	clientIP, requestID := sctx.ClientIP, sctx.RequestID
	ceeCfg := sctx.Config
	logger, m := sctx.Logger, sctx.Metrics
	if appendResult.PathDepthExceeded {
		m.RecordCrossRequestPathDepthExceeded()
		detail := fmt.Sprintf("URL path exceeds CEE depth cap (%d segments); request cannot be safely inspected", scanner.MaxPathPositions)
		actx := newHTTPAuditContext(ctx, logger, httpAuditEvent{Method: "CEE", TargetURL: targetURL, ClientIP: clientIP, RequestID: requestID, Agent: agent})
		logger.LogBlocked(actx, "cross_request_path_depth", detail)
		return &ceeResult{
			Blocked:     true,
			FragmentHit: true,
			Reason:      ceereason.ClientInspectionDepth,
			BlockKind:   ceeBlockKindInspectionDepth,
		}
	}
	if appendResult.OwnerMismatch {
		m.RecordCrossRequestFragmentOwnerMismatch()
		// Deliberately names no tunable: no configuration permits joining two
		// identities' fragments, so a remedy hint here would teach the operator
		// that policy changed when nothing did.
		detail := "fragment reassembly stream belongs to another identity; request cannot be safely inspected"
		actx := newHTTPAuditContext(ctx, logger, httpAuditEvent{Method: "CEE", TargetURL: targetURL, ClientIP: clientIP, RequestID: requestID, Agent: agent})
		logger.LogBlocked(actx, "cross_request_fragment_owner_mismatch", detail)
		return &ceeResult{
			Blocked:     true,
			FragmentHit: true,
			Reason:      ceereason.ClientOwnerMismatch,
			BlockKind:   ceeBlockKindOwnerMismatch,
		}
	}
	if appendResult.CapacityExceeded {
		m.RecordCrossRequestFragmentCapacityExceeded()
		detail := "fragment reassembly session capacity exhausted; increase cross_request_detection.fragment_reassembly.max_sessions or reduce active sessions"
		actx := newHTTPAuditContext(ctx, logger, httpAuditEvent{Method: "CEE", TargetURL: targetURL, ClientIP: clientIP, RequestID: requestID, Agent: agent})
		logger.LogBlocked(actx, "cross_request_fragment_capacity", detail)
		return &ceeResult{
			Blocked:     true,
			FragmentHit: true,
			Reason:      ceereason.ClientSessionCapacity,
			BlockKind:   ceeBlockKindSessionCapacity,
		}
	}
	if len(matches) == 0 {
		return nil
	}
	m.RecordCrossRequestDLPMatch()
	primary := matches[0]
	inspectionLimit := scanner.HasFragmentInspectionLimit(matches)
	if inspectionLimit {
		// Attribute the block to the refusal that forced it, not to an
		// ordinary finding the configured warn action would have released.
		for _, match := range matches {
			if match.IsInspectionLimit() {
				primary = match
				break
			}
		}
	}
	// Join the shared enforce floor. Callers pass the action ceeEffectiveConfig
	// already downgraded, and a nil config fails closed for a configured block.
	// A core credential short-circuits that downgrade. An inspection limit
	// keeps the refusal it already attributed.
	coreFragment := scanner.HasCoreFragmentMatch(matches)
	if !inspectionLimit && coreFragment {
		for _, match := range matches {
			if config.IsCoreDLPPatternName(match.PatternName) {
				primary = match
				break
			}
		}
	}
	detail := fmt.Sprintf("fragment reassembly DLP match: %s", primary.PatternName)
	if cause := primary.InspectionDetail(); cause != "" {
		detail += "; " + cause
	}
	if !inspectionLimit && coreFragment {
		detail = fmt.Sprintf("fragment reassembly DLP match: %s; core pattern cannot be downgraded", primary.PatternName)
	}
	actx := newHTTPAuditContext(ctx, logger, httpAuditEvent{Method: "CEE", TargetURL: targetURL, ClientIP: clientIP, RequestID: requestID, Agent: agent})
	if inspectionLimit || enforcedBlock(nil, ceeCfg.Action, coreFragment) {
		logger.LogBlocked(actx, "cross_request_fragment", detail)
		reason := ceereason.ClientFragmentMatch
		if cause := primary.InspectionDetail(); cause != "" {
			reason += "; " + cause
		}
		return &ceeResult{
			Blocked:     true,
			FragmentHit: true,
			Reason:      reason,
			BlockKind:   primary.PatternName,
		}
	}
	logger.LogAnomaly(actx, "cross_request_fragment", detail, 0)
	return &ceeResult{FragmentHit: true}
}

// ceeRecordSignals fires adaptive enforcement signals for CEE findings.
// Called after ceeAdmit when session profiling is active.
func ceeRecordSignals(result ceeResult, sm *SessionManager, sessionKey string, threshold float64, logger *audit.Logger, m *metrics.Metrics, clientIP, requestID string) *SessionState {
	if sm == nil {
		return nil
	}
	sess := sm.GetOrCreate(sessionKey)
	if sess == nil {
		return nil
	}
	ep := decide.EscalationParams{
		Threshold: threshold,
		Logger:    logger,
		Metrics:   m,
		Session:   sessionKey,
		ClientIP:  clientIP,
		RequestID: requestID,
	}
	// Fragment DLP is derived from outbound client content, so it remains
	// session-wide. Server response signals are recorded in destination lanes.
	if result.FragmentHit {
		sig := session.SignalWarning
		if result.Blocked {
			sig = session.SignalFragmentDLP
		}
		decide.RecordSignal(sess, sig, ep)
	}
	return sess
}

// ceeSignalParams groups the inputs for ceeRecordSignalsAndBlockAll. A struct
// keeps the call sites readable and avoids a long positional signature (see the
// options-struct convention in CLAUDE.md).
type ceeSignalParams struct {
	Result      ceeResult
	Sessions    *SessionManager
	SessionKey  string // the folded CEE key (see ceeSessionKey)
	Scope       string // destination of the request
	AdaptiveCfg *config.AdaptiveEnforcement
	Logger      *audit.Logger
	Metrics     *metrics.Metrics
	ClientIP    string
	RequestID   string
}

// ceeRecordSignalsAndBlockAll records CEE adaptive signals and checks session
// deny against the same folded CEE key. Do not check a separately-created raw
// per-agent recorder here: for self-declared agent names, CEE intentionally
// collapses the key to client IP to prevent partitioning.
func ceeRecordSignalsAndBlockAll(p ceeSignalParams) (session.Recorder, bool) {
	if p.Sessions == nil || p.AdaptiveCfg == nil || !p.AdaptiveCfg.Enabled {
		return nil, false
	}
	rec := ceeRecordSignals(p.Result, p.Sessions, p.SessionKey, p.AdaptiveCfg.EscalationThreshold, p.Logger, p.Metrics, p.ClientIP, p.RequestID)
	if rec == nil {
		return nil, true
	}
	return rec, decide.UpgradeAction("", rec.EffectiveEscalationLevel(p.Scope), p.AdaptiveCfg) == config.ActionBlock
}
