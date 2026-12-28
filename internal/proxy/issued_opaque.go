// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/extract"
	"github.com/luckyPipewrench/pipelock/internal/reqpolicy"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

// A model service streams long random-looking tokens, such as encrypted
// reasoning, and requires them back on every later request. A case-insensitive
// key pattern matches such data by chance and would end the session.
//
// A match is excused only for a value returning whole to the exact place it
// came from: same session, same HTTPS URL and query, same POST method, same
// JSON field name, and only after an event stream delivered it. Host equality
// alone is not enough, because one host can serve a private value at one URL
// and accept public writes at another. JSON-RPC streams never count, because
// one endpoint there both reads and writes. No provider is named.
const (
	issuedOpaquePattern    = awsAccessIDRule
	issuedOpaqueMaxValue   = 1 << 20
	issuedOpaqueMaxEvent   = issuedOpaqueMaxValue + 64<<10
	issuedOpaqueMaxBuckets = 256
	issuedOpaquePerBucket  = 2048
	issuedOpaqueMaxTotal   = 16384
)

var (
	strictIssuedAWSAccessIDRe = regexp.MustCompile(config.AWSAccessIDRegex)
	// The trailing "?" ends each match at the shortest hit, so masking a value
	// that repeats the prefix stays linear.
	caseInsensitiveIssuedAWSAccessIDRe = regexp.MustCompile("(?i)" + config.AWSAccessIDRegex + "?")
	base64URLToStd                     = strings.NewReplacer("-", "+", "_", "/")
)

type issuedOpaqueStore struct {
	mu      sync.Mutex
	key     [32]byte
	gen     uint64
	off     bool
	buckets map[string]*issuedOpaqueBucket
	order   []string
	total   int
}

type issuedOpaqueBucket struct {
	seen  map[[32]byte]struct{}
	order [][32]byte
}

func newIssuedOpaqueStore() *issuedOpaqueStore {
	s := &issuedOpaqueStore{buckets: make(map[string]*issuedOpaqueBucket)}
	_, err := io.ReadFull(rand.Reader, s.key[:])
	s.off = err != nil
	return s
}

// clear discards all recorded evidence and rotates the HMAC key. Used when a
// reload disables TLS interception or request-body scanning, or changes the
// identity boundaries that separate sessions.
func (s *issuedOpaqueStore) clear() {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.gen++
	s.buckets = make(map[string]*issuedOpaqueBucket)
	s.order = nil
	s.total = 0
	_, err := io.ReadFull(rand.Reader, s.key[:])
	s.off = err != nil
}

func (s *issuedOpaqueStore) snapshotKey() (key [32]byte, gen uint64, ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.off {
		return key, 0, false
	}
	return s.key, s.gen, true
}

func issuedOpaqueDigest(key [32]byte, field, canonical string) [32]byte {
	mac := hmac.New(sha256.New, key[:])
	_, _ = io.WriteString(mac, canonical+"\x00"+field)
	var out [32]byte
	copy(out[:], mac.Sum(nil))
	return out
}

// canonicalBase64 folds the standard and URL alphabets and strips valid
// trailing padding, which a client may change when it decodes and re-encodes
// a value. Invalid base64 shapes (non-alphabet chars, interior '=', more than
// two '=' padding bytes, or impossible raw length mod 4 == 1) return false.
func canonicalBase64(v string) (string, bool) {
	if len(v) == 0 {
		return "", false
	}
	trimmed := strings.TrimRight(v, "=")
	pad := len(v) - len(trimmed)
	if pad > 2 || (pad > 0 && len(v)%4 != 0) || len(trimmed)%4 == 1 {
		return "", false
	}
	for i := 0; i < len(trimmed); i++ {
		if !isBase64DataByte(trimmed[i]) {
			return "", false
		}
	}
	return base64URLToStd.Replace(trimmed), true
}

func isBase64DataByte(b byte) bool {
	return b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' ||
		b == '+' || b == '/' || b == '-' || b == '_'
}

// isIssuedOpaqueCandidate verifies that value looks like provider-issued
// base64/base64url ciphertext carrying a case-insensitive chance match of the
// AWS Access ID pattern, and does NOT literally contain an uppercase AWS Access
// ID in AWS's issued format (which has ~4e-10 chance probability in random
// base64, whereas an actual private key read on a multi-tenant origin uses that
// format).
func isIssuedOpaqueCandidate(value string) (string, bool) {
	if len(value) > issuedOpaqueMaxValue || !isProviderOpaqueCiphertext(value) {
		return "", false
	}
	if strictIssuedAWSAccessIDRe.MatchString(value) || !caseInsensitiveIssuedAWSAccessIDRe.MatchString(value) {
		return "", false
	}
	return canonicalBase64(value)
}

// maskIssuedOpaqueAWSMatches neutralizes each case-insensitive AWS Access ID
// chance match inside value in place by changing the second byte of the matched
// prefix to '9' (not any AWS prefix's second character). A digit keeps length,
// outer boundary bytes, base64/JSON validity, and case-neutrality intact so
// split uppercase IAM resource IDs (AROA, AIDA, etc.) and split lowercase
// akia/asia keys touching the issued value still pass AWS case validation.
func maskIssuedOpaqueAWSMatches(value string) (string, bool) {
	b := []byte(value)
	matched := false
	for at := 0; ; {
		loc := caseInsensitiveIssuedAWSAccessIDRe.FindIndex(b[at:])
		if loc == nil {
			return string(b), matched
		}
		matched = true
		at += loc[0] + 1
		b[at] = '9'
	}
}

func issuedOpaqueBucketKey(sessionKey, endpoint string) string {
	return sessionKey + "\x00" + endpoint
}

// remember records a delivered value unless clear ran since the caller read
// start, so a stream that outlives a policy change teaches nothing.
func (s *issuedOpaqueStore) remember(start uint64, sessionKey, endpoint, field, value string) {
	if s == nil || endpoint == "" || field == "" {
		return
	}
	canonical, ok := isIssuedOpaqueCandidate(value)
	if !ok {
		return
	}
	key, gen, active := s.snapshotKey()
	if !active || gen != start {
		return
	}
	d := issuedOpaqueDigest(key, field, canonical)
	bucketKey := issuedOpaqueBucketKey(sessionKey, endpoint)

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.off || s.gen != gen {
		return
	}
	b := s.buckets[bucketKey]
	if b == nil {
		if len(s.order) >= issuedOpaqueMaxBuckets {
			oldestKey := s.order[0]
			if evicted := s.buckets[oldestKey]; evicted != nil {
				s.total -= len(evicted.order)
			}
			delete(s.buckets, oldestKey)
			s.order = s.order[1:]
		}
		b = &issuedOpaqueBucket{seen: make(map[[32]byte]struct{})}
		s.buckets[bucketKey] = b
		s.order = append(s.order, bucketKey)
	}
	if _, exists := b.seen[d]; exists {
		return
	}
	if len(b.order) >= issuedOpaquePerBucket {
		delete(b.seen, b.order[0])
		b.order = b.order[1:]
		s.total--
	}
	for s.total >= issuedOpaqueMaxTotal && len(s.order) > 0 {
		oldestKey := s.order[0]
		oldest := s.buckets[oldestKey]
		if oldest == nil || len(oldest.order) == 0 {
			delete(s.buckets, oldestKey)
			s.order = s.order[1:]
			continue
		}
		delete(oldest.seen, oldest.order[0])
		oldest.order = oldest.order[1:]
		s.total--
		if len(oldest.order) == 0 && oldestKey != bucketKey {
			delete(s.buckets, oldestKey)
			s.order = s.order[1:]
		}
	}
	b.seen[d] = struct{}{}
	b.order = append(b.order, d)
	s.total++
}

func (s *issuedOpaqueStore) issued(sessionKey, endpoint, field, value string) bool {
	if s == nil || endpoint == "" || field == "" {
		return false
	}
	canonical, ok := isIssuedOpaqueCandidate(value)
	if !ok {
		return false
	}
	key, gen, active := s.snapshotKey()
	if !active {
		return false
	}
	d := issuedOpaqueDigest(key, field, canonical)
	bucketKey := issuedOpaqueBucketKey(sessionKey, endpoint)

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.off || s.gen != gen {
		return false
	}
	b := s.buckets[bucketKey]
	if b == nil {
		return false
	}
	_, exists := b.seen[d]
	return exists
}

// issuedOpaqueEndpoint names the exact place a value may return to. It is empty
// for anything but an HTTPS POST without method-override headers, and strips
// the internal ?agent= hint so pre-strip request scans and post-strip response
// observations agree on the upstream endpoint.
func issuedOpaqueEndpoint(r *http.Request) string {
	if r == nil || r.URL == nil || r.Method != http.MethodPost || reqpolicy.HasMethodOverride(r.Header) {
		return ""
	}
	sent := *r.URL
	stripAgentHint(&sent)
	host, port, ok := issuerCookieOrigin(&sent)
	if !ok {
		return ""
	}
	return net.JoinHostPort(host, port) + issuerQueryPath(&sent) + "?" + sent.RawQuery
}

func isIssuedOpaqueJSONContentType(ct string) bool {
	mediaType, _, err := mime.ParseMediaType(ct)
	return err == nil && (mediaType == contentTypeJSON || strings.HasSuffix(mediaType, "+json"))
}

// observeDelivered wraps the writer that delivers a 2xx event stream to the
// client, so an event the response scanner withheld is never recorded. The
// event-stream path is its only caller; it refuses compressed streams.
func (s *issuedOpaqueStore) observeDelivered(sessionKey string, r *http.Request, resp *http.Response, w io.Writer) io.Writer {
	endpoint := issuedOpaqueEndpoint(r)
	if s == nil || endpoint == "" || resp.StatusCode/100 != 2 {
		return w
	}
	_, start, active := s.snapshotKey()
	if !active {
		return w
	}
	return &issuedOpaqueWriter{w: w, record: func(field, value string) { s.remember(start, sessionKey, endpoint, field, value) }}
}

// issuedOpaqueWriter passes an event stream through and records the opaque
// values of each complete event once its closing blank line was written.
// Line termination (CRLF, LF, CR) and single leading UTF-8 BOM stripping follow
// WHATWG HTML "Parsing an event stream" so passthrough SSE matches conforming
// clients and transport.SSEReader.
type issuedOpaqueWriter struct {
	w            io.Writer
	record       func(field, value string)
	bom          [3]byte
	bomN         int
	bomDone      bool
	pendingLF    bool
	line         []byte
	lineNonEmpty bool
	data         []byte
	over         bool
}

var sseUTF8BOM = [3]byte{0xEF, 0xBB, 0xBF}

func (w *issuedOpaqueWriter) Write(p []byte) (int, error) {
	n, err := w.w.Write(p)
	if n <= 0 {
		return n, err
	}
	rest := p[:n]
	if !w.bomDone {
		for len(rest) > 0 {
			b := rest[0]
			if b == sseUTF8BOM[w.bomN] {
				w.bom[w.bomN] = b
				w.bomN++
				rest = rest[1:]
				if w.bomN == len(sseUTF8BOM) {
					w.bomDone = true
					break
				}
				continue
			}
			w.bomDone = true
			if w.bomN > 0 {
				w.feed(w.bom[:w.bomN])
			}
			break
		}
	}
	if len(rest) > 0 {
		w.feed(rest)
	}
	return n, err
}

func (w *issuedOpaqueWriter) feed(rest []byte) {
	if w.pendingLF && len(rest) > 0 {
		w.pendingLF = false
		if rest[0] == '\n' {
			rest = rest[1:]
		}
	}
	for len(rest) > 0 {
		i := bytes.IndexAny(rest, "\r\n")
		if i < 0 {
			w.keep(rest)
			break
		}
		w.keep(rest[:i])
		w.endLine()
		if rest[i] == '\r' {
			if i+1 < len(rest) {
				if rest[i+1] == '\n' {
					rest = rest[i+2:]
				} else {
					rest = rest[i+1:]
				}
			} else {
				w.pendingLF = true
				break
			}
		} else {
			rest = rest[i+1:]
		}
	}
}

func (w *issuedOpaqueWriter) keep(b []byte) {
	if len(b) > 0 {
		w.lineNonEmpty = true
	}
	if len(w.line)+len(w.data)+len(b) > issuedOpaqueMaxEvent {
		w.over = true
	}
	if !w.over {
		w.line = append(w.line, b...)
	}
}

func (w *issuedOpaqueWriter) endLine() {
	if !w.lineNonEmpty {
		if !w.over && len(w.data) >= providerOpaqueCiphertextMinBytes {
			w.endEvent()
		}
		w.data, w.over = w.data[:0], false
	} else if !w.over {
		if data, ok := bytes.CutPrefix(w.line, []byte("data:")); ok {
			data = bytes.TrimPrefix(data, []byte(" "))
			w.data = append(append(w.data, data...), '\n')
		} else if bytes.Equal(w.line, []byte("data")) {
			w.data = append(w.data, '\n')
		}
	}
	w.line = w.line[:0]
	w.lineNonEmpty = false
}

func (w *issuedOpaqueWriter) endEvent() {
	type issuedValue struct{ field, value string }
	var found []issuedValue
	rpc := false
	ok := walkJSONStrings(w.data, func(field, value string, isField bool, _, _ int) {
		if isField {
			rpc = rpc || value == "jsonrpc"
		} else if len(value) >= providerOpaqueCiphertextMinBytes {
			found = append(found, issuedValue{field, value})
		}
	})
	if !ok || rpc {
		return
	}
	for _, v := range found {
		w.record(v.field, v.value)
	}
}

var errIssuedOpaqueJSON = errors.New("not a single JSON document within the depth limit")

// walkJSONStrings visits every string of one JSON document in order: field
// names, and values with the name of the field that holds them. A value in a
// list belongs to the list's field. It accepts what extractJSONBodyDLPStrings
// accepts and reports false for anything else.
func walkJSONStrings(buf []byte, visit func(field, value string, isField bool, start, end int)) bool {
	type frame struct {
		object, wantField bool
		field             string
	}
	dec := json.NewDecoder(bytes.NewReader(buf))
	dec.UseNumber()
	var stack []frame
	field := func() string {
		if len(stack) == 0 {
			return ""
		}
		return stack[len(stack)-1].field
	}
	started := false
	walk := func() error {
		for {
			before := dec.InputOffset()
			tok, err := dec.Token()
			if err != nil {
				return err
			}
			if started && len(stack) == 0 {
				return errIssuedOpaqueJSON
			}
			started = true
			if delim, ok := tok.(json.Delim); ok {
				if delim == '{' || delim == '[' {
					if len(stack) >= extractJSONMaxDepth {
						return errIssuedOpaqueJSON
					}
					stack = append(stack, frame{object: delim == '{', wantField: delim == '{', field: field()})
					continue
				}
				stack = stack[:len(stack)-1]
			} else if text, ok := tok.(string); ok {
				end := int(dec.InputOffset())
				open := bytes.IndexByte(buf[before:end], '"')
				if open < 0 {
					return errIssuedOpaqueJSON
				}
				isField := len(stack) > 0 && stack[len(stack)-1].wantField
				visit(field(), text, isField, int(before)+open, end)
				if isField {
					stack[len(stack)-1].field, stack[len(stack)-1].wantField = text, false
					continue
				}
			}
			if len(stack) > 0 && stack[len(stack)-1].object {
				stack[len(stack)-1].wantField = true
			}
		}
	}
	return errors.Is(walk(), io.EOF) && started && len(stack) == 0
}

// withoutIssuedOpaqueValues masks only the case-insensitive AWS Access ID
// chance match(es) inside whole string values that issued accepts, preserving
// string length and outer boundary bytes so cross-field split secrets touching
// an issued value remain detectable, and returns the rewritten body
// with the text of each distinct value's decoded bytes.
func withoutIssuedOpaqueValues(buf []byte, issued func(field, value string) bool) ([]byte, []string, bool) {
	var rest bytes.Buffer
	var decoded []string
	kept := 0
	ok := walkJSONStrings(buf, func(field, value string, isField bool, start, end int) {
		if isField || !issued(field, value) {
			return
		}
		canonical, valid := canonicalBase64(value)
		if !valid {
			return
		}
		raw, err := base64.RawStdEncoding.DecodeString(canonical)
		if err != nil {
			return
		}
		masked, matched := maskIssuedOpaqueAWSMatches(value)
		if !matched {
			return
		}
		rest.Write(buf[kept:start])
		rest.WriteByte('"')
		rest.WriteString(masked)
		rest.WriteByte('"')
		kept = end
		if text := strings.ToValidUTF8(string(raw), " "); !slices.Contains(decoded, text) {
			decoded = append(decoded, text)
		}
	})
	if !ok || kept == 0 {
		return nil, nil, false
	}
	rest.Write(buf[kept:])
	return rest.Bytes(), decoded, true
}

// keepOriginalOrder makes the sorted joins of the masked views follow the
// original texts. Masking can move a value past a neighbor, which would hide a
// key split between the fields on either side of it. It reports false when the
// two extractions don't line up.
func keepOriginalOrder(masked, original []bodyDLPViews) bool {
	if len(masked) != len(original) {
		return false
	}
	for i := range masked {
		view := &masked[i]
		texts, keys := view.texts, original[i].texts
		if len(texts) != len(keys) {
			return false
		}
		for j, key := range keys {
			if len(key) != len(texts[j]) {
				return false
			}
		}
		view.sortKeys = keys
	}
	return true
}

const capitalAWSKeyPattern = "AWS Access ID in capitals"

// capitalAWSKeyScanner adds one rule to the ordinary scan: the key pattern in
// the only letter case AWS issues. Unrelated heuristics (seed phrases, URL
// userinfo entropy, subdomain entropy) stay off and FullDLPDecode keeps segment
// and split-hex decoding running after any unrelated core or userinfo match, so
// no decoy finding can mask a segment-encoded capital key.
var capitalAWSKeyScanner = sync.OnceValues(func() (*scanner.Scanner, error) {
	cfg := config.Defaults()
	cfg.Internal = nil
	cfg.FetchProxy.Monitoring.EntropyThreshold = 0
	cfg.FetchProxy.Monitoring.SubdomainEntropyThreshold = 0
	cfg.FetchProxy.Monitoring.MaxReqPerMinute = config.NoRequestLimit
	off := false
	cfg.SeedPhraseDetection.Enabled = &off
	cfg.ResponseScanning.Enabled = false
	cfg.DLP.ScanEnv = false
	cfg.DLP.Patterns = []config.DLPPattern{{Name: capitalAWSKeyPattern, Regex: config.AWSAccessIDCapitalRegex, Severity: config.SeverityCritical}}
	return scanner.NewWithOptions(cfg, scanner.Options{FullDLPDecode: true})
})

// bodyHoldsCapitalAWSKey scans the body as it was sent, nothing masked, for a
// key AWS could have issued. Chance matches in random data mix letter case, so
// they don't count here. A real key is found however it is split or encoded,
// and that doesn't depend on what masking changed. Doubt counts as a key.
func bodyHoldsCapitalAWSKey(ctx context.Context, req BodyScanRequest, in issuedOpaqueRescan, views []bodyDLPViews, decoded []string) bool {
	sc, err := capitalAWSKeyScanner()
	if err != nil {
		return true
	}
	scanCtx, unread := scanner.WithHTTPUploadCompression(issuedOpaqueContext{ctx}, req.MaxBytes)
	scanCtx = scanner.WithStructuredCompressionSources(scanCtx, in.original.GenericTexts)
	scanCtx, _ = scanner.BufferScanWarnings(scanCtx)
	if texts := in.original.ProviderOpaqueTexts; len(texts) > 0 {
		views = append(slices.Clip(views), bodyDLPViews{texts: texts, cards: texts})
	}
	hasCapital := func(viewCtx context.Context, view bodyDLPViews, allowSigV4 bool) bool {
		found := scanBodyTextViewsForDLPWithAudience(viewCtx, sc, view, req.suppressTarget(), nil, nil, allowSigV4, nil, in.surface, nil)
		return scanner.HasInspectionLimit(found) || slices.ContainsFunc(found, func(m scanner.TextDLPMatch) bool { return m.PatternName == capitalAWSKeyPattern })
	}
	for _, view := range views {
		if hasCapital(scanCtx, view, in.allowEmbeddedSigV4) {
			return true
		}
	}
	// The scan's own decoding skips text packed among binary bytes. Embedded
	// SigV4 routes apply only to top-level request fields, and decoded values
	// carry their own compression carrier boundaries.
	if len(decoded) > 0 {
		decodedCtx := scanner.WithStructuredCompressionSources(scanCtx, decoded)
		if hasCapital(decodedCtx, bodyDLPViews{texts: decoded}, false) {
			return true
		}
	}
	return scanCtx.Err() != nil || unread() != ""
}

type issuedOpaqueContext struct{ context.Context }

func (issuedOpaqueContext) Value(any) any { return nil }

type issuedOpaqueRescan struct {
	buf                []byte
	original           bodyDLPTextExtraction
	originalFileTexts  []string
	withUploads        bool
	matches            []scanner.TextDLPMatch
	surface            string
	allowEmbeddedSigV4 bool
	onDropped          func(scanner.TextDLPMatch, string)
}

// withoutIssuedOpaqueMatch drops the key pattern only when two scans agree: the
// body with the chance matches masked no longer matches it, and the body as it
// was sent holds no key in AWS's capital letters. Any doubt keeps the match.
func withoutIssuedOpaqueMatch(ctx context.Context, req BodyScanRequest, in issuedOpaqueRescan) []scanner.TextDLPMatch {
	matches := in.matches
	named := func(m scanner.TextDLPMatch) bool { return m.PatternName == issuedOpaquePattern }
	if req.IssuedOpaque == nil || !isIssuedOpaqueJSONContentType(req.ContentType) ||
		scanner.HasInspectionLimit(matches) || !slices.ContainsFunc(matches, named) || ctx.Err() != nil {
		return matches
	}
	remainder, decoded, ok := withoutIssuedOpaqueValues(in.buf, req.IssuedOpaque)
	if !ok {
		return matches
	}
	extracted := extractBodyTextForDLP(remainder, req)
	if extracted.Err != "" {
		return matches
	}
	rescanCtx, unread := scanner.WithHTTPUploadCompression(issuedOpaqueContext{ctx}, req.MaxBytes)
	rescanCtx = scanner.WithStructuredCompressionSources(rescanCtx, extracted.GenericTexts)
	rescanCtx, _ = scanner.BufferScanWarnings(rescanCtx)
	var fileTexts []string
	if in.withUploads {
		fileInspection := inspectUploadTextViews(rescanCtx, remainder, req, extracted)
		if fileInspection.unread != "" || fileInspection.limit != "" || !slices.Equal(fileInspection.texts, in.originalFileTexts) {
			return matches
		}
		fileTexts = fileInspection.texts
		for _, text := range fileTexts {
			extracted.Texts = append(extracted.Texts, text)
			if len(extracted.CardTexts) > 0 {
				extracted.CardTexts = append(extracted.CardTexts, text)
			}
			if len(extracted.Atoms) > 0 {
				extracted.Atoms = append(extracted.Atoms, extract.DLPAtom{Text: text, Card: text})
			}
		}
	}
	views := bodyDLPExtractionViews(remainder, extracted, fileTexts)
	originalViews := bodyDLPExtractionViews(in.buf, in.original, in.originalFileTexts)
	if !keepOriginalOrder(views, originalViews) {
		return matches
	}
	providerViews := []bodyDLPViews{{texts: extracted.ProviderOpaqueTexts, cards: extracted.ProviderOpaqueTexts}}
	if !keepOriginalOrder(providerViews, []bodyDLPViews{{texts: in.original.ProviderOpaqueTexts}}) {
		return matches
	}
	var left []scanner.TextDLPMatch
	for _, view := range views {
		if rescanCtx.Err() != nil {
			return matches
		}
		left = append(left, scanBodyTextViewsForDLPWithAudience(rescanCtx, req.Scanner, view, req.suppressTarget(), nil, nil, in.allowEmbeddedSigV4, nil, in.surface, nil)...)
	}
	if rescanCtx.Err() == nil && len(providerViews[0].texts) > 0 {
		left = append(left, scanBodyTextViewsForDLPWithAudience(rescanCtx, req.Scanner, providerViews[0], req.suppressTarget(), nil, nil, in.allowEmbeddedSigV4, nil, in.surface, nil)...)
	}
	if rescanCtx.Err() != nil || unread() != "" || scanner.HasInspectionLimit(left) || slices.ContainsFunc(left, named) {
		return matches
	}
	if bodyHoldsCapitalAWSKey(ctx, req, in, originalViews, decoded) || ctx.Err() != nil {
		return matches
	}
	if i := slices.IndexFunc(matches, named); in.onDropped != nil {
		in.onDropped(matches[i], dropIssued) // one record per request, whatever views matched
	}
	return slices.DeleteFunc(slices.Clone(matches), named)
}
