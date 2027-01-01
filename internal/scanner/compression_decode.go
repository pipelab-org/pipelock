// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"maps"
	"slices"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/luckyPipewrench/pipelock/internal/extract"

	"github.com/luckyPipewrench/pipelock/internal/fileinspect"
	"github.com/luckyPipewrench/pipelock/internal/normalize"
)

const (
	encodingCompressed          = "compressed_content"
	compressionLimitReason      = "compressed content exceeds the inspection limit"
	compressionKindReasonPrefix = "compressed content ("
)

type compressionIssue struct {
	kind           string
	limited        bool
	uploadZIPLimit bool
	starved        bool // limited only because surrounding decoders spent the shared walk budget
}

func (i compressionIssue) reason() string {
	if i.limited {
		return compressionLimitReason
	}
	if i.kind != "" {
		return compressionKindReasonPrefix + i.kind + ") cannot be inspected"
	}
	return ""
}

// A budget refusal takes precedence when another wrapper was already unreadable.
// compressionIssueFor retains only a format class and a bounded-work flag.
// Reader errors can include data from an archive and stay out of text verdicts.
func compressionIssueFor(result fileinspect.Result) compressionIssue {
	kind := result.Type
	if strings.HasSuffix(kind, "ZIP") && strings.Contains(result.Reason, "encrypted") {
		kind = "encrypted ZIP"
	}
	return compressionIssue{kind: kind, limited: result.Limited}
}

func (i *compressionIssue) record(other compressionIssue) {
	if i.kind == "" || other.limited && (!i.limited || !other.uploadZIPLimit && (i.uploadZIPLimit || i.starved && !other.starved)) {
		*i = other
	}
}

type compressionWalk struct {
	source          *compressionSourceRef
	sourceSensitive bool
	touched         bool
	probing         bool // only note in touched that there is something to read
	ctx             context.Context
	used            int
	boundaryScans   int
	issue           compressionIssue
	// Only compressed paths and lossless binary transforms need state in the
	// text graph. Digests keep metadata from pinning materialized or rejected
	// views. The first maxDecodeCandidates short views are their own keys:
	// hashing each twice cost more than decoding it.
	parents      map[[32]byte]compressionParent
	shortParents map[string]compressionParent // of at most compressionShortView bytes
	attempted    map[[32]byte]int             // compressed texts opened, numbered in order
	confirmed    int                          // bytes read to tell a file over the limit from one that came too late
}

// compressionShortView bounds what one key of shortParents can pin.
const compressionShortView = 1 << 10

func (w *compressionWalk) candidatesExhausted() bool {
	return w != nil && (len(w.attempted) >= maxDecodeCandidates || w.boundaryScans >= maxDecodeCandidates) && w.issue.limited
}

func (w *compressionWalk) attempts() int {
	if w == nil {
		return 0
	}
	return len(w.attempted)
}

// forgetSince lets the texts opened after the first n be opened again, for a
// caller that dropped what they held. What reading them cost and any refusal stay.
func (w *compressionWalk) forgetSince(n int) {
	if w != nil {
		maps.DeleteFunc(w.attempted, func(_ [32]byte, number int) bool { return number >= n })
	}
}

// zlibConfirmBytes bounds the output of a confirmation read for an
// oversized view. A real stream either finishes or reaches this bound.
const zlibConfirmBytes = 4 << 10

type compressionParent struct {
	depth     int
	raw       bool
	synthetic bool
}

func (w *compressionWalk) parent(text string) compressionParent {
	if len(text) <= compressionShortView {
		if parent, ok := w.shortParents[text]; ok {
			return parent
		}
	}
	if len(w.parents) == 0 {
		return compressionParent{}
	}
	return w.parents[sum256String(text)]
}

func (w *compressionWalk) remember(text string, p compressionParent) {
	if len(text) <= compressionShortView {
		if _, ok := w.shortParents[text]; ok || len(w.shortParents) < maxDecodeCandidates {
			if w.shortParents == nil {
				w.shortParents = make(map[string]compressionParent)
			}
			rememberCompressionParent(w.shortParents, text, p)
			return
		}
	}
	if w.parents == nil {
		w.parents = make(map[[32]byte]compressionParent)
	}
	rememberCompressionParent(w.parents, sum256String(text), p)
}

func rememberCompressionParent[K comparable](parents map[K]compressionParent, key K, p compressionParent) {
	if previous, ok := parents[key]; ok {
		p.depth = max(p.depth, previous.depth)
		p.raw = p.raw || previous.raw
		p.synthetic = p.synthetic && previous.synthetic
	}
	parents[key] = p
}

func (w *compressionWalk) inspect(raw []byte, depth, spent, slots int) fileinspect.Result {
	if w == nil || scanContextDone(w.ctx) {
		return fileinspect.Result{}
	}
	kind := fileinspect.PrefixKind(raw)
	if kind == "" {
		return fileinspect.Result{}
	}
	w.touched = true
	if w.probing {
		return fileinspect.Result{}
	}
	markCleanScanCompressionTouched(w.ctx)
	key := sum256String(string(raw))
	if _, seen := w.attempted[key]; seen {
		return fileinspect.Result{}
	}
	// Past the candidate limit every carrier is uninspected, zlib included:
	// skipping zlib here let a stream placed after enough decoy candidates
	// pass as completely inspected. Ordinary text does not reach the limit.
	if len(w.attempted) >= maxDecodeCandidates {
		w.issue.record(compressionIssue{kind: kind, limited: true})
		return fileinspect.Result{}
	}
	// An oversized view can carry a two-byte zlib header by coincidence, so
	// zlib gets a bounded confirmation read before it is refused.
	if len(raw) > maxDecodeTotalBytes {
		if kind != "zlib" || zlibStreamPastSizeLimit(w.ctx, raw) {
			w.issue.record(compressionIssue{kind: kind, limited: true})
		}
		return fileinspect.Result{}
	}
	if w.attempted == nil {
		w.attempted = make(map[[32]byte]int)
	}
	w.attempted[key] = len(w.attempted)
	limits := fileinspect.Limits{
		MaxBytes: max(0, maxDecodeTotalBytes-w.used-spent),
		MaxDepth: responseDecodeMaxDepth - depth,
	}
	var result fileinspect.Result
	uploadZIPLimit := false
	uploadBudget := maxDecodeTotalBytes
	if upload := httpUploadCompressionFrom(w.ctx); upload != nil {
		upload.mu.Lock()
		uploadBudget = min(uploadBudget, max(0, upload.remaining))
		upload.mu.Unlock()
		result, uploadZIPLimit = upload.read(w.ctx, uploadCompressionRead{digest: key, depth: depth}, raw, limits, max(0, slots))
	} else {
		result = fileinspect.InspectPrefix(w.ctx, raw, limits, max(0, slots), extract.MaxExtractDepth)
	}
	w.used += result.ReadBytes
	if !scanContextDone(w.ctx) && result.Recognized && !result.Complete {
		issue := compressionIssueFor(result)
		issue.uploadZIPLimit = uploadZIPLimit
		byteStarved := spent > 0 && limits.MaxBytes < uploadBudget
		slotStarved := result.EntryLimited && slots < maxDecodeCandidates
		if issue.limited && !uploadZIPLimit && (byteStarved || slotStarved) && (!w.issue.limited || w.issue.starved) {
			// These readings share an allowance of their own. A file that it doesn't
			// cover counts as over the limit, so the scan stays unfinished.
			soloLimits := fileinspect.Limits{
				MaxBytes: min(uploadBudget, maxDecodeTotalBytes-w.confirmed),
				MaxDepth: responseDecodeMaxDepth - depth,
			}
			if soloLimits.MaxBytes > 0 {
				solo := fileinspect.InspectPrefix(w.ctx, raw, soloLimits, maxDecodeCandidates, extract.MaxExtractDepth)
				w.confirmed += solo.ReadBytes
				issue.starved = solo.Recognized && solo.Complete
			}
		}
		w.issue.record(issue)
	}
	return result
}

// zlibStreamPastSizeLimit reports whether an oversized zlib-headed view is a
// real stream: recognized within a small output bound, or yielding any
// decompressed bytes before failing (a truncated or damaged stream that a
// receiver could still read). A coincidental header produces neither.
func zlibStreamPastSizeLimit(ctx context.Context, raw []byte) bool {
	result := fileinspect.InspectPrefix(ctx, raw, fileinspect.Limits{MaxBytes: zlibConfirmBytes, MaxDepth: 1}, 0, extract.MaxExtractDepth)
	if result.Recognized {
		return true
	}
	for _, text := range result.Texts {
		if text != string(raw) {
			return true
		}
	}
	return false
}

// expandDLP adds recovered text beside the existing variants. Strict carrier
// admission keeps a partial or separator-stripped legacy text decode from
// creating an unreadable archive that the wire did not contain.
func (w *compressionWalk) expandDLP(out []decodedResult, text string, spent, usedSlots int) []decodedResult {
	if w == nil || scanContextDone(w.ctx) {
		return out
	}
	parent := w.parent(text)
	kind := fileinspect.PrefixKind([]byte(text))
	if parent.synthetic || !parent.raw && (kind != "" && kind != "zlib" || !utf8.ValidString(text)) {
		for _, view := range out {
			w.remember(view.text, compressionParent{synthetic: true})
		}
		return out
	}
	paddedCarrier := false
	legacy := out
	defer func() {
		for _, view := range legacy {
			raw := view.encoding != encodingHex && view.encoding != encodingBase64 && view.encoding != encodingBase32
			synthetic := view.encoding == encodingQuotedPrintable && (paddedCarrier || !validCompressionQP(text)) ||
				view.encoding == encodingURL && strings.Contains(text, "+")
			if synthetic || parent.depth > 0 || raw && fileinspect.PrefixKind([]byte(view.text)) != "" {
				w.remember(view.text, compressionParent{depth: parent.depth, raw: raw, synthetic: synthetic})
			}
		}
	}()
	admit := func(raw []byte, padded bool) {
		room := maxDecodeCandidates - usedSlots - len(out)
		result := w.inspect(raw, parent.depth, spent, room)
		paddedCarrier = paddedCarrier || result.Recognized && padded
		for _, decoded := range result.Texts {
			if decoded == "" {
				continue
			}
			if room <= 0 {
				w.issue.record(compressionIssue{kind: result.Type, limited: true, starved: usedSlots > 0})
				return
			}
			w.remember(decoded, compressionParent{depth: parent.depth + 1, raw: true})
			out = append(out, decodedResult{text: decoded, encoding: encodingCompressed})
			room--
		}
	}
	if parent.raw && kind != "" {
		admit([]byte(text), false)
		return out
	}
	tryCarrier := func(carrier string) bool {
		if w.candidatesExhausted() {
			return false
		}
		raw := decodeCompressionCarrier(carrier)
		if raw == nil {
			raw = decodeCompressionBase32(carrier)
		}
		if raw == nil || !w.atCarrierBoundary(carrier, fileinspect.PrefixKind(raw)) {
			return false
		}
		admit(raw, strings.HasSuffix(carrier, "="))
		return true
	}
	whole := strings.TrimSpace(text)
	if tryCarrier(whole) {
		// An intact carrier already gives the complete decoded view.
		return out
	}
	visitEncodedRunSpans(text, base64.RawStdEncoding.EncodedLen(4), func(run encodedRunSpan) bool {
		if scanContextDone(w.ctx) || w.candidatesExhausted() {
			return false
		}
		if run.text != whole {
			// The shared run splitter attaches at most two padding bytes for
			// base64. Base32 can use the rest of its eight-symbol quantum.
			end := run.end
			maxBase32Padding := base32Alphabets[0].padded.EncodedLen(1) - rawBase32Standard.EncodedLen(1)
			for end < min(len(text), run.end+maxBase32Padding) && text[end] == '=' {
				end++
			}
			tryCarrier(text[run.start:end])
		}
		return true
	})
	return out
}

const compressionHeaderBytes = 512 // POSIX ustar and GNU tar first logical record.

// Probe both RFC 4648 base32 alphabets, then admit only a complete encoding
// that round-trips. The general DLP decoder intentionally recovers more views.
func decodeCompressionBase32(text string) []byte {
	if len(text) < rawBase32Standard.EncodedLen(2) || !compressionBase32Possible(text) {
		return nil
	}
	var prefix [compressionHeaderBytes + 3]byte // Whole base32 groups.
	for _, alphabet := range base32Alphabets {
		end := min(len(text), alphabet.padded.EncodedLen(compressionHeaderBytes))
		sample := normalize.ASCIIUpper(text[:end])
		if !base32PrefixPossible(sample, alphabet.hex) {
			continue
		}
		probe := alphabet.raw
		if strings.HasSuffix(sample, "=") {
			probe = alphabet.padded
		}
		n, err := probe.Decode(prefix[:], []byte(sample))
		if err != nil || fileinspect.PrefixKind(prefix[:n]) == "" {
			continue
		}
		encoding := alphabet.raw
		if strings.HasSuffix(text, "=") {
			encoding = alphabet.padded
		}
		decoded, err := encoding.DecodeString(normalize.ASCIIUpper(text))
		if err == nil && strings.EqualFold(encoding.EncodeToString(decoded), text) {
			return decoded
		}
	}
	return nil
}

// Encoded text shorter than this decodes to fewer bytes than the tar record
// whose signature lies past the first two bytes.
const compressionScreenMaxText = compressionHeaderBytes

// carrierSymbolUnknown marks a byte whose effect on the decoder depends on
// what follows: line breaks are skipped and padding ends the data.
const (
	carrierSymbolUnknown = 0xfe
	carrierSymbolInvalid = 0xff
)

// carrierSymbols holds each byte's value in one alphabet, or one of the marks.
func carrierSymbols(alphabets ...string) *[256]uint8 {
	var table [256]uint8
	for b := range table {
		table[b] = carrierSymbolInvalid
		if b >= utf8.RuneSelf || b == '=' || b == '\r' || b == '\n' {
			table[b] = carrierSymbolUnknown
		}
	}
	for _, alphabet := range alphabets {
		for value := range len(alphabet) {
			table[alphabet[value]] = uint8(value & 0x3f)
		}
	}
	return &table
}

var (
	carrierHexSymbols = carrierSymbols("0123456789abcdef", "0123456789ABCDEF")
	// The two base64 alphabets differ only in how they spell 62 and 63.
	carrierBase64Symbols = carrierSymbols(
		"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/",
		"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")
	carrierBase32Symbols = [...]*[256]uint8{
		carrierSymbols("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", "abcdefghijklmnopqrstuvwxyz234567"),
		carrierSymbols("0123456789ABCDEFGHIJKLMNOPQRSTUV", "0123456789abcdefghijklmnopqrstuv"),
	}
)

// compressionCarrierPossible decodes the first two bytes text spells in hex
// and base64. decodeCompressionCarrier returns bytes only when PrefixKind names
// the decoded prefix, so text whose leading bytes start no wrapper decodes to
// nothing in either form. An undecided symbol leaves the decision to the full
// decoder.
func compressionCarrierPossible(text string) bool {
	if len(text) >= compressionScreenMaxText {
		return true
	}
	h := carrierHexSymbols
	if h0, h1 := h[text[0]], h[text[1]]; h0 < carrierSymbolUnknown && h1 < carrierSymbolUnknown && len(text) > 3 {
		h2, h3 := h[text[2]], h[text[3]]
		if h2 < carrierSymbolUnknown && h3 < carrierSymbolUnknown && fileinspect.PrefixPossible(h0<<4|h1, h2<<4|h3) {
			return true
		}
	}
	s := carrierBase64Symbols
	s0, s1, s2 := s[text[0]], s[text[1]], s[text[2]]
	switch {
	case s0 == carrierSymbolUnknown || s1 == carrierSymbolUnknown || s2 == carrierSymbolUnknown:
		return true
	case s0 == carrierSymbolInvalid || s1 == carrierSymbolInvalid || s2 == carrierSymbolInvalid:
		return false
	}
	return fileinspect.PrefixPossible(s0<<2|s1>>4, s1<<4|s2>>2)
}

// compressionBase32Possible is the same screen for decodeCompressionBase32,
// which folds ASCII letters before decoding.
func compressionBase32Possible(text string) bool {
	if len(text) >= compressionScreenMaxText {
		return true
	}
	for _, s := range carrierBase32Symbols {
		s0, s1, s2, s3 := s[text[0]], s[text[1]], s[text[2]], s[text[3]]
		if s0 == carrierSymbolUnknown || s1 == carrierSymbolUnknown || s2 == carrierSymbolUnknown || s3 == carrierSymbolUnknown {
			return true
		}
		if s0 == carrierSymbolInvalid || s1 == carrierSymbolInvalid || s2 == carrierSymbolInvalid || s3 == carrierSymbolInvalid {
			continue
		}
		if fileinspect.PrefixPossible(s0<<3|s1>>2, s1<<6|s2<<1|s3>>4) {
			return true
		}
	}
	return false
}

// decodeCompressionCarrier only allocates a full decode when its bounded
// prefix matches a wrapper. A tar signature needs its complete first record.
func decodeCompressionCarrier(text string) []byte {
	if len(text) < base64.RawStdEncoding.EncodedLen(2) || !compressionCarrierPossible(text) {
		return nil
	}
	const headerBytes = 512          // POSIX ustar/GNU tar first logical record.
	var prefix [headerBytes + 1]byte // Enough for whole base64 groups.
	hexPrefix := text[:min(len(text)&^1, hex.EncodedLen(compressionHeaderBytes))]
	if n, err := hex.Decode(prefix[:], []byte(hexPrefix)); err == nil && fileinspect.PrefixKind(prefix[:n]) != "" {
		if bytes, err := hex.DecodeString(text); err == nil {
			return bytes
		}
	}
	// RFC 4648 base64 decoders allow CR/LF. Gather only the initial complete
	// quanta to avoid allocating or normalizing arbitrary prose and tokens.
	var encoded [((compressionHeaderBytes + 2) / 3) * 4]byte
	n := 0
	var last byte
	for i := 0; i < len(text) && n < len(encoded); i++ {
		b := text[i]
		if b == '\r' || b == '\n' {
			continue
		}
		if !isBase64DataByte(b) && b != '=' {
			return nil
		}
		encoded[n] = b
		last = b
		n++
	}
	encodings := [...]struct{ padded, raw *base64.Encoding }{
		{base64.StdEncoding, base64.RawStdEncoding},
		{base64.URLEncoding, base64.RawURLEncoding},
	}
	for _, pair := range encodings {
		encoding := pair.raw
		if last == '=' {
			encoding = pair.padded
		}
		decoded, err := encoding.Decode(prefix[:], encoded[:n])
		if err != nil || fileinspect.PrefixKind(prefix[:decoded]) == "" {
			continue
		}
		if strings.HasSuffix(text, "=") {
			encoding = pair.padded
		}
		if bytes, err := encoding.DecodeString(text); err == nil {
			return bytes
		}
	}
	return nil
}

// RFC 2045 section 6.7 permits '=' only as a hex escape or soft line
// break. Liberal recovery remains useful for text matching, but deleting
// malformed padding in a base64 field cannot establish an archive boundary.
func validCompressionQP(text string) bool {
	for at := strings.IndexByte(text, '='); at >= 0; at = strings.IndexByte(text, '=') {
		text = text[at+1:]
		if strings.HasPrefix(text, "\r\n") || strings.HasPrefix(text, "\n") || hexDigits(text) >= 2 {
			continue
		}
		return false
	}
	return true
}

type compressionSourceKey struct{}

// compressionSourceRef holds the text whose field boundaries decide whether a
// carrier is complete. Decode cache keys hold the pointer, not the text, so a
// lookup never hashes a whole request body.
type compressionSourceRef struct {
	text string
	// runs indexes the source's encoded runs once, so checking each carrier
	// is not a rescan of the whole source.
	runsOnce     sync.Once
	runs         map[string]struct{}
	runLengths   []int
	isolatedOnce sync.Once
	isolatedRuns map[string]struct{}
}

// hasIsolatedRun reports whether carrier appears in the source as a complete
// run bounded by non-base64-data bytes on the left and neither base64 data nor
// '=' padding on the right. The source is indexed once in O(n).
func (r *compressionSourceRef) hasIsolatedRun(carrier string) bool {
	if r == nil || r.text == "" {
		return false
	}
	r.isolatedOnce.Do(func() {
		r.isolatedRuns = make(map[string]struct{})
		source := r.text
		for i := 0; i < len(source); {
			if !isBase64DataByte(source[i]) {
				i++
				continue
			}
			start := i
			for i < len(source) && isBase64DataByte(source[i]) {
				i++
			}
			end := i
			for end < len(source) && source[end] == '=' {
				end++
			}
			if end == len(source) || !isBase64DataByte(source[end]) {
				r.isolatedRuns[source[start:end]] = struct{}{}
			}
			i = end
		}
	})
	_, ok := r.isolatedRuns[carrier]
	return ok
}

// joinedRunPrefix reports whether a shorter complete source run is a prefix of
// carrier: whitespace compaction joined that run to the next field.
func (r *compressionSourceRef) joinedRunPrefix(carrier string) bool {
	r.runsOnce.Do(func() {
		r.runs = make(map[string]struct{})
		visitEncodedRunSpans(r.text, minSegmentDecodeLen, func(run encodedRunSpan) bool {
			if _, seen := r.runs[run.text]; !seen {
				r.runs[run.text] = struct{}{}
				r.runLengths = append(r.runLengths, len(run.text))
			}
			return true
		})
		slices.Sort(r.runLengths)
		r.runLengths = slices.Compact(r.runLengths)
	})
	for _, n := range r.runLengths {
		if n >= len(carrier) {
			break
		}
		if _, ok := r.runs[carrier[:n]]; ok {
			return true
		}
	}
	return false
}

func (r *compressionSourceRef) sourceText() string {
	if r == nil {
		return ""
	}
	return r.text
}

// WithStructuredCompressionSources retains original field boundaries when a
// transport also submits joined or delimiter-split forms to the scanners.
func WithStructuredCompressionSources(ctx context.Context, texts []string) context.Context {
	return context.WithValue(ctx, compressionSourceKey{}, &compressionSourceRef{text: strings.Join(texts, "\n")})
}

func compressionSourceFrom(ctx context.Context) *compressionSourceRef {
	if ctx == nil {
		return nil
	}
	source, _ := ctx.Value(compressionSourceKey{}).(*compressionSourceRef)
	return source
}

func (w *compressionWalk) atCarrierBoundary(carrier, kind string) bool {
	w.sourceSensitive = true
	w.touched = true
	markCleanScanCompressionTouched(w.ctx)
	source := compressionSourceFrom(w.ctx)
	if source.sourceText() == "" {
		source = w.source
	}
	if text := source.sourceText(); text == "" || text == carrier || source.hasIsolatedRun(carrier) {
		return true
	}
	if w.boundaryScans >= maxDecodeCandidates {
		if kind == "" {
			kind = "compressed"
		}
		w.issue.record(compressionIssue{kind: kind, limited: true})
		return false
	}
	w.boundaryScans++
	return compressionCarrierBoundary(source, carrier)
}

// A legacy text segment may split a base64 run at its '/' or '=' characters.
// Only a complete run can establish a wrapper. A genuine isolated occurrence
// still qualifies even when the same text also occurs inside a larger run.
func compressionCarrierBoundary(ref *compressionSourceRef, carrier string) bool {
	source := ref.sourceText()
	if source == "" || source == carrier {
		return true
	}
	found := false
	for pos := 0; pos < len(source); {
		start := strings.Index(source[pos:], carrier)
		if start < 0 {
			break
		}
		start += pos
		end := start + len(carrier)
		found = true
		left := start == 0 || !isBase64DataByte(source[start-1])
		right := end == len(source) || !isBase64DataByte(source[end]) && source[end] != '='
		if left && right {
			return true
		}
		pos = start + 1
	}
	if found {
		return false
	}
	// Whitespace compaction can also join a complete unpadded carrier to
	// the next field. That longer view exists only in the text matcher.
	return !ref.joinedRunPrefix(carrier)
}
