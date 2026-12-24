// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

const (
	structuredResponseLayer    = "structured_response"
	structuredResponseEvidence = "partial: JSON V3 decoded unique strings, first-occurrence join and unique adjacent ordered pairs; whole-document wording not assessed"
)

// Sizes of the retained per-item records, taken from the types themselves.
var (
	structuredStringHeaderBytes = int64(reflect.TypeFor[string]().Size())
	structuredIndexBytes        = int64(reflect.TypeFor[int]().Size())
	structuredFlagBytes         = int64(reflect.TypeFor[bool]().Size())
)

var (
	errStructuredViewBudget = errors.New("structured response views exceed response_scanning.size_exempt_scan_max_inflight_bytes")
	errStructuredDepth      = errors.New("structured response exceeds maximum inspectable JSON depth")
)

// structuredResponseInspection retains the decoded and synthetic wording views.
type structuredResponseInspection struct {
	views      []string
	sourceHash [sha256.Size]byte
	account    *structuredResponseAccount
	// ordinaryCap is the transport's ordinary scan cap. A body that fits it
	// once insignificant JSON whitespace is removed also gets the raw
	// whole-document scan, so whitespace padding alone can't select partial
	// inspection. Zero disables the check (offline replay only).
	ordinaryCap int64
}

// structuredResponseAccount charges retained body capacity, decoded strings,
// views, indexes and part records directly to the shared in-flight budget.
// Each allocation is charged as it is made, so a refusal can overshoot by the
// one allocation that crossed the limit. Decoder buffers, discarded slice
// growth, scanner working memory and Go runtime overhead aren't charged.
// A nil account charges nothing; only offline replay uses one.
type structuredResponseAccount struct {
	budget   *sizeExemptScanBudget
	limit    int64
	reserved int64
	release  func()
	text     func(int64) error // structuredAdmission.text, only while reading
}

// structuredAdmission also charges a response to the memory shared by every
// response. Either hook may be nil.
type structuredAdmission struct {
	text  func(size int64) error // each decoded string, while the body arrives
	views func(size int64) error // the whole body, before its views are built
}

func (a *structuredResponseAccount) charge(n int64) error {
	if a == nil || n <= 0 {
		return nil
	}
	if !a.budget.reserveSizeExemptScanBytes(n, a.limit) {
		return errStructuredViewBudget
	}
	a.reserved += n
	return nil
}

func extractStructuredResponse(body []byte) (*structuredResponseInspection, error) {
	return extractStructuredResponseAccounted(body, nil)
}

func extractStructuredResponseAccounted(body []byte, account *structuredResponseAccount) (*structuredResponseInspection, error) {
	texts, err := structuredJSONStrings(body, account)
	if err != nil {
		return nil, fmt.Errorf("extracting structured response: %w", err)
	}
	return buildStructuredResponse(body, texts, account)
}

func buildStructuredResponse(body []byte, texts []string, account *structuredResponseAccount) (*structuredResponseInspection, error) {
	n := len(texts)
	// Stable index sorts mark the first occurrence of each string and of each
	// ordered adjacent pair. Adjacency uses the full sequence before dedupe.
	if err := account.charge(int64(n) * (structuredIndexBytes + 2*structuredFlagBytes)); err != nil {
		return nil, err
	}
	order := make([]int, n)
	for i := range order {
		order[i] = i
	}
	slices.SortFunc(order, func(a, b int) int {
		return cmp.Or(strings.Compare(texts[a], texts[b]), cmp.Compare(a, b))
	})
	firstText := make([]bool, n)
	uniqueCount := 0
	for k, i := range order {
		if k == 0 || texts[order[k-1]] != texts[i] {
			firstText[i] = true
			uniqueCount++
		}
	}
	pairs := order[:0]
	for i := 1; i < n; i++ {
		pairs = append(pairs, i)
	}
	slices.SortFunc(pairs, func(a, b int) int {
		return cmp.Or(strings.Compare(texts[a-1], texts[b-1]), strings.Compare(texts[a], texts[b]), cmp.Compare(a, b))
	})
	firstPair := make([]bool, n)
	pairCount := 0
	for k, i := range pairs {
		if k == 0 || texts[pairs[k-1]-1] != texts[i-1] || texts[pairs[k-1]] != texts[i] {
			firstPair[i] = true
			pairCount++
		}
	}

	viewCount := uniqueCount + 1 + pairCount
	if err := account.charge(int64(viewCount) * structuredStringHeaderBytes); err != nil {
		return nil, err
	}
	inspection := &structuredResponseInspection{
		views:      make([]string, 0, viewCount),
		sourceHash: sha256.Sum256(body),
		account:    account,
	}
	joinBytes := int64(0)
	for i, text := range texts {
		if firstText[i] {
			joinBytes += int64(len(text)) + 1
			// Decoded strings were charged during extraction.
			inspection.views = append(inspection.views, text)
		}
	}
	if joinBytes > 0 {
		joinBytes-- // No separator after the last string.
	}
	if err := account.charge(joinBytes); err != nil {
		return nil, err
	}
	var join strings.Builder
	join.Grow(int(joinBytes))
	for i, text := range texts {
		if firstText[i] {
			if i > 0 {
				join.WriteByte('\n')
			}
			join.WriteString(text)
		}
	}
	inspection.views = append(inspection.views, join.String())
	for i := 1; i < n; i++ {
		if firstPair[i] {
			if err := account.charge(int64(len(texts[i-1]) + 1 + len(texts[i]))); err != nil {
				return nil, err
			}
			inspection.views = append(inspection.views, texts[i-1]+"\n"+texts[i])
		}
	}
	return inspection, nil
}

// structuredJSONStrings applies the request DLP JSON extractor's grammar to one
// JSON value: an empty body, trailing values, truncation and nesting deeper than
// extract.MaxExtractDepth all fail. It retains decoded strings only, keys
// included, in document order; numbers, booleans and null are not wording.
// TestStructuredJSONGrammarMatchesDLPExtractor keeps the two accept sets equal.
func structuredJSONStrings(body []byte, account *structuredResponseAccount) ([]string, error) {
	return readStructuredJSONStrings(bytes.NewReader(body), account)
}

func readStructuredJSONStrings(body io.Reader, account *structuredResponseAccount) ([]string, error) {
	dec := json.NewDecoder(body)
	dec.UseNumber()
	var texts []string
	depth := 0
	rootStarted, rootComplete := false, false
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			if !rootStarted {
				return nil, errors.New("empty JSON body")
			}
			if depth > 0 || !rootComplete {
				return nil, io.ErrUnexpectedEOF
			}
			return texts, nil
		}
		if err != nil {
			return nil, err
		}
		if rootComplete {
			return nil, errors.New("multiple JSON values")
		}
		rootStarted = true
		switch v := tok.(type) {
		case json.Delim:
			switch v {
			case '{', '[':
				depth++
				if depth > extractJSONMaxDepth {
					return nil, errStructuredDepth
				}
			case '}', ']':
				depth--
			}
		case string:
			before := cap(texts)
			texts = append(texts, v)
			size := int64(len(v)) + int64(cap(texts)-before)*structuredStringHeaderBytes
			if err := account.charge(size); err != nil {
				return nil, err
			}
			if account != nil && account.text != nil {
				if err := account.text(size); err != nil {
					return nil, err
				}
			}
		}
		if depth == 0 {
			rootComplete = true
		}
	}
}

// structuredJSONStartPossible applies RFC 8259 section 2: JSON text is optional
// space, tab, LF or CR followed by a value, and every value starts with one of
// the bytes below. A prefix that fails cannot become one JSON value, so it keeps
// the ordinary refusal without a reservation or a further upstream read.
func structuredJSONStartPossible(prefix []byte) bool {
	for _, c := range prefix {
		switch {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
			continue
		case c == '{' || c == '[' || c == '"' || c == '-' || c == 't' || c == 'f' || c == 'n' || (c >= '0' && c <= '9'):
			return true
		default:
			return false
		}
	}
	return true
}

// structuredResponseReader retains and charges only bytes actually read. The
// decoder supplies its read buffer; no full-ceiling reservation is held while
// waiting for upstream. Capacity growth and views use the same account.
// Context cancellation is checked between reads; the HTTP transport cancels
// an outstanding upstream read through the request context.
type structuredResponseReader struct {
	ctx     context.Context
	reader  io.Reader
	ceiling int64
	body    []byte
	account *structuredResponseAccount
}

func (r *structuredResponseReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	n, err := r.reader.Read(p)
	if int64(n) > r.ceiling-int64(len(r.body)) {
		return 0, errors.New("structured response exceeds bounded scan ceiling")
	}
	before := cap(r.body)
	r.body = append(r.body, p[:n]...)
	if chargeErr := r.account.charge(int64(cap(r.body) - before)); chargeErr != nil {
		return 0, chargeErr
	}
	return n, err
}

// readStructuredResponse validates JSON while buffering it. Invalid syntax,
// failed reads and failed body/view charges discard every retained byte and
// view, release the shared budget, and retain the ordinary refusal. The zero
// admission adds no response-memory charges.
func (b *sizeExemptScanBudget) readStructuredResponse(ctx context.Context, prefix []byte, body io.Reader, cfg *config.Config, ordinaryCap int64, admission structuredAdmission) ([]byte, *structuredResponseInspection, sizeExemptScanRelease) {
	if ctx.Err() != nil || !structuredJSONStartPossible(prefix) {
		return nil, nil, noopSizeExemptScanRelease
	}
	account := &structuredResponseAccount{budget: b, limit: sizeExemptScanInflightLimit(cfg.ResponseScanning.SizeExemptScanMaxInflightBytes), text: admission.text}
	account.release = sync.OnceFunc(func() { b.releaseSizeExemptScanBytes(account.reserved) })
	ceiling := sizeExemptScanCeiling(cfg.ResponseScanning.SizeExemptScanMaxBytes)
	reader := &structuredResponseReader{ctx: ctx, reader: io.MultiReader(bytes.NewReader(prefix), body), ceiling: ceiling, account: account}
	// Limit each decoder read to the remaining ceiling plus a refusal probe.
	// This preserves the bounded size-exempt reader's existing ceiling rule.
	texts, err := readStructuredJSONStrings(io.LimitReader(reader, ceiling+1), account)
	account.text = nil // a rescan must not wait for read memory
	if err == nil && admission.views != nil {
		err = admission.views(int64(len(reader.body)))
	}
	var inspection *structuredResponseInspection
	if err == nil {
		inspection, err = buildStructuredResponse(reader.body, texts, account)
	}
	if err != nil || ctx.Err() != nil {
		account.release()
		return nil, nil, noopSizeExemptScanRelease
	}
	inspection.ordinaryCap = ordinaryCap
	return reader.body, inspection, account.release
}

func scanStructuredResponse(ctx context.Context, sc *scanner.Scanner, cfg *config.Config, body []byte, target string, inspection *structuredResponseInspection) scanner.ResponseScanResult {
	if inspection == nil {
		return sc.ScanResponseBodyWithSuppress(ctx, body, target, cfg.Suppress)
	}
	// Existing response policies may rewrite buffered bytes after admission.
	// Inspect the delivered representation too; stale extracted parts cannot
	// authorize it. A digest also detects rewrites that reuse the same buffer.
	// Rebuilt views are charged to the same admission.
	if inspection.sourceHash != sha256.Sum256(body) {
		current, err := extractStructuredResponseAccounted(body, inspection.account)
		if err != nil {
			return scanner.ResponseScanResult{ScanError: err.Error()}
		}
		current.ordinaryCap = inspection.ordinaryCap
		inspection = current
	}
	result := scanner.ResponseScanResult{Clean: true}
	if size := compactStructuredLen(body); inspection.ordinaryCap > 0 && size <= inspection.ordinaryCap {
		compact, err := compactStructuredBody(body, size, inspection.account)
		if err != nil {
			return scanner.ResponseScanResult{ScanError: err.Error()}
		}
		if mergeStructuredScan(&result, sc.ScanResponseBodyWithSuppress(ctx, compact, target, cfg.Suppress)) {
			return result
		}
	}
	for views := range slices.Chunk(inspection.views, structuredScanBatch) {
		if err := ctx.Err(); err != nil {
			return scanner.ResponseScanResult{ScanError: err.Error()}
		}
		for _, scan := range scanStructuredViews(ctx, sc, cfg, views, target) {
			scan.replayWarnings()
			if mergeStructuredScan(&result, scan.result) {
				return result
			}
		}
	}
	if err := ctx.Err(); err != nil {
		result.Clean = false
		result.ScanError = err.Error()
	}
	// Synthetic coordinates never authorize rewriting the original JSON. An
	// empty transformation uses each transport's existing strip-to-block guard.
	return result
}

// A large document has tens of thousands of short views. Each batch is merged
// before the next starts, which bounds the results held and the scans run past
// a failure.
const (
	structuredScanBatch   = 256
	structuredScanWorkers = 4
)

type structuredViewScan struct {
	result         scanner.ResponseScanResult
	replayWarnings func()
}

// scanStructuredViews scans independent views on a few workers and returns the
// scans in view order. Warnings are buffered so the caller replays them in that
// order too. A worker panic is raised on the caller, which owns recovery.
func scanStructuredViews(ctx context.Context, sc *scanner.Scanner, cfg *config.Config, views []string, target string) []structuredViewScan {
	scans := make([]structuredViewScan, len(views))
	var next atomic.Int64
	work := func() {
		for i := int(next.Add(1)) - 1; i < len(views); i = int(next.Add(1)) - 1 {
			viewCtx, replay := scanner.BufferScanWarnings(ctx)
			scans[i] = structuredViewScan{result: sc.ScanResponseWithSuppress(viewCtx, views[i], target, cfg.Suppress), replayWarnings: replay}
		}
	}
	workers := min(structuredScanWorkers, runtime.GOMAXPROCS(0), len(views))
	panics := make([]any, workers)
	var wg sync.WaitGroup
	for id := range workers {
		wg.Go(func() {
			defer func() { panics[id] = recover() }()
			work()
		})
	}
	wg.Wait()
	for _, p := range panics {
		if p != nil {
			panic(p)
		}
	}
	return scans
}

// mergeStructuredScan folds one scan into result and reports whether the scan
// failed, in which case result is a fail-closed scan error.
func mergeStructuredScan(result *scanner.ResponseScanResult, scanned scanner.ResponseScanResult) bool {
	result.Clean = result.Clean && scanned.Clean
	result.Matches = append(result.Matches, scanned.Matches...)
	result.WarnedMatches = append(result.WarnedMatches, scanned.WarnedMatches...)
	result.SuppressedMatches = append(result.SuppressedMatches, scanned.SuppressedMatches...)
	result.ObservedCoreMatches = append(result.ObservedCoreMatches, scanned.ObservedCoreMatches...)
	result.StegoDetected = result.StegoDetected || scanned.StegoDetected
	result.StegoDensity = max(result.StegoDensity, scanned.StegoDensity)
	if scanned.Failed() {
		result.ScanError = scanned.ScanError
		result.Clean = false
		return true
	}
	return false
}

// compactStructuredLen returns the length of body with insignificant JSON
// whitespace removed. RFC 8259 section 2 allows only space, tab, line feed
// and carriage return between tokens; whitespace inside strings is kept. body
// is already a validated JSON value, so tracking strings is enough.
func compactStructuredLen(body []byte) int64 {
	n := int64(len(body))
	inString, escaped := false, false
	for _, c := range body {
		switch {
		case inString && escaped:
			escaped = false
		case inString && c == '\\':
			escaped = true
		case c == '"':
			inString = !inString
		case !inString && (c == ' ' || c == '\t' || c == '\n' || c == '\r'):
			n--
		}
	}
	return n
}

// compactStructuredBody builds the compacted copy with encoding/json.Compact
// after charging its exact length to the admission's account.
func compactStructuredBody(body []byte, size int64, account *structuredResponseAccount) ([]byte, error) {
	if err := account.charge(size); err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	buf.Grow(int(size))
	if err := json.Compact(&buf, body); err != nil {
		return nil, fmt.Errorf("compacting structured response: %w", err)
	}
	if int64(buf.Len()) != size {
		return nil, errors.New("compacted structured response length mismatch")
	}
	return buf.Bytes(), nil
}

// retainStructuredShieldScan merges the pre-Shield scan like retainShieldScan,
// which lets a clean scan of a Shield rewrite supply strip output. A structured
// clean is partial, so it never certifies a rewrite: strip blocks instead.
func retainStructuredShieldScan(original *scanner.ResponseScanResult, current scanner.ResponseScanResult, body []byte, inspection *structuredResponseInspection) scanner.ResponseScanResult {
	result := retainShieldScan(original, current, body)
	if inspection != nil {
		result.TransformedContent = ""
	}
	return result
}

// structuredReservedBody holds a reverse-proxy reservation until delivery ends.
// httputil.ReverseProxy closes the response body on every path after
// ModifyResponse returns, including a ModifyResponse error.
type structuredReservedBody struct {
	io.ReadCloser
	release func()
}

func (b *structuredReservedBody) Close() error {
	defer b.release()
	return b.ReadCloser.Close()
}

// holdReservationUntilBodyClose transfers release to the final response body.
// Call it deferred from ModifyResponse so it wraps whatever body that function
// leaves behind; a panic or missing body releases at once.
func holdReservationUntilBodyClose(resp *http.Response, release sizeExemptScanRelease) {
	release = sync.OnceFunc(release)
	if p := recover(); p != nil {
		release()
		panic(p)
	}
	if resp == nil || resp.Body == nil {
		release()
		return
	}
	resp.Body = &structuredReservedBody{ReadCloser: resp.Body, release: release}
}
