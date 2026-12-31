// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package redact

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"

	"github.com/luckyPipewrench/pipelock/internal/carddlp"
	"github.com/luckyPipewrench/pipelock/internal/extract"
	"github.com/luckyPipewrench/pipelock/internal/jsonnumber"
)

// Report summarises the outcome of a Rewrite call.
type Report struct {
	// Applied is true when redaction ran to completion. False when the
	// request was blocked; in that case the accompanying error is a
	// *BlockError and Body is nil.
	Applied bool
	// Provider is the matched provider parser profile. Built-in profiles
	// include "anthropic", "openai", and "gemini"; unmatched JSON bodies
	// use "generic-json".
	Provider string
	// Parser is the parser implementation used for this request. v1 parsers
	// all use "json" because security depends on walking every JSON scalar,
	// not on provider-specific field exemptions.
	Parser string
	// TotalRedactions is the count of unique redactions applied.
	TotalRedactions int
	// ByClass is the per-class count of unique redactions.
	ByClass map[Class]int
}

// Limits configures the defensive caps Rewrite enforces.
type Limits struct {
	// MaxBodyBytes is the largest request body Rewrite will process. Zero
	// disables the check (not recommended outside tests).
	MaxBodyBytes int
	// MaxRedactionsPerRequest caps the number of unique redactions. Zero
	// defaults to DefaultMaxRedactions.
	MaxRedactionsPerRequest int
	// MaxDepth bounds JSON nesting depth to prevent stack exhaustion on
	// pathological input. Zero defaults to DefaultMaxDepth.
	MaxDepth int
}

// Default limits tuned to typical LLM request sizes.
const (
	DefaultMaxBodyBytes  = 16 * 1024 * 1024 // no less than config.DefaultRequestBodyBytes
	DefaultMaxRedactions = 10_000
	DefaultMaxDepth      = 64
	absoluteBodyCapBytes = 64 * 1024 * 1024 // hard ceiling, never exceeded
	absoluteRedactionCap = 1_000_000        // safety net above operator config
	absoluteDepthCap     = 256              // safety net above operator config
)

// RewriteJSON parses body as JSON, walks every string scalar, applies m +
// r, and returns a rewritten JSON body. Fail-closed: any error during
// parsing, any scalar that cannot be decoded/re-encoded, or any cap
// exceeded results in a *BlockError with the matched originals left in r.
//
// The Redactor r is mutated: its counters and dedup state reflect every
// placeholder generated during this call. Callers should pass a fresh
// Redactor per request.
func RewriteJSON(body []byte, m *Matcher, r *Redactor, lim Limits) ([]byte, *Report, error) {
	lim = normaliseLimits(lim)

	if lim.MaxBodyBytes > 0 && len(body) > lim.MaxBodyBytes {
		return nil, nil, newBlock(ReasonBodyTooLarge, 0, "")
	}
	if !json.Valid(body) {
		return nil, nil, newBlock(ReasonBodyUnparseable, 0, "")
	}

	// Fail closed on duplicate object keys BEFORE decoding into
	// map[string]interface{} (which would silently collapse duplicates
	// and let a secret ride through redaction behind a benign sibling
	// on first-wins upstream parsers).
	if err := checkNoDuplicateKeys(body); err != nil {
		return nil, nil, err
	}
	// Generic card joins share the scanner's UNION rule. Informational
	// joins are recorded by DLP and left unchanged by redaction.
	runs, limit := jsonnumber.CardRunsWithLimit(string(body), lim.MaxDepth+1)
	if limit == jsonnumber.CardRunDepthLimit {
		return nil, nil, newBlock(ReasonDepthExceeded, r.Total(), "")
	}
	if limit == jsonnumber.CardRunNumberLimit {
		return nil, nil, newBlock(ReasonSecretInNumericScalar, r.Total(), "JSON number exceeds card inspection budget")
	}
	cardEnabled := false
	if m != nil {
		for _, p := range m.patterns {
			cardEnabled = cardEnabled || p.class == ClassCreditCard
		}
	}
	for _, run := range runs {
		if m == nil {
			continue
		}
		// Explicit dictionaries retain exact known-value enforcement even
		// when a generic card join is informational.
		for _, dict := range m.dicts {
			if dict.pattern.MatchString(run.Digits) {
				return nil, nil, newBlock(ReasonSecretInNumericScalar, r.Total(), "known value matched JSON scalar values")
			}
		}
		if cardEnabled && run.EnforcesShippedRule() && !carddlp.IsPublicTestPAN(run.Digits) {
			return nil, nil, newBlock(ReasonSecretInNumericScalar, r.Total(), "card pattern matched JSON scalar values")
		}
	}

	if cardEnabled {
		keyed := extract.AllStringsFromJSONResult(json.RawMessage(body))
		if keyed.Truncated {
			return nil, nil, newBlock(ReasonDepthExceeded, r.Total(), "keyed card extraction exceeds inspection depth")
		}
		if extract.VisitKeyedCardRuns(keyed.Atoms, func(key string, run jsonnumber.CardRun) bool {
			return carddlp.CorroboratedKey(key) && !carddlp.IsPublicTestPAN(run.Digits)
		}) {
			return nil, nil, newBlock(ReasonSecretInNumericScalar, r.Total(), "card pattern matched payment-context JSON scalar values")
		}
	}

	root, err := decodeOrderedJSON(body)
	if err != nil {
		return nil, nil, newBlock(ReasonBodyUnparseable, 0, err.Error())
	}

	w := walker{matcher: m, redactor: r, limits: lim}
	rewritten, err := w.walk(root, 0)
	if err != nil {
		return nil, nil, err
	}

	// Disable HTML escaping so `<pl:CLASS:N>` placeholders appear as
	// literal characters in the output bytes, not `\u003cpl:...\u003e`.
	// Preserving object key order keeps downstream written-order scans
	// aligned with what the caller actually sent.
	var buf bytes.Buffer
	if err := encodeOrderedJSON(&buf, rewritten); err != nil {
		// Input was parseable (we already decoded it above); only the
		// rewritten tree failed to re-encode. Distinct reason so telemetry
		// separates attacker-malformed input from an implementation bug.
		return nil, nil, newBlock(ReasonRemarshalFailed, r.Total(), err.Error())
	}
	out := buf.Bytes()

	return out, &Report{
		Applied:         true,
		TotalRedactions: r.Total(),
		ByClass:         r.ByClass(),
	}, nil
}

type orderedJSONMember struct {
	key string
	val any
}

type orderedJSONObject struct {
	members []orderedJSONMember
}

func decodeOrderedJSON(body []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	val, err := decodeOrderedJSONValue(dec, 0)
	if err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, fmt.Errorf("unexpected trailing JSON token")
	}
	return val, nil
}

func decodeOrderedJSONValue(dec *json.Decoder, depth int) (any, error) {
	if depth > absoluteDepthCap+16 {
		return nil, fmt.Errorf("JSON nesting exceeds decoder ceiling")
	}
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return tok, nil
	}
	switch delim {
	case '{':
		var members []orderedJSONMember
		for dec.More() {
			keyTok, err := dec.Token()
			if err != nil {
				return nil, err
			}
			key, ok := keyTok.(string)
			if !ok {
				return nil, fmt.Errorf("expected JSON object key, got %T", keyTok)
			}
			val, err := decodeOrderedJSONValue(dec, depth+1)
			if err != nil {
				return nil, err
			}
			members = append(members, orderedJSONMember{key: key, val: val})
		}
		end, err := dec.Token()
		if err != nil {
			return nil, err
		}
		if end != json.Delim('}') {
			return nil, fmt.Errorf("expected '}', got %v", end)
		}
		return orderedJSONObject{members: members}, nil
	case '[':
		var elems []any
		for dec.More() {
			val, err := decodeOrderedJSONValue(dec, depth+1)
			if err != nil {
				return nil, err
			}
			elems = append(elems, val)
		}
		end, err := dec.Token()
		if err != nil {
			return nil, err
		}
		if end != json.Delim(']') {
			return nil, fmt.Errorf("expected ']', got %v", end)
		}
		return elems, nil
	default:
		return nil, fmt.Errorf("unexpected JSON delimiter %q", delim)
	}
}

func encodeOrderedJSON(buf *bytes.Buffer, v any) error {
	switch x := v.(type) {
	case orderedJSONObject:
		buf.WriteByte('{')
		for i, m := range x.members {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := encodeOrderedJSONScalar(buf, m.key); err != nil {
				return err
			}
			buf.WriteByte(':')
			if err := encodeOrderedJSON(buf, m.val); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
		return nil
	case []any:
		buf.WriteByte('[')
		for i, elem := range x {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := encodeOrderedJSON(buf, elem); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
		return nil
	default:
		return encodeOrderedJSONScalar(buf, x)
	}
}

func encodeOrderedJSONScalar(buf *bytes.Buffer, v any) error {
	enc := json.NewEncoder(buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return err
	}
	if b := buf.Bytes(); len(b) > 0 && b[len(b)-1] == '\n' {
		buf.Truncate(len(b) - 1)
	}
	return nil
}

// walker carries scan state across recursive calls.
type walker struct {
	matcher  *Matcher
	redactor *Redactor
	limits   Limits
}

func (w *walker) walk(node interface{}, depth int) (interface{}, error) {
	return w.walkWithKey(node, depth, "")
}

func (w *walker) walkWithKey(node interface{}, depth int, key string) (interface{}, error) {
	if depth > w.limits.MaxDepth {
		return nil, newBlock(ReasonDepthExceeded, w.redactor.Total(), "")
	}
	switch v := node.(type) {
	case string:
		return w.rewriteScalarWithKey(v, key)
	case orderedJSONObject:
		out := make([]orderedJSONMember, len(v.members))
		seenKeys := make(map[string]struct{}, len(v.members))
		for i, member := range v.members {
			// Scan and redact the key. A secret stuffed into a JSON key
			// name would otherwise bypass value-only scanning.
			rewrittenKey, err := w.rewriteScalar(member.key)
			if err != nil {
				return nil, err
			}
			rewritten, err := w.walkWithKey(member.val, depth+1, member.key)
			if err != nil {
				return nil, err
			}
			// Detect key-rewrite collisions: if two distinct originals
			// produce the same output key, silently overwriting the
			// earlier sibling changes forwarded object structure and
			// could be abused to drop fields. Fail closed.
			if _, exists := seenKeys[rewrittenKey]; exists {
				return nil, newBlock(ReasonKeyCollision, w.redactor.Total(), "two keys redact to the same placeholder")
			}
			seenKeys[rewrittenKey] = struct{}{}
			out[i] = orderedJSONMember{key: rewrittenKey, val: rewritten}
		}
		return orderedJSONObject{members: out}, nil
	case []interface{}:
		out := make([]interface{}, len(v))
		for i, child := range v {
			rewritten, err := w.walkWithKey(child, depth+1, key)
			if err != nil {
				return nil, err
			}
			out[i] = rewritten
		}
		return out, nil
	case json.Number:
		// Numeric scalars are textually preserved by json.Decoder.UseNumber,
		// so the digit string passes unredacted if we do not scan it. A
		// credit card, SSN, or hash placed as a bare JSON number would
		// therefore bypass pattern-based redaction. Scan the textual form
		// and, on any pattern hit, fail closed: rewriting the number to a
		// string placeholder would change the JSON type and almost always
		// break the upstream API. Bodies that legitimately carry secrets
		// as bare numbers should use string encoding instead.
		if matches := w.matcher.scanViewsWithKey(string(v), jsonnumber.IntegralView(v), key); len(matches) > 0 {
			return nil, newBlock(ReasonSecretInNumericScalar, w.redactor.Total(),
				"secret pattern matched a numeric JSON scalar; encode sensitive values as strings")
		}
		return v, nil
	case bool, nil:
		// Booleans and JSON null carry no scannable content.
		return v, nil
	default:
		// Any other concrete Go type produced by encoding/json (none of
		// them in practice with UseNumber enabled) passes through.
		return v, nil
	}
}

func (w *walker) rewriteScalar(s string) (string, error) { return w.rewriteScalarWithKey(s, "") }

func (w *walker) rewriteScalarWithKey(s, key string) (string, error) {
	matches := w.matcher.scanViewsWithKey(s, s, key)
	if len(matches) == 0 {
		return s, nil
	}
	// Overflow check counts only net-new (class, original) pairs after dedup
	// against both earlier fields and repeated values within this scalar.
	if w.limits.MaxRedactionsPerRequest > 0 {
		projected := w.redactor.Total() + countNewPairs(matches, w.redactor)
		if projected > w.limits.MaxRedactionsPerRequest {
			return "", newBlock(ReasonOverflow, w.redactor.Total(), "")
		}
	}
	return RewriteString(s, matches, w.redactor), nil
}

func countNewPairs(matches []Match, r *Redactor) int {
	if len(matches) == 0 {
		return 0
	}
	seen := make(map[Class]map[string]struct{})
	newPairs := 0
	for _, m := range matches {
		if r.seen(m.Class, m.Original) {
			continue
		}
		bucket, ok := seen[m.Class]
		if !ok {
			bucket = make(map[string]struct{})
			seen[m.Class] = bucket
		}
		if _, ok := bucket[m.Original]; ok {
			continue
		}
		bucket[m.Original] = struct{}{}
		newPairs++
	}
	return newPairs
}

// normaliseLimits applies defaults and clamps to safety ceilings.
func normaliseLimits(lim Limits) Limits {
	if lim.MaxBodyBytes <= 0 {
		lim.MaxBodyBytes = DefaultMaxBodyBytes
	}
	if lim.MaxBodyBytes > absoluteBodyCapBytes {
		lim.MaxBodyBytes = absoluteBodyCapBytes
	}
	if lim.MaxRedactionsPerRequest <= 0 {
		lim.MaxRedactionsPerRequest = DefaultMaxRedactions
	}
	if lim.MaxRedactionsPerRequest > absoluteRedactionCap {
		lim.MaxRedactionsPerRequest = absoluteRedactionCap
	}
	if lim.MaxDepth <= 0 {
		lim.MaxDepth = DefaultMaxDepth
	}
	if lim.MaxDepth > absoluteDepthCap {
		lim.MaxDepth = absoluteDepthCap
	}
	return lim
}
