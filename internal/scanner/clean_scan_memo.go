// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"hash"
	"sync"
	"sync/atomic"
	"time"
)

// Two generations for each of sixteen requesters retain up to 524,288 fields
// per memo, in some 40 MB. A long conversation has thousands of fields, read in
// the same order every time, so a generation that is too small finds none of them.
// Only a requester's own activity and idle time age its fields.
const (
	cleanScanScopes     = 16
	cleanScanGeneration = 1 << 14
	// Twenty minutes allows a conversation to pause while freeing slots
	// left by short-lived clients without waiting for a Scanner reload.
	cleanScanIdle = 20 * time.Minute
	// cleanScanYield is how long a requester must have been quiet to make room
	// for a new one when all slots are taken. A burst of invented requesters
	// then holds the slots for a minute, not for as long as a conversation may pause.
	cleanScanYield = time.Minute
)

const (
	cleanScanFieldDLP byte = iota + 1
	cleanScanFieldDLPInbound
	cleanScanFieldInjection
	cleanScanStretch
	cleanScanSection
	cleanScanBodyField
)

// Bits recording which result slices were nil, so a remembered result is
// rebuilt exactly as the scan returned it.
const (
	cleanScanNilMatches uint8 = 1 << iota
	cleanScanNilSecondary
	cleanScanNilSuppressed
	cleanScanNilObserved
)

type cleanScanDigest [sha256.Size]byte

// Only the field digest is stored per entry.
type cleanScanKey struct {
	scope, field cleanScanDigest
}

// cleanScanMemo remembers request fields whose complete scan returned no
// finding of any kind. An agent resends its whole conversation with every
// model call, so nearly every field of a request body was already scanned
// while handling the previous one.
//
// It extends the reasoning behind inboundCleanViews to outbound fields. A
// field scan is a pure function of the field and this Scanner's
// configuration, and a reload builds a new Scanner and so a new memo. Only an
// empty, complete result is remembered, so a hit never suppresses a match, a
// warning, an informational finding or an incomplete verdict. Scans whose
// context carries a per-request allowance or has already ended are neither
// answered from nor recorded in the memo.
//
// Entries belong to the scope the caller attaches with WithCleanScanScope,
// the requester a request is attributed to. One requester's fields never
// answer another's scans, so scan time does not reveal what another
// requester sent. A scan with no scope attached does not use the memo.
//
// Keys are salted SHA-256 digests: request text is not retained, and the
// per-Scanner salt keeps a digest from being computed outside the process.
type cleanScanMemo[V any] struct {
	once  sync.Once
	salt  [sha256.Size]byte
	limit int // entries in a generation, cleanScanGeneration when zero

	mu     sync.Mutex
	now    func() time.Time
	scopes map[cleanScanDigest]*cleanScanStore[V]
}

type cleanScanStore[V any] struct {
	lastUsed time.Time
	current  map[cleanScanDigest]V
	previous map[cleanScanDigest]V
}

func (m *cleanScanMemo[V]) key(variant byte, scope string, parts ...string) cleanScanKey {
	return cleanScanKey{
		scope: m.digest(0, scope),
		field: m.digest(variant, scope, parts...),
	}
}

func (m *cleanScanMemo[V]) digest(variant byte, scope string, parts ...string) cleanScanDigest {
	m.once.Do(func() {
		// crypto/rand.Read is documented never to return an error.
		_, _ = rand.Read(m.salt[:])
	})
	digest := sha256.New()
	_, _ = digest.Write(m.salt[:])
	_, _ = digest.Write([]byte{variant})
	var length [8]byte
	writePart := func(part string) {
		// Length-prefix each part so no two part lists share a digest input.
		binary.BigEndian.PutUint64(length[:], uint64(len(part)))
		_, _ = digest.Write(length[:])
		writeCleanScanText(digest, part)
	}
	writePart(scope)
	for _, part := range parts {
		writePart(part)
	}
	var key cleanScanDigest
	digest.Sum(key[:0])
	return key
}

// writeCleanScanText hashes a string without allocating a copy of it.
func writeCleanScanText(digest hash.Hash, text string) {
	var chunk [4096]byte
	for len(text) > 0 {
		n := copy(chunk[:], text)
		_, _ = digest.Write(chunk[:n])
		text = text[n:]
	}
}

func (s *cleanScanStore[V]) expired(now time.Time) bool {
	return now.Sub(s.lastUsed) > cleanScanIdle
}

func (m *cleanScanMemo[V]) nowLocked() time.Time {
	if m.now != nil {
		return m.now()
	}
	return time.Now()
}

// Expire on the requester's own access even if nobody else needs a slot.
func (m *cleanScanMemo[V]) touchLocked(scope cleanScanDigest, now time.Time) *cleanScanStore[V] {
	store := m.scopes[scope]
	if store != nil {
		if store.expired(now) {
			delete(m.scopes, scope)
			return nil
		}
		store.lastUsed = now
	}
	return store
}

func (m *cleanScanMemo[V]) lookup(key cleanScanKey) (V, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	store := m.touchLocked(key.scope, m.nowLocked())
	if store == nil {
		var zero V
		return zero, false
	}
	if value, ok := store.current[key.field]; ok {
		return value, true
	}
	value, ok := store.previous[key.field]
	if ok {
		// A field still in use moves to the current generation, so it
		// outlives the fields of conversations that have ended.
		store.storeLocked(key.field, value, m.limit)
	}
	return value, ok
}

func (m *cleanScanMemo[V]) remember(key cleanScanKey, value V) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.nowLocked()
	store := m.touchLocked(key.scope, now)
	if store == nil {
		if len(m.scopes) >= cleanScanScopes {
			var quietest cleanScanDigest
			quiet := cleanScanYield
			for scope, candidate := range m.scopes {
				if candidate.expired(now) {
					delete(m.scopes, scope)
				} else if idle := now.Sub(candidate.lastUsed); idle >= quiet {
					quietest, quiet = scope, idle
				}
			}
			if len(m.scopes) >= cleanScanScopes {
				delete(m.scopes, quietest) // nothing when none was quiet long enough
			}
		}
		if len(m.scopes) >= cleanScanScopes {
			return
		}
		if m.scopes == nil {
			m.scopes = make(map[cleanScanDigest]*cleanScanStore[V])
		}
		store = &cleanScanStore[V]{lastUsed: now}
		m.scopes[key.scope] = store
	}
	if _, ok := store.current[key.field]; ok {
		return
	}
	store.storeLocked(key.field, value, m.limit)
}

func (m *cleanScanStore[V]) storeLocked(key cleanScanDigest, value V, limit int) {
	if limit == 0 {
		limit = cleanScanGeneration
	}
	if m.current == nil || len(m.current) >= limit {
		m.previous = m.current
		m.current = make(map[cleanScanDigest]V)
	}
	m.current[key] = value
}

type cleanScanScopeKey struct{}

type cleanScanScope struct {
	requester string
	history   bool // requester owns a FragmentBuffer's history
	body      *bodyFieldMemo
	passes    *bodyProofs
}

// bodyProofs holds what the passes over one body proved about its texts
// (largeTextFacts). A bound requester's body has one too.
type bodyProofs struct {
	owner *Scanner
	mu    sync.Mutex
	facts map[cleanTextPolicy]*largeTextFacts
}

const (
	bodyFieldLimit = 128
	bodyFieldBytes = 64
)

// One JSON body repeats short names and values such as "role" and "tool".
// The keys borrow strings already live in the body walk. On 64-bit systems
// the two maps hold at most 128*(40+1+16+48) bytes of key/value data plus
// map overhead. Nothing goes into the Scanner's cross-request stores.
type bodyFieldMemo struct {
	owner     *Scanner
	mu        sync.Mutex
	dlp       map[bodyDLPKey]uint8
	injection map[string]cleanInjectionField
}

type bodyDLPKey struct {
	text, card string
	variant    byte
}

// WithBodyFieldMemo gives one unbound body its own clean field results.
// Preserve bound requester reuse. Even a parent body must not supply hits
// to a new one. The same allowance, compression and completeness checks
// guard both stores: an identical field with an empty complete result
// cannot add findings. Raw documents and joins never use these lookups.
func (s *Scanner) WithBodyFieldMemo(ctx context.Context) context.Context {
	passes := &bodyProofs{owner: s}
	if scope, ok := cleanScanContext(ctx); ok && scope.body == nil {
		return context.WithValue(ctx, cleanScanScopeKey{}, cleanScanScope{requester: scope.requester, passes: passes})
	}
	body := &bodyFieldMemo{
		owner:     s,
		dlp:       make(map[bodyDLPKey]uint8),
		injection: make(map[string]cleanInjectionField),
	}
	return context.WithValue(ctx, cleanScanScopeKey{}, cleanScanScope{body: body, passes: passes})
}

// withHistoryScope lets the scans of a FragmentBuffer's history share what they
// prove, and lets the next ones for the same owner recall it. With each request
// the history is read again from its start, and only its end is new.
func (s *Scanner) withHistoryScope(ctx context.Context, owner string) context.Context {
	return context.WithValue(ctx, cleanScanScopeKey{}, cleanScanScope{requester: owner, history: true, passes: &bodyProofs{owner: s}})
}

type cleanScanCompressionObserverKey struct{}

func withCleanScanCompressionObserver(ctx context.Context) (context.Context, *atomic.Bool) {
	var touched atomic.Bool
	return context.WithValue(ctx, cleanScanCompressionObserverKey{}, &touched), &touched
}

func markCleanScanCompressionTouched(ctx context.Context) {
	if ctx == nil {
		return
	}
	if touched, _ := ctx.Value(cleanScanCompressionObserverKey{}).(*atomic.Bool); touched != nil {
		touched.Store(true)
	}
}

// WithCleanScanScope lets request field scans made with the returned context
// reuse clean results recorded for the same requester, named by whatever
// identity the caller attributes the request to. Requests the caller cannot
// tell apart share a scope.
func WithCleanScanScope(ctx context.Context, requester string) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, cleanScanScopeKey{}, cleanScanScope{requester: requester})
}

// CleanRequestFields reports how many clean request field results this
// Scanner currently remembers, across every requester.
func (s *Scanner) CleanRequestFields() int {
	return s.cleanFieldDLP.size() + s.cleanFieldInjection.size()
}

func (m *cleanScanMemo[V]) size() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	var n int
	for _, store := range m.scopes {
		n += len(store.current) + len(store.previous)
	}
	return n
}

// cleanScanContext reports whether a scan with ctx may use the memo, and the
// scope its entries belong to. An ended context runs the full scan so its
// unfinished verdict comes from the scan itself.
//
// A context holding a per-request allowance is refused even though only the
// URL pipeline reads allowances today: a field scan that started to honor one
// would otherwise be answered from a result recorded without it. The request
// method, the OAuth endpoint policy, upload-compression state, and structured
// compression sources are carried on every proxied HTTP request; fields that
// trigger compression inspection or carrier-boundary checks are never stored
// in the memo, so cached entries are independent of those values.
// TestCleanScanMemo_ContextReaders pins which functions read each value.
func cleanScanContext(ctx context.Context) (cleanScanScope, bool) {
	if ctx == nil || ctx.Err() != nil {
		return cleanScanScope{}, false
	}
	if ctx.Value(oauthAuthorizationAllowanceKey{}) != nil ||
		ctx.Value(joinedTextKey{}) != nil ||
		ctx.Value(issuerHostAllowanceContextKey{}) != nil ||
		ctx.Value(issuerQueryAllowanceContextKey{}) != nil ||
		ctx.Value(issuerQueryReplayAllowanceContextKey{}) != nil ||
		ctx.Value(issuerJoinedViewAllowanceContextKey{}) != nil ||
		ctx.Value(issuerPathAllowanceContextKey{}) != nil ||
		ctx.Value(issuerSegmentAllowanceContextKey{}) != nil ||
		ctx.Value(issuerNumericCardJoinAllowanceContextKey{}) != nil {
		return cleanScanScope{}, false
	}
	scope, ok := ctx.Value(cleanScanScopeKey{}).(cleanScanScope)
	if ok && scansJoinedRequests(ctx) {
		// The AWS key check is looser there, so its results are kept apart.
		scope.requester = "joined requests\x00" + scope.requester
	}
	return scope, ok
}

// ScanRequestFieldForDLP scans one extracted request field with the same
// semantics as ScanTextForDLPWithCardView. A field this Scanner already
// scanned completely for the same scope, with no finding of any kind, is
// answered without rescanning.
func (s *Scanner) ScanRequestFieldForDLP(ctx context.Context, text, cardView string) TextDLPResult {
	scope, ok := cleanScanContext(ctx)
	if !ok || (scope.body != nil && (scope.body.owner != s || len(text) > bodyFieldBytes || len(cardView) > bodyFieldBytes)) {
		return s.ScanTextForDLPWithCardView(ctx, text, cardView)
	}
	variant := cleanScanFieldDLP
	if inboundDirection(ctx) {
		variant = cleanScanFieldDLPInbound
	}
	var key cleanScanKey
	var nilSlices uint8
	if body := scope.body; body != nil {
		body.mu.Lock()
		nilSlices, ok = body.dlp[bodyDLPKey{text, cardView, variant}]
		body.mu.Unlock()
	} else {
		key = s.cleanFieldDLP.key(variant, scope.requester, text, cardView)
		nilSlices, ok = s.cleanFieldDLP.lookup(key)
	}
	if ok && ctx.Err() == nil {
		result := TextDLPResult{Clean: true}
		if nilSlices&cleanScanNilMatches == 0 {
			result.Matches = []TextDLPMatch{}
		}
		if nilSlices&cleanScanNilSecondary == 0 {
			result.InformationalMatches = []TextDLPMatch{}
		}
		return result
	}
	scanCtx, compressionTouched := withCleanScanCompressionObserver(ctx)
	result := s.ScanTextForDLPWithCardView(scanCtx, text, cardView)
	if compressionTouched.Load() {
		markCleanScanCompressionTouched(ctx)
	}
	if result.Clean && !result.Incomplete && !compressionTouched.Load() && len(result.Matches) == 0 && len(result.InformationalMatches) == 0 && ctx.Err() == nil {
		var nilSlices uint8
		if result.Matches == nil {
			nilSlices |= cleanScanNilMatches
		}
		if result.InformationalMatches == nil {
			nilSlices |= cleanScanNilSecondary
		}
		if body := scope.body; body != nil {
			body.mu.Lock()
			if len(body.dlp) < bodyFieldLimit {
				body.dlp[bodyDLPKey{text, cardView, variant}] = nilSlices
			}
			body.mu.Unlock()
		} else {
			s.cleanFieldDLP.remember(key, nilSlices)
		}
	}
	return result
}

// cleanInjectionField holds every field of a ResponseScanResult that can be
// set on a result with no finding, failure or rewrite.
type cleanInjectionField struct {
	assessment    InjectionAssessment
	stegoDensity  int
	stegoDetected bool
	nilSlices     uint8
}

func (field cleanInjectionField) result() ResponseScanResult {
	result := ResponseScanResult{
		Clean:         true,
		Assessment:    field.assessment,
		StegoDetected: field.stegoDetected,
		StegoDensity:  field.stegoDensity,
	}
	if field.nilSlices&cleanScanNilMatches == 0 {
		result.Matches = []ResponseMatch{}
	}
	if field.nilSlices&cleanScanNilSecondary == 0 {
		result.WarnedMatches = []ResponseMatch{}
	}
	if field.nilSlices&cleanScanNilSuppressed == 0 {
		result.SuppressedMatches = []ResponseMatch{}
	}
	if field.nilSlices&cleanScanNilObserved == 0 {
		result.ObservedCoreMatches = []ObservedCoreMatch{}
	}
	return result
}

// cleanInjectionResult is what the memo keeps of a complete result without a
// finding of any kind. clean is false for any other result.
func cleanInjectionResult(result ResponseScanResult) (field cleanInjectionField, clean bool) {
	if !result.Clean || result.Failed() || result.InspectionIncomplete || result.TransformedContent != "" ||
		len(result.Matches) != 0 || len(result.WarnedMatches) != 0 ||
		len(result.SuppressedMatches) != 0 || len(result.ObservedCoreMatches) != 0 {
		return field, false
	}
	field = cleanInjectionField{
		assessment:    result.Assessment,
		stegoDensity:  result.StegoDensity,
		stegoDetected: result.StegoDetected,
	}
	if result.Matches == nil {
		field.nilSlices |= cleanScanNilMatches
	}
	if result.WarnedMatches == nil {
		field.nilSlices |= cleanScanNilSecondary
	}
	if result.SuppressedMatches == nil {
		field.nilSlices |= cleanScanNilSuppressed
	}
	if result.ObservedCoreMatches == nil {
		field.nilSlices |= cleanScanNilObserved
	}
	return field, true
}

// ScanRequestFieldForInjection scans one extracted request field with the
// same semantics as ScanResponseOutbound. A field this Scanner already
// scanned completely for the same scope, with no finding of any kind, is
// answered without rescanning.
func (s *Scanner) ScanRequestFieldForInjection(ctx context.Context, text string) ResponseScanResult {
	if largeOpaqueField(text) {
		return s.scanOpaqueFieldForInjection(ctx, text)
	}
	scope, ok := cleanScanContext(ctx)
	if !ok || (scope.body != nil && (scope.body.owner != s || len(text) > bodyFieldBytes)) {
		return s.ScanResponseOutbound(ctx, text)
	}
	var key cleanScanKey
	var field cleanInjectionField
	if body := scope.body; body != nil {
		body.mu.Lock()
		field, ok = body.injection[text]
		body.mu.Unlock()
	} else {
		key = s.cleanFieldInjection.key(cleanScanFieldInjection, scope.requester, text)
		field, ok = s.cleanFieldInjection.lookup(key)
	}
	if ok && ctx.Err() == nil {
		return field.result()
	}
	scanCtx, compressionTouched := withCleanScanCompressionObserver(ctx)
	result := s.ScanResponseOutbound(scanCtx, text)
	if compressionTouched.Load() {
		markCleanScanCompressionTouched(ctx)
	}
	if field, clean := cleanInjectionResult(result); clean && !compressionTouched.Load() && ctx.Err() == nil {
		if body := scope.body; body != nil {
			body.mu.Lock()
			if len(body.injection) < bodyFieldLimit {
				body.injection[text] = field
			}
			body.mu.Unlock()
		} else {
			s.cleanFieldInjection.remember(key, field)
		}
	}
	return result
}
