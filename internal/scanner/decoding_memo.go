// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"context"
	"crypto/sha256"
	"reflect"
	"slices"
	"strings"
	"sync"
	"unicode"

	"github.com/luckyPipewrench/pipelock/internal/carddlp"
	"github.com/luckyPipewrench/pipelock/internal/jsonnumber"
	"github.com/luckyPipewrench/pipelock/internal/normalize"
)

type decodingMemoKey struct {
	requestBody       bool
	compressionSource *compressionSourceRef
	knownCredit       int
	text              string
	includeURL        bool
	minPrefix         int
	inbound           bool
	keyword           bool
	reportWorkLimits  bool
	knownMinimum      uint8
	uploadCompression *uploadCompression
}

// decodingMemo shares immutable decoded and normalized views within one scan.
// Findings and scan policy remain request-scoped. The compiled terminal plan
// separately retains bounded, context-independent proofs of no lane admission.
// Payload-cache limits stop caching, not decoding. If required replay
// metadata cannot fit its separate bounded charge, inspection is marked
// incomplete and the existing directional policy applies.
//
// incomplete records that some decode or HTML entity chain in this scan
// stopped at a depth or work bound with decodable work left. It is a property of the
// scan, not of one view, so it survives cache hits and unretained decodes.
type decodingMemo struct {
	literalMisses       *dlpLiteralMisses
	regexpMisses        *dlpRegexpMisses
	recentLowered       *recentDecodedLowered
	knownPrefixMinimum  uint8          // zero leaves the ordinary decoder unprobed
	receiptCards        bool           // strict policy follows the existing decode pipeline
	receiptDecodes      *sharedDecodes // immutable decode outputs only, with local replay accounting
	joinedRequests      bool           // the text was put together from several requests
	awsEscapedRead      bool           // the next two hold the last answer of escapedAWSKeyIDs
	awsEscapedText      string
	awsEscapedKeys      []string
	awsJoinText         string        // a text put together from pieces, for the AWS key check
	awsJoinSource       string        // the same text with a line break between the pieces
	cardPolicyStrict    bool          // reconstructed card runs never use bare-text warn policy
	urlCardDecodes      *decodingMemo // deferred card-only views finalize after the parent
	minimumDecodedBytes int           // necessary output width for a restricted pattern partition
	urlCardWork         uint64        // scan-local URL work makes a decoded result ineligible for caching
	cardSource          bool          // match cards on their boundary-preserving source in a shared pass
	cardText            bool          // preserve table and line boundaries for card-only scans
	// urlAccounting marks a URL scan's memo. URL checks keep the inbound
	// decode accounting for their direction, but their verdicts depend on
	// whether a rescan finished cleanly, so a work-budget stop there is not
	// reported as a partial-inspection warning. Text scans report it.
	urlAccounting bool
	// issuedQueryJoin and issuedPathSeam are set only by a URL scan whose
	// context carries an issuer joined-view allowance that vouched for every
	// query value (and, for the seam, the whole path) of this exact request.
	// They suppress only the views built by JOINING separate components,
	// never the per-component views. See WithIssuerJoinedViewAllowance.
	issuedQueryJoin              bool
	issuedPathSeam               bool
	issuedNumericCardJoin        IssuerNumericCardJoinAllowance
	issuedNumericRawParts        []string
	reassemblyReplayPayloads     map[assembledPayloadKey][]*assembledPayload
	reassemblyReplayPayloadCount int
	reassemblyOrigins            assembledOrigins
	reassemblyRecipeCache        *assembledRecipeCache
	reassemblyPendingReplay      map[int]*assembledPayload
	reassemblyReplayParents      map[string]*assembledPayload
	reassemblyKindInsensitive    bool
	reassemblyPatternLimit       textDLPPatternSet
	reassemblyPatternSelected    bool
	reassemblyPatterns           textDLPPatternSet
	assembledBytes               int
	assembledKeywordReplays      map[assembledReplayKey][]assembledKeywordCandidate
	assembledAllowance           *assembledAllowance
	reassemblyBudget             assembledBudget
	assembledProjectionTable     []assembledProjectionEntry
	assembledProjectionStorage   *assembledProjectionStorage
	assembledProjectionFirst     [5]assembledProjectionEntry
	assembledProjectionEntries   int
	reassemblyDeferred           bool
	readableOnly                 bool // see limitTo
	reassemblyNestedDeferred     bool
	reassemblyNestedPending      []int
	reassemblyInbound            bool
	reassemblyPending            []string
	reassemblyViewKinds          map[string]assembledViewKind
	reassemblyTextRoots          map[string]bool
	reassemblyDecoded            map[decodingMemoKey]assembledViewKind
	reassemblyDecodedBytes       int
	reassemblyParents            map[string]string
	reassemblyIncomplete         bool
	// scanCtx bounds terminal finalization. A canceled caller stops later
	// views and long walks. That stop stays off the inspection-limit flags:
	// the caller reports cancellation from its own context check.
	scanCtx           context.Context
	compressionSource *compressionSourceRef
	// scanStop is set only when the scan starts with a live context. A
	// context that is already canceled still produces its findings and is
	// reported incomplete by the caller. A cancel that arrives during the
	// scan stops later patterns and decode walks.
	scanStop                bool
	assembledCharged        map[string]*assembledCharges
	assembledChargeRegistry *assembledChargeRegistry
	assembledFirstText      string
	assembledFirstCharges   *assembledCharges
	assembledDelta          *assembledDeltaRegistry
	reassemblyInspected     int
	reassemblyProduced      map[assembledIdentity]struct{}
	reassemblyPlan          *reassemblyPlan
	reassemblySeen          map[string]int
	reassemblyFindings      []TextDLPMatch
	// inert, when set, lets decode return no views for a segment whose
	// decoded views cannot match anything. It is unset for keyword scans, whose
	// matches depend on which transforms ran.
	inert        *inertVerdicts
	inertTextLen int // length of the scanned text, which is never a segment

	keywordPresence map[keywordPresenceKey]bool
	keywordMode     bool
	keywordBudget   *keywordWorkBudget
	keywordUnit     string
	// keywordInput is the text DLP input whose keyword unit is keywordUnit.
	keywordInput     string
	keywordRawURL    string
	keywordURL       *urlKeywordContext
	keywordSources   map[string][]*keywordDecodeSource
	views            map[decodingMemoKey]memoDecode
	normalized       map[string]string
	retainedBytes    int
	decodeStopped    bool
	incomplete       bool
	compressionIssue compressionIssue
	inbound          bool
	// knownPrefixFindings are pattern matches on views the ordinary decode
	// graph did not contain. Known-prefix recovery produces them, and a
	// finished continuation no longer has a candidate-cap refusal to stand
	// in for that inspection.
	knownPrefixFindings []TextDLPMatch
	// shared, when set, replaces views and normalized as the cache. It is
	// owned by a caller that scans several views of one message.
	shared       *sharedDecodes
	arenaAllowed bool // true only while this scan holds shared.arenaMu
	// decodedMatches holds pattern results for decoded candidates; see
	// matchDecoded. Keys hold a digest instead of the candidate, so each
	// entry has a fixed charge; see decodedMatchReserve.
	decodedMatches      map[decodedMatchCacheKey][]TextDLPMatch
	decodedMatchesBytes int
	// The whitespace-compacted view of the last text compacted in this scan.
	// The core floor and configured patterns both compact the same view.
	// Offsets are materialized lazily only if a pattern needs joined-view validation.
	compactSource, compactText string
	compactOffsets             []int
	compactView                *matchingView
	compactReady               bool
	compactOffsetsReady        bool
	asciiStripSource           string
	asciiStripText             string
}

// Complete text scans own these memos until finalization. Resetting every field
// before reuse releases payloads and prevents one scan's state crossing into
// another; retained projection metadata has its own cleared storage pool.
var textDecodingMemoPool = sync.Pool{New: func() any { return &decodingMemo{} }}

// A receipt reconstructs many short views. Recycle their small maps after
// clearing them. The scan's original entry/byte admission rules still apply.
const maxRecycledReceiptEntries = 48

var (
	receiptDecodedMatchesPool = sync.Pool{}
	receiptNormalizedPool     = sync.Pool{}
)

func textDecodingMemo(shared *sharedDecodes, inbound bool, allowance *assembledAllowance, kindInsensitive bool) *decodingMemo {
	memo, _ := textDecodingMemoPool.Get().(*decodingMemo)
	if memo == nil {
		memo = &decodingMemo{}
	}
	*memo = decodingMemo{shared: shared, reassemblyDeferred: true, reassemblyInbound: inbound, assembledAllowance: allowance, reassemblyKindInsensitive: kindInsensitive}
	memo.assembledStorage()
	return memo
}

// limitTo makes m serve the readable half of a text scan alone; see scanTextDLPParts.
// Its ordinary views skip terminal reassembly. URL and numeric card scans keep
// their own reassembly passes.
func (m *decodingMemo) limitTo(readableOnly bool) {
	m.readableOnly, m.reassemblyDeferred = readableOnly, !readableOnly
}

func (m *decodingMemo) releaseTextDecodingMemo() {
	m.releaseProjection()
	if m.urlCardDecodes != nil {
		m.urlCardDecodes.releaseTextDecodingMemo()
	}
	if m.receiptCards {
		if m.decodedMatches != nil && len(m.decodedMatches) <= maxRecycledReceiptEntries {
			clear(m.decodedMatches)
			receiptDecodedMatchesPool.Put(m.decodedMatches)
		}
		if m.normalized != nil && len(m.normalized) <= maxRecycledReceiptEntries {
			clear(m.normalized)
			receiptNormalizedPool.Put(m.normalized)
		}
	}
	if m.recentLowered != nil {
		*m.recentLowered = recentDecodedLowered{}
		recentDecodedLoweredPool.Put(m.recentLowered)
	}
	*m = decodingMemo{}
	textDecodingMemoPool.Put(m)
}

// compactWhitespace returns compactTextDLPWhitespaceWithOffsets(text) when
// text holds whitespace, and text with nil offsets when it holds none; for
// normalized (valid UTF-8) text that is exactly compactTextDLPWhitespace's
// result. Callers only read the offsets.
func (m *decodingMemo) compactWhitespace(text string) (string, []int) {
	compacted, offsets, _ := m.compactWhitespaceWithView(text, nil)
	return compacted, offsets
}

func (m *decodingMemo) ensureCompactOffsets(text string) []int {
	if m != nil && m.compactReady && m.compactSource == text && m.compactOffsetsReady {
		return m.compactOffsets
	}
	_, offsets := compactTextDLPWhitespaceWithOffsets(text)
	if m != nil && m.compactReady && m.compactSource == text {
		if m.replayPayload(text) == nil && m.replayPayload(m.compactText) == nil && m.reservePayloadBytes(cap(offsets)*int(reflect.TypeFor[int]().Size())) {
			m.compactOffsets = offsets
			m.compactOffsetsReady = true
		}
	}
	return offsets
}

func (m *decodingMemo) compactWhitespaceWithView(text string, parent *matchingView) (string, []int, *matchingView) {
	compacted, view := m.compactWhitespaceLazyWithView(text, parent)
	var offsets []int
	if compacted != text {
		offsets = m.ensureCompactOffsets(text)
	}
	return compacted, offsets, view
}

func (m *decodingMemo) compactWhitespaceLazyWithView(text string, parent *matchingView) (string, *matchingView) {
	if m != nil && m.compactReady && m.compactSource == text {
		m.reassemblyDerive(text, m.compactText)
		view := m.compactView
		if view != nil && view.parent != parent {
			view = nil
		}
		return m.compactText, view
	}
	compacted := text
	var edits []matchingEdit
	if strings.ContainsFunc(text, unicode.IsSpace) {
		if parent == nil {
			compacted = compactTextDLPWhitespace(text)
		} else {
			compacted = compactTextDLPWhitespaceOnlyWithEdits(text, &edits)
		}
	}
	view := parent.derive(compacted, edits)
	if m != nil {
		compacted = m.rememberGraphTransform(text, compacted, assembledPayloadWhitespace)
		if m.replayPayload(text) == nil && m.replayPayload(compacted) == nil {
			m.compactSource, m.compactText, m.compactOffsets, m.compactReady, m.compactOffsetsReady = m.canonicalPayload(text), compacted, nil, true, false
			m.compactView = view
		}
		m.reassemblyDerive(text, compacted)
	}
	return compacted, view
}

// releaseDetectorCache ends the local pattern phase's whitespace retention.
// Pattern results stay: known-prefix recovery repeats the same pattern checks
// on views the ordinary phase already matched, and each retained result keeps
// its fixed charge until the memo is released. Call only after the pattern
// phase's synchronous consumers have returned. Shared entries remain live for
// other scans and keep their existing ownership.
func (m *decodingMemo) releaseDetectorCache() {
	if m == nil || m.shared != nil || !m.compactReady {
		return
	}
	m.retainedBytes -= cap(m.compactOffsets) * int(reflect.TypeFor[int]().Size())
	m.compactSource, m.compactText, m.compactOffsets, m.compactReady = "", "", nil, false
	m.compactView = nil
}

// decodedMatchKey identifies one pattern-set match over a decoded candidate:
// the core floor or the configured patterns. The result depends on the
// scanner's compiled patterns, the candidate bytes and its encoding label.
type decodedMatchKey struct {
	scanner  *Scanner
	text     string
	encoding string
	core     bool
	// Normalized core keys cannot alias source-context lookup keys.
	normalizedCore bool
	// cardOnly marks a configured-pattern result restricted to card rules.
	cardOnly     bool
	cardSource   bool
	receiptCards bool
	// joinedRequests marks a result that let an AWS key ID run into its neighbors.
	joinedRequests bool
}

type shortDecodedMatchKey struct {
	scanner        *Scanner
	text           string
	encoding       string
	core           bool
	normalizedCore bool
	cardOnly       bool
	cardSource     bool
	receiptCards   bool
	joinedRequests bool
}

const maxShortDecodedMatchBytes = 64

// decodedMatchCacheKey stores a decodedMatchKey without its candidate text.
// The retained entry holds the SHA-256 digest and length of that text, so a
// result occupies a fixed charge instead of a copy of a view that can reach
// the full message size. Every other key field is kept as it is.
type decodedMatchCacheKey struct {
	scanner        *Scanner
	digest         [sha256.Size]byte
	length         int
	encoding       string
	core           bool
	normalizedCore bool
	cardOnly       bool
	cardSource     bool
	receiptCards   bool
	joinedRequests bool
}

// decodedMatchEntrySize is one retained entry's fixed storage: its key and
// the result slice header.
var decodedMatchEntrySize = int(reflect.TypeFor[decodedMatchCacheKey]().Size() + reflect.TypeFor[[]TextDLPMatch]().Size())

func (k decodedMatchKey) cacheKey() decodedMatchCacheKey {
	return decodedMatchCacheKey{scanner: k.scanner, digest: sum256String(k.text), length: len(k.text), encoding: k.encoding, core: k.core, normalizedCore: k.normalizedCore, cardOnly: k.cardOnly, cardSource: k.cardSource, receiptCards: k.receiptCards, joinedRequests: k.joinedRequests}
}

func (k decodedMatchKey) shortKey() shortDecodedMatchKey {
	return shortDecodedMatchKey(k)
}

func (k decodedMatchKey) match(normalized string, lowered *dlpLoweredBytes, memo *decodingMemo) []TextDLPMatch {
	if k.core {
		return k.scanner.matchCoreDLPPatternsLowered(normalized, k.text, k.encoding, lowered, memo)
	}
	patterns := textDLPAllPatterns
	if k.cardOnly {
		patterns = textDLPCardPatterns
	}
	return k.scanner.matchDLPPatternsLoweredWithDecodes(normalized, k.encoding, k.text, lowered, patterns, memo)
}

// sharedDecodes lets the scans of one message's views reuse each other's
// immutable decoded and normalized results. A decode is a pure function of
// its key and a normalization of its input, so a reused entry is the value a
// fresh call would compute. Per-scan state (incomplete, inbound) stays on
// each scan's own decodingMemo; an incomplete entry still marks every scan
// that reads it. The same retention limits as one scan stop caching, never
// decoding.
type seedCleanSegKey struct {
	seg            string
	minWords       int
	verifyChecksum bool
}

type ephemeralViewEntry struct {
	key  decodingMemoKey
	cost int
}

type ephemeralNormEntry struct {
	key  string
	cost int
}

const maxStreamCardRunCache = 4096

type cardRunCacheKey struct {
	digits           string
	cardPolicyStrict bool
	inbound          bool
}

type cardRunCacheEntry struct {
	matches        []TextDLPMatch
	informational  []TextDLPMatch
	allowanceDelta int
}

type sharedDecodes struct {
	mu                    sync.Mutex
	arenaMu               sync.Mutex // non-blocking TryLock serializes StreamPhaseArena access across concurrent scans sharing ctx
	store                 decodingMemo
	receiptNormalized     map[string]string
	receiptNormBytes      int
	shortDecodedMatches   map[shortDecodedMatchKey][]TextDLPMatch
	shortDecodedBytes     int
	seedCleanSeg          map[seedCleanSegKey]struct{}
	seedCleanBytes        int
	lowered               map[string]int
	loweredValues         []dlpLoweredBytes
	loweredBytes          int
	receiptGrammar        map[*assembledShape]map[string]bool
	receiptGrammarBytes   int
	streamScoped          bool
	released              bool
	epoch                 uint64
	activeScans           int
	ephemeralViews        []ephemeralViewEntry
	ephemeralNorms        []ephemeralNormEntry
	ephemeralPayloadBytes int
	arenaScanner          *Scanner
	arenas                map[string]*StreamPhaseArena
	arenaWindows          []arenaWindowBinding
	arenaPending          []arenaPendingWindow
	laneViews             map[string]laneViewRef
	dlpDeltaScanner       *Scanner
	dlpDelta              []*dlpDeltaParent
	binaryDeltaScanner    *Scanner
	binaryDelta           []*binaryMatchState
	binaryExact           map[string]*binaryMatchState
	cardRunScanner        *Scanner
	cardRunCache          map[cardRunCacheKey]cardRunCacheEntry
	boundaryRuns          [4]boundaryRunsCacheEntry
	boundaryRunsNext      int
	boundaryRunsCount     int
	binarySeedClean       [16]binarySeedCleanEntry
	binarySeedCleanNext   int
	binarySeedCleanCnt    int
	// Same-event non-card-clean proof: when text != cardView scans text with
	// textDLPNonCardPatterns and finds zero non-card matches, a subsequent
	// text == cardView scan on the exact same text in the same event can run
	// only card patterns (falling back to full merged pass if budget trips).
	nonCardCleanScanner  *Scanner
	nonCardCleanText     string
	nonCardCleanInbound  bool
	nonCardCleanSecret   bool
	nonCardCleanSkipUser bool
	nonCardCleanAssemB   int
	inertVerdicts        *inertVerdicts // this message's, never another borrower's
	proofsScanner        *Scanner
	proofs               map[cleanTextPolicy]*largeTextFacts // this message's or stream's
	work                 *sharedDLPWork                      // set only on non-pooled stores used by tests
	beforePublish        func()                              // test hook run before cache publication
}

type sharedDecodesKey struct{}

// A context identifies one borrow, even after the pool reuses the store.
type decodeBorrow struct {
	store *sharedDecodes
	epoch uint64
}

var sharedDecodesPool = sync.Pool{New: func() any { return &sharedDecodes{} }}

func borrowDecodes(stream bool) decodeBorrow {
	shared, _ := sharedDecodesPool.Get().(*sharedDecodes)
	if shared == nil {
		shared = &sharedDecodes{}
	}
	shared.mu.Lock()
	defer shared.mu.Unlock()
	shared.epoch++
	shared.released = false
	shared.beforePublish = nil
	shared.clearAllLocked()
	shared.clearArenasLocked()
	shared.streamScoped = stream
	shared.store.retainedBytes = cap(shared.loweredValues) * loweredViewSize
	return decodeBorrow{shared, shared.epoch}
}

func (b decodeBorrow) release() {
	s := b.store
	s.mu.Lock()
	if s.released || s.epoch != b.epoch {
		s.mu.Unlock()
		return
	}
	s.epoch++
	s.released = true
	s.finishBorrowLocked()
}

func (s *sharedDecodes) endScan() {
	s.mu.Lock()
	s.activeScans--
	s.finishBorrowLocked()
}

// Keep the stream mode and all caches owned by this borrow until its last
// scan exits, including concurrent scans that did not acquire arenaMu.
func (s *sharedDecodes) finishBorrowLocked() {
	if !s.released || s.activeScans != 0 {
		s.mu.Unlock()
		return
	}
	s.beforePublish = nil
	s.clearAllLocked()
	s.clearArenasLocked()
	s.streamScoped = false
	s.mu.Unlock()
	sharedDecodesPool.Put(s)
}

// WithSharedDecodes returns a context whose text DLP scans share decoded
// views, and a release function the caller runs once those scans finish.
func WithSharedDecodes(ctx context.Context) (context.Context, func()) {
	b := borrowDecodes(false)
	return context.WithValue(ctx, sharedDecodesKey{}, b), b.release
}

const (
	streamSharedMaxKeyBytes   = 1024
	streamSharedMaxRetained   = 2 << 20
	streamSharedMaxViews      = 1024
	streamSharedMaxShortMatch = 512
)

// WithStreamSharedDecodes returns a context whose text DLP scans share pure,
// immutable exact-key decodes, normalizations, short-decoded matches, and
// seed-clean segment proofs across consecutive events of a single stream.
// Entries for keys larger than streamSharedMaxKeyBytes (rolling windows) and
// per-event lowered byte filters are pruned on nextEvent so memory stays
// tightly bounded; each scan still owns its own decodingMemo, allowance, and
// incomplete accounting.
func WithStreamSharedDecodes(ctx context.Context) (context.Context, func(), func()) {
	b := borrowDecodes(true)
	shared := b.store
	nextEvent := func() {
		shared.mu.Lock()
		if shared.released || shared.epoch != b.epoch {
			shared.mu.Unlock()
			return
		}
		for _, e := range shared.ephemeralViews {
			if _, ok := shared.store.views[e.key]; ok {
				delete(shared.store.views, e.key)
				shared.store.retainedBytes = max(0, shared.store.retainedBytes-e.cost)
			}
		}
		clear(shared.ephemeralViews)
		shared.ephemeralViews = shared.ephemeralViews[:0]
		for _, e := range shared.ephemeralNorms {
			if _, ok := shared.store.normalized[e.key]; ok {
				delete(shared.store.normalized, e.key)
				shared.store.retainedBytes = max(0, shared.store.retainedBytes-e.cost)
			}
		}
		clear(shared.ephemeralNorms)
		shared.ephemeralNorms = shared.ephemeralNorms[:0]
		clear(shared.arenaWindows)
		shared.arenaWindows = shared.arenaWindows[:0]
		shared.arenaPending = nil
		clear(shared.laneViews)
		shared.nonCardCleanScanner = nil
		shared.nonCardCleanText = ""
		if shared.ephemeralPayloadBytes > 0 {
			shared.store.retainedBytes = max(0, shared.store.retainedBytes-shared.ephemeralPayloadBytes)
			shared.ephemeralPayloadBytes = 0
		}
		clear(shared.store.decodedMatches)
		shared.store.retainedBytes -= shared.store.decodedMatchesBytes
		shared.store.decodedMatchesBytes = 0
		if shared.loweredBytes > 0 {
			shared.store.retainedBytes = max(0, shared.store.retainedBytes-shared.loweredBytes)
		}
		clear(shared.lowered)
		clear(shared.loweredValues)
		shared.loweredValues = shared.loweredValues[:0]
		shared.loweredBytes = 0
		if shared.store.retainedBytes > streamSharedMaxRetained ||
			len(shared.store.views)+len(shared.store.normalized) > streamSharedMaxViews ||
			len(shared.shortDecodedMatches) > streamSharedMaxShortMatch ||
			shared.shortDecodedBytes > streamSharedMaxRetained/2 ||
			shared.seedCleanBytes > maxDecodeTotalBytes/2 {
			shared.clearAllLocked()
			shared.store.retainedBytes = cap(shared.loweredValues) * loweredViewSize
		}
		shared.mu.Unlock()
	}
	return context.WithValue(ctx, sharedDecodesKey{}, b), nextEvent, b.release
}

func (s *sharedDecodes) clearAllLocked() {
	s.store.reset()
	clear(s.receiptNormalized)
	s.receiptNormBytes = 0
	clear(s.shortDecodedMatches)
	s.shortDecodedBytes = 0
	clear(s.seedCleanSeg)
	s.seedCleanBytes = 0
	clear(s.receiptGrammar)
	s.receiptGrammarBytes = 0
	clear(s.lowered)
	clear(s.loweredValues)
	s.loweredValues = s.loweredValues[:0]
	s.loweredBytes = 0
	clear(s.ephemeralViews)
	s.ephemeralViews = s.ephemeralViews[:0]
	clear(s.ephemeralNorms)
	s.ephemeralNorms = s.ephemeralNorms[:0]
	s.ephemeralPayloadBytes = 0
	clear(s.arenaWindows)
	s.arenaWindows = s.arenaWindows[:0]
	s.arenaPending = nil
	clear(s.laneViews)
	s.nonCardCleanScanner = nil
	s.nonCardCleanText = ""
	s.inertVerdicts = nil
}

func (s *sharedDecodes) clearArenasLocked() {
	clear(s.arenas)
	s.arenaScanner = nil
	clear(s.laneViews)
	clear(s.dlpDelta)
	s.dlpDelta = s.dlpDelta[:0]
	s.dlpDeltaScanner = nil
	clear(s.binaryDelta)
	s.binaryDelta = s.binaryDelta[:0]
	clear(s.binaryExact)
	s.binaryDeltaScanner = nil
	clear(s.cardRunCache)
	s.cardRunScanner = nil
	clear(s.boundaryRuns[:])
	s.boundaryRunsNext = 0
	s.boundaryRunsCount = 0
	clear(s.binarySeedClean[:])
	s.binarySeedCleanNext = 0
	s.binarySeedCleanCnt = 0
	s.proofsScanner, s.proofs = nil, nil
}

func (s *sharedDecodes) recordNonCardClean(sc *Scanner, text string, inbound, scanSecretLeak, skipURLUserinfo bool, assemB int) {
	if s == nil || sc == nil || text == "" {
		return
	}
	s.mu.Lock()
	s.nonCardCleanScanner = sc
	s.nonCardCleanText = text
	s.nonCardCleanInbound = inbound
	s.nonCardCleanSecret = scanSecretLeak
	s.nonCardCleanSkipUser = skipURLUserinfo
	s.nonCardCleanAssemB = assemB
	s.mu.Unlock()
}

func (s *sharedDecodes) checkNonCardClean(sc *Scanner, text string, inbound, scanSecretLeak, skipURLUserinfo bool) (int, bool) {
	if s == nil || sc == nil || text == "" {
		return 0, false
	}
	s.mu.Lock()
	ok := s.nonCardCleanScanner == sc &&
		s.nonCardCleanInbound == inbound &&
		s.nonCardCleanSecret == scanSecretLeak &&
		s.nonCardCleanSkipUser == skipURLUserinfo &&
		s.nonCardCleanText == text
	assemB := s.nonCardCleanAssemB
	s.mu.Unlock()
	if !ok {
		return 0, false
	}
	return assemB, true
}

type binarySeedCleanEntry struct {
	raw            string
	minWords       int
	verifyChecksum bool
}

// checkBinarySeedClean proves ds free of BIP-39 seed phrases and Unicode tags,
// reusing prior rolling clean proofs on >= 256 B decoded binary views.
func (s *sharedDecodes) checkBinarySeedClean(ds string, minWords int, verifyChecksum bool, checkRaw func(string) bool) bool {
	if s == nil || len(ds) < 256 {
		return !checkRaw(ds)
	}
	s.mu.Lock()
	if !s.streamScoped {
		s.mu.Unlock()
		return !checkRaw(ds)
	}
	var best binarySeedCleanEntry
	bestIdx := -1
	bestDrop, bestKept := 0, -1
	exact := false
	for i := range s.binarySeedCleanCnt {
		e := s.binarySeedClean[i]
		if e.minWords != minWords || e.verifyChecksum != verifyChecksum {
			continue
		}
		if e.raw == ds {
			exact = true
			break
		}
		if drop, kept, ok := dlpRollingShiftMin(e.raw, ds, 256); ok && kept > bestKept {
			best, bestIdx, bestDrop, bestKept = e, i, drop, kept
			if kept == len(ds) || drop == 0 {
				break
			}
		}
	}
	s.mu.Unlock()
	if exact {
		return true
	}
	if bestKept >= 0 {
		if cutL, cutR, ok := findBinaryASCIICuts(best.raw, ds, bestDrop, bestKept); ok {
			const seedEdgeRadius = 320
			leftEdge := cutL - bestDrop
			clean := true
			if bestDrop > 0 || leftEdge > 0 {
				if checkRaw(ds[:min(len(ds), leftEdge+seedEdgeRadius)]) {
					clean = false
				}
			}
			if clean && cutR < len(ds) {
				if checkRaw(ds[max(0, cutR-seedEdgeRadius):]) {
					clean = false
				}
			}
			if clean {
				s.putBinarySeedClean(bestIdx, binarySeedCleanEntry{raw: ds, minWords: minWords, verifyChecksum: verifyChecksum})
				return true
			}
			return false
		}
	}
	if checkRaw(ds) {
		return false
	}
	s.putBinarySeedClean(-1, binarySeedCleanEntry{raw: ds, minWords: minWords, verifyChecksum: verifyChecksum})
	return true
}

func (s *sharedDecodes) putBinarySeedClean(replaceIdx int, entry binarySeedCleanEntry) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.streamScoped {
		return
	}
	if replaceIdx >= 0 && replaceIdx < s.binarySeedCleanCnt {
		s.binarySeedClean[replaceIdx] = entry
		return
	}
	s.binarySeedClean[s.binarySeedCleanNext] = entry
	s.binarySeedCleanNext = (s.binarySeedCleanNext + 1) % len(s.binarySeedClean)
	if s.binarySeedCleanCnt < len(s.binarySeedClean) {
		s.binarySeedCleanCnt++
	}
}

type boundaryRunsCacheEntry struct {
	view  string
	runs  []jsonnumber.CardRun
	spans [][2]int
}

func boundarySepAt(s string, pos int) (sepLen int, ok bool) {
	if pos+2 >= len(s) || s[pos] != ',' || s[pos+1] != '\x1f' {
		return 0, false
	}
	if s[pos+2] == ',' {
		return 3, true
	}
	if pos+3 < len(s) && (s[pos+2] == 's' || s[pos+2] == 'n' || s[pos+2] == 't' || s[pos+2] == 'u') && s[pos+3] == ',' {
		return 4, true
	}
	return 0, false
}

func boundaryAdvanceSeps(s string, start, minSeps, minBytes int) (end int, ok bool) {
	seps := 0
	limit := start + minBytes
	for i := start; i < len(s); {
		rel := strings.Index(s[i:], ",\x1f")
		if rel < 0 {
			return 0, false
		}
		at := i + rel
		if sepLen, valid := boundarySepAt(s, at); valid {
			seps++
			endPos := at + sepLen
			if seps >= minSeps && endPos >= limit {
				return endPos, true
			}
			i = endPos
			continue
		}
		i = at + 2
	}
	return 0, false
}

func boundaryRewindSeps(s string, end, minSeps, minBytes int) (start int, ok bool) {
	seps := 0
	limit := end - minBytes
	for i := end; i > 0; {
		idx := strings.LastIndex(s[:i], ",\x1f")
		if idx < 0 {
			return 0, false
		}
		if _, valid := boundarySepAt(s, idx); valid {
			seps++
			if seps >= minSeps && idx <= limit {
				return idx, true
			}
		}
		i = idx
	}
	return 0, false
}

func (s *sharedDecodes) boundaryCardRuns(cardView string) []jsonnumber.CardRun {
	if strings.IndexByte(cardView, '\x1f') < 0 {
		return nil
	}
	if s == nil || len(cardView) < 512 || len(cardView) > 16<<10 {
		return jsonnumber.BoundaryCardRuns(cardView)
	}
	s.mu.Lock()
	if !s.streamScoped {
		s.mu.Unlock()
		return jsonnumber.BoundaryCardRuns(cardView)
	}
	var best boundaryRunsCacheEntry
	bestDrop, bestKept := 0, -1
	exact := false
	for i := range s.boundaryRunsCount {
		e := s.boundaryRuns[i]
		if e.view == cardView {
			best = e
			exact = true
			break
		}
		if drop, kept, ok := dlpRollingShiftMin(e.view, cardView, 256); ok && kept > bestKept {
			best, bestDrop, bestKept = e, drop, kept
			if kept == len(cardView) || drop == 0 {
				break
			}
		}
	}
	s.mu.Unlock()
	if exact {
		return dedupBoundaryCardRuns(best.runs)
	}
	if bestKept >= 0 {
		// Compute conservative interior [safeL, safeR] in child coordinates.
		// Every run whose [rawStart, rawEnd) lies strictly inside [safeL, safeR]
		// cannot touch either boundary or the 40-byte greedy lookahead.
		safeL := 0
		leftSliceEnd := 0
		okDelta := true
		if bestDrop > 0 {
			// Advance 2 separators + 16 bytes for interior start, and 24 separators + 96 bytes for leftSliceEnd.
			var ok1, ok2 bool
			safeL, ok1 = boundaryAdvanceSeps(cardView, 0, 2, 16)
			if ok1 {
				leftSliceEnd, ok2 = boundaryAdvanceSeps(cardView, safeL, 24, 96)
			}
			if !ok1 || !ok2 {
				okDelta = false
			}
		}
		safeR := len(cardView)
		rightSliceStart := len(cardView)
		if okDelta && bestKept < len(cardView) {
			var ok1, ok2 bool
			// Find a clean separator <= bestKept - 80 with >= 22 separators margin for greedy lookahead.
			safeR, ok1 = boundaryRewindSeps(cardView, bestKept, 22, 80)
			if ok1 {
				rightSliceStart, ok2 = boundaryRewindSeps(cardView, safeR, 24, 96)
			}
			if !ok1 || !ok2 {
				okDelta = false
			}
		}
		if okDelta && safeL < safeR {
			type runSpanKey struct {
				run  jsonnumber.CardRun
				span [2]int
			}
			runs := make([]jsonnumber.CardRun, 0, len(best.runs)+8)
			spans := make([][2]int, 0, len(best.spans)+8)
			seen := make(map[runSpanKey]struct{}, len(best.runs)+8)
			addRun := func(r jsonnumber.CardRun, sp [2]int) {
				key := runSpanKey{run: r, span: sp}
				if _, dup := seen[key]; dup {
					return
				}
				seen[key] = struct{}{}
				runs = append(runs, r)
				spans = append(spans, sp)
			}
			if bestDrop > 0 {
				lr, ls := jsonnumber.BoundaryCardRunsWithSpans(cardView[:leftSliceEnd])
				for i, r := range lr {
					if ls[i][0] < safeL {
						addRun(r, ls[i])
					}
				}
			}
			for i, r := range best.runs {
				sp := best.spans[i]
				cs := sp[0] - bestDrop
				ce := sp[1] - bestDrop
				if cs >= safeL && ce <= safeR {
					addRun(r, [2]int{cs, ce})
				}
			}
			if bestKept < len(cardView) {
				rr, rs := jsonnumber.BoundaryCardRunsWithSpans(cardView[rightSliceStart:])
				for i, r := range rr {
					absS := rs[i][0] + rightSliceStart
					absE := rs[i][1] + rightSliceStart
					if absE > safeR {
						addRun(r, [2]int{absS, absE})
					}
				}
			}
			s.putBoundaryRuns(cardView, runs, spans)
			return dedupBoundaryCardRuns(runs)
		}
	}
	runs, spans := jsonnumber.BoundaryCardRunsWithSpans(cardView)
	s.putBoundaryRuns(cardView, runs, spans)
	return dedupBoundaryCardRuns(runs)
}

func dedupBoundaryCardRuns(runs []jsonnumber.CardRun) []jsonnumber.CardRun {
	if len(runs) == 0 {
		return nil
	}
	if len(runs) == 1 {
		return []jsonnumber.CardRun{runs[0]}
	}
	var nonRetry map[jsonnumber.CardRun]struct{}
	for _, r := range runs {
		if !r.RetryOnly {
			if nonRetry == nil {
				nonRetry = make(map[jsonnumber.CardRun]struct{}, len(runs))
			}
			nonRetry[r] = struct{}{}
		}
	}
	out := make([]jsonnumber.CardRun, 0, len(runs))
	seen := make(map[jsonnumber.CardRun]struct{}, len(runs))
	for _, r := range runs {
		if r.RetryOnly && nonRetry != nil {
			base := r
			base.RetryOnly = false
			if _, ok := nonRetry[base]; ok {
				continue
			}
		}
		if _, dup := seen[r]; dup {
			continue
		}
		seen[r] = struct{}{}
		out = append(out, r)
	}
	return out
}

func (s *sharedDecodes) putBoundaryRuns(view string, runs []jsonnumber.CardRun, spans [][2]int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.streamScoped {
		return
	}
	s.boundaryRuns[s.boundaryRunsNext] = boundaryRunsCacheEntry{view: view, runs: runs, spans: spans}
	s.boundaryRunsNext = (s.boundaryRunsNext + 1) % len(s.boundaryRuns)
	if s.boundaryRunsCount < len(s.boundaryRuns) {
		s.boundaryRunsCount++
	}
}

type laneViewRef struct {
	lane  *physDecodedLane
	gen   uint64
	codec int
	bBase int
	bEnd  int
}

func (s *sharedDecodes) registerLaneView(view string, lane *physDecodedLane, gen uint64, codec, bBase, bEnd int) {
	if s == nil || lane == nil || len(view) < binaryDeltaMinBytes {
		return
	}
	s.mu.Lock()
	if s.streamScoped && len(s.laneViews) < 128 {
		if s.laneViews == nil {
			s.laneViews = make(map[string]laneViewRef, 32)
		}
		if _, exists := s.laneViews[view]; !exists {
			s.laneViews[view] = laneViewRef{lane: lane, gen: gen, codec: codec, bBase: bBase, bEnd: bEnd}
		}
	}
	s.mu.Unlock()
}

func (s *sharedDecodes) lookupLaneView(view string) (laneViewRef, bool) {
	if s == nil || len(view) < binaryDeltaMinBytes {
		return laneViewRef{}, false
	}
	s.mu.Lock()
	if !s.streamScoped || len(s.laneViews) == 0 {
		s.mu.Unlock()
		return laneViewRef{}, false
	}
	ref, ok := s.laneViews[view]
	s.mu.Unlock()
	return ref, ok
}

func (s *sharedDecodes) tryAcquireArena() bool {
	if s == nil || !s.arenaMu.TryLock() {
		return false
	}
	s.mu.Lock()
	ok, pending := s.streamScoped, s.arenaPending
	s.arenaPending = nil
	s.mu.Unlock()
	if !ok {
		s.arenaMu.Unlock()
		return false
	}
	for _, w := range pending {
		s.syncArenaWindowHeld(w.scanner, w.slot, w.joined, w.fixedSuffix, w.retained)
	}
	return true
}

func (s *sharedDecodes) registerArenaSubWindow(sc *Scanner, slot, sub string) {
	if !s.arenaMu.TryLock() {
		return
	}
	defer s.arenaMu.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.streamScoped || s.arenaScanner != sc {
		return
	}
	arena := s.arenas[slot]
	if arena == nil {
		return
	}
	if rawL, rawR, ok := arena.SubWindowLocate(sub); ok {
		s.arenaWindows = append(s.arenaWindows, arenaWindowBinding{text: sub, arena: arena, shared: s, rawL: rawL, rawR: rawR, gen: arena.gen})
	}
}

func (s *sharedDecodes) lookupCardRun(sc *Scanner, key cardRunCacheKey) (cardRunCacheEntry, bool) {
	if s == nil {
		return cardRunCacheEntry{}, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.streamScoped || s.cardRunScanner != sc {
		return cardRunCacheEntry{}, false
	}
	entry, ok := s.cardRunCache[key]
	return entry, ok
}

func (s *sharedDecodes) putCardRun(sc *Scanner, key cardRunCacheKey, entry cardRunCacheEntry) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.streamScoped {
		return
	}
	if s.cardRunScanner != sc {
		clear(s.cardRunCache)
		s.cardRunScanner = sc
	}
	if len(s.cardRunCache) >= maxStreamCardRunCache {
		clear(s.cardRunCache)
	}
	if s.cardRunCache == nil {
		s.cardRunCache = make(map[cardRunCacheKey]cardRunCacheEntry, 256)
	}
	key.digits = strings.Clone(key.digits)
	s.cardRunCache[key] = entry
}

// reset empties the caches and keeps their storage for reuse.
func (m *decodingMemo) reset() {
	m.regexpMisses = nil
	m.literalMisses = nil
	clear(m.views)
	clear(m.normalized)
	clear(m.decodedMatches)
	m.retainedBytes = 0
	m.decodedMatchesBytes = 0
	m.knownPrefixFindings = nil
	m.reassemblyRecipeCache.release()
	m.reassemblyRecipeCache = nil
}

func sharedDecodesFrom(ctx context.Context) *sharedDecodes {
	return contextDecodes(ctx, false)
}

func contextDecodes(ctx context.Context, pin bool) *sharedDecodes {
	if ctx == nil {
		return nil
	}
	b, _ := ctx.Value(sharedDecodesKey{}).(decodeBorrow)
	s := b.store
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.released || s.epoch != b.epoch {
		return nil
	}
	if pin {
		s.activeScans++
	}
	return s
}

// arenaPendingWindow is a window of the current event that no scan has asked for.
type arenaPendingWindow struct {
	scanner                   *Scanner
	slot, joined, fixedSuffix string
	retained                  int
}

func (s *sharedDecodes) syncArenaWindowHeld(sc *Scanner, slot, joined, fixedSuffix string, retained int) {
	if sc == nil || sc.reassemblyPlan == nil || len(joined) < 256 || len(joined) > maxAssembledPredecodeBytes {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.streamScoped {
		return
	}
	if s.arenaScanner != sc {
		clear(s.arenas)
		clear(s.arenaWindows)
		s.arenaWindows = s.arenaWindows[:0]
		s.arenaScanner = sc
	}
	arena := s.arenas[slot]
	if arena == nil {
		if len(s.arenas) >= maxStreamPhaseArenas {
			return
		}
		arena = NewStreamPhaseArena(sc.reassemblyPlan)
		if arena == nil {
			return
		}
		if s.arenas == nil {
			s.arenas = make(map[string]*StreamPhaseArena, maxStreamPhaseArenas)
		}
		s.arenas[slot] = arena
	}
	rawL, rawR, ok := arena.syncTail(joined, retained)
	if !ok {
		return
	}
	s.arenaWindows = append(s.arenaWindows, arenaWindowBinding{text: joined, arena: arena, shared: s, rawL: rawL, rawR: rawR, gen: arena.gen})
	if fixedSuffix != "" {
		if fL, fR, fok := arena.SubWindowSuffix(fixedSuffix); fok {
			s.arenaWindows = append(s.arenaWindows, arenaWindowBinding{text: fixedSuffix, arena: arena, shared: s, rawL: fL, rawR: fR, gen: arena.gen})
		}
	}
}

// syncMatchingArenaHeld routes an auxiliary rolling window (such as cardView or
// normalized card text) to an existing slot whose active slab it extends, or
// allocates a fresh slot up to maxSlots, without evicting/thrashing unrelated
// rolling streams. Caller must already hold s.arenaMu.
func (s *sharedDecodes) syncMatchingArenaHeld(sc *Scanner, slotPrefix string, maxSlots int, text string) {
	if sc == nil || sc.reassemblyPlan == nil || len(text) < 256 || len(text) > maxAssembledPredecodeBytes || maxSlots <= 0 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.streamScoped {
		return
	}
	if s.arenaScanner != sc {
		clear(s.arenas)
		clear(s.arenaWindows)
		s.arenaWindows = s.arenaWindows[:0]
		s.arenaScanner = sc
	}
	for i := len(s.arenaWindows) - 1; i >= 0; i-- {
		w := s.arenaWindows[i]
		if w.live() && w.arena.plan == sc.reassemblyPlan && len(w.text) == len(text) && w.text == text {
			return
		}
	}
	var matched *StreamPhaseArena
	emptySlot := ""
	for i := range maxSlots {
		slot := slotPrefix + string(byte('0'+i))
		if a := s.arenas[slot]; a != nil {
			if a.CanExtendTail(text) {
				matched = a
				break
			}
		} else if emptySlot == "" {
			emptySlot = slot
		}
	}
	if matched == nil {
		if emptySlot == "" || len(s.arenas) >= maxStreamPhaseArenas {
			return
		}
		matched = NewStreamPhaseArena(sc.reassemblyPlan)
		if matched == nil {
			return
		}
		if s.arenas == nil {
			s.arenas = make(map[string]*StreamPhaseArena, maxStreamPhaseArenas)
		}
		s.arenas[emptySlot] = matched
	}
	rawL, rawR, ok := matched.SyncTail(text)
	if !ok {
		return
	}
	s.arenaWindows = append(s.arenaWindows, arenaWindowBinding{text: text, arena: matched, shared: s, rawL: rawL, rawR: rawR, gen: matched.gen})
}

func (s *sharedDecodes) lookupArenaWindowFor(text string, plan *reassemblyPlan) (arenaWindowBinding, bool) {
	if s == nil || len(text) < 256 {
		return arenaWindowBinding{}, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := len(s.arenaWindows) - 1; i >= 0; i-- {
		w := s.arenaWindows[i]
		if w.live() && (plan == nil || w.arena.plan == plan) && len(w.text) == len(text) && w.text == text {
			return w, true
		}
	}
	// Check if text is a prefix or suffix of any synced window (e.g., warning
	// prior tail, bisect prefix tail[:mid], or 512-byte field suffix).
	for i := len(s.arenaWindows) - 1; i >= 0; i-- {
		w := s.arenaWindows[i]
		if !w.live() || (plan != nil && w.arena.plan != plan) || len(text) > w.rawR-w.rawL {
			continue
		}
		if strings.HasPrefix(w.text, text) {
			return arenaWindowBinding{text: text, arena: w.arena, shared: w.shared, rawL: w.rawL, rawR: w.rawL + len(text), gen: w.gen}, true
		}
		if strings.HasSuffix(w.text, text) {
			return arenaWindowBinding{text: text, arena: w.arena, shared: w.shared, rawL: w.rawR - len(text), rawR: w.rawR, gen: w.gen}, true
		}
	}
	return arenaWindowBinding{}, false
}

func (m *decodingMemo) lookupArenaWindow(text string) (arenaWindowBinding, bool) {
	if m == nil || m.shared == nil || !m.arenaAllowed || m.reassemblyPlan == nil || len(text) < 256 {
		return arenaWindowBinding{}, false
	}
	return m.shared.lookupArenaWindowFor(text, m.reassemblyPlan)
}

func (s *sharedDecodes) decode(key decodingMemoKey) ([]decodedResult, bool, bool) {
	result, retained := s.decodeDetailedAfterWithArena(context.Background(), key, nil, nil, false)
	return result.views, result.complete && result.issue.kind == "", retained
}

// decodeDetailedAfter uses a caller's earlier, context-complete result for the
// same key in place of recomputing it. Cached result slices remain immutable
// after publication.
func (s *sharedDecodes) decodeDetailedAfter(ctx context.Context, key decodingMemoKey, prior, base *decodedRun) (memoDecode, bool) {
	return s.decodeDetailedAfterWithArena(ctx, key, prior, base, false)
}

func (s *sharedDecodes) decodeDetailedAfterWithArena(ctx context.Context, key decodingMemoKey, prior, base *decodedRun, allowArena bool) (memoDecode, bool) {
	s.mu.Lock()
	epoch, released := s.epoch, s.released
	cached, ok := s.store.findDecode(key)
	s.mu.Unlock()
	if ok && !released {
		return cached, true
	}
	var result memoDecode
	var arenaWin *arenaWindowBinding
	if prior.matches(key) {
		result = prior.memoDecode
	} else {
		var arenaShared *sharedDecodes
		if allowArena {
			arenaShared = s
			if w, ok := s.lookupArenaWindowFor(key.text, nil); ok {
				arenaWin = &w
			}
		}
		result = evaluateDecodeAfterBaseWithArena(ctx, key, base, arenaWin, arenaShared)
		if s.work != nil {
			s.work.decodeBytes.Add(uint64(len(key.text)))
			s.work.decodedViews.Add(uint64(len(result.views)))
		}
	}
	if released || scanContextDone(ctx) {
		return result, false
	}
	s.mu.Lock()
	if s.released || s.epoch != epoch {
		s.mu.Unlock()
		return result, false
	}
	before := s.store.retainedBytes
	_, existed := s.store.findDecode(key)
	if !existed {
		retainKey := key
		if !result.sourceSensitive {
			retainKey.compressionSource = nil
		}
		ephemeral := s.streamScoped && (len(retainKey.text) > streamSharedMaxKeyBytes || arenaWin != nil)
		if s.streamScoped && !ephemeral {
			retainKey.text = strings.Clone(retainKey.text)
		}
		s.store.retainDecodeResult(retainKey, result)
		if ephemeral {
			if _, added := s.store.views[retainKey]; added {
				s.ephemeralViews = append(s.ephemeralViews, ephemeralViewEntry{key: retainKey, cost: s.store.retainedBytes - before})
			}
		}
	}
	cached, retained := s.store.findDecode(key)
	s.mu.Unlock()
	if retained {
		return cached, true
	}
	return result, false
}

// evaluateDecode runs the canonical walk for key. The known-prefix probe is
// used only for keys without a compression source (see decodeRunAfterBase);
// any compression observation also withholds the reusable step record.
func evaluateDecode(ctx context.Context, key decodingMemoKey) memoDecode {
	return evaluateDecodeWithArena(ctx, key, nil, nil)
}

func evaluateDecodeWithArena(ctx context.Context, key decodingMemoKey, arenaWin *arenaWindowBinding, shared *sharedDecodes) memoDecode {
	if key.requestBody {
		ctx = WithRequestBodyDecodeBudget(ctx)
	}
	var result memoDecode
	mode := decodeBudgetMode{
		ctx:                   ctx,
		compressionSource:     key.compressionSource,
		compressionSourceUsed: &result.sourceSensitive,
		compressionTouched:    &result.compressionTouched,
		issue:                 &result.issue,
		inbound:               key.inbound,
		reportWorkLimits:      key.reportWorkLimits,
		knownCredit:           key.knownCredit,
		knownResumed:          &result.resumed,
		arenaWin:              arenaWin,
		arenaShared:           shared,
	}
	if key.knownMinimum != 0 {
		var steps [16]knownPrefixStep
		probe := knownPrefixProbe{minimum: int(key.knownMinimum), steps: steps[:0]}
		mode.knownProbe = &probe
		views, complete := decodeEncodingsForScan(key.text, key.includeURL, key.minPrefix, mode, nil)
		result.views = slices.Clip(views)
		result.complete = complete
		result.knownOnlyBranch = probe.branched || probe.unsupported || !complete || len(views) >= decodeLimitsFor(ctx).candidates
		if probe.branched && !probe.unsupported && complete && len(views) < decodeLimitsFor(ctx).candidates && !result.sourceSensitive && !result.compressionTouched && result.issue.kind == "" {
			result.knownSteps = slices.Clip(slices.Clone(probe.steps))
		}
		return result
	}
	views, complete := decodeEncodingsForScan(key.text, key.includeURL, key.minPrefix, mode, nil)
	result.views = slices.Clip(views)
	result.complete = complete
	result.knownOnlyBranch = !complete || len(views) >= decodeLimitsFor(ctx).candidates
	return result
}

func evaluateDecodeAfterBase(ctx context.Context, key decodingMemoKey, base *decodedRun) memoDecode {
	return evaluateDecodeAfterBaseWithArena(ctx, key, base, nil, nil)
}

func evaluateDecodeAfterBaseWithArena(ctx context.Context, key decodingMemoKey, base *decodedRun, arenaWin *arenaWindowBinding, shared *sharedDecodes) memoDecode {
	if key.requestBody {
		ctx = WithRequestBodyDecodeBudget(ctx)
	}
	if key.compressionSource == nil && key.uploadCompression == nil && base != nil && base.set && base.key == (decodingMemoKey{
		requestBody:      key.requestBody,
		text:             key.text,
		includeURL:       key.includeURL,
		inbound:          key.inbound,
		reportWorkLimits: key.reportWorkLimits,
		knownMinimum:     base.key.knownMinimum,
	}) {
		if result, ok := decodeKnownPrefixDeltaWithArena(ctx, key, *base, arenaWin, shared); ok {
			return result
		}
	}
	return evaluateDecodeWithArena(ctx, key, arenaWin, shared)
}

// A retained context may read the store while it is being recycled.
// Check its scope under the same lock as the match lookup.
func (s *sharedDecodes) shortMatch(key decodedMatchKey, receipt bool) (shortDecodedMatchKey, []TextDLPMatch, bool, bool, uint64, bool, func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	epoch, released, hook := s.epoch, s.released, s.beforePublish
	if len(key.text) > maxShortDecodedMatchBytes || released || (!receipt && !s.streamScoped) {
		return shortDecodedMatchKey{}, nil, false, false, epoch, released, hook
	}
	sk := key.shortKey()
	matches, ok := s.shortDecodedMatches[sk]
	return sk, matches, ok, true, epoch, released, hook
}

func (s *sharedDecodes) matchDecoded(key decodedMatchKey, memo *decodingMemo) []TextDLPMatch {
	filter := key.scanner.dlpPreFilter
	if key.core {
		filter = key.scanner.core.dlpPreFilter
	}
	if (!key.receiptCards || key.core || filter.minimumRunes <= carddlp.MinDigits) && filter.rejectsUnnormalizedLength(key.text) {
		return nil
	}
	origText := key.text
	isReceipt := memo != nil && memo.receiptDecodes == s
	// A clean result from an ordinary scan is no proof for joined requests, where
	// an AWS key ID may run into its neighbors.
	if !isReceipt && !key.joinedRequests && len(origText) >= binaryDeltaMinBytes && s.tryBinaryDeltaMatchClean(origText, key, memo) {
		return nil
	}
	normFor := func(t string) string {
		if isReceipt {
			return s.normalizeReceipt(t)
		}
		return s.normalize(t)
	}
	var normalized string
	if key.core {
		// Core matching consumes only normalized bytes. Configured matching
		// also consumes key.text as source context, and retains its exact key.
		// The AWS key check is the exception. It needs the characters that
		// normalization deletes, so a text that may hold a key keeps its own.
		normalized = normFor(key.text)
		if normalized == key.text || !mayHoldAWSAccessKeyID(normalized) {
			key.text = normalized
			key.normalizedCore = true
		}
	}
	if sk, cached, ok, useShort, epoch, released, beforePublish := s.shortMatch(key, isReceipt); useShort {
		if ok {
			if isReceipt {
				if normalized == "" {
					normalized = normFor(origText)
				}
				if normalized != origText {
					memo.reassemblyDerive(origText, normalized)
				}
			}
			return slices.Clone(cached)
		}
		if !key.core {
			normalized = normFor(origText)
		}
		if isReceipt && normalized != origText {
			memo.reassemblyDerive(origText, normalized)
		}
		if !key.cardOnly && (!key.receiptCards || key.core || filter.minimumRunes <= carddlp.MinDigits) && !filter.admitsLength(normalized) {
			if beforePublish != nil {
				beforePublish()
			}
			if !released {
				s.retainShortDecodedMatches(sk, nil, epoch)
			}
			return nil
		}
		var lowered dlpLoweredBytes
		if !key.cardOnly {
			if memo != nil && len(normalized) <= maxShortDecodedMatchBytes {
				lowered = memo.loweredForShortDecode(normalized)
			} else {
				lowered = s.loweredFor(normalized)
			}
		}
		if s.work != nil {
			s.work.matchBytes.Add(uint64(len(normalized)))
		}
		var urlWork uint64
		if memo != nil {
			urlWork = memo.urlCardWork
		}
		matches := key.match(normalized, &lowered, memo)
		if memo.terminalCanceled() || memo != nil && memo.urlCardWork != urlWork {
			return slices.Clone(matches)
		}
		if beforePublish != nil {
			beforePublish()
		}
		if !released {
			s.retainShortDecodedMatches(sk, matches, epoch)
		}
		return slices.Clone(matches)
	}
	cacheKey := key.cacheKey()
	s.mu.Lock()
	epoch, released, beforePublish := s.epoch, s.released, s.beforePublish
	cached, ok := s.store.decodedMatches[cacheKey]
	s.mu.Unlock()
	if ok && !released {
		if isReceipt {
			if normalized == "" {
				normalized = normFor(origText)
			}
			if normalized != origText {
				memo.reassemblyDerive(origText, normalized)
			}
		}
		return slices.Clone(cached)
	}
	if !key.core {
		normalized = normFor(origText)
	}
	if isReceipt && normalized != origText {
		memo.reassemblyDerive(origText, normalized)
	}
	if !key.cardOnly && (!key.receiptCards || key.core || filter.minimumRunes <= carddlp.MinDigits) && !filter.admitsLength(normalized) {
		if beforePublish != nil {
			beforePublish()
		}
		if !released {
			s.mu.Lock()
			if !s.released && s.epoch == epoch {
				s.store.retainDecodedMatchesAt(cacheKey, nil)
			}
			s.mu.Unlock()
		}
		return nil
	}
	var lowered dlpLoweredBytes
	if !key.cardOnly {
		lowered = s.loweredFor(normalized)
	}
	if s.work != nil {
		s.work.matchBytes.Add(uint64(len(normalized)))
	}
	var urlWork uint64
	if memo != nil {
		urlWork = memo.urlCardWork
	}
	matches := key.match(normalized, &lowered, memo)
	if memo.terminalCanceled() || memo != nil && memo.urlCardWork != urlWork {
		return slices.Clone(matches)
	}
	if beforePublish != nil {
		beforePublish()
	}
	if !released {
		if len(matches) == 0 && !isReceipt && len(origText) >= binaryDeltaMinBytes {
			s.recordBinaryDeltaMatchClean(origText, normalized, &lowered, key, memo != nil && memo.arenaAllowed)
		}
		s.mu.Lock()
		if !s.released && s.epoch == epoch {
			s.store.retainDecodedMatchesAt(cacheKey, matches)
		}
		s.mu.Unlock()
	}
	return slices.Clone(matches)
}

func (s *sharedDecodes) normalizeReceipt(text string) string {
	s.mu.Lock()
	epoch, released := s.epoch, s.released
	normalized, ok := s.receiptNormalized[text]
	s.mu.Unlock()
	if ok && !released {
		return normalized
	}
	normalized = normalize.ForDLP(text)
	if released {
		return normalized
	}
	cost := len(text) + len(normalized) + 48
	s.mu.Lock()
	if s.released || s.epoch != epoch {
		s.mu.Unlock()
		return normalized
	}
	if existing, exists := s.receiptNormalized[text]; exists {
		s.mu.Unlock()
		return existing
	}
	if len(s.receiptNormalized) < maxDecodeCandidates*4 && cost <= maxDecodeTotalBytes-s.receiptNormBytes {
		if s.receiptNormalized == nil {
			s.receiptNormalized = make(map[string]string)
		}
		s.receiptNormalized[strings.Clone(text)] = normalized
		s.receiptNormBytes += cost
	}
	s.mu.Unlock()
	return normalized
}

func (s *sharedDecodes) retainShortDecodedMatches(sk shortDecodedMatchKey, matches []TextDLPMatch, epoch uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.released || s.epoch != epoch {
		return
	}
	if _, ok := s.shortDecodedMatches[sk]; ok {
		return
	}
	cost := len(sk.text) + len(sk.encoding) + 64 + cap(matches)*textDLPMatchSize
	for _, match := range matches[:cap(matches)] {
		cost += len(match.span.ViewLabel)
	}
	if len(s.shortDecodedMatches) >= maxDecodeCandidates*4 || cost > maxDecodeTotalBytes-s.shortDecodedBytes {
		return
	}
	if s.shortDecodedMatches == nil {
		s.shortDecodedMatches = make(map[shortDecodedMatchKey][]TextDLPMatch)
	}
	sk.text = strings.Clone(sk.text)
	s.shortDecodedMatches[sk] = matches
	s.shortDecodedBytes += cost
}

// seedCleanStore is the message-scoped record of segments whose seed
// candidates were proved clean: the receipt store for receipt scans, else the
// store this scan shares with the message's other views. Nil keeps every
// segment decode.
func (m *decodingMemo) seedCleanStore() *sharedDecodes {
	if m == nil {
		return nil
	}
	if m.receiptDecodes != nil {
		return m.receiptDecodes
	}
	return m.shared
}

func (s *sharedDecodes) hasSeedCleanSeg(seg string, minWords int, verifyChecksum bool) bool {
	if s == nil {
		return false
	}
	s.mu.Lock()
	_, ok := s.seedCleanSeg[seedCleanSegKey{seg: seg, minWords: minWords, verifyChecksum: verifyChecksum}]
	s.mu.Unlock()
	return ok
}

func (s *sharedDecodes) addSeedCleanSeg(seg string, minWords int, verifyChecksum bool) {
	if s == nil || len(seg) > maxShortDecodedMatchBytes*4 {
		return
	}
	key := seedCleanSegKey{seg: seg, minWords: minWords, verifyChecksum: verifyChecksum}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.seedCleanSeg[key]; ok {
		return
	}
	cost := len(seg) + 48
	if len(s.seedCleanSeg) >= maxDecodeCandidates*4 || cost > maxDecodeTotalBytes-s.seedCleanBytes {
		return
	}
	if s.seedCleanSeg == nil {
		s.seedCleanSeg = make(map[seedCleanSegKey]struct{})
	}
	key.seg = strings.Clone(seg)
	s.seedCleanSeg[key] = struct{}{}
	s.seedCleanBytes += cost
}

// Short receipt views fall below the shared lowering cache's hot path. Keep
// their summaries on the scan memo so core and configured patterns can reuse
// them without retaining a shared summary for every short candidate.
const recentDecodedLoweredSize = 4

type recentDecodedLowered struct {
	text   [recentDecodedLoweredSize]string
	values [recentDecodedLoweredSize]dlpLoweredBytes
	next   int
}

var recentDecodedLoweredPool sync.Pool

func (m *decodingMemo) loweredForShortDecode(text string) dlpLoweredBytes {
	if m.recentLowered == nil {
		m.recentLowered, _ = recentDecodedLoweredPool.Get().(*recentDecodedLowered)
		if m.recentLowered == nil {
			m.recentLowered = new(recentDecodedLowered)
		}
	}
	recent := m.recentLowered
	for i, source := range recent.text {
		if source == text {
			return recent.values[i]
		}
	}
	var lowered dlpLoweredBytes
	lowered.add(text)
	recent.text[recent.next] = text
	recent.values[recent.next] = lowered
	recent.next = (recent.next + 1) % len(recent.text)
	return lowered
}

var loweredViewSize = int(reflect.TypeFor[dlpLoweredBytes]().Size())

// Return a value copy so releasing/recycling a message's store cannot mutate
// the byte summary an in-flight matcher is using.
func (s *sharedDecodes) loweredFor(text string) dlpLoweredBytes {
	s.mu.Lock()
	epoch, released := s.epoch, s.released
	if !released {
		if index, ok := s.lowered[text]; ok {
			value := s.loweredValues[index]
			s.mu.Unlock()
			return value
		}
	}
	s.mu.Unlock()
	var value dlpLoweredBytes
	value.add(text)
	if released {
		return value
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.released || s.epoch != epoch {
		return value
	}
	if index, ok := s.lowered[text]; ok {
		return s.loweredValues[index]
	}
	capacity := cap(s.loweredValues)
	if len(s.loweredValues) == capacity {
		capacity = min(maxDecodeCandidates, max(1, 2*capacity))
	}
	if len(s.loweredValues) >= maxDecodeCandidates || len(text) > maxDecodeTotalBytes-s.loweredBytes-capacity*loweredViewSize {
		return value
	}
	cost := len(text) + (capacity-cap(s.loweredValues))*loweredViewSize
	if cost > s.store.generalRetentionRemaining() {
		return value
	}
	if s.lowered == nil {
		s.lowered = make(map[string]int)
	}
	if capacity > cap(s.loweredValues) {
		values := make([]dlpLoweredBytes, len(s.loweredValues), capacity)
		copy(values, s.loweredValues)
		s.loweredValues = values
	}
	s.lowered[strings.Clone(text)] = len(s.loweredValues)
	s.loweredValues = append(s.loweredValues, value)
	s.loweredBytes += len(text)
	s.store.retainedBytes += cost
	return value
}

func (s *sharedDecodes) normalize(text string) string {
	s.mu.Lock()
	epoch, released := s.epoch, s.released
	normalized, ok := s.store.normalized[text]
	s.mu.Unlock()
	if ok && !released {
		return normalized
	}
	if s.work != nil {
		s.work.normalizeBytes.Add(uint64(len(text)))
	}
	normalized = normalize.ForDLP(text)
	if released {
		return normalized
	}
	s.mu.Lock()
	if s.released || s.epoch != epoch {
		s.mu.Unlock()
		return normalized
	}
	before := s.store.retainedBytes
	_, existed := s.store.normalized[text]
	if !existed {
		retainKey := text
		retainVal := normalized
		if s.streamScoped && len(retainKey) <= streamSharedMaxKeyBytes {
			retainKey = strings.Clone(retainKey)
			if retainVal == text {
				retainVal = retainKey
			}
		}
		s.store.retainNormalized(retainKey, retainVal)
		if s.streamScoped && len(retainKey) > streamSharedMaxKeyBytes {
			if _, added := s.store.normalized[retainKey]; added {
				s.ephemeralNorms = append(s.ephemeralNorms, ephemeralNormEntry{key: retainKey, cost: s.store.retainedBytes - before})
			}
		}
	}
	if cached, retained := s.store.normalized[text]; retained {
		normalized = cached
	}
	s.mu.Unlock()
	return normalized
}

type memoDecode struct {
	views              []decodedResult
	sources            *keywordDecodeSources
	knownSteps         []knownPrefixStep
	issue              compressionIssue
	complete           bool
	resumed            bool
	knownOnlyBranch    bool
	sourceSensitive    bool
	compressionTouched bool
}

// markIncomplete records a bound reached outside the fixpoint decoder. A nil
// memo has no scan to mark; callers that need the signal pass a memo.
func (m *decodingMemo) markIncomplete() {
	if m != nil {
		m.incomplete = true
	}
}

// decodeRunFeedsReassembly reports whether this decode's views still need
// reassembly. A resumed known-prefix walk that finishes has spent the
// candidate cap and then completed on transferred slots, so the cap refusal
// is gone and those views have to be inspected. An unfinished resume keeps
// the refusal, which already decides the scan.
func decodeRunFeedsReassembly(complete, inbound, resumed bool) bool {
	return (complete || inbound) && (!resumed || complete)
}

// inspectionIncomplete reports a stopped walk or a bound that left unread work.
func (m *decodingMemo) inspectionIncomplete() bool {
	return m != nil && (m.decodeStopped || m.inspectionLimitReached())
}

func (m *decodingMemo) inspectionLimitReached() bool {
	return m != nil && (m.incomplete || (!m.inbound || !m.urlAccounting) && m.compressionIssue.refuses(m.scanCtx))
}

func (m *decodingMemo) urlInspectionResult() Result {
	if m != nil && m.decodeStopped && !m.inspectionLimitReached() {
		return Result{Allowed: false, Reason: "request context cancelled", Scanner: ScannerContext, Hint: HintForScanner(ScannerContext)}
	}
	if m == nil {
		return urlInspectionLimitResult(compressionIssue{})
	}
	return urlInspectionLimitResult(m.compressionIssue)
}

// decodeHTML is decodeHTMLEntities that records a chain left undecoded at the
// pass limit.
func (m *decodingMemo) decodeHTML(text string) string {
	decoded, converged := decodeHTMLEntitiesChecked(text)
	decoded = m.rememberGraphTransform(text, decoded, assembledPayloadHTML)
	m.reassemblyDerive(text, decoded)
	if !converged {
		m.markIncomplete()
	}
	return decoded
}

func (m *decodingMemo) decode(text string, includeURL bool) []decodedResult {
	return m.decodeWithRun(text, includeURL, nil)
}

func (m *decodingMemo) decodeWithRun(text string, includeURL bool, run *decodedRun) []decodedResult {
	if m != nil && m.minimumDecodedBytes > 0 && !cardDecodeMayFit(text, m.minimumDecodedBytes) {
		return nil
	}
	return m.decodeRun(text, includeURL, 0, 0, run)
}

func (m *decodingMemo) decodeKnownSecret(text string, minimum int) []decodedResult {
	return m.decodeMode(text, true, minimum)
}

// The two required walks each had the active candidate allowance. Transfer only
// unused base slots to its paired prefix walk, without adding work capacity
// or changing the separate recursive byte allowances. An earlier incomplete
// scan cannot lend credit and is never cleared by the continuation.
func (m *decodingMemo) decodeKnownSecretWithBase(text string, minimum int, base []decodedResult) []decodedResult {
	return m.decodeKnownSecretRun(text, minimum, base, nil)
}

// decodeKnownSecretRun is decodeKnownSecretWithBase that can replay an
// earlier run of the same key; see decodedRun.
func (m *decodingMemo) decodeKnownSecretRun(text string, minimum int, base []decodedResult, run *decodedRun) []decodedResult {
	return m.decodeKnownSecretRunAfterBase(text, minimum, base, run, nil)
}

func (m *decodingMemo) decodeKnownSecretRunAfterBase(text string, minimum int, base []decodedResult, run, baseRun *decodedRun) []decodedResult {
	credit := 0
	// Keyword provenance has its own active candidate-node budget. The
	// prefix continuation does not carry that source graph, so transferring
	// slots would clear a refusal without inspecting required source context.
	if m != nil && !m.inbound && !m.inspectionIncomplete() && !m.keywordMode {
		credit = max(0, m.limits().candidates-len(base))
	}
	return m.decodeRunAfterBase(text, true, minimum, credit, run, baseRun)
}

func (m *decodingMemo) decodeMode(text string, includeURL bool, minPrefix int) []decodedResult {
	return m.decodeModeWithCredit(text, includeURL, minPrefix, 0)
}

func (m *decodingMemo) decodeModeWithCredit(text string, includeURL bool, minPrefix, credit int) []decodedResult {
	return m.decodeRun(text, includeURL, minPrefix, credit, nil)
}

// decodedRun is one caller's result of an ordinary memo decode. A caller that
// needs the same decode again inside one scan hands it back through
// decodeAgain instead of holding a separate cache: the memo then performs the
// repeated call's own bookkeeping (incomplete flag, retention attempt and
// reassembly observation) and skips only the recomputation. A run whose key
// no longer matches the memo's current direction or accounting is ignored.
type decodedRun struct {
	key decodingMemoKey
	memoDecode
	set bool
}

func (r *decodedRun) matches(key decodingMemoKey) bool {
	return r != nil && r.set && r.key == key
}

func (r *decodedRun) record(key decodingMemoKey, result memoDecode, ctx context.Context) {
	if r != nil && !scanContextDone(ctx) {
		*r = decodedRun{key: key, memoDecode: result, set: true}
	}
}

func (m *decodingMemo) recordDecode(result memoDecode) {
	if !result.complete {
		// A canceled walk read no further content. Keep an earlier bound, but
		// do not invent a content-limit finding from the interruption itself.
		if m.terminalCanceled() {
			m.decodeStopped = true
		} else {
			m.incomplete = true
		}
	}
	if result.issue.kind != "" {
		m.compressionIssue.record(result.issue)
	}
	if result.compressionTouched || result.sourceSensitive || result.issue.kind != "" {
		markCleanScanCompressionTouched(m.scanCtx)
	}
}

// decodeOnce is decode(text, true) that also returns the run for a later
// decodeAgain.
func (m *decodingMemo) decodeOnce(text string) ([]decodedResult, decodedRun) {
	var run decodedRun
	views := m.decodeRun(text, true, 0, 0, &run)
	return views, run
}

// decodeAgain returns exactly what decode(text, true) returns now.
func (m *decodingMemo) decodeAgain(text string, run decodedRun) []decodedResult {
	return m.decodeRun(text, true, 0, 0, &run)
}

func (m *decodingMemo) decodeRun(text string, includeURL bool, minPrefix, credit int, run *decodedRun) []decodedResult {
	return m.decodeRunAfterBase(text, includeURL, minPrefix, credit, run, nil)
}

func (m *decodingMemo) decodeRunAfterBase(text string, includeURL bool, minPrefix, credit int, run, base *decodedRun) []decodedResult {
	if m != nil && m.inert != nil && !m.keywordMode && len(text) < m.inertTextLen && m.scanCtx != nil && m.inert.inert(m.scanCtx, text) {
		return nil
	}
	// A prior run is consumed once; record replaces it with this call's run.
	prior := decodedRun{}
	if run != nil {
		prior = *run
		run.set = false
	}
	var mode decodeBudgetMode
	if m != nil {
		// Card-only outbound passes retain inbound accounting, but their work
		// stops must not create a new outbound refusal. The enclosing text scan
		// owns direction; standalone decode memos use their explicit inbound bit.
		source := compressionSourceFrom(m.scanCtx)
		if source.sourceText() == "" {
			source = m.compressionSource
		}
		mode = decodeBudgetMode{ctx: m.scanCtx, compressionSource: source, inbound: m.inbound, reportWorkLimits: m.inbound && !m.urlAccounting && (m.reassemblyPlan == nil && !m.readableOnly || m.reassemblyInbound)}
		if minPrefix > 0 && !m.inbound {
			mode.knownCredit = max(0, min(credit, m.limits().candidates))
		}
	}
	if m != nil && m.keywordMode && minPrefix == 0 {
		key := decodingMemoKey{requestBody: requestBodyDecode(mode.ctx), text: text, compressionSource: mode.compressionSource, includeURL: includeURL, minPrefix: minPrefix, knownCredit: mode.knownCredit, inbound: m.inbound, keyword: true, reportWorkLimits: mode.reportWorkLimits, uploadCompression: httpUploadCompressionFrom(mode.ctx)}
		if cached, ok := m.findDecode(key); ok {
			if cached.sources != nil {
				cached.sources.bindParents(text, m.keywordSources[text])
			}
			m.recordDecode(cached)
			if decodeRunFeedsReassembly(cached.complete, m.inbound, cached.resumed) && m.textualView(text) && !m.isTextRoot(text) {
				m.observeDecodedRecipe(key, cached.views, true)
			}
			return cached.views
		}
		sources := newKeywordDecodeSources(text)
		sources.budget = m.keywordBudgetForScan()
		if parents := m.keywordSources[text]; len(parents) > 0 {
			sources.bindParents(text, parents)
		}
		entry := memoDecode{sources: sources}
		mode.issue = &entry.issue
		mode.compressionSourceUsed = &entry.sourceSensitive
		mode.compressionTouched = &entry.compressionTouched
		entry.views, entry.complete = decodeEncodingsForScan(text, includeURL, minPrefix, mode, sources)
		if !scanContextDone(mode.ctx) {
			m.retainDecodeResult(key, entry)
		}
		views, complete := entry.views, entry.complete
		if m.keywordSources == nil {
			m.keywordSources = make(map[string][]*keywordDecodeSource)
		}
		for _, d := range views {
			if d.source != nil {
				m.keywordSources[d.text] = append(m.keywordSources[d.text], d.source)
				if normalized := m.normalizeUntracked(d.text); normalized != d.text {
					m.keywordSources[normalized] = append(m.keywordSources[normalized], d.source)
				}
			}
		}
		m.recordDecode(entry)
		if complete || m.inbound {
			_, retained := m.findDecode(key)
			m.observeDecodedRecipe(key, views, retained)
		}
		return views
	}
	if m == nil {
		decoded, _ := decodeEncodingsFixpointMode(text, includeURL, minPrefix)
		return decoded
	}
	key := decodingMemoKey{requestBody: requestBodyDecode(mode.ctx), text: text, compressionSource: mode.compressionSource, includeURL: includeURL, minPrefix: minPrefix, knownCredit: mode.knownCredit, inbound: m.inbound, reportWorkLimits: mode.reportWorkLimits, uploadCompression: httpUploadCompressionFrom(mode.ctx)}
	if minPrefix == 0 && key.compressionSource == nil && key.uploadCompression == nil {
		key.knownMinimum = m.knownPrefixMinimum
	}
	if m.shared != nil {
		result, retained := m.shared.decodeDetailedAfterWithArena(mode.ctx, key, &prior, base, m.arenaAllowed)
		run.record(key, result, mode.ctx)
		m.recordDecode(result)
		if decodeRunFeedsReassembly(result.complete, m.inbound, result.resumed) &&
			(len(result.views) > 0 || m.reassemblyDeferred || m.reassemblyPlan == nil || len(text) >= m.reassemblyPlan.assembled.nestedMinimum) {
			kind, _ := m.viewKind(text)
			previous, observed := m.reassemblyDecoded[key]
			if !observed || !previous.textual() && kind.textual() {
				m.observeDecodedRecipe(key, result.views, retained)
				if m.replayPayload(text) == nil && (observed || len(m.reassemblyDecoded) < maxDecodeCandidates && len(text) <= maxDecodeTotalBytes-m.reassemblyDecodedBytes) {
					if m.reassemblyDecoded == nil {
						m.reassemblyDecoded = make(map[decodingMemoKey]assembledViewKind)
					}
					m.reassemblyDecoded[key] = kind
					if !observed {
						m.reassemblyDecodedBytes += len(text)
					}
				}
			}
		}
		return result.views
	}
	if cached, ok := m.findDecode(key); ok {
		run.record(key, cached, mode.ctx)
		m.recordDecode(cached)
		if decodeRunFeedsReassembly(cached.complete, m.inbound, cached.resumed) && m.textualView(text) && !m.isTextRoot(text) {
			m.observeDecodedRecipe(key, cached.views, true)
		}
		return cached.views
	}
	var result memoDecode
	if prior.matches(key) {
		result = prior.memoDecode
	} else if m.receiptDecodes != nil {
		result, _ = m.receiptDecodes.decodeDetailedAfter(mode.ctx, key, nil, base)
	} else if key.knownMinimum == 0 && (key.compressionSource != nil || key.uploadCompression != nil || mode.compression != nil || mode.skipCompression) {
		// Compression-aware decode keeps the caller's exact mode and the
		// canonical walk; no known-prefix delta applies.
		mode.knownResumed = &result.resumed
		mode.issue = &result.issue
		mode.compressionSourceUsed = &result.sourceSensitive
		mode.compressionTouched = &result.compressionTouched
		views, complete := decodeEncodingsForScan(text, includeURL, minPrefix, mode, nil)
		result.views = slices.Clip(views)
		result.complete = complete
		result.knownOnlyBranch = !complete || len(views) >= m.limits().candidates
	} else {
		result = evaluateDecodeAfterBase(mode.ctx, key, base)
	}
	run.record(key, result, mode.ctx)
	m.recordDecode(result)
	if !scanContextDone(mode.ctx) {
		m.retainDecodeResult(key, result)
	}
	_, retained := m.findDecode(key)
	// An unfinished resume keeps the candidate-cap refusal, which already
	// decides this scan. A resume that finishes has cleared that refusal, so
	// its views join reassembly. Inbound keeps its partial-view contract.
	if decodeRunFeedsReassembly(result.complete, m.inbound, result.resumed) {
		m.observeDecodedRecipe(key, result.views, retained)
	}
	return result.views
}

func (m *decodingMemo) retainDecode(key decodingMemoKey, decoded []decodedResult, complete bool) {
	m.retainDecodeResult(key, memoDecode{views: slices.Clip(decoded), complete: complete, knownOnlyBranch: key.knownMinimum != 0})
}

// A decode that never tests an archive carrier boundary is independent of
// its enclosing text. Share it across roots and charge only the decoded input.
func (m *decodingMemo) findDecode(key decodingMemoKey) (memoDecode, bool) {
	if cached, ok := m.views[key]; ok || key.compressionSource == nil {
		return cached, ok
	}
	key.compressionSource = nil
	cached, ok := m.views[key]
	return cached, ok && !cached.sourceSensitive
}

func (m *decodingMemo) retainDecodeResult(key decodingMemoKey, result memoDecode) {
	if !result.sourceSensitive {
		key.compressionSource = nil
	}
	// Two scans sharing a store can both miss a key and both retain it. The
	// map keeps one entry, so only the first may charge the budget.
	if _, ok := m.views[key]; ok {
		return
	}
	if key.text == "" || len(m.views)+len(m.normalized) >= maxDecodeCandidates {
		return
	}
	remaining := m.generalRetentionRemaining()
	cost := len(key.text) + len(result.knownSteps)*knownPrefixStepSize
	if source := key.compressionSource.sourceText(); source != key.text {
		cost += len(source)
	}
	if cost > remaining {
		return
	}
	for _, view := range result.views {
		if len(view.text) > remaining-cost {
			return
		}
		cost += len(view.text)
	}
	if m.views == nil {
		m.views = make(map[decodingMemoKey]memoDecode)
	}
	m.views[key] = result
	m.retainedBytes += cost
}

// normalizationRun borrows one pure transform during a synchronous pair of
// pattern checks. It owns no graph and never enters a retained memo or cache.
type normalizationRun struct {
	source, normalized string
	lowered            dlpLoweredBytes
	folded             asciiFoldedInput
	set, loweredReady  bool
}

// normalize preserves each call's exact input and normalization depth. A
// normalized output is not treated as already normalized on a later call.
func (m *decodingMemo) normalize(text string) string {
	return m.normalizeWithRun(text, nil)
}

// normalizeWithRun repeats retention and ancestry bookkeeping even when the
// exact same source's pure normalization is already available to this caller.
func (m *decodingMemo) normalizeWithRun(text string, run *normalizationRun) string {
	var normalized string
	if run != nil && run.set && run.source == text && (m == nil || m.shared == nil) {
		normalized = run.normalized
		if m != nil {
			m.retainNormalized(text, normalized)
		}
	} else {
		normalized = m.normalizeUntracked(text)
		if run != nil {
			*run = normalizationRun{source: text, normalized: normalized, set: true}
		}
	}
	m.observeNormalization(text, normalized)
	return normalized
}

// observeNormalization applies ancestry bookkeeping when another matcher
// already has the normalized bytes.
func (m *decodingMemo) observeNormalization(text, normalized string) {
	if m == nil {
		return
	}
	if m.cardText || !m.normalizedRetained(text) {
		operation := assembledPayloadNormalize
		if m.cardText {
			operation = assembledPayloadCardNormalize
		}
		m.replayTransformUnretained(text, normalized, operation)
	}
	m.reassemblyDerive(text, normalized)
}

// normalizeUntracked records no terminal ancestry. A decoded view's kind is
// set only after its decode completes; deriving before then would give a
// decoder view's normalization the text kind.
func (m *decodingMemo) normalizeUntracked(text string) string {
	if m != nil && m.cardText {
		return m.normalizeCard(text)
	}
	if m == nil {
		return normalize.ForDLP(text)
	}
	if m.shared != nil {
		return m.shared.normalize(text)
	}
	if m.receiptDecodes != nil {
		return m.receiptDecodes.normalizeReceipt(text)
	}
	if normalized, ok := m.normalized[text]; ok {
		return normalized
	}
	normalized := normalize.ForDLP(text)
	m.retainNormalized(text, normalized)
	return normalized
}

func (m *decodingMemo) retainNormalized(text, normalized string) {
	if _, ok := m.normalized[text]; ok {
		return
	}
	if text == "" || len(m.views)+len(m.normalized) >= maxDecodeCandidates {
		return
	}
	remaining := m.generalRetentionRemaining()
	if len(text) > remaining || len(normalized) > remaining-len(text) {
		return
	}
	if m.normalized == nil {
		if m.receiptCards {
			m.normalized, _ = receiptNormalizedPool.Get().(map[string]string)
		}
		if m.normalized == nil {
			m.normalized = make(map[string]string)
		}
	}
	m.normalized[text] = normalized
	m.retainedBytes += len(text) + len(normalized)
}

// matchDecoded runs the configured patterns over a decoded candidate, and
// matchDecodedCore the core floor. The fixpoint walk and per-segment decoding
// often reach the same candidate more than once in one scan (padded and raw
// base64 of the same bytes, the same segment in several views); every repeat
// returns the first call's matches, in the same order and multiplicity, as a
// fresh slice the caller may filter.
func (m *decodingMemo) matchDecoded(sc *Scanner, text, encoding string) []TextDLPMatch {
	return m.matchDecodedKey(decodedMatchKey{scanner: sc, text: text, encoding: encoding})
}

// matchDecodedFor returns patterns.selectMatches of matchDecoded. A card-only
// scan reuses a cached result for every configured pattern when one exists,
// and otherwise runs only the card rules: the same rules, in the same order,
// select the same matches.
func (m *decodingMemo) matchDecodedFor(sc *Scanner, text, encoding string, patterns textDLPPatternSet) []TextDLPMatch {
	return m.matchDecodedForWithNormalization(sc, text, encoding, patterns, nil)
}

func (m *decodingMemo) matchDecodedForWithNormalization(sc *Scanner, text, encoding string, patterns textDLPPatternSet, run *normalizationRun) []TextDLPMatch {
	full := decodedMatchKey{scanner: sc, text: text, encoding: encoding, cardSource: m != nil && m.cardSource, joinedRequests: m != nil && m.joinedRequests}
	if patterns != textDLPCardPatterns {
		return patterns.selectMatches(m.matchDecodedKeyWithNormalization(full, run))
	}
	if cached, ok := m.cachedDecodedMatches(full); ok && !m.keywordMode && !m.cardText {
		return patterns.selectMatches(cached)
	}
	card := full
	card.cardOnly = true
	return patterns.selectMatches(m.matchDecodedKeyWithNormalization(card, run))
}

// cachedDecodedMatches returns a copy of a retained result without computing.
func (m *decodingMemo) cachedDecodedMatches(key decodedMatchKey) ([]TextDLPMatch, bool) {
	if m == nil {
		return nil, false
	}
	cacheKey := key.cacheKey()
	if m.shared != nil {
		m.shared.mu.Lock()
		defer m.shared.mu.Unlock()
		cached, ok := m.shared.store.decodedMatches[cacheKey]
		return slices.Clone(cached), ok
	}
	cached, ok := m.decodedMatches[cacheKey]
	return slices.Clone(cached), ok
}

func (m *decodingMemo) matchDecodedCore(sc *Scanner, text, encoding string) []TextDLPMatch {
	return m.matchDecodedKey(decodedMatchKey{scanner: sc, text: text, encoding: encoding, core: true})
}

func (m *decodingMemo) matchDecodedKey(key decodedMatchKey) []TextDLPMatch {
	return m.matchDecodedKeyWithNormalization(key, nil)
}

func (m *decodingMemo) matchDecodedKeyWithNormalization(key decodedMatchKey, run *normalizationRun) []TextDLPMatch {
	key.cardSource = !key.core && m != nil && m.cardSource
	key.joinedRequests = m != nil && m.joinedRequests
	if key.cardOnly {
		var normalized string
		if m != nil && m.cardText {
			normalized = m.normalizeWithRun(key.text, nil)
		} else {
			normalized = m.normalizeCard(key.text)
		}
		// Card-only matching uses its compiled card indices. The byte
		// summary is used only by the general pattern prefilter.
		return key.match(normalized, nil, m)
	}

	if m != nil && m.keywordMode && !key.core {
		normalized := m.normalizeWithRun(key.text, run)
		var lowered dlpLoweredBytes
		lowered.add(normalized)
		patterns := textDLPAllPatterns
		if key.cardOnly {
			patterns = textDLPCardPatterns
		}
		return key.scanner.matchDLPPatternsLoweredWithDecodes(normalized, key.encoding, key.text, &lowered, patterns, m)
	}
	if m == nil {
		normalized := normalize.ForDLP(key.text)
		var lowered dlpLoweredBytes
		lowered.add(normalized)
		return key.match(normalized, &lowered, nil)
	}
	// A joined view's AWS decision also depends on where its pieces meet.
	// The content-only cache cannot answer for those piece boundaries.
	if m.awsJoinSource != "" {
		normalized := m.normalizeWithRun(key.text, run)
		var lowered dlpLoweredBytes
		lowered.add(normalized)
		return key.match(normalized, &lowered, m)
	}
	if m.shared != nil {
		return m.shared.matchDecoded(key, m)
	}
	if m.receiptDecodes != nil {
		key.receiptCards = m.receiptCards
		return m.receiptDecodes.matchDecoded(key, m)
	}
	cacheKey := key.cacheKey()
	if cached, ok := m.decodedMatches[cacheKey]; ok {
		return slices.Clone(cached)
	}
	normalized := m.normalizeWithRun(key.text, run)
	var lowered dlpLoweredBytes
	if run != nil {
		if !run.loweredReady {
			run.lowered.add(normalized)
			run.lowered.preparedASCII = &run.folded
			run.loweredReady = true
		}
		lowered = run.lowered
	} else if m.receiptCards && len(normalized) <= maxShortDecodedMatchBytes {
		lowered = m.loweredForShortDecode(normalized)
	} else {
		lowered.add(normalized)
	}
	urlWork := m.urlCardWork
	matches := key.match(normalized, &lowered, m)
	if m.terminalCanceled() || m.urlCardWork != urlWork {
		return matches
	}
	m.retainDecodedMatchesAt(cacheKey, matches)
	return slices.Clone(matches)
}

// textDLPMatchSize is the storage one retained match slot takes in its slice.
// Rule strings are shared with the scanner. Generated view labels are charged
// separately when retaining results.
var textDLPMatchSize = int(reflect.TypeFor[TextDLPMatch]().Size())

// decodedMatchReserve is the part of the scan's existing retention allowance
// that only pattern results may fill. Every entry's key has a fixed charge, so
// a full table of match-free results fits in it; whole-message transforms
// retained for reassembly can no longer starve the table. Results with matches
// charge their slots and labels on top and may also draw on the rest of the
// allowance. The allowance itself is unchanged: other retention sees the
// reserve as already spent until the results use it. As for every retained
// map in this memo, the charge counts entry contents, not the map's own
// runtime storage, which the entry limit bounds.
// Candidates shorter than decodedMatchMinRetain may fill only half of the
// table's existing entry limit, keeping the rest for long candidates whose
// repeated matching costs far more. A result never depends on whether it was
// retained.
const decodedMatchMinRetain = 256

var decodedMatchReserve = maxDecodeCandidates * (decodedMatchEntrySize + 32)

// generalRetentionRemaining is what non-result retention may still charge.
func (m *decodingMemo) generalRetentionRemaining() int {
	return maxDecodeTotalBytes - m.retainedBytes - max(0, decodedMatchReserve-m.decodedMatchesBytes)
}

func (m *decodingMemo) retainDecodedMatches(key decodedMatchKey, matches []TextDLPMatch) {
	m.retainDecodedMatchesAt(key.cacheKey(), matches)
}

func (m *decodingMemo) retainDecodedMatchesAt(key decodedMatchCacheKey, matches []TextDLPMatch) {
	if _, ok := m.decodedMatches[key]; ok {
		return
	}
	// The retained slice holds its whole backing array, spare capacity included.
	cost := decodedMatchEntrySize + len(key.encoding) + cap(matches)*textDLPMatchSize
	for _, match := range matches[:cap(matches)] {
		cost += len(match.span.ViewLabel)
	}
	if key.length == 0 || key.length < decodedMatchMinRetain && len(m.decodedMatches) >= maxDecodeCandidates/2 || len(m.decodedMatches) >= maxDecodeCandidates || cost > maxDecodeTotalBytes-m.decodedMatchesBytes || cost > maxDecodeTotalBytes-m.retainedBytes {
		return
	}
	if m.decodedMatches == nil {
		if m.receiptCards {
			m.decodedMatches, _ = receiptDecodedMatchesPool.Get().(map[decodedMatchCacheKey][]TextDLPMatch)
		}
		if m.decodedMatches == nil {
			m.decodedMatches = make(map[decodedMatchCacheKey][]TextDLPMatch)
		}
	}
	m.decodedMatches[key] = matches
	m.decodedMatchesBytes += cost
	m.retainedBytes += cost
}

func (m *decodingMemo) keywordBudgetForScan() *keywordWorkBudget {
	if m.keywordBudget == nil {
		m.keywordBudget = &keywordWorkBudget{ctx: m.scanCtx}
	}
	return m.keywordBudget
}

// Binary codecs in the text fixpoint emit at most six bits per source byte
// (RFC 4648). Textual escapes and Unicode transformations retain their normal
// walk; this screen applies only to short ASCII binary carriers. Raw card
// matching runs separately, before any decoding.
func cardDecodeMayFit(text string, minimum int) bool {
	if len(text) >= (minimum*8+5)/6 || strings.ContainsAny(text, "%+&\\=") {
		return true
	}
	for i := range len(text) {
		if text[i] >= 0x80 {
			return true
		}
	}
	return false
}

// receiptGrammarMatch reuses the context-independent result of matching one
// immutable shape against an exact decoded window. The caller still derives
// the window and runs the admission, lane, and allowance logic for its own
// candidate. A cache miss (including one caused by the bound) uses the same
// grammar evaluation.
func (s *sharedDecodes) receiptGrammarMatch(shape *assembledShape, data []byte) bool {
	if s == nil {
		return shape.matchGrammar(data)
	}
	s.mu.Lock()
	epoch, released := s.epoch, s.released
	result, ok := s.receiptGrammar[shape][string(data)]
	s.mu.Unlock()
	if ok && !released {
		return result
	}
	result = shape.matchGrammar(data)
	if released {
		return result
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.released || s.epoch != epoch {
		return result
	}
	const entryOverhead = 32
	cost := len(data) + entryOverhead
	if cost <= maxDecodeTotalBytes-s.receiptGrammarBytes {
		if s.receiptGrammar == nil {
			s.receiptGrammar = make(map[*assembledShape]map[string]bool)
		}
		table := s.receiptGrammar[shape]
		if table == nil {
			table = make(map[string]bool)
			s.receiptGrammar[shape] = table
		}
		if _, ok := table[string(data)]; !ok {
			table[string(data)] = result
			s.receiptGrammarBytes += cost
		}
	}
	return result
}

// normalizeCard borrows only existing DLP normalization output. Line and
// table delimiters need the distinct card projection. Never add a cache entry
// or transfer a scan's accounting, ancestry or results to another pass.
func (m *decodingMemo) normalizeCard(text string) string {
	if m != nil && m.shared != nil && len(text) >= 256 && !strings.ContainsAny(text, "\r\n\t") {
		shared := m.shared
		shared.mu.Lock()
		normalized, ok := shared.store.normalized[text]
		shared.mu.Unlock()
		if ok {
			return normalized
		}
	}
	return normalize.ForCardText(text)
}
