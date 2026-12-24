// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"context"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/luckyPipewrench/pipelock/internal/carddlp"
)

// A text scan decodes every delimited segment of ten or more bytes with each
// codec and recursively decodes the results. Ordinary segments (field names,
// hostnames, identifiers) decode to a few arbitrary bytes that cannot match
// anything. inertSegments answers that question from the segment's symbols, so a
// scan can treat such a segment as having no decoded views. inertVerdicts
// remembers the answers, because one scan visits a segment in several passes.
//
// The answer is exact for verdicts and it also leaves work accounting alone,
// because only texts below inertSegmentTextLimit use it: they cannot reach a
// decode or assembly budget either way.
type inertSegments struct {
	s          *Scanner
	plan       *receiptFragmentPlan
	hasSecrets bool
	knownMin   int
	screens    sync.Pool // of *inertViewScan
	cards      sync.Pool // of *inertViewScan, for the card class alone
	lazy       sync.Pool // of *lazyDFAs
	lanes      laneStreamSet

	offered     atomic.Int64 // bytes of text offered to the proof for large texts
	prepareOnce sync.Once

	segmentsOnce sync.Once
	segmentPlan  *segmentPlan // nil when segmentScreen cannot cover this scanner
	segments     sync.Pool    // of *segmentScreen
}

const (
	inertSegmentTextLimit = assembledDeltaMinBytes
	// These tags are outside the codec tags the fragment prover uses.
	inertSegmentCacheTag = 0xf0
	inertURLCacheTag     = 0xf1 // to 0xf4, by policy bits
	inertSegmentNo       = -1
	// inertVerdictLimit bounds one local store; a long stream shares one.
	inertVerdictLimit = 4096
)

// inertVerdicts answers inert questions for one scan and remembers them.
//
// Its reach is deliberate. How long a scan takes must not tell one requester
// what another sent (cleanScanMemo), so ordinary scans keep verdicts only for
// themselves, or for the message whose scans already share one decode store.
// Receipt scans read text this process produced and already share a
// generation-wide cache, so they use that one.
type inertVerdicts struct {
	c      *inertSegments
	shared *receiptDecodeCache // set for receipt scans only
	// near, when set, repeats shared's answers without hashing for one search.
	// Its owner uses it from one goroutine.
	near map[inertVerdictKey]bool

	mu    sync.Mutex
	local map[inertVerdictKey]bool
	limit int // inertVerdictLimit when zero
	// copies is set when a verdict outlives the text it is about, which can be a
	// small part of a large one.
	copies bool
}

type inertVerdictKey struct {
	tag  byte
	text string
}

// newInertVerdicts returns the store for a scan of text, or nil when this
// scanner or text does not qualify.
func (s *Scanner) newInertVerdicts(text string, receipt bool, message *sharedDecodes) *inertVerdicts {
	c := s.inertSegmentsFor(text)
	if c == nil || receipt && c.plan.canaries != nil {
		return nil
	}
	if receipt {
		return &inertVerdicts{c: c, shared: &c.plan.decodeCache}
	}
	if message == nil {
		return &inertVerdicts{c: c}
	}
	message.mu.Lock()
	defer message.mu.Unlock()
	if message.released {
		return &inertVerdicts{c: c}
	}
	if message.inertVerdicts == nil || message.inertVerdicts.c != c { // another scanner generation
		message.inertVerdicts = &inertVerdicts{c: c}
	}
	return message.inertVerdicts
}

// remembered returns the verdict for text, running prove when there is none.
// A proof whose context ended says nothing and is not remembered.
func (v *inertVerdicts) remembered(ctx context.Context, tag byte, text string, prove func() bool) (verdict bool) {
	if v.near != nil {
		key := inertVerdictKey{tag, text}
		if verdict, ok := v.near[key]; ok {
			return verdict
		}
		defer func() {
			if ctx.Err() == nil {
				v.near[key] = verdict
			}
		}()
	}
	if v.shared != nil {
		key := v.shared.digest(tag, text, false)
		if entry, ok := v.shared.lookup(key); ok {
			return entry.bytes != inertSegmentNo
		}
		verdict := prove()
		if ctx.Err() != nil {
			return false
		}
		entry := receiptDecodeCacheEntry{}
		if !verdict {
			entry.bytes = inertSegmentNo
		}
		v.shared.put(key, entry)
		return verdict
	}
	key := inertVerdictKey{tag, text}
	v.mu.Lock()
	held, ok := v.local[key]
	v.mu.Unlock()
	if ok {
		return held
	}
	verdict = prove()
	if ctx.Err() != nil {
		return false
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.local == nil {
		v.local = make(map[inertVerdictKey]bool)
	}
	if len(v.local) < max(v.limit, inertVerdictLimit) {
		if v.copies {
			key.text = strings.Clone(text)
		}
		v.local[key] = verdict
	}
	return verdict
}

// inertSegmentsFor returns the screen for scans of text, or nil when this
// scanner or text does not qualify.
func (s *Scanner) inertSegmentsFor(text string) *inertSegments {
	if s == nil || len(text) >= inertSegmentTextLimit {
		return nil
	}
	s.inertSegmentsOnce.Do(func() {
		plan := s.getReceiptFragmentPlan()
		if !plan.eligible {
			return
		}
		hasSecrets, knownMin := s.knownSecretMinimum()
		segments := &inertSegments{s: s, plan: plan, hasSecrets: hasSecrets, knownMin: knownMin}
		segments.screens.New = func() any { return s.newInertViewScan(plan, hasSecrets, knownMin, s.seedEnabled) }
		segments.cards.New = func() any {
			screen := s.newInertViewScan(plan, false, 0, false)
			screen.cardsOnly, screen.uncharged = true, true
			return screen
		}
		s.inertSegments = segments
	})
	return s.inertSegments
}

// knownSecretMinimum reports whether known secrets are loaded and the shortest
// decoded prefix that known-value recovery keeps, or zero when it is off. The proofs
// take canary tokens for known secrets, which are looked for in more places.
func (s *Scanner) knownSecretMinimum() (hasSecrets bool, minimum int) {
	if len(s.envSecrets) == 0 && len(s.fileSecrets) == 0 && len(s.canaryTokens) == 0 {
		return false, 0
	}
	minimum = min(minKnownSecretSubstringLen, s.minEnvSecretLen)
	if minimum <= 0 || minimum > minKnownSecretSubstringLen {
		minimum = 0
	}
	return true, minimum
}

// inert reports whether decoding segment, however deeply and with or without
// known-value recovery, produces no view that any detector could match, and
// whether terminal reassembly of the segment itself is empty too.
//
// Most segments are proved from their symbols. The rest go through the fragment
// prover's concrete proof, which runs the real decoder and detectors once; a
// scan otherwise repeats that for every pass that visits the segment.
func (v *inertVerdicts) inert(ctx context.Context, segment string) bool {
	if v == nil || len(segment) > inertViewMaxBytes {
		return false
	}
	return v.remembered(ctx, inertSegmentCacheTag, segment, func() bool { return v.proveInert(ctx, segment) })
}

func (v *inertVerdicts) proveInert(ctx context.Context, segment string) bool {
	c := v.c
	screen, _ := c.screens.Get().(*inertViewScan)
	inert := screen.provesCarrier(segment)
	c.screens.Put(screen)
	if !inert {
		_, _, _, inert = c.s.verifyConcreteDecodeCandidateClean(ctx, c.plan, segment, c.hasSecrets, c.knownMin, c.s.seedEnabled)
	}
	return inert
}

// provesCarrier proves that a segment of ordinary text has no decoded view to
// match. Unlike inert it says nothing about the segment's own characters, which
// the caller matches as text.
func (v *inertViewScan) provesCarrier(segment string) bool {
	return v.provesCarrierViews(segment, true)
}

// URL subsequences consume decoded views only. Text segments also enter
// terminal reassembly as roots, so their own spelling must be checked too.
func (v *inertViewScan) provesCarrierViews(segment string, reassemble bool) bool {
	v.reset()
	if len(segment) > inertViewMaxBytes || v.plan.minNormalizedMatchLen <= 0 || v.hasSecrets && v.knownMin <= 0 {
		return false
	}
	// The symbols outlive the recursion below, so they use the deepest level's
	// storage, which no proof of a view this short reaches.
	symbols := v.scratch[inertViewMaxDepth-1].symbols[:0]
	view := []byte(segment)
	var triggers inertTriggers
	digits := 0
	for i, b := range view {
		class := inertByteClass[b]
		if class&inertHighBit != 0 {
			return false
		}
		if class&inertSymbol != 0 {
			symbols = append(symbols, b)
		}
		if class&inertDigit != 0 {
			digits++
		}
		triggers.hexLetter = triggers.hexLetter || class&inertHexLetter != 0
		if class&inertTrigger != 0 && triggers.note(view, i) {
			return false
		}
	}
	// '+' reads as a space in one more text view, which needs matching.
	if triggers.plus || decodedViewIsWrapper(view) ||
		digits >= minDecimalCodeRun && (hasUniformByteGlueRun(segment) || hasTextEncoding(segment)) ||
		!v.carriesNoWrapper(segment) || reassemble && v.admits(segment) {
		return false
	}
	v.pending++ // the segment itself
	return v.leadingRunsInert(segment, triggers) && v.inertSymbols(view, symbols, triggers, 0)
}

// leadingRunsInert proves what known-value recovery reads from the segment
// before its first byte outside each codec's alphabet.
func (v *inertViewScan) leadingRunsInert(segment string, triggers inertTriggers) bool {
	if !v.hasSecrets {
		return true
	}
	for codec := inertHex; codec < inertCodecs; codec++ {
		if codec == inertBase64URL && !triggers.plusSlash && !triggers.dashUnder ||
			codec == inertBase64Mixed && (!triggers.plusSlash || !triggers.dashUnder) {
			continue
		}
		table := &inertCodecValues[codec]
		values := v.scratch[0].values[:0]
		for i := 0; i < len(segment) && table[segment[i]] >= 0; i++ {
			values = append(values, byte(table[segment[i]]&0xff))
		}
		if codec == inertHex {
			// Whole even tokens decode completely and inertSymbols proves them.
			if len(values) < len(segment) || len(values)%2 != 0 {
				view := v.scratch[0].view[:]
				if n := packSymbols(view, values, 4); n >= v.knownMin && !v.inertDecoded(view[:n], false, inertHexGroup, 0) {
					return false
				}
			}
			continue
		}
		if len(values) < len(segment) && v.recovers(codec, len(values)) && !v.inertToken(codec, values, true, 0) {
			return false
		}
	}
	return true
}

// cardCleanURL reports whether one embedded URL's reconstructed card targets
// are clean, including their terminal reassembly. scan is the memo that would
// otherwise do the work.
func (v *inertVerdicts) cardCleanURL(ctx context.Context, token string, scan *decodingMemo) bool {
	if v == nil || scan.reassemblyPatternLimit != textDLPCardPatterns {
		return false
	}
	return v.cleanURLCards(ctx, token, scan.receiptCards, scan.reassemblyInbound)
}

// cleanURLCards proves the card targets of one URL. The answer depends only on
// the URL and on the two policy bits in its key. The proof runs in a memo of
// its own with the settings textURLCardMatches uses, so it leaves no state
// behind either way.
func (v *inertVerdicts) cleanURLCards(ctx context.Context, token string, receipt, inbound bool) bool {
	tag := byte(inertURLCacheTag)
	if receipt {
		tag++
	}
	if inbound {
		tag += 2
	}
	return v.remembered(ctx, tag, token, func() bool {
		s := v.c.s
		memo := textDecodingMemo(nil, inbound, &assembledAllowance{}, s.reassemblyPlan.kindInsensitive)
		defer memo.releaseTextDecodingMemo()
		memo.scanCtx, memo.scanStop = ctx, true
		memo.inbound = true
		memo.reassemblyPlan = s.reassemblyPlan
		memo.reassemblyPatternLimit = textDLPCardPatterns
		memo.reassemblyPatterns = textDLPCardPatterns
		memo.reassemblyPatternSelected = true
		memo.cardText = true
		memo.receiptCards = receipt
		memo.minimumDecodedBytes = carddlp.MinDigits
		if len(s.textURLCardTokenMatches(ctx, token, textByteSpan{0, len(token)}, memo, nil, false)) != 0 {
			return false
		}
		res := finishAssembled(TextDLPResult{Clean: true}, memo)
		return res.Clean && !res.Incomplete && len(res.Matches) == 0 && len(res.InformationalMatches) == 0 &&
			!memo.inspectionIncomplete() && !memo.reassemblyIncomplete
	})
}
