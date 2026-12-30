// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"context"
	"encoding/binary"
	"hash/maphash"
	"slices"
	"strings"

	"github.com/luckyPipewrench/pipelock/internal/normalize"
)

type reassemblyResult struct {
	findings   []TextDLPMatch
	incomplete bool
	// stopped means the caller context ended. It is not an inspection limit.
	stopped bool
}

// reassemblyRemember joins the existing per-scan view graph. The projection index
// holds only these stable IDs, never another owning reference to a payload.
func (m *decodingMemo) reassemblyRemember(text string) (int, bool) {
	text = m.canonicalPayload(text)
	if id, ok := m.findView(text); ok {
		return id, false
	}
	if payload := m.replayPayload(text); payload != nil {
		id := len(m.reassemblyPending)
		if m.reassemblyPendingReplay == nil {
			m.reassemblyPendingReplay = make(map[int]*assembledPayload)
		}
		m.reassemblyPendingReplay[id] = payload
		payload.pending = id
		m.reassemblyPending = append(m.reassemblyPending, "")
		return id, true
	}
	if m.reassemblySeen == nil {
		m.assembledStorage()
	}
	if m.reassemblySeen == nil {
		m.reassemblySeen = make(map[string]int)
	}
	id := len(m.reassemblyPending)
	m.reassemblySeen[text] = id
	m.reassemblyPending = append(m.reassemblyPending, text)
	return id, true
}

// Exact text-preserving paths determine which views also admit configured
// class-only patterns. A result's last-edge label cannot establish its origin.
// Defaults and literal-qualified patterns retain every existing decoder view.
func (m *decodingMemo) reassemblyObserveDecoded(text string, decoded []decodedResult) {
	if m == nil || !m.reassemblyDeferred && (m.reassemblyPlan == nil || m.incomplete && !m.inbound) {
		return
	}
	m.reassemblyObserve(text)
	if len(decoded) == 0 {
		return
	}
	if m.reassemblyKindInsensitive {
		for _, view := range decoded {
			m.reassemblyObserveView(view.text, assembledTextView)
		}
		return
	}
	if m.reassemblyPlan != nil {
		minimum := m.reassemblyPlan.assembled.nestedMinimum
		longEnough := false
		for _, view := range decoded {
			longEnough = longEnough || len(view.text) >= minimum
		}
		if !longEnough {
			return
		}
	}
	// Only the textual escape transforms can give an existing decoder result
	// textual ancestry. Without their introducers every result is binary.
	if !strings.ContainsAny(text, "%+&\\") {
		for _, view := range decoded {
			m.reassemblyObserveView(view.text, assembledDecoderView)
		}
		return
	}
	// This selects from already admitted graph results; it adds no decoder,
	// candidate, budget, or terminal recursion. Exact byte equality also admits
	// a textual path when a binary path happened to reach the same result first.
	remaining := make(map[string]struct{}, len(decoded))
	for _, view := range decoded {
		if view.text != text {
			remaining[view.text] = struct{}{}
		}
	}
	pending := []string{text}
	textRoot := m.textualView(text)
	if textRoot {
		if payload := m.replayPayload(text); payload != nil {
			payload.textRoot = true
		} else {
			if m.reassemblyTextRoots == nil {
				m.reassemblyTextRoots = make(map[string]bool)
			}
			m.reassemblyTextRoots[text] = true
		}
	}
	eligible := make(map[string]struct{})
	for head := 0; head < len(pending) && len(remaining) > 0; head++ {
		source := pending[head]
		admit := func(view string) {
			if _, ok := remaining[view]; !ok {
				return
			}
			delete(remaining, view)
			pending = append(pending, view)
			eligible[view] = struct{}{}
		}
		// These are the text transforms in decodeEncodingsOnceInto. Binary
		// alphabets remain solely in the ordinary decoder and admitted nested hex.
		if strings.ContainsAny(source, "%+") {
			admit(IterativeDecode(source))
		}
		if strings.Contains(source, "&") {
			view, _ := decodeHTMLEntitiesChecked(source)
			admit(view)
		}
		if strings.Contains(source, `\u`) {
			admit(normalize.DecodeJSONUnicodeEscapes(source))
		}
	}
	// Selection removes graph views without changing the order of those kept.
	// Their order also determines which confirmation spends the shared budget.
	for _, view := range decoded {
		_, textual := eligible[view.text]
		kind := assembledDecoderView
		if textRoot && textual {
			kind = assembledTextView
		}
		m.reassemblyObserveView(view.text, kind)
	}
}

func (m *decodingMemo) reassemblyObserve(text string) {
	if m == nil {
		return
	}
	kind, known := m.viewKind(text)
	if !known {
		kind = assembledInputView
	}
	m.reassemblyObserveView(text, kind)
}

func (m *decodingMemo) reassemblyObserveView(text string, kind assembledViewKind) {
	if m == nil || m.stopRequested() {
		return
	}
	if !m.reassemblyDeferred && (m.reassemblyPlan == nil || m.incomplete && !m.inbound) {
		return
	}
	// shapeMinLen is a lower bound in runes, hence also in UTF-8 bytes.
	// RFC 4648's widest alphabet needs ceil(8*m/6) symbols for m bytes.
	// Neither the outer hex nor the single escape pass can expand this bound.
	if m.reassemblyPlan != nil && len(text) < m.reassemblyPlan.assembled.nestedMinimum {
		return
	}
	if !m.reassemblySetKind(text, kind) {
		return
	}
	var arenaWin arenaWindowBinding
	var arenaOK bool
	if m.reassemblyPlan != nil {
		minBytes := m.reassemblyPlan.assembled.nestedMinimum
		if w, ok := m.lookupArenaWindow(text); ok {
			arenaWin, arenaOK = w, true
			if !w.arena.HasEnoughSymbols(w.rawL, w.rawR, minBytes) {
				return
			}
		} else if !assembledEnoughSymbols(text, minBytes) {
			return
		}
	}
	if m.reassemblyPlan != nil && m.allowEmptyCache(text, arenaOK) && m.reassemblyPlan.emptyTerminal(assembledEmptyKey{m.reassemblyPlan, text, m.reassemblyPatternLimit, false}, false) {
		return
	}
	// The decoder or transform still owns these bytes. Prove empty admission
	// here so a later memory-pressure pass need not replay them just to prove
	// the same absence. Kind and keyword ancestry remain independently live.
	if m.reassemblyPlan != nil {
		if payload := m.replayPayload(text); payload != nil && !payload.admitted {
			if !m.admitsAssembledView(text, arenaWin, arenaOK) {
				return
			}
			payload.admitted = true
		}
	}
	_, fresh := m.reassemblyRemember(text)
	if !fresh || m.reassemblyDeferred {
		return
	}
	m.reassemblyDrain()
}

// Each admitted match needs nestedMinimum symbols even in RFC 4648's widest
// alphabet. The union over all five alphabets can only overcount a lane.
// Outer hex and the admitted escape transforms cannot expand its symbol count.
func assembledEnoughSymbols(text string, minimum int) bool {
	if minimum <= 0 {
		return true
	}
	for i := 0; i < len(text); i++ {
		if len(text)-i >= 8 && (text[i] >= 128 || text[i] <= ' ') && noAlphabetBytes(binary.LittleEndian.Uint64([]byte(text[i:i+8]))) {
			i += 7
			continue
		}
		if decoderAlphabetClasses[text[i]] != 0 {
			minimum--
			if minimum == 0 {
				return true
			}
		}
	}
	return false
}

// terminalCanceled reports a caller context that has already ended.
// Callers check it once per pending view, not per candidate. Done, rather
// than Err, keeps the check off the scan checkpoint count: a repeated scan
// can skip a view the first scan proved empty, so an Err call here would
// not be stable. The stop is not recorded as an inspection limit.
func (m *decodingMemo) terminalCanceled() bool {
	return m != nil && scanContextDone(m.scanCtx)
}

func scanContextDone(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	select {
	case <-ctx.Done():
		return true
	default:
		return false
	}
}

// stopRequested is a cancel that arrived after this scan started. An
// already-canceled context keeps today's full scan so an incomplete result
// still carries the findings that scan produces.
func (m *decodingMemo) stopRequested() bool {
	return m != nil && m.scanStop && m.terminalCanceled()
}

func (m *decodingMemo) reassemblyDrain() {
	var borrowed *assembledDecodeRecipe
	defer func() {
		if borrowed != nil {
			borrowed.current = nil
		}
	}()
	for m.reassemblyInspected < len(m.reassemblyPending) {
		// One check per pending view, before that view is screened.
		if m.terminalCanceled() {
			return
		}
		id := m.reassemblyInspected
		m.reassemblyInspected++
		var recipe *assembledDecodeRecipe
		if payload := m.reassemblyPendingReplay[id]; payload != nil {
			recipe = payload.decode
		}
		if recipe != borrowed {
			if borrowed != nil {
				borrowed.current = nil
			}
			borrowed = recipe
			if recipe != nil {
				if source, ok := recipe.source.materialize(); ok {
					recipe.current = recipe.replay(source)
				}
			}
		}
		if m.reassemblyInspect(id) {
			return
		}
	}
}

func (m *decodingMemo) reassemblyInspect(view int) bool {
	if m.reassemblyPlan == nil || m.reassemblyIncomplete || m.incomplete && !m.inbound {
		return false
	}
	text := m.pendingText(view)
	release := m.borrowPending(view, text)
	defer release()
	textual := m.pendingTextual(view, text)
	key := assembledEmptyKey{m.reassemblyPlan, text, m.reassemblyPatterns, !textual}
	bind, isArena := m.lookupArenaWindow(text)
	cacheAllowed := m.allowEmptyCache(text, isArena)
	var cachedEntry emptyTerminalEntry
	var hasCachedEntry bool
	if cacheAllowed {
		cachedEntry, hasCachedEntry = m.reassemblyPlan.emptyEntry(key)
		if hasCachedEntry && cachedEntry.flags&emptyTerminalFlagNoNested != 0 {
			return false
		}
	}
	budget := &m.reassemblyBudget
	*budget = assembledBudget{memo: m, used: m.assembledBytes, produced: m.reassemblyProduced, patterns: m.reassemblyPatterns, decoderOnly: !textual, charged: m.assembledCharged, registry: m.assembledChargeRegistry, firstText: m.assembledFirstText, firstCharges: m.assembledFirstCharges, delta: m.assembledDelta}
	var skip uint8
	if m.reassemblyDeferred || len(m.reassemblyPending) > 1 || m.assembledProjectionEntries > 0 {
		skip = m.assembledSkipWithText(view, text, textual, bind, isArena)
	}
	if skip == 31 {
		// All 5 codecs (including hex bit 0 for nestedHex) are skipped by an
		// already-inspected view with identical projections.
		return false
	}
	var r reassemblyResult
	var arenaHit bool
	if hasCachedEntry && cachedEntry.flags&emptyTerminalFlagLayerClean != 0 {
		for chunkStart := responseBodyContextCheckBytes; chunkStart < len(text); chunkStart += responseBodyContextCheckBytes {
			if budget.strideCanceled() {
				r.stopped = true
				break
			}
		}
	} else if isArena {
		var handled bool
		r, handled = bind.arena.AssembledLayerWindow(text, bind.rawL, bind.rawR, budget, skip)
		if handled {
			arenaHit = true
		} else {
			r = assembledLayer(m.reassemblyPlan, text, budget, skip)
		}
	} else if m.shared != nil && m.arenaAllowed {
		if ref, ok := m.shared.lookupLaneView(text); ok {
			r = assembledLayerWithLane(m.reassemblyPlan, text, budget, skip, ref.lane, ref.bBase, ref.bEnd, ref.gen)
		} else {
			r = assembledLayer(m.reassemblyPlan, text, budget, skip)
		}
	} else {
		r = assembledLayer(m.reassemblyPlan, text, budget, skip)
	}
	// A walk stopped by cancellation has not proved this view empty, and it
	// must not become an inspection-limit finding.
	stopped := r.stopped || budget.stopped
	var outerAdmits bool
	if !stopped && m.reassemblyPlan.assembled.nestedHex && skip&1 == 0 && !budget.incomplete {
		if arenaHit {
			if admits, ok := bind.arena.OuterHexAdmits(bind.rawL, bind.rawR); ok {
				outerAdmits = admits
			} else {
				outerAdmits = assembledOuterAdmits(m.reassemblyPlan, text)
			}
		} else {
			outerAdmits = assembledOuterAdmits(m.reassemblyPlan, text)
		}
	}
	nested := outerAdmits
	if nested {
		if m.reassemblyNestedDeferred {
			m.reassemblyNestedPending = append(m.reassemblyNestedPending, view)
		} else {
			var more reassemblyResult
			var handled bool
			if arenaHit {
				more, handled = bind.arena.ArenaNestedHexAdmitted(text, bind.rawL, bind.rawR, budget)
			}
			if !handled {
				more = assembledNestedHexAdmitted(m.reassemblyPlan, text, budget)
			}
			assembledMerge(&r, more)
			stopped = stopped || r.stopped || budget.stopped
		}
	}
	if !stopped && skip == 0 && !budget.admitted && !budget.incomplete && m.reassemblyPendingReplay[view] == nil && m.allowEmptyCache(text, arenaHit) {
		flags := emptyTerminalFlagLayerClean
		if !nested {
			flags |= emptyTerminalFlagNoNested
		}
		m.reassemblyPlan.rememberEmptyFlags(key, flags, 0)
	}
	m.assembledBytes = budget.used
	m.assembledCharged = budget.charged
	m.assembledChargeRegistry = budget.registry
	m.assembledFirstText = budget.firstText
	m.assembledFirstCharges = budget.firstCharges
	m.assembledDelta = budget.delta
	if !stopped && r.incomplete {
		m.reassemblyIncomplete = true
		if !m.inbound {
			m.markIncomplete()
		}
	}
	m.reassemblyFindings = append(m.reassemblyFindings, r.findings...)
	return stopped
}

type assembledEmptyKey struct {
	plan        *reassemblyPlan
	text        string
	patterns    textDLPPatternSet
	decoderOnly bool
}

var emptyTerminalHashSeed = maphash.MakeSeed()

func emptyTerminalShardIndex(key assembledEmptyKey) uint32 {
	var h maphash.Hash
	h.SetSeed(emptyTerminalHashSeed)
	var tag [2]byte
	tag[0] = byte(key.patterns)
	if key.decoderOnly {
		tag[1] = 1
	}
	_, _ = h.Write(tag[:])
	_, _ = h.WriteString(key.text)
	return uint32(h.Sum64() & (emptyTerminalShards - 1))
}

func (m *decodingMemo) pendingTextual(view int, text string) bool {
	if m.reassemblyKindInsensitive {
		return true
	}
	if payload := m.reassemblyPendingReplay[view]; payload != nil {
		return payload.kind.textual()
	}
	return m.textualView(text)
}

func (m *decodingMemo) allowEmptyCache(text string, arenaHit bool) bool {
	if arenaHit {
		return false
	}
	if m.shared != nil && m.shared.streamScoped {
		return len(text) <= maxReassembledTokenLen
	}
	return len(text) <= emptyTerminalShardBytes
}

func (s *reassemblyPlan) emptyEntry(key assembledEmptyKey) (emptyTerminalEntry, bool) {
	if len(key.text) > emptyTerminalShardBytes {
		return emptyTerminalEntry{}, false
	}
	sh := &s.emptyShards[emptyTerminalShardIndex(key)]
	sh.mu.RLock()
	if e, current := sh.cur[key]; current {
		sh.mu.RUnlock()
		return e, true
	}
	e, previous := sh.prev[key]
	sh.mu.RUnlock()
	return e, previous
}

func (s *reassemblyPlan) rememberEmptyFlags(key assembledEmptyKey, flags uint8, hexSyms uint32) {
	if len(key.text) > emptyTerminalShardBytes {
		return
	}
	sh := &s.emptyShards[emptyTerminalShardIndex(key)]
	sh.mu.Lock()
	defer sh.mu.Unlock()
	if cur, found := sh.cur[key]; found {
		cur.flags |= flags
		if flags&emptyTerminalFlagNestedClean != 0 {
			cur.hexSyms = hexSyms
		}
		sh.cur[key] = cur
		return
	}
	if sh.cur == nil || len(sh.cur) >= emptyTerminalShardCap || len(key.text) > emptyTerminalShardBytes-sh.bytes {
		sh.prev, sh.cur = sh.cur, sh.prev
		clear(sh.cur)
		sh.bytes = 0
	}
	if sh.cur == nil {
		sh.cur = make(map[assembledEmptyKey]emptyTerminalEntry)
	}
	// Preserve any flags already proven in prev when promoting into cur.
	merged := emptyTerminalEntry{flags: flags, hexSyms: hexSyms}
	if prev, ok := sh.prev[key]; ok {
		merged.flags |= prev.flags
		if flags&emptyTerminalFlagNestedClean == 0 && prev.flags&emptyTerminalFlagNestedClean != 0 {
			merged.hexSyms = prev.hexSyms
		}
	}
	// A segment must not retain the larger response it was sliced from.
	key.text = strings.Clone(key.text)
	sh.cur[key] = merged
	sh.bytes += len(key.text)
}

// Only complete inspections that admitted no lane and no nested terminal are
// reusable without replaying candidates, keyword context or allowance charges.
func (s *reassemblyPlan) emptyTerminal(key assembledEmptyKey, remember bool) bool {
	if len(key.text) > emptyTerminalShardBytes {
		return false
	}
	sh := &s.emptyShards[emptyTerminalShardIndex(key)]
	sh.mu.RLock()
	if e, current := sh.cur[key]; current {
		sh.mu.RUnlock()
		if e.flags&emptyTerminalFlagNoNested != 0 {
			return true
		}
		if !remember {
			return false
		}
	} else {
		ePrev, previous := sh.prev[key]
		sh.mu.RUnlock()
		if !remember {
			return previous && ePrev.flags&emptyTerminalFlagNoNested != 0
		}
	}

	sh.mu.Lock()
	defer sh.mu.Unlock()
	if e, found := sh.cur[key]; found {
		was := e.flags&emptyTerminalFlagNoNested != 0
		if !was {
			e.flags |= emptyTerminalFlagNoNested | emptyTerminalFlagLayerClean
			sh.cur[key] = e
		}
		return was
	}
	ePrev, previous := sh.prev[key]
	wasPrev := previous && ePrev.flags&emptyTerminalFlagNoNested != 0
	if sh.cur == nil || len(sh.cur) >= emptyTerminalShardCap || len(key.text) > emptyTerminalShardBytes-sh.bytes {
		sh.prev, sh.cur = sh.cur, sh.prev
		clear(sh.cur)
		sh.bytes = 0
	}
	if sh.cur == nil {
		sh.cur = make(map[assembledEmptyKey]emptyTerminalEntry)
	}
	// A segment must not retain the larger response it was sliced from.
	key.text = strings.Clone(key.text)
	sh.cur[key] = emptyTerminalEntry{flags: emptyTerminalFlagNoNested | emptyTerminalFlagLayerClean}
	sh.bytes += len(key.text)
	return wasPrev
}

// finishAssembled gives the complete text scan sole ownership of terminal
// production. Regular producers keep their existing ordering and occurrence
// counts. Exact value identities enter the terminal producer before scanning,
// so one matched value cannot create the same finding twice.
func finishAssembled(result TextDLPResult, memos ...*decodingMemo) TextDLPResult {
	// Additional URL-card views cannot consume terminal allowance before the
	// original views. Each parent owns at most one such deferred memo.
	parents := memos
	for _, m := range parents {
		if m != nil && m.urlCardDecodes != nil {
			if len(memos) == len(parents) {
				memos = slices.Clone(memos)
			}
			memos = append(memos, m.urlCardDecodes)
		}
	}
	// Held replay bytes serve one inspection only; none outlive it.
	defer func() {
		for _, m := range memos {
			if m != nil {
				m.reassemblyRecipeCache.release()
			}
		}
	}()
	var fallback assembledAllowance
	for _, m := range memos {
		if m == nil || m.reassemblyPlan == nil {
			continue
		}
		if m.decodeStopped {
			result.Incomplete = true
		}
		if len(m.reassemblyPending) == 0 && !m.inspectionIncomplete() {
			continue
		}
		if m.assembledAllowance == nil {
			m.assembledAllowance = &fallback
		}
		allowance := m.assembledAllowance
		m.assembledBytes = max(m.assembledBytes, allowance.used)
		m.assembledCharged = allowance.charged
		m.assembledChargeRegistry = allowance.registry
		m.assembledFirstText = allowance.firstText
		m.assembledFirstCharges = allowance.firstCharges
		m.assembledDelta = allowance.delta
		m.reassemblyProduced = nil
		if len(result.Matches) > 0 || len(result.InformationalMatches) > 0 {
			m.reassemblyProduced = make(map[assembledIdentity]struct{})
			for id, p := range m.reassemblyPlan.patterns {
				for _, matches := range [][]TextDLPMatch{result.Matches, result.InformationalMatches} {
					for _, match := range matches {
						if p.name == match.PatternName && match.hasValueIdentity {
							m.reassemblyProduced[assembledIdentity{pattern: id, value: match.valueIdentity}] = struct{}{}
						}
					}
				}
			}
		}
		m.reassemblyDeferred = false
		m.inbound = m.reassemblyInbound
		m.reassemblyNestedDeferred = true
		m.reassemblyDrain()
		m.reassemblyNestedDeferred = false
		for _, view := range m.reassemblyNestedPending {
			// One check per nested view, before that view is screened.
			if m.terminalCanceled() {
				break
			}
			text := m.pendingText(view)
			if m.incomplete && !m.inbound {
				break
			}
			release := m.borrowPending(view, text)
			budget := &m.reassemblyBudget
			*budget = assembledBudget{memo: m, used: m.assembledBytes, produced: m.reassemblyProduced, patterns: m.reassemblyPatterns, decoderOnly: !m.textualView(text), charged: m.assembledCharged, registry: m.assembledChargeRegistry, firstText: m.assembledFirstText, firstCharges: m.assembledFirstCharges, delta: m.assembledDelta}
			var more reassemblyResult
			var handled bool
			b, isArena := m.lookupArenaWindow(text)
			if isArena {
				more, handled = b.arena.ArenaNestedHexAdmitted(text, b.rawL, b.rawR, budget)
			}
			nestedCacheable := !isArena && len(text) < assembledDeltaMinBytes && len(text) <= responseBodyContextCheckBytes && m.reassemblyPendingReplay[view] == nil && m.allowEmptyCache(text, false)
			var nestedKey assembledEmptyKey
			if !handled && nestedCacheable {
				nestedKey = assembledEmptyKey{m.reassemblyPlan, text, m.reassemblyPatterns, true}
				if entry, ok := m.reassemblyPlan.emptyEntry(nestedKey); ok && entry.flags&emptyTerminalFlagNestedClean != 0 {
					more = assembledChargeOuterHexOnly(text, int(entry.hexSyms), budget)
					handled = true
				}
			}
			if !handled {
				more = assembledNestedHexAdmitted(m.reassemblyPlan, text, budget)
				if nestedCacheable && !budget.nestedEscape && !more.stopped && !budget.stopped && !more.incomplete && !budget.incomplete && !budget.admitted && len(more.findings) == 0 {
					m.reassemblyPlan.rememberEmptyFlags(nestedKey, emptyTerminalFlagNestedClean, uint32(assembledCountHexSymbols(text)&0x7fffffff))
				}
			}
			release()
			m.assembledBytes = budget.used
			m.assembledCharged = budget.charged
			m.assembledChargeRegistry = budget.registry
			m.assembledFirstText = budget.firstText
			m.assembledFirstCharges = budget.firstCharges
			m.assembledDelta = budget.delta
			m.reassemblyFindings = append(m.reassemblyFindings, more.findings...)
			if more.stopped {
				break
			}
			if more.incomplete {
				m.reassemblyIncomplete = true
				if !m.inbound {
					m.markIncomplete()
				}
			}
		}
		m.reassemblyNestedPending = nil
		for _, match := range m.reassemblyFindings {
			if match.Warn {
				result.InformationalMatches = append(result.InformationalMatches, match)
			} else {
				result.Matches = append(result.Matches, match)
			}
		}
		m.reassemblyFindings = nil
		allowance.used = m.assembledBytes
		allowance.charged = m.assembledCharged
		allowance.registry = m.assembledChargeRegistry
		allowance.firstText = m.assembledFirstText
		allowance.firstCharges = m.assembledFirstCharges
		allowance.delta = m.assembledDelta
		// An inbound scan that stopped at any decoder bound (percent round,
		// entity pass, work or candidate limit) reports the same non-enforcing
		// partial-inspection evidence as the reassembly allowance. Outbound
		// refuses the same condition below; inbound delivery is unchanged.
		if m.inbound && (m.reassemblyIncomplete || m.inspectionLimitReached()) && !slices.ContainsFunc(result.Matches, func(match TextDLPMatch) bool {
			return match.PatternName == PartialEncodedContentPattern && match.IsInformational()
		}) {
			result.Matches = append(result.Matches, partialEncodedContentMatch(m.compressionIssue))
		}
		if !m.inbound && m.inspectionLimitReached() && !HasInspectionLimit(result.Matches) {
			result.Matches = append(result.Matches, uninspectableEncodedContentMatchForIssue(m.compressionIssue))
		}
	}
	result.Matches, result.InformationalMatches = partitionTextDLPMatches(result.Matches, result.InformationalMatches)
	result.Clean = !result.Incomplete && len(result.Matches) == 0
	return result
}
