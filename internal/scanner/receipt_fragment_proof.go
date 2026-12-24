// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"io"
	"math"
	"net/url"
	"reflect"
	"regexp"
	"regexp/syntax"
	"slices"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"

	"github.com/luckyPipewrench/pipelock/internal/carddlp"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/extract"
	"github.com/luckyPipewrench/pipelock/internal/fileinspect"
	"github.com/luckyPipewrench/pipelock/internal/normalize"
	"github.com/luckyPipewrench/pipelock/internal/regexscreen"
	"github.com/luckyPipewrench/pipelock/internal/seedprotect"
)

// ReceiptFragmentProofInput describes the exact bounded fragment search
// admitted by receiptcontent before enumerating combinations.
// When CoveredParts or CoveredBridges are provided (matching len(Parts) and
// len(Bridges) respectively), the prover restricts its graph to combinations
// containing at least one uncovered piece, preserving exact equivalence with
// clean-subsequence skipping. AltCoveredParts and AltCoveredBridges describe a
// second earlier proof in the same way: a combination is left out when either
// proof covers all of its pieces, never when only the two together do.
type ReceiptFragmentProofInput struct {
	Parts          []string
	MaxSize        int
	Bridges        []string
	BridgeSize     int
	CoveredParts   []bool
	CoveredBridges []bool

	AltCoveredParts   []bool
	AltCoveredBridges []bool

	// PartPositions and BridgePositions give each piece's place in projection
	// order. Combinations of two and three pieces are searched in every order,
	// but those of four only forward and in reverse. With positions the prover
	// leaves the other orders of four out; without them it proves them too.
	PartPositions   []int
	BridgePositions []int
}

const (
	receiptProofMaxUniqueAtoms     = 64
	receiptProofMaxCombinedBytes   = assembledDeltaMinBytes - 1 // strictly < 4096
	receiptProofMaxAlwaysDFAStates = 256
	receiptProofMaxNodes           = 32
	receiptProofMaxSegments        = 8192
	receiptProofMaxOpenSpans       = 1 << 16
	receiptProofMaxFrozenInputs    = 4096
	receiptProofMaxDecodedViews    = 256
	receiptProofMaxURLStates       = 64
	receiptProofMaxSeedStates      = 512
)

// receiptAlwaysDFA is an immutable ASCII DFA compiled once per scanner
// generation for an alwaysRun regex pattern. State 0 is dead/unused; state 1 is
// accepting (maybe); state 2 is the start state.
type receiptAlwaysDFA struct {
	name   string
	card   bool         // a Luhn-validated card pattern, which needs MinDigits digits
	prog   *syntax.Prog // fallback when states exceed receiptProofMaxAlwaysDFAStates
	states [][receiptDFAColumns]uint16
}

// receiptPatternProof compiles one prefixed pattern's automata on first use.
type receiptPatternProof struct {
	pattern *compiledPattern
	once    sync.Once
	dfas    []receiptAlwaysDFA // nil when the pattern cannot be compiled
}

func (p *receiptPatternProof) automata() []receiptAlwaysDFA {
	p.once.Do(func() {
		dfas := make([]receiptAlwaysDFA, 0, 2)
		for _, re := range []*regexp.Regexp{p.pattern.re, p.pattern.withoutLeftBoundary} {
			if re == nil {
				continue
			}
			dfa, ok := compileReceiptAlwaysDFA(p.pattern.name, re.String())
			if !ok {
				return
			}
			dfas = append(dfas, dfa)
		}
		p.dfas = dfas
	})
	return p.dfas
}

// receiptPrefixProof lists the patterns behind one literal. A literal without
// patterns marks text the proof does not model, and always declines.
type receiptPrefixProof struct {
	patterns []*receiptPatternProof
}

const (
	receiptDFAUnknown uint16 = 0
	receiptDFAMaybe   uint16 = 1
	receiptDFAStart   uint16 = 2
	receiptDFAEnd     int    = 128 // the end of the text
	receiptDFAReplace int    = 129 // U+FFFD, which ForDLP writes for a malformed byte
	receiptDFAColumns        = 130
)

type receiptSecretPhase0Plan struct {
	directAC    literalAutomaton[int]
	std64AC     literalAutomaton[int]
	url64AC     literalAutomaton[int]
	std32AC     literalAutomaton[int]
	hexNoZeroAC literalAutomaton[int]
	hasDirect   bool
	hasStd64    bool
	hasURL64    bool
	hasStd32    bool
	hasHex      bool
	unsupported bool
}

type receiptFragmentPlan struct {
	eligible bool
	noGraphs bool // the run classes below do not fit: single texts can be proved, fragments not

	// Plaintext, dotless, and whitespace-compacted literal prefilter covering
	// all dlpDelta.core + dlpDelta.configured prefixes plus data:image/ and
	// official AWS example credentials.
	prefixAC    literalAutomaton[int]
	hasPrefixAC bool
	// prefixProofs holds, per prefixAC output, the patterns that require the
	// literal. A literal alone is ordinary text ("api" in a hostname), so a hit
	// asks for proof that none of those patterns can match.
	prefixProofs []receiptPrefixProof
	// proofs holds one entry for every pattern outside the card class.
	proofs map[*compiledPattern]*receiptPatternProof
	// foreignAlike reports that no pattern tells one character outside ASCII
	// from another once ForDLP has folded the lookalikes.
	foreignAlike bool
	screen       *patternScreen // nil when a pattern does not fit it, and before inertSegments.prepare

	// Individual immutable DFAs for core + configured alwaysRun regexes.
	alwaysDFAs  []receiptAlwaysDFA
	wifPatterns []*compiledPattern // canonical Bitcoin WIF, checksum validated
	checkIBAN   bool
	ibanRules   []*compiledPattern

	// Exact lower bound on contiguous printable-ASCII bytes (0x20..0x7E) in
	// normalize.ForDLP(decoded) needed for any core/configured pattern, card,
	// seed, or known secret to match (0 if any pattern can match non-ASCII).
	minNormalizedMatchLen int
	// Shortest printable-ASCII run in normalize.ForDLP output that any pattern
	// needs, counting prefixed patterns too. Shorter runs need no automaton.
	minViewRun int
	// Fewest characters any core or configured pattern matches.
	minMatchRunes int

	// Reassembly necessary-run monoid and kind==0 raw literal tables (all patterns
	// and card-only partition for URL queryConcat / pathQueryConcat).
	reassemblyKind0Out   [5][]bool
	reassemblyClassMask  [256]uint8
	reassemblyClassReq   [8]uint16
	reassemblyClassCount int
	cardClassMask        [256]uint8
	cardClassReq         [8]uint16
	cardClassCount       int
	cardHasRaw           [5]bool
	// Per-pattern minimum contiguous raw byte length in kind0ByteMask for
	// kind==0 reassembly patterns (0 if pattern can match bytes outside mask).
	kind0ByteMask   [256]uint8
	kind0PatternMin []uint16

	// Phase-0 known-secret Aho-Corasick automata (nil when no secrets exist).
	// Canary tokens are in its first automaton too, for the screens of decoded text.
	secretPlan *receiptSecretPhase0Plan
	// canaries is nil when no canary tokens are configured. The receipt provers do
	// not cover them and decline when it is set.
	canaries *canaryScreen

	// Generation-local keyed-digest cache of verified clean concrete decode
	// candidates (segments and frozen prefixes). Retains only 16-byte keyed
	// SHA-256 digests and integer budget bounds, never input strings.
	decodeCache receiptDecodeCache
}

const (
	receiptDecodeCacheShards   = 16
	receiptDecodeCachePerShard = 8192
)

type receiptDecodeCacheEntry struct {
	bytes     int
	cands     int
	assembled int
}

type receiptDecodeCacheShard struct {
	mu        sync.Mutex
	cur, prev map[[16]byte]receiptDecodeCacheEntry
}

type receiptDecodeCache struct {
	key    [32]byte
	ready  bool
	shards [receiptDecodeCacheShards]receiptDecodeCacheShard
}

func (c *receiptDecodeCache) init() {
	if _, err := io.ReadFull(rand.Reader, c.key[:]); err == nil {
		c.ready = true
	}
}

func (c *receiptDecodeCache) digest(tag byte, cand string, checkSeed bool) [16]byte {
	h := sha256.New()
	_, _ = h.Write(c.key[:])
	var meta [2]byte
	meta[0] = tag
	if checkSeed {
		meta[1] = 1
	}
	_, _ = h.Write(meta[:])
	_, _ = io.WriteString(h, cand)
	var sum [sha256.Size]byte
	var out [16]byte
	copy(out[:], h.Sum(sum[:0]))
	return out
}

func (c *receiptDecodeCache) lookup(d [16]byte) (receiptDecodeCacheEntry, bool) {
	if !c.ready {
		return receiptDecodeCacheEntry{}, false
	}
	s := &c.shards[int(d[0])%receiptDecodeCacheShards]
	s.mu.Lock()
	defer s.mu.Unlock()
	if e, ok := s.cur[d]; ok {
		return e, true
	}
	if e, ok := s.prev[d]; ok {
		if s.cur == nil {
			s.cur = make(map[[16]byte]receiptDecodeCacheEntry)
		}
		if len(s.cur) >= receiptDecodeCachePerShard {
			s.prev, s.cur = s.cur, make(map[[16]byte]receiptDecodeCacheEntry)
		}
		s.cur[d] = e
		return e, true
	}
	return receiptDecodeCacheEntry{}, false
}

func (c *receiptDecodeCache) put(d [16]byte, e receiptDecodeCacheEntry) {
	if !c.ready {
		return
	}
	s := &c.shards[int(d[0])%receiptDecodeCacheShards]
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cur == nil {
		s.cur = make(map[[16]byte]receiptDecodeCacheEntry)
	}
	if len(s.cur) >= receiptDecodeCachePerShard {
		s.prev, s.cur = s.cur, make(map[[16]byte]receiptDecodeCacheEntry)
	}
	s.cur[d] = e
}

var (
	receiptLowerASCIIValues = func() (t [256]int16) {
		for i := range t {
			c := byte(i)
			if c >= 'A' && c <= 'Z' {
				c += 'a' - 'A'
			}
			if c < 128 {
				t[i] = int16(c)
			} else {
				t[i] = -1
			}
		}
		return t
	}()

	receiptExactASCIIValues = func() (t [256]int16) {
		for i := range t {
			if i < 128 {
				t[i] = int16(i)
			} else {
				t[i] = -1
			}
		}
		return t
	}()

	receiptBase58Byte = func() (t [256]bool) {
		for _, c := range []byte("123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz") {
			t[c] = true
		}
		return t
	}()
)

// bitcoinWIFMinLen is the shorter of the two WIF lengths.
const bitcoinWIFMinLen = 51

// receiptBase58Break marks the bytes that end a Base58 run.
var receiptBase58Break = func() (breaks [256]bool) {
	for i, member := range receiptBase58Byte {
		breaks[i] = !member
	}
	return breaks
}()

func (s *Scanner) getReceiptFragmentPlan() *receiptFragmentPlan {
	s.receiptProofOnce.Do(func() {
		s.receiptProof = s.compileReceiptFragmentPlan()
	})
	return s.receiptProof
}

func (s *Scanner) compileReceiptFragmentPlan() *receiptFragmentPlan {
	plan := &receiptFragmentPlan{}
	if !textDLPSinglePass || s.hasDLPKeywords() || s.dlpDelta == nil || s.core == nil {
		return plan
	}
	if s.reassemblyPlan == nil || s.reassemblyPlan.assembled == nil || len(s.reassemblyPlan.assembled.unscreened) > 0 {
		return plan
	}
	// Require every generic card rule to use the standard Luhn cardPrefixRetry
	// path covered by our 14-digit card monoid. Custom non-retry Luhn rules
	// fall back cleanly.
	for _, idx := range s.dlpCardPatternIndices {
		if idx < 0 || idx >= len(s.dlpPatterns) || !s.dlpPatterns[idx].cardPrefixRetry {
			return plan
		}
	}

	// 1. Build case-insensitive Aho-Corasick over all core + configured prefixes
	// plus data:image/ and official AWS example credentials.
	plan.prefixAC = newLiteralAutomaton[int](128)
	patternProofs := make(map[*compiledPattern]*receiptPatternProof)
	prefixIDs := make(map[string]int)
	addPrefix := func(lit string, patterns []*compiledPattern, indices []int) bool {
		if lit == "" {
			return true
		}
		for i := range len(lit) {
			if lit[i] >= utf8.RuneSelf {
				return true
			}
		}
		id, ok := prefixIDs[lit]
		if !ok {
			id = len(plan.prefixProofs)
			prefixIDs[lit] = id
			plan.prefixProofs = append(plan.prefixProofs, receiptPrefixProof{})
			plan.prefixAC.add(lit, &receiptLowerASCIIValues, id)
			plan.hasPrefixAC = true
		}
		for _, idx := range indices {
			p := patterns[idx]
			if p == nil || p.re == nil {
				return false
			}
			proof := patternProofs[p]
			if proof == nil {
				proof = &receiptPatternProof{pattern: p}
				patternProofs[p] = proof
			}
			plan.prefixProofs[id].patterns = append(plan.prefixProofs[id].patterns, proof)
		}
		return true
	}
	for _, pfx := range s.dlpDelta.core.prefixes {
		if !addPrefix(pfx.text, s.core.dlpPatterns, pfx.indices) {
			return plan
		}
	}
	for _, pfx := range s.dlpDelta.configured.prefixes {
		if !addPrefix(pfx.text, s.dlpPatterns, pfx.indices) {
			return plan
		}
	}
	for _, lit := range []string{"data:image/", officialAWSExampleKey, officialAWSExampleSecret} {
		addPrefix(lit, nil, nil)
	}
	if plan.hasPrefixAC {
		plan.prefixAC.build()
	}

	// 2. Compile alwaysRun regexes into immutable small ASCII DFAs.
	const canonicalBitcoinWIF = `(?i)(?:5[1-9A-HJ-NP-Za-km-z]{50}|[KL][1-9A-HJ-NP-Za-km-z]{51})`
	const canonicalIBAN = `(?i)\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b`
	wifPtr := reflect.ValueOf(validateWIF).Pointer()
	mod97Ptr := reflect.ValueOf(validateMod97).Pointer()
	addAlways := func(patterns []*compiledPattern, indices []int) bool {
		for _, idx := range indices {
			p := patterns[idx]
			if p == nil || p.re == nil {
				return false
			}
			if p.name == "Bitcoin WIF Private Key" && p.re.String() == canonicalBitcoinWIF && p.withoutLeftBoundary == nil &&
				p.wifOverlapRetry && p.validate != nil && reflect.ValueOf(p.validate).Pointer() == wifPtr {
				plan.wifPatterns = append(plan.wifPatterns, p)
				continue
			}
			if p.name == "IBAN" && p.re.String() == canonicalIBAN && p.withoutLeftBoundary == nil &&
				!p.relaxSingleGluedBoundary && p.validate != nil && reflect.ValueOf(p.validate).Pointer() == mod97Ptr {
				plan.checkIBAN = true
				plan.ibanRules = append(plan.ibanRules, p)
				continue
			}
			dfa, ok := compileReceiptAlwaysDFA(p.name, p.re.String())
			if !ok {
				return false
			}
			dfa.card = p.genericCard && p.cardPrefixRetry && p.validate != nil
			plan.alwaysDFAs = append(plan.alwaysDFAs, dfa)
			if p.withoutLeftBoundary != nil {
				bodyDFA, ok := compileReceiptAlwaysDFA(p.name+"(body)", p.withoutLeftBoundary.String())
				if !ok {
					return false
				}
				bodyDFA.card = dfa.card
				plan.alwaysDFAs = append(plan.alwaysDFAs, bodyDFA)
			}
		}
		return true
	}
	if !addAlways(s.core.dlpPatterns, s.dlpDelta.core.alwaysRun) ||
		!addAlways(s.dlpPatterns, s.dlpDelta.configured.alwaysRun) {
		return plan
	}

	// Compute provable minimum printable-ASCII run length required in
	// normalize.ForDLP(view) for any alwaysRun pattern, card, or known secret
	// to match (prefixed patterns are screened separately by prefixAC; seed
	// detection runs before this screen so non-ASCII separators are never
	// skipped).
	minLen := carddlp.MinDigits
	if len(s.envSecrets) > 0 || len(s.fileSecrets) > 0 || len(s.canaryTokens) > 0 {
		secMin := min(minKnownSecretSubstringLen, s.minEnvSecretLen)
		if secMin > 0 {
			minLen = min(minLen, secMin)
		} else {
			minLen = 0
		}
	}
	checkMinIndices := func(patterns []*compiledPattern, indices []int) {
		for _, idx := range indices {
			p := patterns[idx]
			if p == nil || p.re == nil || minLen == 0 {
				continue
			}
			if ml, asciiOnly := minPrintableASCIIBytes(p.re.String()); !asciiOnly || ml <= 0 {
				minLen = 0
				return
			} else if ml < minLen {
				minLen = ml
			}
			if p.withoutLeftBoundary != nil {
				if ml, asciiOnly := minPrintableASCIIBytes(p.withoutLeftBoundary.String()); !asciiOnly || ml <= 0 {
					minLen = 0
					return
				} else if ml < minLen {
					minLen = ml
				}
			}
		}
	}
	checkMinIndices(s.core.dlpPatterns, s.dlpDelta.core.alwaysRun)
	checkMinIndices(s.dlpPatterns, s.dlpDelta.configured.alwaysRun)
	plan.minNormalizedMatchLen = minLen
	plan.minViewRun = minLen
	plan.minMatchRunes = carddlp.MinDigits
	for _, patterns := range [][]*compiledPattern{s.core.dlpPatterns, s.dlpPatterns} {
		for _, p := range patterns {
			if p == nil {
				continue
			}
			for _, re := range []*regexp.Regexp{p.re, p.withoutLeftBoundary} {
				if re == nil {
					continue
				}
				tree, err := syntax.Parse(re.String(), syntax.Perl)
				if err != nil {
					plan.minMatchRunes = 0
				} else {
					plan.minMatchRunes = min(plan.minMatchRunes, shapeMinLen(tree))
				}
			}
		}
	}
	for lit, id := range prefixIDs {
		patterns := plan.prefixProofs[id].patterns
		if len(patterns) == 0 {
			plan.minViewRun = min(plan.minViewRun, len(lit))
		}
		for _, proof := range patterns {
			plan.minViewRun = min(plan.minViewRun, max(len(lit), printableRunFloor(proof.pattern.re.String())))
			if body := proof.pattern.withoutLeftBoundary; body != nil {
				plan.minViewRun = min(plan.minViewRun, max(len(lit), printableRunFloor(body.String())))
			}
		}
	}

	// 3. Precompute terminal reassembly kind==0 raw flags, per-pattern raw
	// minimum run lengths, and 8-bit necessary-run class bitmask.
	for b := byte(0x20); b <= 0x7e; b++ {
		plan.kind0ByteMask[b] = 1
	}
	for _, b := range []byte{'\t', '\n', '\f', '\r', 0xc5, 0xbf, 0xe2, 0x84, 0xaa} {
		plan.kind0ByteMask[b] = 1
	}
	plan.kind0PatternMin = make([]uint16, len(s.reassemblyPlan.patterns))
	for id, pat := range s.reassemblyPlan.patterns {
		if pat == nil || pat.re == nil {
			continue
		}
		ml, ok := minRawMaskBytes(pat.re.String(), &plan.kind0ByteMask)
		if ok && pat.withoutLeftBoundary != nil {
			bl, bok := minRawMaskBytes(pat.withoutLeftBoundary.String(), &plan.kind0ByteMask)
			if !bok {
				ok = false
			} else if bl < ml {
				ml = bl
			}
		}
		if ok && ml >= 6 {
			plan.kind0PatternMin[id] = uint16(min(ml, maxReassembledTokenLen))
		}
	}
	ap := s.reassemblyPlan.assembled
	for codec := range reassemblyCodecs {
		raw := &ap.raw[codec]
		flags := make([]bool, len(raw.out))
		for st, outs := range raw.out {
			for _, hit := range outs {
				if hit.pattern >= 0 && hit.kind == 0 {
					flags[st] = true
					break
				}
			}
		}
		plan.reassemblyKind0Out[codec] = flags
	}

	// Only the proof of fragments reads the classes, so only it stops without them.
	addClass := func(members *[256]bool, required int) {
		if required <= 0 || plan.reassemblyClassCount >= 8 {
			plan.noGraphs = true
			return
		}
		bit := uint8(1) << uint(plan.reassemblyClassCount)
		for b := range 256 {
			if members[b] {
				plan.reassemblyClassMask[b] |= bit
			}
		}
		plan.reassemblyClassReq[plan.reassemblyClassCount] = uint16(min(required, maxReassembledTokenLen))
		plan.reassemblyClassCount++
	}
	for _, sh := range ap.shapes {
		req := min(sh.minimum, maxReassembledTokenLen)
		addClass(&sh.members, req)
		if s.reassemblyPlan.patterns[sh.id].genericCard {
			if plan.cardClassCount >= 8 || req <= 0 || req > 0xffff {
				plan.noGraphs = true
				continue
			}
			cbit := uint8(1) << uint(plan.cardClassCount)
			for b := range 256 {
				if sh.members[b] {
					plan.cardClassMask[b] |= cbit
				}
			}
			plan.cardClassReq[plan.cardClassCount] = uint16(req)
			plan.cardClassCount++
		}
	}
	for codec := range reassemblyCodecs {
		plan.cardHasRaw[codec] = ap.hasRaw[textDLPCardPatterns][0][codec]
	}
	// Check whether kind==1 (Discord) or kind==2 (Twilio) needles exist in any codec.
	hasKind1, hasKind2 := false, false
	for codec := range reassemblyCodecs {
		for _, outs := range ap.raw[codec].out {
			for _, hit := range outs {
				if hit.pattern < 0 {
					continue
				}
				switch hit.kind {
				case 1:
					hasKind1 = true
				case 2:
					hasKind2 = true
				case 0:
				default:
					return plan // unknown literal kind -> decline
				}
			}
		}
	}
	if hasKind1 {
		var discordM [256]bool
		for c := byte('0'); c <= '9'; c++ {
			discordM[c] = true
		}
		for c := byte('a'); c <= 'z'; c++ {
			discordM[c] = true
		}
		for c := byte('A'); c <= 'Z'; c++ {
			discordM[c] = true
		}
		for _, b := range []byte("\u017f\u212a") {
			discordM[b] = true
		}
		addClass(&discordM, 23)
	}
	if hasKind2 {
		var twilioM [256]bool
		for c := byte('0'); c <= '9'; c++ {
			twilioM[c] = true
		}
		for c := byte('a'); c <= 'f'; c++ {
			twilioM[c] = true
		}
		for c := byte('A'); c <= 'F'; c++ {
			twilioM[c] = true
		}
		addClass(&twilioM, 32)
	}

	// 4. Precompute phase-0 known-secret Aho-Corasick automata if any secrets exist.
	if len(s.canaryTokens) > 0 {
		if plan.canaries = newCanaryScreen(s.canaryTokens, min(minKnownSecretSubstringLen, s.minEnvSecretLen)); plan.canaries == nil {
			return plan
		}
	}
	if len(s.envSecrets) > 0 || len(s.fileSecrets) > 0 || plan.canaries != nil {
		sp := s.compileReceiptSecretPhase0Plan(receiptProofMaxSecretACBytes)
		if sp.unsupported {
			return plan
		}
		plan.secretPlan = sp
	}

	plan.proofs = patternProofs
	plan.foreignAlike = true
	for _, patterns := range [][]*compiledPattern{s.core.dlpPatterns, s.dlpPatterns} {
		for _, p := range patterns {
			if patternProofs[p] == nil {
				patternProofs[p] = &receiptPatternProof{pattern: p}
			}
			for _, re := range []*regexp.Regexp{p.re, p.withoutLeftBoundary} {
				plan.foreignAlike = plan.foreignAlike && (re == nil || foreignRunesAlike(re.String()))
			}
		}
	}
	plan.decodeCache.init()
	plan.eligible = true
	return plan
}

// proofFor returns the automata of one core or configured pattern. The map is
// complete and read-only once the plan is built.
func (p *receiptFragmentPlan) proofFor(pattern *compiledPattern) *receiptPatternProof {
	return p.proofs[pattern]
}

// foreignRunesAlike reports that every character class of expr holds either all
// characters outside ASCII or none of them. Case-insensitive classes also treat
// U+017F and U+212A as the letters s and k. ForDLP never emits those two, so a
// class may differ on them.
func foreignRunesAlike(expr string) bool {
	tree, err := syntax.Parse(expr, syntax.Perl)
	if err != nil {
		return false
	}
	prog, err := syntax.Compile(tree.Simplify())
	if err != nil {
		return false
	}
	for i := range prog.Inst {
		inst := &prog.Inst[i]
		if inst.Op != syntax.InstRune && inst.Op != syntax.InstRune1 {
			continue
		}
		if len(inst.Rune) == 1 {
			if inst.Rune[0] >= utf8.RuneSelf {
				return false
			}
			continue
		}
		held := 0
		for at := 0; at+1 < len(inst.Rune); at += 2 {
			if low, high := max(inst.Rune[at], utf8.RuneSelf), inst.Rune[at+1]; low <= high {
				held += int(high-low) + 1
				for _, fold := range [...]rune{'\u017f', '\u212a'} {
					if low <= fold && fold <= high {
						held--
					}
				}
			}
		}
		if all := unicode.MaxRune - utf8.RuneSelf + 1 - 2; held != 0 && held != int(all) {
			return false
		}
	}
	return true
}

func compileReceiptAlwaysDFA(name, expr string) (receiptAlwaysDFA, bool) {
	return compileReceiptDFA(name, expr, receiptProofMaxAlwaysDFAStates)
}

// compileReceiptDFA builds the whole table, or only the program when it would
// need more than maxStates states.
func compileReceiptDFA(name, expr string, maxStates int) (receiptAlwaysDFA, bool) {
	tree, err := syntax.Parse(expr, syntax.Perl)
	if err != nil {
		return receiptAlwaysDFA{}, false
	}
	prog, err := syntax.Compile(tree.Simplify())
	if err != nil {
		return receiptAlwaysDFA{}, false
	}
	// Precompile full ASCII transition table when state count stays compact.
	w := regexscreen.NewWalker(prog)
	type key struct {
		prev rune
		pcs  string
	}
	encodePCs := func(pcs []uint32) string {
		if len(pcs) == 0 {
			return ""
		}
		b := make([]byte, len(pcs)*4)
		for i, pc := range pcs {
			binary.LittleEndian.PutUint32(b[i*4:], pc)
		}
		return string(b)
	}
	type node struct {
		prev rune
		pcs  []uint32
	}
	startKey := key{prev: -1, pcs: ""}
	intern := map[key]uint16{startKey: receiptDFAStart}
	nodes := make([]node, receiptDFAStart+1)
	nodes[receiptDFAStart] = node{prev: -1}
	states := make([][receiptDFAColumns]uint16, receiptDFAStart+1)

	same := sameColumns(prog)
	overflow := false
	for id := int(receiptDFAStart); id < len(nodes); id++ {
		st := nodes[id]
		// EOF transition
		if _, poss := w.Move(st.pcs, st.prev, -1); poss {
			states[id][receiptDFAEnd] = receiptDFAMaybe
		} else {
			states[id][receiptDFAEnd] = receiptDFAStart
		}
		// Printable ASCII transitions (0x20..0x7E) and U+FFFD
		for c := 0x20; c < receiptDFAColumns; c++ {
			if c > 0x7e && c != receiptDFAReplace {
				continue
			}
			if first := same[c]; first != c {
				states[id][c] = states[id][first]
				continue
			}
			r := rune(c)
			if c == receiptDFAReplace {
				r = utf8.RuneError
			}
			nextPCs, poss := w.Move(st.pcs, st.prev, r)
			if poss {
				states[id][c] = receiptDFAMaybe
				continue
			}
			nPrev := regexscreen.PreviousClass(r)
			k := key{prev: nPrev, pcs: encodePCs(nextPCs)}
			nid, ok := intern[k]
			if !ok {
				if len(nodes) >= maxStates {
					overflow = true
					break
				}
				nid = uint16(len(nodes) & 0xffff)
				intern[k] = nid
				nodes = append(nodes, node{prev: nPrev, pcs: append([]uint32(nil), nextPCs...)})
				states = append(states, [receiptDFAColumns]uint16{})
			}
			states[id][c] = nid
		}
		if overflow {
			break
		}
	}
	if overflow {
		return receiptAlwaysDFA{name: name, prog: prog}, true
	}
	return receiptAlwaysDFA{name: name, states: states}, true
}

// sameColumns gives each column the first one that every instruction of prog and
// every word boundary treats the same.
func sameColumns(prog *syntax.Prog) (same [receiptDFAColumns]int) {
	seen := make(map[string]int)
	for c := 0x20; c < receiptDFAColumns; c++ {
		r := rune(c)
		if c == receiptDFAReplace {
			r = utf8.RuneError
		} else if c > 0x7e {
			continue
		}
		key := make([]byte, 1, len(prog.Inst)+1)
		if syntax.IsWordChar(r) {
			key[0] = 1
		}
		for i := range prog.Inst {
			if op := prog.Inst[i].Op; op == syntax.InstRune || op == syntax.InstRune1 {
				held := byte(0)
				if prog.Inst[i].MatchRune(r) {
					held = 1
				}
				key = append(key, held)
			}
		}
		first, ok := seen[string(key)]
		if !ok {
			first = c
			seen[string(key)] = c
		}
		same[c] = first
	}
	return same
}

// receiptProofMaxSecretACBytes caps the combined dense transition-table
// allocation across all five phase-0 secret Aho-Corasick automata before
// build() runs (128 uint32 entries = 512 bytes/state; 32 MiB = 65,536 states).
const receiptProofMaxSecretACBytes = 32 << 20

func (s *Scanner) compileReceiptSecretPhase0Plan(maxACBytes int) *receiptSecretPhase0Plan {
	sp := &receiptSecretPhase0Plan{
		directAC:    newLiteralAutomaton[int](128),
		std64AC:     newLiteralAutomaton[int](128),
		url64AC:     newLiteralAutomaton[int](128),
		std32AC:     newLiteralAutomaton[int](128),
		hexNoZeroAC: newLiteralAutomaton[int](128),
	}
	const maxNeedlePrefix = 48
	withinByteCap := func() bool {
		bytes := (len(sp.directAC.building)*sp.directAC.width +
			len(sp.std64AC.building)*sp.std64AC.width +
			len(sp.url64AC.building)*sp.url64AC.width +
			len(sp.std32AC.building)*sp.std32AC.width +
			len(sp.hexNoZeroAC.building)*sp.hexNoZeroAC.width) * 4
		return bytes <= maxACBytes
	}
	capNeedle := func(str string) string {
		if len(str) > maxNeedlePrefix {
			return str[:maxNeedlePrefix]
		}
		return str
	}
	isASCII := func(str string) bool {
		for i := range len(str) {
			if str[i] >= utf8.RuneSelf {
				return false
			}
		}
		return true
	}
	addDirect := func(str string) bool {
		if str == "" {
			return true
		}
		str = capNeedle(str)
		if !isASCII(str) {
			return false
		}
		sp.directAC.add(str, &receiptLowerASCIIValues, 1)
		sp.hasDirect = true
		return withinByteCap()
	}
	addExact := func(ac *literalAutomaton[int], flag *bool, str string) bool {
		if str == "" {
			return true
		}
		str = capNeedle(str)
		if !isASCII(str) {
			return false
		}
		ac.add(str, &receiptExactASCIIValues, 1)
		*flag = true
		return withinByteCap()
	}
	addHexNoZero := func(hexStr string) bool {
		if hexStr == "" {
			return true
		}
		var b strings.Builder
		b.Grow(min(len(hexStr), maxNeedlePrefix))
		for i := 0; i < len(hexStr) && b.Len() < maxNeedlePrefix; i++ {
			c := hexStr[i]
			if c >= 'A' && c <= 'F' {
				c += 'a' - 'A'
			}
			if c == '0' {
				continue
			}
			b.WriteByte(c)
		}
		proj := b.String()
		if len(proj) < 8 {
			return false
		}
		sp.hexNoZeroAC.add(proj, &receiptLowerASCIIValues, 1)
		sp.hasHex = true
		return withinByteCap()
	}

	// All entries in s.knownSecretWindows created by buildKnownValueWindows share
	// one backing candidate slice; deduplicate by slice base pointer so windows
	// are traversed once rather than once per secret.
	seenWindowSlices := make(map[*knownValueWindowCandidate]struct{}, 2)
	processList := func(secrets []string) bool {
		for _, secret := range secrets {
			if !addDirect(secret) {
				return false
			}
			if winIdx, ok := s.knownSecretWindows[secret]; ok && len(winIdx.windows) > 0 {
				basePtr := &winIdx.windows[0]
				if _, seen := seenWindowSlices[basePtr]; !seen {
					seenWindowSlices[basePtr] = struct{}{}
					for _, w := range winIdx.windows {
						if !addDirect(string(w.window.value[:])) {
							return false
						}
					}
				}
			}
			enc := s.knownSecretEncodings[secret]
			if enc == nil {
				enc = newKnownSecretEncodings(secret)
			}
			for _, lit := range []string{enc.base64Std, enc.base64StdNoPad, enc.base64URL, enc.base64URLNoPad, enc.hex, enc.base32Std, enc.base32NoPad} {
				if !addDirect(lit) {
					return false
				}
			}
			for _, lit := range enc.hexDelimited {
				if !addDirect(lit) {
					return false
				}
			}
			for _, lit := range enc.decimal {
				if !addDirect(lit) {
					return false
				}
			}
			if !addExact(&sp.std64AC, &sp.hasStd64, enc.base64Std) ||
				!addExact(&sp.std64AC, &sp.hasStd64, enc.base64StdNoPad) ||
				!addExact(&sp.url64AC, &sp.hasURL64, enc.base64URL) ||
				!addExact(&sp.url64AC, &sp.hasURL64, enc.base64URLNoPad) ||
				!addExact(&sp.std32AC, &sp.hasStd32, enc.base32Std) ||
				!addExact(&sp.std32AC, &sp.hasStd32, enc.base32NoPad) ||
				!addHexNoZero(enc.hex) {
				return false
			}
		}
		return true
	}
	if !processList(s.envSecrets) || !processList(s.fileSecrets) {
		return &receiptSecretPhase0Plan{unsupported: true}
	}
	for _, literal := range canaryLiterals(s.canaryTokens) {
		if !addDirect(literal) {
			return &receiptSecretPhase0Plan{unsupported: true}
		}
	}
	if sp.hasDirect {
		sp.directAC.build()
	}
	if sp.hasStd64 {
		sp.std64AC.build()
	}
	if sp.hasURL64 {
		sp.url64AC.build()
	}
	if sp.hasStd32 {
		sp.std32AC.build()
	}
	if sp.hasHex {
		sp.hexNoZeroAC.build()
	}
	return sp
}

// receiptProofGraph is a tiny topological DAG overapproximating all combinations
// enumerated by combineFragmentsWithSkip (P^2..P^MaxSize) and
// bridgeFragmentsWithSkip (P^i B P^{k-1-i}, 2<=k<=BridgeSize).
// Nodes are indexed 0..nodeCount-1 in strict topological order (by depth).
type receiptProofEdge struct {
	to    uint8
	chunk uint16
}

type receiptProofGraph struct {
	nodeCount int
	final     [receiptProofMaxNodes]bool
	edges     [receiptProofMaxNodes][]receiptProofEdge
	chunks    []string
	maxLen    int
	hasDot    bool
	hasSpace  bool
	hasAmp    bool
	hasColon  bool
	hasSlash  bool
	hasURLSep bool
	hasURLB64 bool // any chunk has '+', '/', '-', or '_' (base64 vs base64url diff)

	// positions lists where each chunk occurs in projection order, ascending,
	// or is nil when the caller gave no positions.
	positions [][]int
}

// visitSpans lists every maximal span without a break byte that some
// combination spells, given the graph's chunks after one projection. Spans
// inside one chunk are listed once per chunk. One that crosses a junction starts
// at a combination's first byte or after a chunk's last break and runs through
// whole chunks until the next break or the end. It returns false when add does
// or when too many spans stay open.
func (g *receiptProofGraph) visitSpans(chunks []string, breaks *[256]bool, add func(string) bool) bool {
	type cut struct{ first, last int } // of the chunk's breaks; first < 0 for none
	cuts := make([]cut, len(chunks))
	for id, ch := range chunks {
		cuts[id] = cut{first: -1}
		for i := range len(ch) {
			if !breaks[ch[i]] {
				continue
			}
			if c := &cuts[id]; c.first < 0 {
				c.first = i
			} else if i > c.last+1 && !add(ch[c.last+1:i]) {
				return false
			}
			cuts[id].last = i
		}
	}
	type openSpan struct {
		node uint8
		text string
	}
	visited := make(map[openSpan]struct{}, 256)
	steps := 0
	path := make([]uint16, 0, receiptProofOrderedPieces)
	var extend func(node uint8, text string) bool
	extend = func(node uint8, text string) bool {
		if steps++; steps > receiptProofMaxOpenSpans {
			return false
		}
		if g.positions == nil {
			// What follows depends on the path only through its order, which
			// only a positioned graph tracks.
			at := openSpan{node, text}
			if _, done := visited[at]; done {
				return true
			}
			visited[at] = struct{}{}
		}
		if g.final[node] && !add(text) {
			return false
		}
		for _, e := range g.edges[node] {
			path = append(path, e.chunk)
			ok := true
			if g.searches(path) {
				if c := cuts[e.chunk]; c.first >= 0 {
					ok = add(text + chunks[e.chunk][:c.first])
				} else {
					ok = extend(e.to, text+chunks[e.chunk])
				}
			}
			path = path[:len(path)-1]
			if !ok {
				return false
			}
		}
		return true
	}
	if !extend(0, "") {
		return false
	}
	for node := range g.nodeCount {
		for _, e := range g.edges[node] {
			if c := cuts[e.chunk]; c.first >= 0 {
				path = append(path[:0], e.chunk)
				if !extend(e.to, chunks[e.chunk][c.last+1:]) {
					return false
				}
				path = path[:0]
			}
		}
	}
	return true
}

// receiptProofOrderedPieces is the combination size that is searched only
// forward and in reverse (receiptcontent.fragmentOrders).
const receiptProofOrderedPieces = 4

// searches reports whether the search builds this sequence of chunks. The graph
// itself does not track order, so walks that visit whole combinations ask.
func (g *receiptProofGraph) searches(path []uint16) bool {
	if g.positions == nil || len(path) != receiptProofOrderedPieces {
		return true
	}
	at := -1
	forward := true
	for _, chunk := range path {
		i, _ := slices.BinarySearch(g.positions[chunk], at+1)
		if i == len(g.positions[chunk]) {
			forward = false
			break
		}
		at = g.positions[chunk][i]
	}
	if forward {
		return true
	}
	at = math.MaxInt
	for _, chunk := range path {
		i, _ := slices.BinarySearch(g.positions[chunk], at)
		if i == 0 {
			return false
		}
		at = g.positions[chunk][i-1]
	}
	return true
}

func buildReceiptProofGraph(in ReceiptFragmentProofInput) (receiptProofGraph, bool) {
	g, ok := buildReceiptPieceGraph(in)
	return g, ok && g.screenChunks()
}

// screenChunks notes the syntax the chunks hold and reports whether the graph
// stages model all of it.
func (g *receiptProofGraph) screenChunks() bool {
	// Screen every chunk for printable ASCII + forbidden syntax triggers.
	for _, ch := range g.chunks {
		for i := range len(ch) {
			b := ch[i]
			if b < 0x20 || b > 0x7e {
				return false
			}
			switch b {
			case '%', '\\', '#', '@', '+', '{', '}', '[', ']', '"', '\'', '<', '>', ';':
				return false
			case '.':
				g.hasDot = true
			case ' ':
				g.hasSpace = true
			case '&':
				g.hasAmp = true
			case ':':
				g.hasColon = true
			case '/':
				g.hasSlash = true
				g.hasURLB64 = true
			case '-', '_':
				g.hasURLB64 = true
			}
		}
		if strings.Contains(ch, textURLTokenSeparator) {
			g.hasURLSep = true
		}
	}
	return true
}

// buildReceiptPieceGraph builds the graph of every combination in the search.
func buildReceiptPieceGraph(in ReceiptFragmentProofInput) (receiptProofGraph, bool) {
	var g receiptProofGraph
	if in.MaxSize < 0 || in.MaxSize > 4 || in.BridgeSize < 0 || in.BridgeSize > 4 {
		return g, false
	}
	if in.CoveredParts != nil && len(in.CoveredParts) != len(in.Parts) {
		return g, false
	}
	if in.CoveredBridges != nil && len(in.CoveredBridges) != len(in.Bridges) {
		return g, false
	}
	if in.PartPositions != nil && len(in.PartPositions) != len(in.Parts) || in.BridgePositions != nil && len(in.BridgePositions) != len(in.Bridges) {
		return g, false
	}
	if in.AltCoveredParts != nil && len(in.AltCoveredParts) != len(in.Parts) {
		return g, false
	}
	if in.AltCoveredBridges != nil && len(in.AltCoveredBridges) != len(in.Bridges) {
		return g, false
	}
	wantPlain := len(in.Parts) >= 2 && in.MaxSize >= 2
	wantBridge := len(in.Parts) > 0 && len(in.Bridges) > 0 && in.BridgeSize >= 2
	if !wantPlain && !wantBridge {
		return g, true // empty fragment search; trivially clean
	}

	intern := make(map[string]uint16, len(in.Parts)+len(in.Bridges))
	addChunk := func(str string) (uint16, bool) {
		if id, ok := intern[str]; ok {
			return id, true
		}
		if len(g.chunks) >= receiptProofMaxUniqueAtoms {
			return 0, false
		}
		id := uint16(len(g.chunks) & 0xffff)
		intern[str] = id
		g.chunks = append(g.chunks, str)
		return id, true
	}

	// Each piece carries one bit per earlier proof that covers it. A
	// combination is covered when some bit is set in all of its pieces, so the
	// graph tracks the intersection of those bits along each path.
	coverBits := func(primary, alt []bool, i int) uint8 {
		var bits uint8
		if len(primary) > 0 && primary[i] {
			bits |= 1
		}
		if len(alt) > 0 && alt[i] {
			bits |= 2
		}
		return bits
	}
	var allBits uint8
	internPieces := func(texts []string, primary, alt []bool) (ids []uint16, byBits [4][]uint16, ok bool) {
		seen := make(map[uint16]uint8, len(texts)) // bit k: already listed under cover k
		for i, text := range texts {
			id, added := addChunk(text)
			if !added {
				return nil, byBits, false
			}
			listed, dup := seen[id]
			if !dup {
				ids = append(ids, id)
			}
			// Equal text covered once and uncovered once is listed under both.
			bits := coverBits(primary, alt, i)
			allBits |= bits
			if listed&(1<<bits) == 0 {
				seen[id] = listed | 1<<bits
				byBits[bits] = append(byBits[bits], id)
			}
		}
		return ids, byBits, true
	}
	pIDs, partsBy, ok := internPieces(in.Parts, in.CoveredParts, in.AltCoveredParts)
	if !ok {
		return g, false
	}
	var bIDs []uint16
	var bridgesBy [4][]uint16
	if wantBridge {
		if bIDs, bridgesBy, ok = internPieces(in.Bridges, in.CoveredBridges, in.AltCoveredBridges); !ok {
			return g, false
		}
	}
	if in.PartPositions != nil && in.BridgePositions != nil && max(in.MaxSize, in.BridgeSize) >= receiptProofOrderedPieces {
		g.positions = make([][]int, len(g.chunks))
		place := func(texts []string, positions []int) {
			for i, text := range texts {
				if id, known := intern[text]; known {
					g.positions[id] = append(g.positions[id], positions[i])
				}
			}
		}
		place(in.Parts, in.PartPositions)
		if wantBridge {
			place(in.Bridges, in.BridgePositions)
		}
		for _, at := range g.positions {
			slices.Sort(at)
		}
	}

	maxD := 0
	if wantPlain {
		maxD = max(maxD, in.MaxSize)
	}
	if wantBridge {
		maxD = max(maxD, in.BridgeSize)
	}

	if allBits != 0 {
		// bits is the set of earlier proofs that cover every piece so far. A
		// path must end with none left.
		isFinalState := func(d, br int, bits uint8) bool {
			if bits != 0 {
				return false
			}
			if br == 0 {
				return wantPlain && d >= 2 && d <= in.MaxSize
			}
			return wantBridge && d >= 2 && d <= in.BridgeSize
		}
		canTakePart := func(d, br int) bool {
			if br == 0 {
				return (wantPlain && d+1 <= in.MaxSize) || (wantBridge && d+1 < in.BridgeSize)
			}
			return wantBridge && d+1 <= in.BridgeSize
		}
		canTakeBridge := func(d, br int) bool {
			return br == 0 && wantBridge && d+1 <= in.BridgeSize
		}
		var reach [5][2][4]bool
		for d := maxD; d >= 0; d-- {
			for br := range 2 {
				for bits := range uint8(4) {
					ok := isFinalState(d, br, bits)
					if d < maxD {
						for piece := range uint8(4) {
							ok = ok || canTakePart(d, br) && len(partsBy[piece]) > 0 && reach[d+1][br][bits&piece]
							ok = ok || canTakeBridge(d, br) && len(bridgesBy[piece]) > 0 && reach[d+1][1][bits&piece]
						}
					}
					reach[d][br][bits] = ok
				}
			}
		}
		if !reach[0][0][allBits] {
			return receiptProofGraph{}, true
		}
		var nodeID [5][2][4]int
		for d := range nodeID {
			for br := range nodeID[d] {
				for bits := range nodeID[d][br] {
					nodeID[d][br][bits] = -1
				}
			}
		}
		nodeID[0][0][allBits] = 0
		g.nodeCount = 1
		sinkID := -1
		allocNode := func(d, br int, bits uint8) uint8 {
			if d == maxD {
				if sinkID < 0 {
					sinkID = g.nodeCount
					g.nodeCount++
				}
				return uint8(sinkID & 0xff)
			}
			if nodeID[d][br][bits] < 0 {
				nodeID[d][br][bits] = g.nodeCount
				g.nodeCount++
			}
			return uint8(nodeID[d][br][bits] & 0xff)
		}
		addEdges := func(u int, v uint8, cids []uint16) {
			for _, cid := range cids {
				g.edges[u] = append(g.edges[u], receiptProofEdge{to: v, chunk: cid})
			}
		}
		for d, nextReach := range reach[1:] {
			if d >= maxD {
				break
			}
			for br := range 2 {
				for bits := range uint8(4) {
					u := nodeID[d][br][bits]
					if u < 0 {
						continue
					}
					for piece := range uint8(4) {
						if canTakePart(d, br) && len(partsBy[piece]) > 0 && nextReach[br][bits&piece] {
							addEdges(u, allocNode(d+1, br, bits&piece), partsBy[piece])
						}
						if canTakeBridge(d, br) && len(bridgesBy[piece]) > 0 && nextReach[1][bits&piece] {
							addEdges(u, allocNode(d+1, 1, bits&piece), bridgesBy[piece])
						}
					}
				}
			}
		}
		for d := 2; d < maxD; d++ {
			for br := range 2 {
				if id := nodeID[d][br][0]; id >= 0 && isFinalState(d, br, 0) {
					g.final[id] = true
				}
			}
		}
		if sinkID >= 0 {
			g.final[sinkID] = true
		}
	} else {
		// Build nodes in topological order:
		// Node ID mapping:
		//   (depth 0, bridge 0) -> 0
		//   for d = 1..maxD:
		//     (d, 0) if needed
		//     (d, 1) if needed
		var nodeID [5][2]int
		for d := range 5 {
			nodeID[d][0] = -1
			nodeID[d][1] = -1
		}
		nodeID[0][0] = 0
		g.nodeCount = 1
		allocNode := func(d, br int) uint8 {
			if nodeID[d][br] < 0 {
				nodeID[d][br] = g.nodeCount
				g.nodeCount++
			}
			return uint8(nodeID[d][br] & 0xff)
		}

		for d := 0; d < maxD; d++ {
			if u := nodeID[d][0]; u >= 0 {
				// Can take a candidate p if plain needs d+1 <= MaxSize OR bridge needs d+1 <= BridgeSize-1.
				needP := (wantPlain && d+1 <= in.MaxSize) || (wantBridge && d+1 < in.BridgeSize)
				if needP {
					v := allocNode(d+1, 0)
					for _, cid := range pIDs {
						g.edges[u] = append(g.edges[u], receiptProofEdge{to: v, chunk: cid})
					}
				}
				// Can take a bridge b if wantBridge && d+1 <= BridgeSize.
				if wantBridge && d+1 <= in.BridgeSize {
					v := allocNode(d+1, 1)
					for _, cid := range bIDs {
						g.edges[u] = append(g.edges[u], receiptProofEdge{to: v, chunk: cid})
					}
				}
			}
			if u := nodeID[d][1]; u >= 0 && wantBridge && d+1 <= in.BridgeSize {
				v := allocNode(d+1, 1)
				for _, cid := range pIDs {
					g.edges[u] = append(g.edges[u], receiptProofEdge{to: v, chunk: cid})
				}
			}
		}
		if wantPlain {
			for d := 2; d <= in.MaxSize; d++ {
				if id := nodeID[d][0]; id >= 0 {
					g.final[id] = true
				}
			}
		}
		if wantBridge {
			for d := 2; d <= in.BridgeSize; d++ {
				if id := nodeID[d][1]; id >= 0 {
					g.final[id] = true
				}
			}
		}
	}

	// Compute max combined length along any path from 0 to a final node.
	var maxDist [receiptProofMaxNodes]int
	for u := range g.nodeCount {
		for _, e := range g.edges[u] {
			if d := maxDist[u] + len(g.chunks[e.chunk]); d > maxDist[e.to] {
				maxDist[e.to] = d
			}
		}
	}
	for u := range g.nodeCount {
		if g.final[u] && maxDist[u] > g.maxLen {
			g.maxLen = maxDist[u]
		}
	}
	if g.maxLen > receiptProofMaxCombinedBytes {
		return g, false
	}

	return g, true
}

// ProveReceiptFragmentsClean is a one-sided sound prover over this immutable
// scanner generation. When it returns true (and ctx.Err() == nil), every
// admitted 2..MaxSize combination and 2..BridgeSize single-bridge combination
// is guaranteed to return a clean ScanTextForReceiptDLP result with zero
// matches, zero informational matches, and zero budget exhaustion.
func (s *Scanner) ProveReceiptFragmentsClean(ctx context.Context, in ReceiptFragmentProofInput) bool {
	if s == nil || ctx.Err() != nil || httpUploadCompressionFrom(ctx) != nil {
		return false
	}
	plan := s.getReceiptFragmentPlan()
	if !plan.eligible || plan.noGraphs || plan.canaries != nil {
		return false
	}
	g, ok := buildReceiptProofGraph(in)
	if ok && g.nodeCount <= 1 {
		return ctx.Err() == nil
	}
	return ok && s.proveFragmentGraph(ctx, plan, &g) || ctx.Err() == nil && s.provePaths(ctx, in)
}

// proveFragmentGraph proves the whole graph in stages.
func (s *Scanner) proveFragmentGraph(ctx context.Context, plan *receiptFragmentPlan, g *receiptProofGraph) bool {
	// Stage 0: Verify textual encoding triggers (HTML entities, quoted-printable,
	// character-code lists) are absent across all paths in g.
	if !proveTextEncodingsAbsent(g) {
		return false
	}

	// Stage 1: Plaintext, dotless, and whitespace-compacted regex + card monoid.
	if !s.proveRegexAndCardViews(plan, g) {
		return false
	}

	// Stage 2: Phase-0 known secrets (when envSecrets or fileSecrets exist).
	if plan.secretPlan != nil && !plan.secretPlan.proveGraphClean(g) {
		return false
	}

	// Stage 3: Embedded URL hostnames, userinfo, and URL card targets.
	urlDecodeRoots, ok := s.proveURLViews(g)
	if !ok {
		return false
	}

	// Stage 4: Streaming segments, split-hex, per-codec whole-string & card-only
	// URL-target decodes (including queryConcat/pathQueryConcat card reassembly),
	// known-secret phase-1, and decoded seed/card/pattern/reassembly verification.
	decodeWorkBytes, decodeWorkCands, decodeAssembledBytes, ok := s.proveSegmentsAndDecodes(ctx, plan, g, urlDecodeRoots)
	if !ok {
		return false
	}

	// Stage 5: Plaintext BIP-39 seed word-run check.
	if s.seedEnabled && !provePlaintextSeedAbsent(g, s.seedMinWords) {
		return false
	}

	// Stage 6: Terminal reassembly necessary-run monoid, kind==0 raw AC, nested
	// hex exclusion/inner proof, and conservative budget upper bound.
	if !s.proveTerminalReassemblyAndBudgets(plan, g, decodeWorkBytes, decodeWorkCands, decodeAssembledBytes) {
		return false
	}

	return ctx.Err() == nil
}

// proveTextEncodingsAbsent checks across all graph paths that:
// (a) HTML entity decoding is identity (when '&' is present),
// (b) Quoted-printable triggers ('=' followed by 2 hex digits) never occur,
// (c) Character-code / uniform-byte-glue runs never reach 8 consecutive tokens.
func proveTextEncodingsAbsent(g *receiptProofGraph) bool {
	sg := graphAsSmall(g)
	return proveSmallGraphTextEncodingsAbsent(&sg)
}

// proveSmallGraphTextEncodingsAbsent verifies that no path in a topologically
// ordered printable-ASCII graph sg (excluding % \ # @ + { } [ ] " ' < > ;) can
// trigger HTML entity unescaping, quoted-printable decoding, uniform-byte-glue
// decoding, or character-code decoding.
func proveSmallGraphTextEncodingsAbsent(sg *receiptSmallGraph) bool {
	hasAmp := false
	for _, ch := range sg.chunks {
		if strings.IndexByte(ch, '&') >= 0 {
			hasAmp = true
			break
		}
	}
	// (a) HTML entities: if any chunk contains '&', verify every '&...' entity
	// window across sg (including across edges) is unchanged by
	// decodeHTMLEntitiesChecked. An HTML5 entity body only consists of
	// [A-Za-z0-9#]; as soon as a terminator byte (';' or any non-body byte) or
	// the 48-byte bound is reached, we check that complete window once and
	// discard it without propagating across further edges.
	if hasAmp {
		isBody := func(b byte) bool {
			return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '#'
		}
		nodeTails := make([][]string, sg.nodeCount)
		nodeSeen := make([]map[string]struct{}, sg.nodeCount)
		pushTail := func(u uint16, tail string) bool {
			if dec, ok := decodeHTMLEntitiesChecked(tail); !ok || dec != tail {
				return false
			}
			if len(tail) >= 48 {
				return true // exceeded longest HTML5 entity; no further extension needed
			}
			if nodeSeen[u] == nil {
				nodeSeen[u] = make(map[string]struct{}, 8)
			}
			if _, ok := nodeSeen[u][tail]; ok {
				return true
			}
			if len(nodeTails[u]) >= 64 {
				return false
			}
			nodeSeen[u][tail] = struct{}{}
			nodeTails[u] = append(nodeTails[u], tail)
			return true
		}
		advanceTail := func(dst uint16, prefix, ch string) bool {
			need := 48 - len(prefix)
			if need <= 0 {
				return true
			}
			limit := min(len(ch), need)
			for i := range limit {
				if !isBody(ch[i]) {
					// Terminating byte (including ';', '=', '&', '/', ' ', etc.):
					// check with exact trailing byte context and stop propagating!
					win := prefix + ch[:i+1]
					if dec, ok := decodeHTMLEntitiesChecked(win); !ok || dec != win {
						return false
					}
					return true
				}
			}
			ext := prefix + ch[:limit]
			if limit == need && len(ch) >= need {
				if dec, ok := decodeHTMLEntitiesChecked(ext); !ok || dec != ext {
					return false
				}
				return true
			}
			return pushTail(dst, ext)
		}
		for u := range sg.nodeCount {
			for _, e := range sg.edges[u] {
				ch := sg.chunks[e.chunk]
				for _, prev := range nodeTails[u] {
					if !advanceTail(e.to, prev, ch) {
						return false
					}
				}
				for off := 0; off < len(ch); {
					idx := strings.IndexByte(ch[off:], '&')
					if idx < 0 {
						break
					}
					pos := off + idx
					if !advanceTail(e.to, "&", ch[pos+1:]) {
						return false
					}
					off = pos + 1
				}
			}
		}
	}

	// (b) Quoted-printable: '=' followed by 2 hex digits (printable ASCII has no \r/\n).
	// 3-state machine: 0=ground, 1=saw '=', 2=saw '=' + 1 hex digit.
	qpReach := make([]uint8, sg.nodeCount)
	qpReach[0] = 1 << 0
	for u := range sg.nodeCount {
		mask := qpReach[u]
		if mask == 0 {
			continue
		}
		for _, e := range sg.edges[u] {
			ch := sg.chunks[e.chunk]
			for st := uint8(0); st < 3; st++ {
				if mask&(1<<st) == 0 {
					continue
				}
				cur := st
				for i := range len(ch) {
					b := ch[i]
					switch cur {
					case 0:
						if b == '=' {
							cur = 1
						}
					case 1:
						if isHexDigitByte(b) {
							cur = 2
						} else if b == '=' {
							cur = 1
						} else {
							cur = 0
						}
					case 2:
						if isHexDigitByte(b) {
							return false // '=XX' quoted-printable hit!
						} else if b == '=' {
							cur = 1
						} else {
							cur = 0
						}
					}
				}
				qpReach[e.to] |= 1 << cur
			}
		}
	}

	// (c) Character-code and uniform-byte-glue runs:
	// (c1) Uniform-byte-glue runs (text_encodings.go:732): >= minDecimalCodeRun
	//      decimal byte values (0..255) separated by the EXACT SAME single
	//      asciiUniformByteGlue byte.
	type glueKey struct {
		inDigit     bool
		val         uint16 // 0..256 (256 means >255 invalid)
		glue        byte   // active uniform glue byte (0 = none yet)
		pendingGlue byte   // single glue byte just seen after a valid number
		run         uint8  // consecutive valid numbers in current uniform-glue chain
	}
	gReached := make([][]glueKey, sg.nodeCount)
	gSeen := make([]map[glueKey]struct{}, sg.nodeCount)
	gReached[0] = []glueKey{{}}
	for u := range sg.nodeCount {
		for _, e := range sg.edges[u] {
			ch := sg.chunks[e.chunk]
			for _, st := range gReached[u] {
				cur := st
				for i := range len(ch) {
					b := ch[i]
					if b >= '0' && b <= '9' {
						d := uint16(b - '0')
						if !cur.inDigit {
							if cur.pendingGlue != 0 {
								if cur.glue == 0 || cur.glue == cur.pendingGlue {
									cur.glue = cur.pendingGlue
									cur.run++
									if int(cur.run) >= minDecimalCodeRun {
										return false
									}
								} else {
									// Different glue byte starts a new 2-token chain.
									cur.glue = cur.pendingGlue
									cur.run = 2
								}
								cur.pendingGlue = 0
							} else {
								cur.glue = 0
								cur.run = 1
							}
							cur.inDigit = true
							cur.val = d
						} else {
							nv := cur.val*10 + d
							if nv > 255 {
								cur.val = 256
								cur.glue = 0
								cur.run = 0
							} else {
								cur.val = nv
							}
						}
					} else {
						if cur.inDigit && cur.val <= 255 && asciiUniformByteGlue[b] {
							cur.inDigit = false
							cur.val = 0
							cur.pendingGlue = b
						} else {
							cur = glueKey{}
						}
					}
				}
				if gSeen[e.to] == nil {
					gSeen[e.to] = make(map[glueKey]struct{}, 16)
				}
				if _, ok := gSeen[e.to][cur]; !ok {
					if len(gReached[e.to]) >= 128 {
						return false
					}
					gSeen[e.to][cur] = struct{}{}
					gReached[e.to] = append(gReached[e.to], cur)
				}
			}
		}
	}

	// (c2) Ordinary character-code runs (text_encodings.go:244): >= minDecimalCodeRun
	//      consecutive numeric/prefixed-octal/binary fields separated by
	//      asciiCharacterCodeSeparators.
	type ccFieldKey struct {
		inField  bool
		fieldBad bool // saw non-numeric char inside current field
		run      uint8
	}
	isCharCodeFieldByte := func(b byte) bool {
		// Exact union of bytes accepted by parseDecimalCharacterCode (numeric_channel.go)
		// and decodePrefixedCharacterCodes (0o/0O/0b/0B). '+' is excluded by Stage 0.
		return (b >= '0' && b <= '9') ||
			(b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F') ||
			b == '.' || b == '-' || b == '_' ||
			b == 'x' || b == 'X' || b == 'p' || b == 'P' ||
			b == 'o' || b == 'O'
	}
	flushCC := func(st *ccFieldKey) bool {
		if !st.inField {
			return true
		}
		if !st.fieldBad {
			st.run++
			if int(st.run) >= minDecimalCodeRun {
				return false
			}
		} else {
			st.run = 0
		}
		st.inField = false
		st.fieldBad = false
		return true
	}
	cReached := make([][]ccFieldKey, sg.nodeCount)
	cSeen := make([]map[ccFieldKey]struct{}, sg.nodeCount)
	cReached[0] = []ccFieldKey{{}}
	for u := range sg.nodeCount {
		if sg.final[u] {
			for _, st := range cReached[u] {
				cp := st
				if !flushCC(&cp) {
					return false
				}
			}
		}
		for _, e := range sg.edges[u] {
			ch := sg.chunks[e.chunk]
			for _, st := range cReached[u] {
				cur := st
				for i := range len(ch) {
					b := ch[i]
					if asciiCharacterCodeSeparators[b] {
						if !flushCC(&cur) {
							return false
						}
						continue
					}
					if !cur.inField {
						cur.inField = true
						// parseDecimalCharacterCode accepts fields starting with digit, '-', '.', or '+' ('+' is excluded by Stage 0).
						cur.fieldBad = (b < '0' || b > '9') && b != '-' && b != '.'
					} else if !cur.fieldBad && !isCharCodeFieldByte(b) {
						cur.fieldBad = true
					}
				}
				if cSeen[e.to] == nil {
					cSeen[e.to] = make(map[ccFieldKey]struct{}, 16)
				}
				if _, ok := cSeen[e.to][cur]; !ok {
					if len(cReached[e.to]) >= 64 {
						return false
					}
					cSeen[e.to][cur] = struct{}{}
					cReached[e.to] = append(cReached[e.to], cur)
				}
			}
		}
	}
	return true
}

func (s *Scanner) proveRegexAndCardViews(p *receiptFragmentPlan, g *receiptProofGraph) bool {
	// 1. Raw view: prefixAC + alwaysDFAs + BitcoinWIF Base58 run + strict card digit run.
	if !p.proveRegexOnChunks(g, g.chunks) {
		return false
	}
	if !s.proveCardDigitRunAbsent(g, g.chunks) {
		return false
	}
	// 2. Dotless subdomain view (if any chunk contains '.').
	if g.hasDot {
		dotless := make([]string, len(g.chunks))
		for i, ch := range g.chunks {
			dotless[i] = removeHostnameDots(ch)
		}
		if !p.proveRegexOnChunks(g, dotless) {
			return false
		}
	}
	// 3. Whitespace-compacted view (if any chunk contains ' ').
	if g.hasSpace {
		compacted := make([]string, len(g.chunks))
		for i, ch := range g.chunks {
			compacted[i] = strings.ReplaceAll(ch, " ", "")
		}
		if !p.proveRegexOnChunks(g, compacted) {
			return false
		}
	}
	return true
}

func (p *receiptFragmentPlan) proveRegexOnChunks(g *receiptProofGraph, chunks []string) bool {
	// A. Case-insensitive Aho-Corasick over all core + configured prefixes +
	// data:image/ + official AWS example credentials, then the automata of any
	// pattern whose literal occurs.
	if !p.provePrefixedPatterns(g, chunks) {
		return false
	}
	// B. Bitcoin WIF: a key is 51 or 52 Base58 characters with a checksum. No
	// run reaches 51 in most graphs. Hex digests can, so then check the runs
	// themselves with the pattern and its checksum.
	if len(p.wifPatterns) > 0 && !proveBase58RunBelow(g, chunks, bitcoinWIFMinLen) {
		spans := 0
		if !g.visitSpans(chunks, &receiptBase58Break, func(span string) bool {
			if len(span) < bitcoinWIFMinLen {
				return true
			}
			if spans++; spans > receiptProofMaxSegments {
				return false
			}
			for _, pattern := range p.wifPatterns {
				if _, _, found := pattern.matchSpan(span); found {
					return false
				}
			}
			return true
		}) {
			return false
		}
	}
	// B2. Canonical IBAN streaming country-code + length bound.
	if p.checkIBAN {
		if !proveIBANAbsent(g, chunks) {
			return false
		}
	}
	// C. Individual alwaysRun DFAs.
	for i := range p.alwaysDFAs {
		if !proveAlwaysDFAGraphClean(&p.alwaysDFAs[i], g, chunks) {
			return false
		}
	}
	return true
}

// provePrefixedPatterns proves that no pattern with a required literal matches
// on any path. Patterns whose literal never occurs need no further work.
func (p *receiptFragmentPlan) provePrefixedPatterns(g *receiptProofGraph, chunks []string) bool {
	if !p.hasPrefixAC {
		return true
	}
	hits := make(map[int]struct{})
	if !walkACGraph(&p.prefixAC, &receiptLowerASCIIValues, g, chunks, func(id int) bool {
		hits[id] = struct{}{}
		return len(p.prefixProofs[id].patterns) > 0
	}) {
		return false
	}
	proven := make(map[*receiptPatternProof]struct{})
	for id := range hits {
		for _, pattern := range p.prefixProofs[id].patterns {
			if _, done := proven[pattern]; done {
				continue
			}
			proven[pattern] = struct{}{}
			dfas := pattern.automata()
			if len(dfas) == 0 {
				return false
			}
			for i := range dfas {
				if !proveAlwaysDFAGraphClean(&dfas[i], g, chunks) {
					return false
				}
			}
		}
	}
	return true
}

func proveACGraphClean(ac *literalAutomaton[int], values *[256]int16, g *receiptProofGraph, chunks []string) bool {
	return walkACGraph(ac, values, g, chunks, func(int) bool { return false })
}

// walkACGraph runs ac over every path and reports each output it reaches to
// hit, which returns false to stop. It returns false when stopped or when the
// graph reaches more states than it tracks.
func walkACGraph(ac *literalAutomaton[int], values *[256]int16, g *receiptProofGraph, chunks []string, hit func(id int) bool) bool {
	type memoKey struct {
		st    uint32
		chunk uint16
	}
	stepMemo := make(map[memoKey]uint32, len(chunks)*4)
	var reached [receiptProofMaxNodes][]uint32
	var seen [receiptProofMaxNodes]map[uint32]struct{}
	reached[0] = []uint32{0}
	for u := range g.nodeCount {
		states := reached[u]
		if len(states) == 0 {
			continue
		}
		for _, e := range g.edges[u] {
			ch := chunks[e.chunk]
			for _, st := range states {
				mk := memoKey{st: st, chunk: e.chunk}
				cur, ok := stepMemo[mk]
				if !ok {
					cur = st
					for i := range len(ch) {
						v := values[ch[i]]
						if v < 0 {
							continue
						}
						cur = ac.step(cur, v)
						if cur&literalAutomatonOutBit != 0 {
							for _, id := range ac.out[cur&literalAutomatonStateMask] {
								if !hit(id) {
									return false
								}
							}
						}
					}
					stepMemo[mk] = cur
				}
				if seen[e.to] == nil {
					seen[e.to] = make(map[uint32]struct{}, 8)
				}
				if _, ok := seen[e.to][cur]; !ok {
					if len(reached[e.to]) >= 256 {
						return false
					}
					seen[e.to][cur] = struct{}{}
					reached[e.to] = append(reached[e.to], cur)
				}
			}
		}
	}
	return true
}

func proveAlwaysDFAGraphClean(dfa *receiptAlwaysDFA, g *receiptProofGraph, chunks []string) bool {
	if len(dfa.states) == 0 {
		// Fallback to uncached regexscreen.Walker if a custom alwaysRun regex
		// exceeded receiptProofMaxAlwaysDFAStates during compile.
		return proveAlwaysWalkerGraphClean(dfa.prog, g, chunks)
	}
	// Memoize (state, chunk) -> nextState (0 = uncomputed) since each chunk
	// repeats across depths 0..3.
	nChunks := len(chunks)
	stepMemo := make([]uint16, len(dfa.states)*nChunks)
	var reached [receiptProofMaxNodes][]uint16
	var seen [receiptProofMaxNodes][receiptProofMaxAlwaysDFAStates]bool
	reached[0] = []uint16{receiptDFAStart}
	seen[0][receiptDFAStart] = true
	for u := range g.nodeCount {
		states := reached[u]
		if len(states) == 0 {
			continue
		}
		if g.final[u] {
			for _, st := range states {
				if dfa.states[st][receiptDFAEnd] == receiptDFAMaybe {
					return false
				}
			}
		}
		for _, e := range g.edges[u] {
			ch := chunks[e.chunk]
			for _, st := range states {
				idx := int(st)*nChunks + int(e.chunk)
				cur := stepMemo[idx]
				if cur == 0 {
					cur = st
					for i := range len(ch) {
						cur = dfa.states[cur][ch[i]]
						if cur == receiptDFAMaybe {
							return false
						}
					}
					stepMemo[idx] = cur
				}
				if !seen[e.to][cur] {
					seen[e.to][cur] = true
					reached[e.to] = append(reached[e.to], cur)
				}
			}
		}
	}
	return true
}

func proveAlwaysWalkerGraphClean(prog *syntax.Prog, g *receiptProofGraph, chunks []string) bool {
	if prog == nil {
		return false
	}
	w := regexscreen.NewWalker(prog)
	type key struct {
		prev rune
		pcs  string
	}
	type node struct {
		prev rune
		pcs  []uint32
	}
	enc := func(pcs []uint32) string {
		if len(pcs) == 0 {
			return ""
		}
		b := make([]byte, len(pcs)*4)
		for i, pc := range pcs {
			binary.LittleEndian.PutUint32(b[i*4:], pc)
		}
		return string(b)
	}
	var reached [receiptProofMaxNodes][]node
	var seen [receiptProofMaxNodes]map[key]struct{}
	reached[0] = []node{{prev: -1}}
	for u := range g.nodeCount {
		if g.final[u] {
			for _, st := range reached[u] {
				if _, poss := w.Move(st.pcs, st.prev, -1); poss {
					return false
				}
			}
		}
		for _, e := range g.edges[u] {
			ch := chunks[e.chunk]
			for _, st := range reached[u] {
				curPCs := st.pcs
				curPrev := st.prev
				for i := range len(ch) {
					c := rune(ch[i])
					nextPCs, poss := w.Move(curPCs, curPrev, c)
					if poss {
						return false
					}
					curPCs = nextPCs
					curPrev = regexscreen.PreviousClass(c)
				}
				k := key{prev: curPrev, pcs: enc(curPCs)}
				if seen[e.to] == nil {
					seen[e.to] = make(map[key]struct{}, 8)
				}
				if _, ok := seen[e.to][k]; !ok {
					if len(reached[e.to]) >= 128 {
						return false
					}
					seen[e.to][k] = struct{}{}
					reached[e.to] = append(reached[e.to], node{prev: curPrev, pcs: append([]uint32(nil), curPCs...)})
				}
			}
		}
	}
	return true
}

func proveBase58RunBelow(g *receiptProofGraph, chunks []string, threshold int) bool {
	type b58Sum struct {
		prefix, suffix, peak int
		all                  bool
	}
	sums := make([]b58Sum, len(chunks))
	for i, ch := range chunks {
		s := b58Sum{all: true}
		run := 0
		for j := range len(ch) {
			if receiptBase58Byte[ch[j]] {
				run++
				if s.all {
					s.prefix = run
				}
				if run > s.peak {
					s.peak = run
				}
			} else {
				s.all = false
				run = 0
			}
		}
		s.suffix = run
		if s.peak >= threshold {
			return false
		}
		sums[i] = s
	}
	var maxSuf [receiptProofMaxNodes]int
	for u := range g.nodeCount {
		in := maxSuf[u]
		for _, e := range g.edges[u] {
			s := sums[e.chunk]
			if in+s.prefix >= threshold {
				return false
			}
			out := s.suffix
			if s.all {
				out = in + s.suffix
			}
			if out > maxSuf[e.to] {
				maxSuf[e.to] = out
			}
		}
	}
	return true
}

// minPrintableASCIIBytes returns a provable lower bound on the contiguous
// printable-ASCII (0x20..0x7E) byte count of any match of expr, and whether
// every matched rune is guaranteed printable ASCII (no wildcards/non-ASCII).
func minPrintableASCIIBytes(expr string) (int, bool) {
	re, err := syntax.Parse(expr, syntax.Perl)
	if err != nil {
		return 0, false
	}
	var walk func(r *syntax.Regexp) (int, bool)
	walk = func(r *syntax.Regexp) (int, bool) {
		switch r.Op {
		case syntax.OpNoMatch:
			return 0, false
		case syntax.OpEmptyMatch, syntax.OpBeginLine, syntax.OpEndLine,
			syntax.OpBeginText, syntax.OpEndText, syntax.OpWordBoundary, syntax.OpNoWordBoundary:
			return 0, true
		case syntax.OpLiteral:
			for _, c := range r.Rune {
				if c < 0x20 || c > 0x7e {
					return 0, false
				}
			}
			return len(r.Rune), true
		case syntax.OpCharClass:
			if len(r.Rune) == 0 {
				return 0, false
			}
			for i := 0; i < len(r.Rune); i += 2 {
				lo, hi := r.Rune[i], r.Rune[i+1]
				// Go (?i) adds Unicode simple-fold runes U+017F (ſ) and U+212A (K)
				// which normalize.ForDLP folds to ASCII 's' and 'k'.
				if (lo == 0x017f && hi == 0x017f) || (lo == 0x212a && hi == 0x212a) {
					continue
				}
				if lo < 0x20 || hi > 0x7e {
					return 0, false
				}
			}
			return 1, true
		case syntax.OpAnyCharNotNL, syntax.OpAnyChar:
			return 0, false
		case syntax.OpCapture:
			if len(r.Sub) != 1 {
				return 0, false
			}
			return walk(r.Sub[0])
		case syntax.OpStar, syntax.OpQuest:
			if len(r.Sub) != 1 {
				return 0, false
			}
			_, ok := walk(r.Sub[0])
			return 0, ok
		case syntax.OpPlus:
			if len(r.Sub) != 1 {
				return 0, false
			}
			return walk(r.Sub[0])
		case syntax.OpRepeat:
			if len(r.Sub) != 1 {
				return 0, false
			}
			m, ok := walk(r.Sub[0])
			if !ok {
				return 0, false
			}
			return r.Min * m, true
		case syntax.OpConcat:
			total := 0
			for _, sub := range r.Sub {
				m, ok := walk(sub)
				if !ok {
					return 0, false
				}
				total += m
			}
			return total, true
		case syntax.OpAlternate:
			if len(r.Sub) == 0 {
				return 0, false
			}
			best := -1
			for _, sub := range r.Sub {
				m, ok := walk(sub)
				if !ok {
					return 0, false
				}
				if best < 0 || m < best {
					best = m
				}
			}
			return best, true
		default:
			return 0, false
		}
	}
	return walk(re.Simplify())
}

// printableRunFloor returns a lower bound on the longest contiguous
// printable-ASCII run in any match of expr against ForDLP output, or zero.
// ForDLP folds the two runes outside ASCII that (?i) adds to 's' and 'k'.
func printableRunFloor(expr string) int {
	re, err := syntax.Parse(expr, syntax.Perl)
	if err != nil {
		return 0
	}
	// A piece's best run, the runs that touch its ends, and whether it is
	// printable throughout, so that runs join across it.
	type piece struct {
		best, head, tail int
		solid            bool
	}
	join := func(a, b piece) piece {
		out := piece{best: max(a.best, b.best, a.tail+b.head), head: a.head, tail: b.tail, solid: a.solid && b.solid}
		if a.solid {
			out.head = a.head + b.head
		}
		if b.solid {
			out.tail = b.tail + a.tail
		}
		return out
	}
	solid := func(n int) piece { return piece{best: n, head: n, tail: n, solid: true} }
	var walk func(r *syntax.Regexp) piece
	repeat := func(sub piece, times int, more bool) piece {
		out := solid(0)
		for range times {
			out = join(out, sub)
		}
		if more && !sub.solid {
			out = join(out, piece{}) // what follows may not touch
		}
		return out
	}
	walk = func(r *syntax.Regexp) piece {
		switch r.Op {
		case syntax.OpEmptyMatch, syntax.OpBeginLine, syntax.OpEndLine, syntax.OpBeginText, syntax.OpEndText,
			syntax.OpWordBoundary, syntax.OpNoWordBoundary:
			return solid(0)
		case syntax.OpLiteral:
			for _, c := range r.Rune {
				if c < 0x20 || c > 0x7e {
					return piece{}
				}
			}
			return solid(len(r.Rune))
		case syntax.OpCharClass:
			for i := 0; i < len(r.Rune); i += 2 {
				lo, hi := r.Rune[i], r.Rune[i+1]
				if (lo < 0x20 || hi > 0x7e) && (lo != hi || lo != 0x017f && lo != 0x212a) {
					return piece{}
				}
			}
			return solid(1)
		case syntax.OpCapture:
			return walk(r.Sub[0])
		case syntax.OpStar, syntax.OpQuest:
			return repeat(walk(r.Sub[0]), 0, true)
		case syntax.OpPlus:
			return repeat(walk(r.Sub[0]), 1, true)
		case syntax.OpRepeat:
			return repeat(walk(r.Sub[0]), r.Min, r.Max != r.Min)
		case syntax.OpConcat:
			out := solid(0)
			for _, sub := range r.Sub {
				out = join(out, walk(sub))
			}
			return out
		case syntax.OpAlternate:
			out := walk(r.Sub[0])
			for _, sub := range r.Sub[1:] {
				p := walk(sub)
				out = piece{best: min(out.best, p.best), head: min(out.head, p.head), tail: min(out.tail, p.tail), solid: out.solid && p.solid}
			}
			return out
		default:
			return piece{}
		}
	}
	return walk(re.Simplify()).best
}

// minRawMaskBytes returns a provable lower bound on the longest contiguous run
// of bytes in mask that every match of expr against raw unnormalized bytes must
// contain. Membership is derived directly from mask (and SimpleFold closure
// when FoldCase is active) so the regex proof and run verifier share one table.
func minRawMaskBytes(expr string, mask *[256]uint8) (int, bool) {
	if mask == nil {
		return 0, false
	}
	re, err := syntax.Parse(expr, syntax.Perl)
	if err != nil {
		return 0, false
	}
	singleRuneBytes := func(c rune) (int, bool) {
		if c < 0 || !utf8.ValidRune(c) {
			return 0, false
		}
		var buf [utf8.UTFMax]byte
		n := utf8.EncodeRune(buf[:], c)
		for _, b := range buf[:n] {
			if mask[b] == 0 {
				return 0, false
			}
		}
		return n, true
	}
	runeMinBytes := func(c rune, foldCase bool) (int, bool) {
		minN, ok := singleRuneBytes(c)
		if !ok {
			return 0, false
		}
		if foldCase {
			for f := unicode.SimpleFold(c); f != c; f = unicode.SimpleFold(f) {
				fn, fok := singleRuneBytes(f)
				if !fok {
					return 0, false
				}
				if fn < minN {
					minN = fn
				}
			}
		}
		return minN, true
	}
	// walk returns (minRun, allInMask):
	//   minRun:    minimum contiguous mask byte run inside every match of r
	//   allInMask: true iff every byte matched by r is guaranteed in mask
	var walk func(r *syntax.Regexp) (int, bool)
	walk = func(r *syntax.Regexp) (int, bool) {
		switch r.Op {
		case syntax.OpNoMatch:
			return 0, false
		case syntax.OpEmptyMatch, syntax.OpBeginLine, syntax.OpEndLine,
			syntax.OpBeginText, syntax.OpEndText, syntax.OpWordBoundary, syntax.OpNoWordBoundary:
			return 0, true
		case syntax.OpLiteral:
			best, cur := 0, 0
			all := true
			foldCase := r.Flags&syntax.FoldCase != 0
			for _, c := range r.Rune {
				if n, ok := runeMinBytes(c, foldCase); ok {
					cur += n
					if cur > best {
						best = cur
					}
				} else {
					all = false
					cur = 0
				}
			}
			return best, all
		case syntax.OpCharClass:
			if len(r.Rune) == 0 || len(r.Rune)%2 != 0 {
				return 0, false
			}
			minB := 4
			foldCase := r.Flags&syntax.FoldCase != 0
			for i := 0; i < len(r.Rune); i += 2 {
				lo, hi := r.Rune[i], r.Rune[i+1]
				if lo < 0 || hi < lo {
					return 0, false
				}
				if hi <= 0x7f {
					for c := lo; c <= hi; c++ {
						n, ok := runeMinBytes(c, foldCase)
						if !ok {
							return 0, false
						}
						if n < minB {
							minB = n
						}
					}
					continue
				}
				if lo == hi {
					n, ok := runeMinBytes(lo, foldCase)
					if !ok {
						return 0, false
					}
					if n < minB {
						minB = n
					}
					continue
				}
				return 0, false
			}
			return minB, true
		case syntax.OpAnyCharNotNL, syntax.OpAnyChar:
			return 0, false
		case syntax.OpCapture:
			if len(r.Sub) != 1 {
				return 0, false
			}
			return walk(r.Sub[0])
		case syntax.OpStar, syntax.OpQuest:
			if len(r.Sub) != 1 {
				return 0, false
			}
			_, all := walk(r.Sub[0])
			return 0, all
		case syntax.OpPlus:
			if len(r.Sub) != 1 {
				return 0, false
			}
			return walk(r.Sub[0])
		case syntax.OpRepeat:
			if len(r.Sub) != 1 {
				return 0, false
			}
			m, all := walk(r.Sub[0])
			if r.Min == 0 {
				return 0, all
			}
			if all {
				return r.Min * m, true
			}
			return m, false
		case syntax.OpConcat:
			best, cur := 0, 0
			all := true
			for _, sub := range r.Sub {
				m, subAll := walk(sub)
				if m > best {
					best = m
				}
				if subAll {
					cur += m
					if cur > best {
						best = cur
					}
				} else {
					all = false
					cur = 0
				}
			}
			return best, all
		case syntax.OpAlternate:
			if len(r.Sub) == 0 {
				return 0, false
			}
			best := -1
			all := true
			for _, sub := range r.Sub {
				m, subAll := walk(sub)
				if best < 0 || m < best {
					best = m
				}
				if !subAll {
					all = false
				}
			}
			if best < 0 {
				return 0, false
			}
			return best, all
		default:
			return 0, false
		}
	}
	minRun, _ := walk(re.Simplify())
	return minRun, minRun > 0
}

// proveIBANAbsent proves that no \w-bounded token across g can match the
// canonical IBAN regex (?i)\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b with a valid SWIFT
// IBAN country code and matching country length from ibanCountryLengths.
func proveIBANAbsent(g *receiptProofGraph, chunks []string) bool {
	type ibanSt struct {
		n     uint8 // 0..35 (35 = >34 invalid)
		b0    byte  // uppercased 1st char
		b1    byte  // uppercased 2nd char
		valid bool  // still satisfies [A-Z]{2}[0-9]{2}[A-Z0-9]* and valid CC
	}
	isWord := func(b byte) bool {
		return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_'
	}
	flush := func(st *ibanSt) bool {
		if st.valid && st.n >= 15 && st.n <= 34 {
			if exp, ok := ibanCountryLengths[string([]byte{st.b0, st.b1})]; ok && int(st.n) == exp {
				return false
			}
		}
		*st = ibanSt{}
		return true
	}
	var reached [receiptProofMaxNodes][]ibanSt
	var seen [receiptProofMaxNodes]map[ibanSt]struct{}
	reached[0] = []ibanSt{{}}
	for u := range g.nodeCount {
		if g.final[u] {
			for _, st := range reached[u] {
				cp := st
				if !flush(&cp) {
					return false
				}
			}
		}
		for _, e := range g.edges[u] {
			ch := chunks[e.chunk]
			for _, st := range reached[u] {
				cur := st
				for i := range len(ch) {
					b := ch[i]
					if !isWord(b) {
						if !flush(&cur) {
							return false
						}
						continue
					}
					if cur.n == 0 {
						cur.valid = true
					}
					if cur.n >= 35 {
						cur.valid = false
						continue
					}
					if b == '_' {
						cur.valid = false
						cur.n = 35
						continue
					}
					ub := asciiUpperByte(b)
					switch cur.n {
					case 0:
						if ub < 'A' || ub > 'Z' {
							cur.valid = false
						}
						cur.b0 = ub
					case 1:
						if cur.valid {
							if ub < 'A' || ub > 'Z' {
								cur.valid = false
							} else {
								cur.b1 = ub
								if _, ok := ibanCountryLengths[string([]byte{cur.b0, cur.b1})]; !ok {
									cur.valid = false
								}
							}
						}
					case 2, 3:
						if cur.valid && (ub < '0' || ub > '9') {
							cur.valid = false
						}
					}
					cur.n++
					if cur.n > 34 {
						cur.valid = false
					}
				}
				// Collapse invalid tokens to one canonical state so state count stays tiny.
				if cur.n > 0 && !cur.valid {
					cur = ibanSt{n: 35, valid: false}
				}
				if seen[e.to] == nil {
					seen[e.to] = make(map[ibanSt]struct{}, 8)
				}
				if _, ok := seen[e.to][cur]; !ok {
					if len(reached[e.to]) >= 128 {
						return false
					}
					seen[e.to][cur] = struct{}{}
					reached[e.to] = append(reached[e.to], cur)
				}
			}
		}
	}
	return true
}

// proveCardDigitRunAbsent uses the conservative printable-ASCII card digit-run
// monoid (every punctuation byte bridges, ASCII letters reset to 0). If no path
// can reach carddlp.MinDigits (14), neither strict receipt card policy, generic
// card regexes, nor ScalarIntegerCardRuns can match. A digit run that is
// strictly interior to one chunk (flanked on both sides by ASCII letters) cannot
// merge with adjacent chunks, so it is verified directly without identifier-barrier
// suppression.
func (s *Scanner) proveCardDigitRunAbsent(g *receiptProofGraph, chunks []string) bool {
	type cardSum struct {
		prefix, suffix int
		hasLetter      bool
	}
	sums := make([]cardSum, len(chunks))
	for i, ch := range chunks {
		var cs cardSum
		run := 0
		segStart := 0
		for j := range len(ch) {
			b := ch[j]
			switch {
			case b >= '0' && b <= '9':
				run++
				if !cs.hasLetter {
					cs.prefix = run
				}
			case (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z'):
				if cs.hasLetter && run >= carddlp.MinDigits {
					if !s.interiorCardSpanClean(ch[segStart:j]) {
						return false
					}
				}
				cs.hasLetter = true
				segStart = j + 1
				run = 0
			}
		}
		cs.suffix = run
		if cs.prefix >= carddlp.MinDigits || cs.suffix >= carddlp.MinDigits {
			return false
		}
		sums[i] = cs
	}
	var maxSuf [receiptProofMaxNodes]int
	for u := range g.nodeCount {
		in := maxSuf[u]
		for _, e := range g.edges[u] {
			cs := sums[e.chunk]
			if in+cs.prefix >= carddlp.MinDigits {
				return false
			}
			out := cs.suffix
			if !cs.hasLetter {
				out = in + cs.suffix
			}
			if out > maxSuf[e.to] {
				maxSuf[e.to] = out
			}
		}
	}
	return true
}

// interiorCardSpanClean verifies that a letter-flanked span inside a single
// chunk cannot produce any strict receipt card or configured card finding,
// checking both the raw span and its extracted contiguous digits (which carry
// no identifier barriers).
func (s *Scanner) interiorCardSpanClean(span string) bool {
	var digitBuf [64]byte
	digits := digitBuf[:0]
	for i := range len(span) {
		if b := span[i]; b >= '0' && b <= '9' {
			digits = append(digits, b)
		}
	}
	digitStr := string(digits)
	for _, cand := range [2]string{digitStr, span} {
		if _, found := strictReceiptCardMatch(cand, ""); found {
			return false
		}
		hit := false
		carddlp.VisitCorroborated(cand, func(c carddlp.Candidate) bool {
			hit = true
			return true
		})
		if hit {
			return false
		}
		for _, idx := range s.dlpCardPatternIndices {
			p := s.dlpPatterns[idx].forReceipt()
			if p.re == nil {
				return false
			}
			for _, re := range [2]*regexp.Regexp{p.re, p.withoutLeftBoundary} {
				if re == nil {
					continue
				}
				for _, m := range re.FindAllStringIndex(cand, -1) {
					if p.validate == nil || p.validate(cand[m[0]:m[1]]) {
						return false
					}
				}
			}
		}
	}
	return true
}

func (sp *receiptSecretPhase0Plan) proveGraphClean(g *receiptProofGraph) bool {
	if sp.hasDirect && !proveACGraphClean(&sp.directAC, &receiptLowerASCIIValues, g, g.chunks) {
		return false
	}
	if sp.hasStd64 && !proveProjectedACGraphClean(&sp.std64AC, &encodedTokenBytes[encodedTokenBase64Std], false, false, g) {
		return false
	}
	if sp.hasURL64 && !proveProjectedACGraphClean(&sp.url64AC, &encodedTokenBytes[encodedTokenBase64URL], false, false, g) {
		return false
	}
	if sp.hasStd32 && !proveProjectedACGraphClean(&sp.std32AC, &encodedTokenBytes[encodedTokenBase32], false, false, g) {
		return false
	}
	if sp.hasHex && !proveProjectedACGraphClean(&sp.hexNoZeroAC, nil, true, true, g) {
		return false
	}
	return true
}

func proveProjectedACGraphClean(ac *literalAutomaton[int], keep *[256]bool, hexLower, dropZero bool, g *receiptProofGraph) bool {
	proj := make([]string, len(g.chunks))
	var b strings.Builder
	for i, ch := range g.chunks {
		b.Reset()
		b.Grow(len(ch))
		for j := range len(ch) {
			c := ch[j]
			if hexLower {
				if c >= 'A' && c <= 'F' {
					c += 'a' - 'A'
				}
				if (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') {
					if dropZero && c == '0' {
						continue
					}
					b.WriteByte(c)
				}
			} else if keep[c] {
				b.WriteByte(c)
			}
		}
		proj[i] = b.String()
	}
	vals := &receiptExactASCIIValues
	if hexLower {
		vals = &receiptLowerASCIIValues
	}
	return proveACGraphClean(ac, vals, g, proj)
}

// proveURLViews verifies embedded URL userinfo (absent because '@' was
// rejected), hostnames (fixed authority + checkSubdomainEntropy + hostname
// targets), and URL card targets (path, query, keys, values, noise-stripped,
// queryConcat, pathQueryConcat, alnumConcat) across every path in g.
// Returns concrete URL-target decode roots that Stage 4 must also verify.
// receiptProofMaxExtendedHosts bounds the hostnames extendedHostnames lists.
const receiptProofMaxExtendedHosts = 2048

// extendedHostnames lists the hostnames that a URL ending inside its authority
// can take when other chunks follow it: the text up to the next authority
// delimiter or space, or to the end of a combination. A URL token can also end
// earlier, at a byte no hostname holds or by dropping trailing dots, so every
// such shorter form is listed too. Hostnames url.Parse would refuse are kept;
// checking more names than the scanner sees is safe.
func extendedHostnames(g *receiptProofGraph, open map[uint16]string) (map[string]struct{}, bool) {
	hosts := make(map[string]struct{}, 64)
	add := func(host string) bool {
		for i := range len(host) {
			if b := host[i]; !isASCIIAlphanumeric(b) && b != '.' && b != '-' && b != '_' {
				hosts[strings.TrimRight(host[:i], ".")] = struct{}{}
			}
		}
		hosts[host] = struct{}{}
		hosts[strings.TrimRight(host, ".")] = struct{}{}
		return len(hosts) <= receiptProofMaxExtendedHosts
	}
	type at struct {
		node uint8
		host string
	}
	visited := make(map[at]struct{}, 64)
	var walk func(node uint8, host string) bool
	walk = func(node uint8, host string) bool {
		if _, done := visited[at{node, host}]; done {
			return true
		}
		visited[at{node, host}] = struct{}{}
		if g.final[node] && !add(host) {
			return false
		}
		for _, e := range g.edges[node] {
			ch := g.chunks[e.chunk]
			if end := strings.IndexAny(ch, "/?:# "); end >= 0 {
				if !add(host + ch[:end]) {
					return false
				}
			} else if !walk(e.to, host+ch) {
				return false
			}
		}
		return true
	}
	for node := range g.nodeCount {
		for _, e := range g.edges[node] {
			if host, ok := open[e.chunk]; ok && !walk(e.to, host) {
				return nil, false
			}
		}
	}
	delete(hosts, "")
	return hosts, true
}

func (s *Scanner) proveURLViews(g *receiptProofGraph) ([]string, bool) {
	if !g.hasColon && !g.hasSlash {
		return nil, true
	}
	// Graph-wide 3-state reachability check ensuring NO multi-chunk path
	// (2, 3, or more chunks, including via single-byte '/' bridges) can form "://".
	// States: bit 0 = ground, bit 1 = ended with ':', bit 2 = ended with ':/'.
	var sepMask [receiptProofMaxNodes]uint8
	sepMask[0] = 1 << 0
	for u := range g.nodeCount {
		m := sepMask[u]
		if m == 0 {
			continue
		}
		for _, e := range g.edges[u] {
			ch := g.chunks[e.chunk]
			dst := int(e.to)
			for st := uint8(0); st < 3; st++ {
				if m&(1<<st) == 0 {
					continue
				}
				cur := st
				fromSeam := st > 0
				for i := range len(ch) {
					switch ch[i] {
					case ':':
						cur = 1
						fromSeam = false
					case '/':
						switch cur {
						case 1:
							cur = 2
						case 2:
							if fromSeam {
								return nil, false
							}
							cur = 0
						default:
							cur = 0
							fromSeam = false
						}
					default:
						cur = 0
						fromSeam = false
					}
				}
				sepMask[dst] |= 1 << cur
			}
		}
	}
	if !g.hasURLSep {
		return nil, true
	}

	// Verify every chunk containing "://" starts with a complete http(s):// URL
	// whose hostname is terminated inside the same chunk by '/', '?', or an
	// explicit numeric ":port" (so no following chunk can change parsed.Hostname()).
	type chunkURLInfo struct {
		isURL       bool
		host        string
		path        string
		pathNoise   string
		hasQuery    bool
		hasPortOnly bool
		firstSepIdx int // index of '?' if hasQuery, else -1
	}
	urlInfo := make([]chunkURLInfo, len(g.chunks))
	checkedHosts := make(map[string]struct{}, 4)
	openHosts := make(map[uint16]string)
	var hostnameDecodeRoots []string
	checkHost := func(host string) bool {
		if _, done := checkedHosts[host]; done {
			return true
		}
		checkedHosts[host] = struct{}{}
		if !s.checkSubdomainEntropy(host).Allowed {
			return false
		}
		// Check hostname card targets & hostname prefix decodes once.
		for _, ht := range appendHostnameCardTargets(nil, host) {
			if hasMinimumASCIIDigits(ht.text, carddlp.MinDigits) {
				return false
			}
		}
		if prefix, ok := hostnameEncodedPrefix(host); ok {
			hostnameDecodeRoots = append(hostnameDecodeRoots, removeHostnameDots(prefix))
		}
		if strings.Contains(host, ".") {
			hostnameDecodeRoots = append(hostnameDecodeRoots, host)
		}
		return true
	}
	for i, ch := range g.chunks {
		idx := strings.Index(ch, textURLTokenSeparator)
		if idx < 0 {
			continue
		}
		// Require URL to start at offset 0 (no embedded mid-atom "://") and have
		// no second "://" inside the same atom.
		if idx == 0 || strings.Contains(ch[idx+3:], textURLTokenSeparator) {
			return nil, false
		}
		scheme := strings.ToLower(ch[:idx])
		if scheme != "http" && scheme != "https" {
			return nil, false
		}
		rest := ch[idx+3:]
		// No spaces inside URL atom.
		if strings.ContainsAny(ch, " \t\r\n") {
			return nil, false
		}
		term := strings.IndexAny(rest, "/?")
		hasPortOnly, explicitPort := false, false
		if term <= 0 {
			// Allow authority-only URLs. With an explicit numeric ":port"
			// (e.g. "http://r000015.load.example:33127" or "http://127.0.0.1:42965"),
			// ':' terminates the hostname, so appending any subsequent chunk
			// either keeps parsed.Hostname() unchanged or makes url.Parse fail.
			// Without one, following chunks extend the hostname, and
			// extendedHostnames lists every result below.
			colon := strings.IndexByte(rest, ':')
			if term == 0 || rest == "" || colon == 0 || colon > 0 && colon+1 >= len(rest) {
				return nil, false
			}
			if colon > 0 {
				for j := colon + 1; j < len(rest); j++ {
					if rest[j] < '0' || rest[j] > '9' {
						return nil, false
					}
				}
				explicitPort = true
			} else {
				openHosts[uint16(i&0xffff)] = rest
			}
			hasPortOnly = true
		}
		parsed, err := url.Parse(ch)
		if err != nil || parsed.User != nil || parsed.Hostname() == "" {
			return nil, false
		}
		if explicitPort && parsed.Port() == "" {
			return nil, false
		}
		// Verify parsed.String() identity (no hidden escaping differences).
		if parsed.String() != ch {
			return nil, false
		}
		host := parsed.Hostname()
		if !checkHost(host) {
			return nil, false
		}
		qIdx := strings.IndexByte(ch, '?')
		urlInfo[i] = chunkURLInfo{
			isURL:       true,
			host:        host,
			path:        parsed.Path,
			pathNoise:   stripURLNoise(parsed.Path),
			hasQuery:    qIdx >= 0,
			hasPortOnly: hasPortOnly,
			firstSepIdx: qIdx,
		}
		// Check path segments of length >= 10 for urlDLPTargets path decoding.
		for _, seg := range urlPathDecodeSegments(parsed.Path, parsed.EscapedPath()) {
			if len(seg) >= 10 {
				hostnameDecodeRoots = append(hostnameDecodeRoots, seg)
			}
		}
	}

	if len(openHosts) > 0 {
		hosts, ok := extendedHostnames(g, openHosts)
		if !ok {
			return nil, false
		}
		for host := range hosts {
			if !checkHost(host) {
				return nil, false
			}
		}
	}

	// Streaming URL parser over g:
	// Tracks (mode, curDigitRun, concatDigitRun, alnumDigitRun, keyBuf).
	// Notice: inside a URL token, once '?' is seen:
	//   - '&' closes the current query pair and starts a new key;
	//   - '=' inside urlQueryKey switches to urlQueryValue;
	//   - ' ' (space) terminates the URL token!
	// We check:
	//   (1) No query key equals "dns" (DoH decoding).
	//   (2) Digit-run monoid (< 14) on:
	//       - full token / rawQuery / key / value / stripURLNoise (all bounded by
	//         the same conservative digit-run where letters reset & punctuation bridges!),
	//       - queryConcat (value bytes only, skipping '&key='!),
	//       - pathQueryConcat (stripURLNoise(path) + queryConcat!).
	// Note: because stripURLNoise and stripToAlphanumeric ONLY delete punctuation
	// and NEVER delete ASCII letters or digits, a printable-ASCII string's
	// conservative digit-run (letters reset, punctuation bridges) is IDENTICAL
	// before and after stripURLNoise / stripToAlphanumeric!
	// The ONLY views that delete LETTERS are queryConcat & pathQueryConcat (which
	// delete query keys like "&b=" between query values!).
	type urlMode uint8
	const (
		uOut urlMode = iota
		uPort
		uPath
		uKey
		uVal
	)
	type uState struct {
		mode        urlMode
		prevWord    bool // previous char was word char (affects URLSpans start boundary)
		wordStarted bool // active URL started immediately after a word char, so URLSpans may reject it
		valRun      uint8
		concatRun   uint8 // digit run across pathNoise + query values (deleting '&key=')
		keyMatch    uint8 // 0..4 prefix match for exact key "dns" (4 = non-dns)
	}
	stepKey := func(km uint8, b byte) uint8 {
		switch km {
		case 0:
			if b == 'd' {
				return 1
			}
		case 1:
			if b == 'n' {
				return 2
			}
		case 2:
			if b == 's' {
				return 3
			}
		}
		return 4
	}
	advDigit := func(run uint8, b byte) (uint8, bool) {
		if b >= '0' && b <= '9' {
			run++
			return run, run >= carddlp.MinDigits
		}
		if (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') {
			return 0, false
		}
		return run, false
	}

	var reached [receiptProofMaxNodes][]uState
	var seen [receiptProofMaxNodes]map[uState]struct{}
	reached[0] = []uState{{mode: uOut}}

	for u := range g.nodeCount {
		for _, e := range g.edges[u] {
			ch := g.chunks[e.chunk]
			info := urlInfo[e.chunk]
			for _, st := range reached[u] {
				cur := st
				// Step chunk bytes through streaming URL state machine.
				i := 0
				if info.isURL && cur.mode != uOut && cur.wordStarted && !cur.prevWord {
					// Fail closed on ambiguous consecutive URL starts: the earlier URL
					// followed a word byte so URLSpans can reject it, while the non-word
					// byte before this chunk satisfies \b and lets URLSpans start here.
					return nil, false
				}
				if cur.mode == uOut && info.isURL {
					cur.wordStarted = st.prevWord
					// If preceded by a word byte, URLSpans may skip or start;
					// conservatively consider starting a URL here regardless!
					// Also check if URL path ends without query vs has query.
					if info.hasQuery {
						// Compute pathNoise trailing digit run for pathQueryConcat!
						pRun := uint8(0)
						for j := range len(info.pathNoise) {
							var hit bool
							pRun, hit = advDigit(pRun, info.pathNoise[j])
							if hit {
								return nil, false
							}
						}
						cur.mode = uKey
						cur.valRun = 0
						cur.concatRun = pRun
						cur.keyMatch = 0
						i = info.firstSepIdx + 1
					} else if info.hasPortOnly {
						cur.mode = uPort
						cur.valRun = 0
						cur.concatRun = 0
						cur.keyMatch = 0
						i = len(ch)
					} else {
						pRun := uint8(0)
						for j := range len(info.pathNoise) {
							var hit bool
							pRun, hit = advDigit(pRun, info.pathNoise[j])
							if hit {
								return nil, false
							}
						}
						cur.mode = uPath
						cur.valRun = pRun
						cur.concatRun = pRun
						cur.keyMatch = 0
						i = len(ch)
					}
				}
				for ; i < len(ch); i++ {
					b := ch[i]
					if b == ' ' {
						cur.mode = uOut
						cur.wordStarted = false
						cur.valRun = 0
						cur.concatRun = 0
						cur.keyMatch = 0
						continue
					}
					switch cur.mode {
					case uOut:
						// Outside URL: nothing to emit for URL targets.
					case uPort:
						switch b {
						case '?':
							cur.mode = uKey
							cur.keyMatch = 0
							cur.valRun = 0
						case '/':
							cur.mode = uPath
							cur.valRun = 0
							cur.concatRun = 0
						}
					case uPath:
						if b == '?' {
							cur.mode = uKey
							cur.keyMatch = 0
							cur.valRun = 0
						} else {
							var hit bool
							cur.valRun, hit = advDigit(cur.valRun, b)
							if hit {
								return nil, false
							}
							cur.concatRun = cur.valRun
						}
					case uKey:
						switch b {
						case '=':
							if cur.keyMatch == 3 {
								return nil, false // "dns=" query param -> DoH fallback
							}
							cur.mode = uVal
							cur.valRun = 0
						case '&':
							cur.keyMatch = 0
							cur.valRun = 0
						default:
							cur.keyMatch = stepKey(cur.keyMatch, b)
						}
					case uVal:
						if b == '&' {
							cur.mode = uKey
							cur.keyMatch = 0
							cur.valRun = 0
						} else {
							var hit bool
							cur.valRun, hit = advDigit(cur.valRun, b)
							if hit {
								return nil, false
							}
							cur.concatRun, hit = advDigit(cur.concatRun, b)
							if hit {
								return nil, false
							}
						}
					}
				}
				if len(ch) > 0 {
					last := ch[len(ch)-1]
					cur.prevWord = (last >= 'a' && last <= 'z') || (last >= 'A' && last <= 'Z') || (last >= '0' && last <= '9') || last == '_'
				}
				if seen[e.to] == nil {
					seen[e.to] = make(map[uState]struct{}, 8)
				}
				if _, ok := seen[e.to][cur]; !ok {
					if len(reached[e.to]) >= receiptProofMaxURLStates {
						return nil, false
					}
					seen[e.to][cur] = struct{}{}
					reached[e.to] = append(reached[e.to], cur)
				}
			}
		}
	}
	return hostnameDecodeRoots, true
}

// proveSegmentsAndDecodes verifies all decode roots across g in three tiers:
//
//	4A. Ordinary encoding-delimited segments, whitespace-compacted segments,
//	    slash-bearing Base64 runs, and split-hex absence.
//	4B. Per-codec whole-string binary decodes (raw & stripped hex/base64/base32),
//	    skipping impossible frozen states when !hasSecrets and verifying only
//	    actual decoded byte slices with their own codec.
//	4C. Card-only URL target decodes and card-only reassembly covering
//	    url_query_key, url_query_value, queryConcat, pathQueryConcat, and
//	    extended url_path segments.
func (s *Scanner) proveSegmentsAndDecodes(ctx context.Context, plan *receiptFragmentPlan, g *receiptProofGraph, extraRoots []string) (int, int, int, bool) {
	segments := make(map[string]struct{}, 64)
	addSeg := func(seg string) bool {
		if len(seg) < 10 && len(seg) < s.minEnvSecretLen {
			return true
		}
		if _, ok := segments[seg]; ok {
			return true
		}
		if len(segments) >= receiptProofMaxSegments {
			return false
		}
		segments[seg] = struct{}{}
		return true
	}

	// Helper: collect encodingDelimiters segments across g on a chunk slice.
	collectDelimSegments := func(chunks []string) bool {
		return g.visitSpans(chunks, &encodingDelimiters, addSeg)
	}

	if !collectDelimSegments(g.chunks) {
		return 0, 0, 0, false
	}
	var compactedChunks []string
	if g.hasSpace {
		compactedChunks = make([]string, len(g.chunks))
		for i, ch := range g.chunks {
			compactedChunks[i] = strings.ReplaceAll(ch, " ", "")
		}
		if !collectDelimSegments(compactedChunks) {
			return 0, 0, 0, false
		}
		if g.hasSlash {
			if !collectSlashBase64Runs(g, compactedChunks, addSeg) {
				return 0, 0, 0, false
			}
		}
	}
	if g.hasSlash {
		if !collectSlashBase64Runs(g, g.chunks, addSeg) {
			return 0, 0, 0, false
		}
	}
	if !proveSplitHexAbsent(g) {
		return 0, 0, 0, false
	}

	hasSecrets := len(s.envSecrets) > 0 || len(s.fileSecrets) > 0
	knownMin := 0
	if hasSecrets {
		minimum := min(minKnownSecretSubstringLen, s.minEnvSecretLen)
		if minimum > 0 && minimum <= minKnownSecretSubstringLen {
			knownMin = minimum
		}
	}

	// Tier 4A: Verify every unique segment once (with generation-local digest cache).
	segMaxBytes, segMaxCands, segMaxAssembled := 0, 0, 0
	segCosts := make(map[string]receiptDecodeCacheEntry, len(segments))
	segScreen := s.newInertViewScan(plan, hasSecrets, knownMin, s.seedEnabled)
	for seg := range segments {
		if ctx.Err() != nil {
			return 0, 0, 0, false
		}
		checkSeed := s.seedEnabled && len(seg) >= 20
		key := plan.decodeCache.digest(0, seg, checkSeed)
		if cached, ok := plan.decodeCache.lookup(key); ok {
			segCosts[seg] = cached
			segMaxBytes = max(segMaxBytes, cached.bytes)
			segMaxCands = max(segMaxCands, cached.cands)
			segMaxAssembled = max(segMaxAssembled, cached.assembled)
			continue
		}
		var b, c, asm int
		if segScreen.provesCarrier(seg) {
			b, c = segScreen.bytes, segScreen.pending
		} else {
			var ok bool
			if b, c, asm, ok = s.verifyConcreteDecodeCandidateClean(ctx, plan, seg, hasSecrets, knownMin, checkSeed); !ok {
				return 0, 0, 0, false
			}
		}
		entry := receiptDecodeCacheEntry{bytes: b, cands: c, assembled: asm}
		if ctx.Err() == nil {
			plan.decodeCache.put(key, entry)
		}
		segCosts[seg] = entry
		segMaxBytes = max(segMaxBytes, b)
		segMaxCands = max(segMaxCands, c)
		segMaxAssembled = max(segMaxAssembled, asm)
	}

	// Tier 4B: Per-codec whole-string binary decodes across g.
	wholeBytes, wholeCands, wholeAssembled, ok := s.proveWholeStringBinaryDecodes(ctx, plan, g, hasSecrets, knownMin)
	if !ok {
		return 0, 0, 0, false
	}

	// Tier 4C: Card-only URL targets (extraRoots from Stage 3 + streaming URL
	// query keys, query values, queryConcat, pathQueryConcat, extended path segments).
	urlAssembled := 0
	if len(extraRoots) > 0 || g.hasURLSep {
		ua, ok := s.proveURLTargetCardDecodes(ctx, plan, g, extraRoots)
		if !ok {
			return 0, 0, 0, false
		}
		urlAssembled = ua
	}

	// Conservative per-path DAG upper bound on segment decode work.
	// Every maximal segment on a k-edge path in any active view is either
	// strictly interior to one chunk (exact verified cost summed per chunk) or
	// an uncharged boundary segment:
	// - Delimiter views (raw, compacted): at most 1 uncharged segment per chunk
	//   junction plus start/end, i.e. at most k+1 per view.
	// - Slash-Base64 views (raw, compacted): trailing '=' padding can end one
	//   uncharged suffix run at a chunk boundary while the next chunk begins an
	//   uncharged prefix run, so each chunk contributes at most 2 uncharged runs
	//   (prefix + suffix), i.e. at most 2*k per view.
	chunkInterior := make([]receiptDecodeCacheEntry, len(g.chunks))
	addInteriorDelim := func(chunks []string) {
		for idx, ch := range chunks {
			firstEnd := -1
			lastStart := 0
			for i := range len(ch) {
				if encodingDelimiters[ch[i]] {
					if firstEnd < 0 {
						firstEnd = i
					} else if i > lastStart {
						if c, ok := segCosts[ch[lastStart:i]]; ok {
							chunkInterior[idx].bytes += c.bytes
							chunkInterior[idx].cands += c.cands
							chunkInterior[idx].assembled += c.assembled
						}
					}
					lastStart = i + 1
				}
			}
		}
	}
	addInteriorSlashB64 := func(chunks []string) {
		for idx, ch := range chunks {
			seenBreak := false
			runStart, runEnd := -1, -1
			pad := uint8(0)
			flush := func(strictlyInterior bool) {
				if strictlyInterior && runStart >= 0 && runEnd-runStart >= minSegmentDecodeLen {
					cur := ch[runStart:runEnd]
					if strings.Contains(cur, "/") {
						if c, ok := segCosts[cur]; ok {
							chunkInterior[idx].bytes += c.bytes
							chunkInterior[idx].cands += c.cands
							chunkInterior[idx].assembled += c.assembled
						}
					}
				}
				runStart, runEnd = -1, -1
				pad = 0
			}
			for i := range len(ch) {
				b := ch[i]
				if isBase64DataByte(b) || b == '=' {
					if b == '=' {
						if pad < 2 && runStart >= 0 {
							runEnd = i + 1
							pad++
						} else {
							flush(seenBreak)
							seenBreak = true
						}
					} else if pad > 0 {
						flush(seenBreak)
						seenBreak = true
						runStart = i
						runEnd = i + 1
					} else {
						if runStart < 0 {
							runStart = i
						}
						runEnd = i + 1
					}
				} else {
					flush(seenBreak)
					seenBreak = true
				}
			}
		}
	}
	delimViews := 1
	slashViews := 0
	addInteriorDelim(g.chunks)
	if g.hasSpace {
		delimViews++
		addInteriorDelim(compactedChunks)
	}
	if g.hasSlash {
		slashViews++
		addInteriorSlashB64(g.chunks)
		if g.hasSpace {
			slashViews++
			addInteriorSlashB64(compactedChunks)
		}
	}
	var maxPathEdges [receiptProofMaxNodes]int
	var maxPathBytes [receiptProofMaxNodes]int
	var maxPathCands [receiptProofMaxNodes]int
	var maxPathAssem [receiptProofMaxNodes]int
	for u := range g.nodeCount {
		for _, e := range g.edges[u] {
			ic := chunkInterior[e.chunk]
			if ne := maxPathEdges[u] + 1; ne > maxPathEdges[e.to] {
				maxPathEdges[e.to] = ne
			}
			if nb := maxPathBytes[u] + ic.bytes; nb > maxPathBytes[e.to] {
				maxPathBytes[e.to] = nb
			}
			if nc := maxPathCands[u] + ic.cands; nc > maxPathCands[e.to] {
				maxPathCands[e.to] = nc
			}
			if na := maxPathAssem[u] + ic.assembled; na > maxPathAssem[e.to] {
				maxPathAssem[e.to] = na
			}
		}
	}
	bestEdges, bestBytes, bestCands, bestAssem := 0, 0, 0, 0
	for u := range g.nodeCount {
		if !g.final[u] {
			continue
		}
		bestEdges = max(bestEdges, maxPathEdges[u])
		bestBytes = max(bestBytes, maxPathBytes[u])
		bestCands = max(bestCands, maxPathCands[u])
		bestAssem = max(bestAssem, maxPathAssem[u])
	}
	maxBoundarySegs := delimViews*(bestEdges+1) + slashViews*(2*bestEdges)
	parentBytes := bestBytes + maxBoundarySegs*segMaxBytes + wholeBytes
	parentCands := bestCands + maxBoundarySegs*segMaxCands + wholeCands
	assembledBytes := bestAssem + maxBoundarySegs*segMaxAssembled + wholeAssembled + urlAssembled
	return parentBytes, parentCands, assembledBytes, true
}

func collectSlashBase64Runs(g *receiptProofGraph, chunks []string, addSeg func(string) bool) bool {
	type b64State struct {
		text string
		pad  uint8 // 0, 1, 2
	}
	isRunByte := func(b byte) bool {
		return isBase64DataByte(b) || b == '='
	}
	var pending [receiptProofMaxNodes][]b64State
	var seen [receiptProofMaxNodes]map[b64State]struct{}
	pending[0] = []b64State{{}}
	emit := func(st b64State) bool {
		if len(st.text) >= minSegmentDecodeLen && strings.Contains(st.text, "/") {
			return addSeg(st.text)
		}
		return true
	}
	for u := range g.nodeCount {
		if g.final[u] {
			for _, st := range pending[u] {
				if !emit(st) {
					return false
				}
			}
		}
		for _, e := range g.edges[u] {
			ch := chunks[e.chunk]
			for _, st := range pending[u] {
				cur := st
				runStart := -1
				flushRun := func(end int) {
					if runStart >= 0 {
						cur.text += ch[runStart:end]
						runStart = -1
					}
				}
				for i := range len(ch) {
					b := ch[i]
					if isRunByte(b) {
						if b == '=' {
							flushRun(i)
							if cur.pad < 2 && len(cur.text) > 0 {
								cur.text += "="
								cur.pad++
							} else {
								if !emit(cur) {
									return false
								}
								cur = b64State{}
							}
						} else if cur.pad > 0 {
							flushRun(i)
							if !emit(cur) {
								return false
							}
							cur = b64State{}
							runStart = i
						} else if runStart < 0 {
							runStart = i
						}
					} else {
						flushRun(i)
						if !emit(cur) {
							return false
						}
						cur = b64State{}
					}
				}
				flushRun(len(ch))
				if len(g.edges[e.to]) == 0 {
					if g.final[e.to] && !emit(cur) {
						return false
					}
					continue
				}
				if seen[e.to] == nil {
					seen[e.to] = make(map[b64State]struct{}, 32)
				}
				if _, ok := seen[e.to][cur]; !ok {
					if len(pending[e.to]) >= 512 {
						return false
					}
					seen[e.to][cur] = struct{}{}
					pending[e.to] = append(pending[e.to], cur)
				}
			}
		}
	}
	return true
}

func proveSplitHexAbsent(g *receiptProofGraph) bool {
	type hxState struct {
		inField     bool
		fieldPureHx bool
		fieldLen    uint8
		chainFields uint8
		chainLen    uint8
	}
	var reached [receiptProofMaxNodes][]hxState
	var seen [receiptProofMaxNodes]map[hxState]struct{}
	reached[0] = []hxState{{fieldPureHx: true}}
	flush := func(st *hxState) bool {
		if !st.inField {
			return true
		}
		if st.fieldPureHx && st.fieldLen > 0 {
			if st.chainFields < 2 {
				st.chainFields++
			}
			nl := int(st.chainLen) + int(st.fieldLen)
			if nl >= 10 && st.chainFields >= 2 {
				return false
			}
			st.chainLen = uint8(min(nl, 10) & 0xff)
		} else {
			st.chainFields = 0
			st.chainLen = 0
		}
		st.inField = false
		st.fieldPureHx = true
		st.fieldLen = 0
		return true
	}
	for u := range g.nodeCount {
		if g.final[u] {
			for _, st := range reached[u] {
				cp := st
				if !flush(&cp) {
					return false
				}
			}
		}
		for _, e := range g.edges[u] {
			ch := g.chunks[e.chunk]
			for _, st := range reached[u] {
				cur := st
				for i := range len(ch) {
					b := ch[i]
					if encodingDelimiters[b] || b == '#' {
						if !flush(&cur) {
							return false
						}
						continue
					}
					cur.inField = true
					if cur.fieldPureHx {
						if isHexDigitByte(b) {
							if cur.fieldLen < 10 {
								cur.fieldLen++
							}
						} else {
							cur.fieldPureHx = false
						}
					}
				}
				if seen[e.to] == nil {
					seen[e.to] = make(map[hxState]struct{}, 16)
				}
				if _, ok := seen[e.to][cur]; !ok {
					if len(reached[e.to]) >= 64 {
						return false
					}
					seen[e.to][cur] = struct{}{}
					reached[e.to] = append(reached[e.to], cur)
				}
			}
		}
	}
	return true
}

// receiptSmallGraph is a compact topological DAG (up to 64 nodes) used for
// streaming URL targets (query values, queryConcat, pathQueryConcat) and
// outer-decoded hex byte graphs.
type receiptSmallEdge struct {
	to    uint16
	chunk uint16
}

type receiptSmallGraph struct {
	nodeCount int
	final     []bool
	edges     [][]receiptSmallEdge
	chunks    []string
	hasURLB64 bool
}

func graphAsSmall(g *receiptProofGraph) receiptSmallGraph {
	sg := receiptSmallGraph{
		nodeCount: g.nodeCount,
		final:     g.final[:g.nodeCount],
		edges:     make([][]receiptSmallEdge, g.nodeCount),
		chunks:    g.chunks,
		hasURLB64: g.hasURLB64,
	}
	for u := range g.nodeCount {
		if len(g.edges[u]) == 0 {
			continue
		}
		es := make([]receiptSmallEdge, len(g.edges[u]))
		for i, e := range g.edges[u] {
			es[i] = receiptSmallEdge{to: uint16(e.to), chunk: e.chunk}
		}
		sg.edges[u] = es
	}
	return sg
}

type frozenPrefixKind uint8

const (
	frozenComplete frozenPrefixKind = iota
	frozenInvalid
	frozenInteriorPad
)

// freezeCodecOnSmallGraph tracks exact binary decoder prefix freezing over sg.
// classify returns: 1 = data symbol, 0 = '=', -1 = invalid byte.
// Calls emit(prefix, kind) for every reachable prefix at a final node or leaf.
// When dropInvalid is true, states frozen by an invalid byte are dropped early
// (for minPrefix == 0 where invalid bytes guarantee zero decoded output).
// When dropInteriorPad is true, states frozen by interior '=' are dropped early
// (for minPrefix == 0 Base64 where interior '=' guarantees zero decoded output).
type frozenPrefixItem struct {
	prefix string
	kind   frozenPrefixKind
}

func freezeCodecCollectOnSmallGraph(
	sg *receiptSmallGraph,
	chunks []string,
	classify func(byte) int8,
	dropInvalid, dropInteriorPad bool,
) ([]frozenPrefixItem, bool) {
	type fState struct {
		prefix string
		sawPad bool
		kind   frozenPrefixKind
	}
	reached := make([][]fState, sg.nodeCount)
	seen := make([]map[fState]struct{}, sg.nodeCount)
	reached[0] = []fState{{}}
	var out []frozenPrefixItem
	outSeen := make(map[frozenPrefixItem]struct{}, 64)
	addOut := func(prefix string, kind frozenPrefixKind) bool {
		item := frozenPrefixItem{prefix: prefix, kind: kind}
		if _, dup := outSeen[item]; dup {
			return true
		}
		if len(out) >= receiptProofMaxFrozenInputs {
			return false
		}
		outSeen[item] = struct{}{}
		out = append(out, item)
		return true
	}
	for u := range sg.nodeCount {
		if sg.final[u] {
			for _, st := range reached[u] {
				if !addOut(st.prefix, st.kind) {
					return nil, false
				}
			}
		}
		for _, e := range sg.edges[u] {
			ch := chunks[e.chunk]
			dst := int(e.to)
			isLeaf := len(sg.edges[dst]) == 0
			for _, st := range reached[u] {
				cur := st
				if cur.kind == frozenComplete && len(ch) > 0 {
					end := len(ch)
					for i := range len(ch) {
						cls := classify(ch[i])
						if cls < 0 {
							end = i + 1
							cur.kind = frozenInvalid
							break
						}
						if cls == 0 {
							if !cur.sawPad {
								cur.sawPad = true
							}
							continue
						}
						if cur.sawPad {
							end = i + 1
							cur.kind = frozenInteriorPad
							break
						}
					}
					if cur.kind == frozenInvalid && dropInvalid {
						continue
					}
					if cur.kind == frozenInteriorPad && dropInteriorPad {
						continue
					}
					cur.prefix += ch[:end]
				}
				if isLeaf {
					if sg.final[dst] && !addOut(cur.prefix, cur.kind) {
						return nil, false
					}
					continue
				}
				if seen[dst] == nil {
					seen[dst] = make(map[fState]struct{}, 16)
				}
				if _, ok := seen[dst][cur]; !ok {
					if len(reached[dst]) >= 512 {
						return nil, false
					}
					seen[dst][cur] = struct{}{}
					reached[dst] = append(reached[dst], cur)
				}
			}
		}
	}
	return out, true
}

func freezeCodecOnSmallGraph(
	sg *receiptSmallGraph,
	chunks []string,
	classify func(byte) int8,
	dropInvalid, dropInteriorPad bool,
	emit func(prefix string, kind frozenPrefixKind) bool,
) bool {
	out, ok := freezeCodecCollectOnSmallGraph(sg, chunks, classify, dropInvalid, dropInteriorPad)
	if !ok {
		return false
	}
	for _, item := range out {
		if !emit(item.prefix, item.kind) {
			return false
		}
	}
	return true
}

func projectTokenChunks(chunks []string, kind int) []string {
	proj := make([]string, len(chunks))
	for i, ch := range chunks {
		proj[i] = projectToken(ch, encodedTokenKind(kind))
	}
	return proj
}

// projectToken keeps the bytes of text that belong to one token alphabet.
func projectToken(text string, kind encodedTokenKind) string {
	var b strings.Builder
	b.Grow(len(text))
	for i := range len(text) {
		if step := tokenSteps[text[i]][kind]; step.inc != 0 {
			b.WriteByte(step.value)
		}
	}
	return b.String()
}

// proveWholeStringBinaryDecodes verifies every binary codec view that
// decodeEncodings can emit on the full combined string across g, decoding each
// prefix ONLY with its own codec and skipping impossible frozen prefixes when
// !hasSecrets.
func (s *Scanner) proveWholeStringBinaryDecodes(ctx context.Context, plan *receiptFragmentPlan, g *receiptProofGraph, hasSecrets bool, knownMin int) (int, int, int, bool) {
	sg := graphAsSmall(g)
	dropInvalid := !hasSecrets

	seenViews := make(map[string]struct{}, 64)
	totalBytes, totalCands, totalAssembled := 0, 0, 0

	verifyView := func(encTag byte, encName, decoded string) bool {
		if decoded == "" {
			return true
		}
		dedupKey := string(encTag) + decoded
		if _, done := seenViews[dedupKey]; done {
			return true
		}
		seenViews[dedupKey] = struct{}{}
		if ctx.Err() != nil {
			return false
		}
		ck := plan.decodeCache.digest(encTag, decoded, s.seedEnabled)
		if cached, ok := plan.decodeCache.lookup(ck); ok {
			totalBytes = max(totalBytes, cached.bytes)
			totalCands = max(totalCands, cached.cands)
			totalAssembled = max(totalAssembled, cached.assembled)
			return true
		}
		b, c, asm, ok := s.verifySingleDecodedViewClean(ctx, plan, decoded, encName, hasSecrets, knownMin, s.seedEnabled)
		if !ok {
			return false
		}
		if ctx.Err() == nil {
			plan.decodeCache.put(ck, receiptDecodeCacheEntry{bytes: b, cands: c, assembled: asm})
		}
		totalBytes = max(totalBytes, b)
		totalCands = max(totalCands, c)
		totalAssembled = max(totalAssembled, asm)
		return true
	}

	var scratch [512]byte
	getBuf := func(need int) []byte {
		if need <= len(scratch) {
			return scratch[:need]
		}
		return make([]byte, need)
	}

	// Helper: decode one Base64 candidate with its own padded+raw encodings.
	checkB64 := func(prefix string, kind frozenPrefixKind, padded, raw *base64.Encoding) bool {
		if len(prefix) < 2 {
			return true
		}
		if !hasSecrets && kind != frozenComplete {
			return true
		}
		buf := getBuf(base64.RawStdEncoding.DecodedLen(len(prefix)) + 4)
		if kind == frozenComplete {
			for _, v := range decodeBase64PaddingVariants(prefix, padded, raw, buf, 0) {
				if !verifyView(1, encodingBase64, v) {
					return false
				}
			}
		}
		if hasSecrets && knownMin > 0 {
			for _, v := range decodeBase64PaddingVariants(prefix, padded, raw, buf, knownMin) {
				if !verifyView(1, encodingBase64, v) {
					return false
				}
			}
		}
		return true
	}

	// Helper: decode one Base32 candidate with its own alphabet(s).
	checkB32 := func(prefix string, kind frozenPrefixKind, alphabets []base32Alphabet) bool {
		if len(prefix) < 2 {
			return true
		}
		if !hasSecrets && kind == frozenInvalid {
			return true
		}
		folded := normalize.ASCIIUpper(prefix)
		if !hasSecrets && kind == frozenInteriorPad {
			// Only padded Base32 can succeed on interior '=' when minPrefix == 0.
			for _, alpha := range alphabets {
				dst := getBuf(alpha.raw.DecodedLen(len(folded)) + 4)
				if n, err := alpha.padded.Decode(dst, []byte(folded)); err == nil && n > 0 {
					if !verifyView(2, encodingBase32, string(dst[:n])) {
						return false
					}
				}
			}
			return true
		}
		var outBuf [4]decodedResult
		if kind == frozenComplete {
			for _, d := range appendBase32AlphabetDecodes(outBuf[:0], folded, 0, alphabets, nil) {
				if !verifyView(2, encodingBase32, d.text) {
					return false
				}
			}
		}
		if hasSecrets && knownMin > 0 {
			for _, d := range appendBase32AlphabetDecodes(outBuf[:0], folded, knownMin, alphabets, nil) {
				if !verifyView(2, encodingBase32, d.text) {
					return false
				}
			}
		}
		return true
	}

	// 1. Raw Hex.
	if !freezeCodecOnSmallGraph(&sg, sg.chunks, func(b byte) int8 {
		if isHexDigitByte(b) {
			return 1
		}
		return -1
	}, dropInvalid, false, func(prefix string, kind frozenPrefixKind) bool {
		if len(prefix) < 2 {
			return true
		}
		sub := prefix[:hexDecodeEnd(prefix)]
		if !hasSecrets {
			if kind != frozenComplete || len(sub) != len(prefix) || len(sub)%2 != 0 {
				return true
			}
			dec, err := hex.DecodeString(sub)
			if err == nil && len(dec) > 0 {
				return verifyView(3, encodingHex, string(dec))
			}
			return true
		}
		if len(sub) >= 2 {
			dec, err := hex.DecodeString(sub)
			if (err == nil || len(dec) >= knownMin) && len(dec) > 0 {
				return verifyView(3, encodingHex, string(dec))
			}
		}
		return true
	}) {
		return 0, 0, 0, false
	}

	// 2. Base64 (std, url, mixed) and Base32 (std, which decoding also reads as
	// hex, and hex). The screen proves almost every token from its symbols. The
	// rest go through the real codecs, raw and separator-stripped.
	raw := func(path []uint16) string {
		var b strings.Builder
		for _, id := range path {
			b.WriteString(g.chunks[id])
		}
		return b.String()
	}
	classify := func(kind encodedTokenKind) func(byte) int8 {
		return func(b byte) int8 {
			switch {
			case b == '=':
				return 0
			case encodedTokenBytes[kind][b]:
				return 1
			default:
				return -1
			}
		}
	}
	base64Token := func(carrier, stripped string, kind encodedTokenKind, padded, unpadded *base64.Encoding) bool {
		if hasSecrets {
			prefix, frozen := freezePrefix(carrier, classify(kind))
			if !checkB64(prefix, frozen, padded, unpadded) {
				return false
			}
		}
		prefix, frozen := freezePrefix(stripped, classify(kind))
		return len(prefix) < 4 || checkB64(prefix, frozen, padded, unpadded)
	}
	base32Token := func(carrier, stripped string, hexAlphabet bool, rawAlphabets, alphabets []base32Alphabet) bool {
		folded := func(b byte) int8 {
			switch u := asciiUpperByte(b); {
			case u == '=':
				return 0
			case base32AlphabetByte(u, hexAlphabet):
				return 1
			default:
				return -1
			}
		}
		if hasSecrets {
			prefix, frozen := freezePrefix(carrier, folded)
			if !checkB32(prefix, frozen, rawAlphabets) {
				return false
			}
		}
		prefix, frozen := freezePrefix(stripped, folded)
		return len(prefix) < 4 || checkB32(prefix, frozen, alphabets)
	}
	screen := s.newInertViewScan(plan, hasSecrets, knownMin, s.seedEnabled)
	if !g.visitHexTokens(func(token []byte) bool {
		if screen.proves(token) {
			totalBytes, totalCands = max(totalBytes, screen.bytes), max(totalCands, screen.pending)
			return true
		}
		return verifyView(3, encodingHex, string(token))
	}) {
		return 0, 0, 0, false
	}
	// Each codec contributes one token per combination, and its walk already
	// counts every pending view of that token.
	screenedBytes, screenedCands := 0, 0
	for codec := inertBase64Std; codec <= inertBase32Hex; codec++ {
		if !g.hasURLB64 && (codec == inertBase64URL || codec == inertBase64Mixed) {
			continue // identical to the standard token without '/', '-' or '_'
		}
		codec := codec
		walk := wholeTokenWalk{ctx: ctx, g: g, codec: codec, chunks: projectWholeTokenChunks(g.chunks, codec), screen: screen}
		walk.refuted = func(path []uint16) bool {
			carrier := raw(path)
			switch codec {
			case inertBase64Std:
				return base64Token(carrier, projectToken(carrier, encodedTokenBase64Std), encodedTokenBase64Std, base64.StdEncoding, base64.RawStdEncoding)
			case inertBase64URL:
				return base64Token(carrier, projectToken(carrier, encodedTokenBase64URL), encodedTokenBase64URL, base64.URLEncoding, base64.RawURLEncoding)
			case inertBase64Mixed:
				return base64Token(mixedBase64Symbols.Replace(carrier), projectToken(carrier, mixedToken), encodedTokenBase64Std, base64.StdEncoding, base64.RawStdEncoding)
			case inertBase32Std:
				return base32Token(carrier, projectToken(carrier, encodedTokenBase32), false, base32Alphabets[:1], base32Alphabets)
			default:
				return base32Token(carrier, projectToken(carrier, encodedTokenBase32Hex), true, base32HexAlphabet, base32HexAlphabet)
			}
		}
		if !walk.visit(0, wholeTokenState{}) || ctx.Err() != nil {
			return 0, 0, 0, false
		}
		screenedBytes += walk.bytes
		screenedCands += walk.pending
	}

	// Whole-string decoding runs at most once per combination (up to 16 views across codecs).
	return 16*totalBytes + screenedBytes, 16*(totalCands+1) + screenedCands, 16 * totalAssembled, true
}

// verifySingleDecodedViewClean proves one already-decoded view (and all of its
// recursive children) clean for all patterns, cards, seeds, known secrets, and
// terminal reassembly.
func (s *Scanner) verifySingleDecodedViewClean(ctx context.Context, plan *receiptFragmentPlan, decoded, encoding string, hasSecrets bool, knownMin int, checkSeed bool) (int, int, int, bool) {
	if decodedViewIsWrapper([]byte(decoded)) {
		return 0, 0, 0, false
	}
	memo := textDecodingMemo(nil, false, &assembledAllowance{}, s.reassemblyPlan.kindInsensitive)
	defer memo.releaseTextDecodingMemo()
	memo.scanCtx = ctx
	memo.scanStop = true
	memo.receiptCards = true
	memo.reassemblyPlan = s.reassemblyPlan
	memo.reassemblyPatterns = textDLPAllPatterns
	memo.reassemblyPatternSelected = true
	if knownMin > 0 && knownMin <= 0xff {
		memo.knownPrefixMinimum = uint8(knownMin)
	}

	var run decodedRun
	children := memo.decodeWithRun(decoded, true, &run)
	if memo.inspectionIncomplete() || memo.reassemblyIncomplete || ctx.Err() != nil {
		return 0, 0, 0, false
	}
	var viewBuf [16]decodedResult
	var allViews []decodedResult
	if 1+len(children) <= len(viewBuf) {
		allViews = viewBuf[:0]
	} else {
		allViews = make([]decodedResult, 0, 1+len(children))
	}
	allViews = append(allViews, decodedResult{text: decoded, encoding: encoding})
	allViews = append(allViews, children...)
	if hasSecrets && knownMin > 0 {
		var knownRun decodedRun
		knownViews := memo.decodeKnownSecretRunAfterBase(decoded, knownMin, children, &knownRun, &run)
		if memo.inspectionIncomplete() || memo.reassemblyIncomplete || ctx.Err() != nil {
			return 0, 0, 0, false
		}
		allViews = append(allViews, knownViews...)
	}
	if len(allViews) > receiptProofMaxDecodedViews {
		return 0, 0, 0, false
	}
	return s.verifyDecodedViewSliceClean(ctx, plan, memo, allViews, hasSecrets, checkSeed)
}

func (s *Scanner) verifyDecodedViewSliceClean(ctx context.Context, plan *receiptFragmentPlan, memo *decodingMemo, allViews []decodedResult, hasSecrets, checkSeed bool) (int, int, int, bool) {
	totalBytes := 0
	minNormLen := plan.minNormalizedMatchLen
	for _, d := range allViews {
		if ctx.Err() != nil {
			return 0, 0, 0, false
		}
		totalBytes += len(d.text)
		if d.encoding == encodingCompressed || decodedViewIsWrapper([]byte(d.text)) {
			return 0, 0, 0, false
		}
		if normalize.ContainsTags(d.text) || strings.Contains(d.text, textURLTokenSeparator) {
			return 0, 0, 0, false
		}
		// Match known env/file secrets on the exact reference representation
		// (raw decoded bytes, with ForDLP only for encodingUnicodeTags per
		// security_views.go:94-100) BEFORE any normalized printable-run fast skip.
		if hasSecrets {
			rawText := d.text
			if d.encoding == encodingUnicodeTags {
				rawText = normalize.ForDLP(d.text)
			}
			views := []spanTextView{{text: rawText, viewLabel: dlpViewLabel(d.encoding)}}
			hits := newKnownValueWindowHits(views)
			for _, secret := range s.envSecrets {
				if _, _, _, _, matched := matchDecodedKnownSecret(secret, s.knownSecretWindows[secret], views, hits); matched {
					return 0, 0, 0, false
				}
			}
			for _, secret := range s.fileSecrets {
				if _, _, _, _, matched := matchDecodedKnownSecret(secret, s.knownSecretWindows[secret], views, hits); matched {
					return 0, 0, 0, false
				}
			}
		}
		if plan.canaries != nil && (len(s.matchCanaryTokens(d.text, "", false, "")) != 0 || len(s.matchCanaryDecimalView(d.text, "")) != 0) {
			return 0, 0, 0, false
		}
		// Seed-phrase detection supports non-ASCII Unicode separators (e.g. Pd
		// dashes, U+2022, U+00B7, Unicode spaces), so run it BEFORE the
		// contiguous printable-ASCII-run screen below. DetectSpans already
		// fast-rejects views with too few raw fields before word normalization.
		if checkSeed && s.decodedViewHasSeed(d.text) {
			return 0, 0, 0, false
		}
		// Fast single-ForDLP screen: check prefixAC (covers every core +
		// configured prefixed pattern plus data:image/ and AWS example creds)
		// and verify longest printable-ASCII run < minNormLen (covers every
		// alwaysRun pattern and known secret) and ASCII digits < 14 (covers
		// strict receipt cards).
		// When d.text contains only ASCII bytes, malformed UTF-8, and literal
		// U+FFFD, normalize.ForDLP strips C0/DEL bytes, leaves 0x20..0x7E
		// unchanged, and maps malformed bytes/U+FFFD to U+FFFD (non-ASCII), so
		// scan d.text directly without allocating; fall back to normalize.ForDLP
		// if any valid non-ASCII rune appears.
		if minNormLen > 0 {
			maxRun, curRun, digits := 0, 0, 0
			pfxHit := false
			st := uint32(0)
			needFullNorm := false
			raw := d.text
			for i := 0; i < len(raw); {
				b := raw[i]
				if b < utf8.RuneSelf {
					i++
					if b < 0x20 || b == 0x7f {
						// normalize.ForDLP strips C0/DEL bytes without breaking runs.
						continue
					}
					curRun++
					if curRun > maxRun {
						maxRun = curRun
					}
					if b >= '0' && b <= '9' {
						digits++
					}
					if plan.hasPrefixAC && !pfxHit {
						st = plan.prefixAC.step(st, receiptLowerASCIIValues[b])
						if st&literalAutomatonOutBit != 0 {
							pfxHit = true
						}
					}
					continue
				}
				r, size := utf8.DecodeRuneInString(raw[i:])
				if r != utf8.RuneError {
					needFullNorm = true
					break
				}
				i += size
				curRun = 0
				st = 0
			}
			if needFullNorm {
				normDLP := normalize.ForDLP(raw)
				maxRun, curRun, digits = 0, 0, 0
				pfxHit = false
				st = 0
				for i := range len(normDLP) {
					b := normDLP[i]
					if b >= 0x20 && b <= 0x7e {
						curRun++
						if curRun > maxRun {
							maxRun = curRun
						}
						if b >= '0' && b <= '9' {
							digits++
						}
						if plan.hasPrefixAC && !pfxHit {
							st = plan.prefixAC.step(st, receiptLowerASCIIValues[b])
							if st&literalAutomatonOutBit != 0 {
								pfxHit = true
							}
						}
					} else {
						curRun = 0
						st = 0
					}
				}
			}
			if !pfxHit && maxRun < minNormLen && digits < carddlp.MinDigits {
				continue
			}
		}
		if coreHits := s.matchCoreDLPDerivedPatterns(d.text, d.encoding, memo, nil, 0); len(coreHits) > 0 {
			return 0, 0, 0, false
		}
		if cfgHits := s.matchDLPPatternsWithDecodes(d.text, d.encoding, d.text, memo, nil, 0); len(cfgHits) > 0 {
			return 0, 0, 0, false
		}
		if _, found := strictReceiptCardMatch(d.text, d.encoding); found {
			return 0, 0, 0, false
		}
	}
	// Always run terminal finalization even when ordinary decode returned 0
	// views: decodingMemo registers the root input for deferred terminal
	// reassembly before checking whether ordinary decoding emitted children.
	if res := finishAssembled(TextDLPResult{Clean: true}, memo); !res.Clean || res.Incomplete || len(res.Matches) > 0 || len(res.InformationalMatches) > 0 {
		return 0, 0, 0, false
	}
	return totalBytes, len(allViews), memo.assembledAllowance.used, true
}

// decodedViewIsWrapper reports whether a view starts a file format the decoder
// would open. Two bytes can pass for a zlib header by coincidence, so zlib gets
// the decoder's own confirmation read, as in zlibStreamPastSizeLimit: a header
// with no stream behind it records no inspection limit. Bytes recovered before
// such a read fails are scanned as a view, so more than one of them declines;
// a single byte can neither match a pattern nor decode again.
func decodedViewIsWrapper(view []byte) bool {
	switch kind := fileinspect.PrefixKind(view); kind {
	case "":
		return false
	case "zlib":
		result := fileinspect.InspectPrefix(context.Background(), view, fileinspect.Limits{MaxBytes: zlibConfirmBytes, MaxDepth: 1}, 0, extract.MaxExtractDepth)
		if result.Recognized {
			return true
		}
		for _, text := range result.Texts {
			if len(text) > 1 && text != string(view) {
				return true
			}
		}
		return false
	default:
		return true
	}
}

// decodedViewHasSeed reports whether one decoded view holds a seed phrase, with
// invisible characters read both as removed and as spaces.
func (s *Scanner) decodedViewHasSeed(text string) bool {
	if len(text) < 12 || !seedprotect.MayContain(text, s.seedMinWords) {
		return false
	}
	if len(seedprotect.DetectSpans(text, s.seedMinWords, s.seedVerifyChecksum)) > 0 ||
		len(seedprotect.DetectSpans(normalize.ForMatching(text), s.seedMinWords, s.seedVerifyChecksum)) > 0 {
		return true
	}
	return normalize.ContainsInvisible(text) &&
		len(seedprotect.DetectSpans(normalize.ForMatchingSpaced(text), s.seedMinWords, s.seedVerifyChecksum)) > 0
}

// textRunsHaveSeed also looks at each run of text on its own, as the scan does
// for quoted-printable text: a stray byte beside a phrase otherwise attaches to
// its first or last word.
func (s *Scanner) textRunsHaveSeed(text string) bool {
	if !seedprotect.MayContain(text, s.seedMinWords) {
		return false
	}
	if s.decodedViewHasSeed(text) {
		return true
	}
	for run := range strings.FieldsFuncSeq(text, func(r rune) bool { return !isPrintableResponseRune(r, 1) }) {
		if len(run) != len(text) && s.decodedViewHasSeed(run) {
			return true
		}
	}
	return false
}

// verifyConcreteDecodeCandidateClean decodes one concrete candidate string using
// the real scanner decoding pipeline (ordinary + known-prefix if secrets active)
// and proves every decoded view produces zero findings, zero informational
// matches, zero known-secret hits, zero seed hits, and bounded decode work.
func (s *Scanner) verifyConcreteDecodeCandidateClean(ctx context.Context, plan *receiptFragmentPlan, cand string, hasSecrets bool, knownMin int, checkSeed bool) (int, int, int, bool) {
	if decodedViewIsWrapper([]byte(cand)) {
		return 0, 0, 0, false
	}
	memo := textDecodingMemo(nil, false, &assembledAllowance{}, s.reassemblyPlan.kindInsensitive)
	defer memo.releaseTextDecodingMemo()
	memo.scanCtx = ctx
	memo.scanStop = true
	memo.receiptCards = true
	memo.reassemblyPlan = s.reassemblyPlan
	memo.reassemblyPatterns = textDLPAllPatterns
	memo.reassemblyPatternSelected = true
	if knownMin > 0 && knownMin <= 0xff {
		memo.knownPrefixMinimum = uint8(knownMin)
	}

	var run decodedRun
	baseViews := memo.decodeWithRun(cand, true, &run)
	if memo.inspectionIncomplete() || memo.reassemblyIncomplete || ctx.Err() != nil {
		return 0, 0, 0, false
	}
	allViews := baseViews
	if hasSecrets && knownMin > 0 {
		var knownRun decodedRun
		knownViews := memo.decodeKnownSecretRunAfterBase(cand, knownMin, baseViews, &knownRun, &run)
		if memo.inspectionIncomplete() || memo.reassemblyIncomplete || ctx.Err() != nil {
			return 0, 0, 0, false
		}
		if len(knownViews) > 0 {
			allViews = append(slices.Clone(baseViews), knownViews...)
		}
	}
	if len(allViews) > receiptProofMaxDecodedViews {
		return 0, 0, 0, false
	}
	return s.verifyDecodedViewSliceClean(ctx, plan, memo, allViews, hasSecrets, checkSeed)
}

// urlPathBreaks and urlKeyBreaks end a path segment and a query key.
var (
	urlPathBreaks = [256]bool{'/': true, '?': true, ' ': true}
	urlKeyBreaks  = [256]bool{'&': true, '=': true, ' ': true}
)

// proveURLTargetCardDecodes proves all URL-card targets produced by
// textURLCardMatches / urlDLPTargets clean under urlCardDecodes
// (minPrefix == 0, minimumDecodedBytes == 14, textDLPCardPatterns).
// Covers:
//   - extraRoots (hostnames and fixed URL path segments from Stage 3),
//   - extended URL path segments (when a URL chunk had no '?'),
//   - long URL query keys (len >= 19),
//   - individual URL query values (valG),
//   - queryConcat across '&key=' (concatG, when '&' appears inside a query),
//   - pathQueryConcat = stripURLNoise(path) + queryConcat (pqG),
//
// including card-only terminal reassembly on concatG and pqG.
func (s *Scanner) proveURLTargetCardDecodes(ctx context.Context, plan *receiptFragmentPlan, g *receiptProofGraph, extraRoots []string) (int, bool) {
	assembledTotal := 0
	for _, root := range extraRoots {
		if !cardDecodeMayFit(root, carddlp.MinDigits) {
			continue
		}
		asm, ok := s.verifyConcreteURLCardCandidateClean(ctx, root)
		if !ok {
			return 0, false
		}
		assembledTotal += asm
	}
	if !g.hasURLSep {
		return assembledTotal, true
	}

	// Precompute URL chunk metadata.
	type urlMeta struct {
		isURL       bool
		hasQuery    bool
		hasPortOnly bool
		qIdx        int
		pathNoise   string
	}
	meta := make([]urlMeta, len(g.chunks))
	for i, ch := range g.chunks {
		idx := strings.Index(ch, textURLTokenSeparator)
		if idx < 0 {
			continue
		}
		qIdx := strings.IndexByte(ch, '?')
		parsed, err := url.Parse(ch)
		if err != nil {
			return 0, false
		}
		hasPortOnly := !strings.ContainsAny(ch[idx+3:], "/?")
		meta[i] = urlMeta{
			isURL:       true,
			hasQuery:    qIdx >= 0,
			hasPortOnly: hasPortOnly,
			qIdx:        qIdx,
			pathNoise:   stripURLNoise(parsed.Path),
		}
	}

	// Small graph builder helper for valG, concatG, pqG.
	// Node 0 = start of any URL target stream; Node 1 = terminal sink (final).
	type sgBuilder struct {
		g         receiptSmallGraph
		nodeIndex map[uint32]uint16
		chunkIdx  map[string]uint16
		hasEdges  bool
	}
	newSGBuilder := func() *sgBuilder {
		b := &sgBuilder{
			g: receiptSmallGraph{
				nodeCount: 2,
				final:     []bool{false, true},
				edges:     make([][]receiptSmallEdge, 2),
			},
			nodeIndex: make(map[uint32]uint16, 32),
			chunkIdx:  make(map[string]uint16, 32),
		}
		return b
	}
	const sinkNode uint16 = 1
	addNode := func(b *sgBuilder, key uint32, isFinal bool) (uint16, bool) {
		if id, ok := b.nodeIndex[key]; ok {
			if isFinal {
				b.g.final[id] = true
			}
			return id, true
		}
		if b.g.nodeCount < 0 || b.g.nodeCount >= 64 {
			return 0, false
		}
		id := uint16(b.g.nodeCount)
		b.g.nodeCount++
		b.g.final = append(b.g.final, isFinal)
		b.g.edges = append(b.g.edges, nil)
		b.nodeIndex[key] = id
		return id, true
	}
	addEdge := func(b *sgBuilder, src, dst uint16, chunk string) bool {
		cid, ok := b.chunkIdx[chunk]
		if !ok {
			if len(b.g.chunks) >= 256 {
				return false
			}
			cid = uint16(len(b.g.chunks) & 0xffff)
			b.chunkIdx[chunk] = cid
			b.g.chunks = append(b.g.chunks, chunk)
			for i := range len(chunk) {
				if chunk[i] == '+' || chunk[i] == '/' || chunk[i] == '-' || chunk[i] == '_' {
					b.g.hasURLB64 = true
					break
				}
			}
		}
		for _, ex := range b.g.edges[src] {
			if ex.to == dst && ex.chunk == cid {
				return true
			}
		}
		b.g.edges[src] = append(b.g.edges[src], receiptSmallEdge{to: dst, chunk: cid})
		b.hasEdges = true
		return true
	}

	valB := newSGBuilder()
	concatB := newSGBuilder()
	pqB := newSGBuilder()

	// Stream g through exact URL modes:
	//   mOut (0), mPath (1), mKey (2), mVal (3).
	// Also track whether query has seen '&' (for concatG) and whether path had
	// non-empty pathNoise (for pqG).
	const (
		mOut uint8 = iota
		mPort
		mPath
		mKey
		mVal
	)
	type urlStreamState struct {
		mode        uint8
		prevWord    bool
		wordStarted bool
		hasAmp      bool
		hasPath     bool
		hasQuery    bool
		valOpen     bool // currently inside an open query value in valB
	}
	stateNodeKey := func(gNode uint8, mode uint8, tag uint8) uint32 {
		return uint32(gNode)<<8 | uint32(mode)<<4 | uint32(tag)
	}

	var reached [receiptProofMaxNodes][]urlStreamState
	var seen [receiptProofMaxNodes]map[urlStreamState]struct{}
	reached[0] = []urlStreamState{{mode: mOut}}

	var valChunk, concatChunk, pqChunk strings.Builder
	for u := range g.nodeCount {
		for _, e := range g.edges[u] {
			ch := g.chunks[e.chunk]
			mi := meta[e.chunk]
			dstFinal := g.final[e.to]
			for _, st := range reached[u] {
				cur := st
				valChunk.Reset()
				concatChunk.Reset()
				pqChunk.Reset()

				// Track current source nodes in each sub-DAG for this edge transition.
				var valSrc, concatSrc, pqSrc uint16
				if cur.valOpen {
					var ok bool
					valSrc, ok = addNode(valB, stateNodeKey(uint8(u), mVal, 0), false)
					if !ok {
						return 0, false
					}
				}
				if cur.mode != mOut && cur.hasQuery {
					var ok bool
					if cur.hasAmp {
						concatSrc, ok = addNode(concatB, stateNodeKey(uint8(u), cur.mode, 1), false)
					} else {
						concatSrc, ok = addNode(concatB, stateNodeKey(uint8(u), cur.mode, 0), false)
					}
					if !ok {
						return 0, false
					}
				}
				if cur.mode != mOut && cur.hasPath {
					var ok bool
					pqSrc, ok = addNode(pqB, stateNodeKey(uint8(u), cur.mode, 0), false)
					if !ok {
						return 0, false
					}
				}

				i := 0
				if mi.isURL && cur.mode != mOut && cur.wordStarted && !cur.prevWord {
					return 0, false
				}
				if cur.mode == mOut {
					if !mi.isURL {
						i = len(ch)
					} else if mi.hasQuery {
						cur.mode = mKey
						cur.wordStarted = st.prevWord
						cur.hasQuery = true
						cur.hasAmp = false
						cur.valOpen = false
						concatSrc = 0
						if mi.pathNoise != "" {
							cur.hasPath = true
							pqSrc = 0
							pqChunk.WriteString(mi.pathNoise)
						} else {
							cur.hasPath = false
						}
						i = mi.qIdx + 1
					} else if mi.hasPortOnly {
						cur.mode = mPort
						cur.wordStarted = st.prevWord
						cur.hasQuery = false
						cur.hasAmp = false
						cur.hasPath = false
						cur.valOpen = false
						i = len(ch)
					} else {
						cur.mode = mPath
						cur.wordStarted = st.prevWord
						cur.hasQuery = false
						cur.hasAmp = false
						cur.valOpen = false
						if mi.pathNoise != "" {
							cur.hasPath = true
							pqSrc = 0
							pqChunk.WriteString(mi.pathNoise)
						} else {
							cur.hasPath = false
						}
						i = len(ch)
					}
				}

				for ; i < len(ch); i++ {
					b := ch[i]
					if b == ' ' {
						// Terminate active URL token in all 3 sub-DAGs.
						if cur.valOpen && valChunk.Len() > 0 {
							if !addEdge(valB, valSrc, sinkNode, valChunk.String()) {
								return 0, false
							}
						} else if cur.valOpen && valSrc != 0 {
							if !addEdge(valB, valSrc, sinkNode, "") {
								return 0, false
							}
						}
						if cur.hasQuery && cur.hasAmp && (concatSrc != 0 || concatChunk.Len() > 0) {
							if !addEdge(concatB, concatSrc, sinkNode, concatChunk.String()) {
								return 0, false
							}
						}
						if cur.hasPath && cur.hasQuery && (pqSrc != 0 || pqChunk.Len() > 0) {
							if !addEdge(pqB, pqSrc, sinkNode, pqChunk.String()) {
								return 0, false
							}
						}
						valChunk.Reset()
						concatChunk.Reset()
						pqChunk.Reset()
						cur = urlStreamState{mode: mOut}
						continue
					}
					switch cur.mode {
					case mOut:
					case mPort:
						switch b {
						case '?':
							cur.mode = mKey
							cur.hasQuery = true
							cur.hasAmp = false
							concatSrc = 0
							concatChunk.Reset()
						case '/':
							cur.mode = mPath
						}
					case mPath:
						if b == '?' {
							cur.mode = mKey
							cur.hasQuery = true
							cur.hasAmp = false
							concatSrc = 0
							concatChunk.Reset()
						} else {
							if stripped := stripURLNoise(string(b)); stripped != "" {
								if !cur.hasPath {
									cur.hasPath = true
									pqSrc = 0
								}
								pqChunk.WriteString(stripped)
							}
						}
					case mKey:
						switch b {
						case '=':
							cur.mode = mVal
							cur.valOpen = true
							valSrc = 0
							valChunk.Reset()
						case '&':
							cur.hasAmp = true
						}
					case mVal:
						if b == '&' {
							// Flush current individual value to sink.
							if cur.valOpen && (valSrc != 0 || valChunk.Len() > 0) {
								if !addEdge(valB, valSrc, sinkNode, valChunk.String()) {
									return 0, false
								}
							}
							valChunk.Reset()
							cur.valOpen = false
							cur.mode = mKey
							cur.hasAmp = true
						} else {
							valChunk.WriteByte(b)
							concatChunk.WriteByte(b)
							if cur.hasPath {
								pqChunk.WriteByte(b)
							}
						}
					}
				}

				// Emit open edges to destination state nodes.
				if cur.valOpen {
					dst, ok := addNode(valB, stateNodeKey(e.to, mVal, 0), dstFinal)
					if !ok || !addEdge(valB, valSrc, dst, valChunk.String()) {
						return 0, false
					}
				}
				if cur.mode != mOut && cur.hasQuery {
					tag := uint8(0)
					if cur.hasAmp {
						tag = 1
					}
					dst, ok := addNode(concatB, stateNodeKey(e.to, cur.mode, tag), dstFinal && cur.hasAmp)
					if !ok || !addEdge(concatB, concatSrc, dst, concatChunk.String()) {
						return 0, false
					}
				}
				if cur.mode != mOut && cur.hasPath {
					dst, ok := addNode(pqB, stateNodeKey(e.to, cur.mode, 0), dstFinal && cur.hasQuery)
					if !ok || !addEdge(pqB, pqSrc, dst, pqChunk.String()) {
						return 0, false
					}
				}

				if len(ch) > 0 {
					last := ch[len(ch)-1]
					cur.prevWord = (last >= 'a' && last <= 'z') || (last >= 'A' && last <= 'Z') || (last >= '0' && last <= '9') || last == '_'
				}
				if len(g.edges[e.to]) == 0 {
					continue
				}
				if seen[e.to] == nil {
					seen[e.to] = make(map[urlStreamState]struct{}, 16)
				}
				if _, ok := seen[e.to][cur]; !ok {
					if len(reached[e.to]) >= 64 {
						return 0, false
					}
					seen[e.to][cur] = struct{}{}
					reached[e.to] = append(reached[e.to], cur)
				}
			}
		}
	}

	// Query keys and path segments are decoded on their own. List every span
	// that could be one, inside a URL or not. A key runs from '?' or '&' to '='
	// or '&' and may hold further question marks.
	screen := s.newInertViewScan(plan, false, 0, false)
	screen.cardsOnly = true
	checked := make(map[string]struct{}, 64)
	addSource := func(source string) bool {
		if len(source) < 10 || !cardDecodeMayFit(source, carddlp.MinDigits) {
			return true
		}
		if _, done := checked[source]; done {
			return true
		}
		if len(checked) >= receiptProofMaxSegments || ctx.Err() != nil {
			return false
		}
		checked[source] = struct{}{}
		// Stage 0 ruled out every textual escape in the graph.
		if cardFreeDigits(source) && screen.provesWhole(source) && !screen.admits(source) {
			return true
		}
		asm, ok := s.verifyConcreteURLCardCandidateClean(ctx, source)
		assembledTotal += asm
		return ok
	}
	hasQuery := slices.ContainsFunc(g.chunks, func(chunk string) bool { return strings.IndexByte(chunk, '?') >= 0 })
	if !g.visitSpans(g.chunks, &urlPathBreaks, addSource) || hasQuery && !g.visitSpans(g.chunks, &urlKeyBreaks, func(span string) bool {
		_, query, found := strings.Cut(span, "?")
		return addSource(span) && (!found || addSource(query))
	}) {
		return 0, false
	}

	// Topologically order each URL target graph (moving sinkNode and any
	// cross-branch joins into strict ascending order u < e.to) and verify
	// textual-decoder absence on the reconstructed target strings before
	// running card-only terminal reassembly and whole-target binary decodes.
	for _, b := range []*sgBuilder{valB, concatB, pqB} {
		if !b.hasEdges {
			continue
		}
		if !toposortSmallGraph(&b.g) {
			return 0, false
		}
		if !proveSmallGraphTextEncodingsAbsent(&b.g) {
			return 0, false
		}
	}

	// Verify card-only terminal reassembly on concatB and pqB (which delete
	// '&key=' or path separators so they are not contiguous substrings of raw text).
	if concatB.hasEdges {
		asm, ok := s.proveSmallGraphCardReassembly(plan, &concatB.g)
		if !ok {
			return 0, false
		}
		assembledTotal += asm
	}
	if pqB.hasEdges {
		asm, ok := s.proveSmallGraphCardReassembly(plan, &pqB.g)
		if !ok {
			return 0, false
		}
		assembledTotal += asm
	}

	// Verify card-only whole-target single-codec decodes on valB, concatB, pqB.
	for _, b := range []*sgBuilder{valB, concatB, pqB} {
		if !b.hasEdges {
			continue
		}
		asm, ok := s.proveSmallGraphCardDecodes(ctx, plan, &b.g)
		if !ok {
			return 0, false
		}
		assembledTotal += asm
	}
	return assembledTotal, true
}

// proveSmallGraphCardReassembly proves card-only terminal reassembly
// (textDLPCardPatterns) emits zero lanes on sg across all 5 codecs + outer hex.
func (s *Scanner) proveSmallGraphCardReassembly(plan *receiptFragmentPlan, sg *receiptSmallGraph) (int, bool) {
	ap := s.reassemblyPlan.assembled
	maxHexSyms := 0
	for codec := range reassemblyCodecs {
		if codec == 2 && !sg.hasURLB64 {
			continue
		}
		c := &reassemblyCodecs[codec]
		w := uint8(c.width & 0xff)
		syms := make([][]uint8, len(sg.chunks))
		for i, ch := range sg.chunks {
			buf := make([]uint8, 0, len(ch))
			for j := range len(ch) {
				if v := c.values[ch[j]]; v >= 0 && v <= 0xff {
					buf = append(buf, uint8(v))
				}
			}
			syms[i] = buf
		}
		if plan.cardHasRaw[codec] {
			extra, ok := proveSmallGraphKind0Clean(plan, &ap.raw[codec], plan.reassemblyKind0Out[codec], sg, syms, w, c.quantum)
			if !ok {
				return 0, false
			}
			maxHexSyms += extra
		}
		if !proveSmallGraphRunMonoid(&plan.cardClassMask, &plan.cardClassReq, plan.cardClassCount, sg, syms, w, c.quantum) {
			return 0, false
		}
		if codec == 0 && ap.nestedHex {
			// Compute maxHexSyms and verify card-only outer nested hex.
			maxSyms := make([]int, sg.nodeCount)
			for u := range sg.nodeCount {
				for _, e := range sg.edges[u] {
					if ns := maxSyms[u] + len(syms[e.chunk]); ns > maxSyms[e.to] {
						maxSyms[e.to] = ns
					}
				}
			}
			for u := range sg.nodeCount {
				if sg.final[u] && maxSyms[u] > maxHexSyms {
					maxHexSyms = maxSyms[u]
				}
			}
			if _, ok := proveSmallGraphOuterNestedHexExcluded(ap.nestedMinimum, sg, syms); !ok {
				if extra, ok := s.proveSmallGraphNestedHexInner(plan, &plan.cardClassMask, &plan.cardClassReq, plan.cardClassCount, plan.cardHasRaw, sg, syms); !ok {
					return 0, false
				} else {
					maxHexSyms += extra
				}
			}
		}
	}
	nestedBound := 0
	if maxHexSyms > 1 {
		nestedBound = 2 * (maxHexSyms - 1)
	}
	return nestedBound, true
}

// proveSmallGraphCardDecodes verifies every whole-target single-codec binary
// decode on a URL target DAG sg (with minPrefix == 0, minimumDecodedBytes == 14)
// using an allocation-free, lock-free card-only fast screen.
func (s *Scanner) proveSmallGraphCardDecodes(ctx context.Context, plan *receiptFragmentPlan, sg *receiptSmallGraph) (int, bool) {
	// 1. Hex/normalizeHex: reject if any path can avoid g..z\{x} AND reach >= 28 hex digits.
	if !proveSmallGraphHexCardDisqualified(sg) {
		return 0, false
	}

	var scratch [512]byte
	getBuf := func(need int) []byte {
		if need <= len(scratch) {
			return scratch[:need]
		}
		return make([]byte, need)
	}

	assembledTotal := 0
	checkDecodedBytes := func(dec []byte) bool {
		if len(dec) < carddlp.MinDigits {
			return true
		}
		if ctx.Err() != nil {
			return false
		}
		asm, ok := s.verifyCardDecodedViewFast(ctx, plan, dec)
		if !ok {
			return false
		}
		assembledTotal += asm
		return true
	}

	seenB64Std := make(map[string]struct{}, 64)
	seenB64URL := make(map[string]struct{}, 64)
	seenB32Std := make(map[string]struct{}, 64)
	seenB32Hex := make(map[string]struct{}, 64)

	checkB64 := func(seen map[string]struct{}, prefix string, kind frozenPrefixKind, padded, raw *base64.Encoding) bool {
		if kind != frozenComplete || len(prefix) < 19 {
			return true
		}
		if _, dup := seen[prefix]; dup {
			return true
		}
		seen[prefix] = struct{}{}
		buf := getBuf(base64.RawStdEncoding.DecodedLen(len(prefix)) + 4)
		src := []byte(prefix)
		if n, err := padded.Decode(buf, src); err == nil && n >= carddlp.MinDigits {
			if !checkDecodedBytes(buf[:n]) {
				return false
			}
			if !strings.Contains(prefix, "=") {
				return true
			}
		}
		if n, err := raw.Decode(buf, src); err == nil && n >= carddlp.MinDigits {
			if !checkDecodedBytes(buf[:n]) {
				return false
			}
		}
		return true
	}

	checkB32 := func(seen map[string]struct{}, prefix string, kind frozenPrefixKind, alphabets []base32Alphabet) bool {
		if kind == frozenInvalid || len(prefix) < 23 {
			return true
		}
		if _, dup := seen[prefix]; dup {
			return true
		}
		seen[prefix] = struct{}{}
		folded := normalize.ASCIIUpper(prefix)
		src := []byte(folded)
		for _, alpha := range alphabets {
			buf := getBuf(alpha.raw.DecodedLen(len(folded)) + 4)
			if n, err := alpha.padded.Decode(buf, src); err == nil && n >= carddlp.MinDigits {
				if !checkDecodedBytes(buf[:n]) {
					return false
				}
				if kind == frozenComplete && !strings.Contains(folded, "=") {
					continue
				}
			}
			if kind == frozenComplete && !strings.Contains(folded, "=") {
				if n, err := alpha.raw.Decode(buf, src); err == nil && n >= carddlp.MinDigits {
					if !checkDecodedBytes(buf[:n]) {
						return false
					}
				}
			}
		}
		return true
	}

	// Under minPrefix == 0, every valid complete raw Base64/Base32 string is
	// identical to its stripped projection, so walking the stripped projections
	// covers both raw and stripped decodes in one pass.
	classifyStripped := func(b byte) int8 {
		if b == '=' {
			return 0
		}
		return 1
	}
	if !freezeCodecOnSmallGraph(sg, projectTokenChunks(sg.chunks, int(encodedTokenBase64Std)), classifyStripped, false, true, func(prefix string, kind frozenPrefixKind) bool {
		return checkB64(seenB64Std, prefix, kind, base64.StdEncoding, base64.RawStdEncoding)
	}) {
		return 0, false
	}
	if sg.hasURLB64 {
		if !freezeCodecOnSmallGraph(sg, projectTokenChunks(sg.chunks, int(encodedTokenBase64URL)), classifyStripped, false, true, func(prefix string, kind frozenPrefixKind) bool {
			return checkB64(seenB64URL, prefix, kind, base64.URLEncoding, base64.RawURLEncoding)
		}) {
			return 0, false
		}
		if !freezeCodecOnSmallGraph(sg, projectTokenChunks(sg.chunks, int(mixedToken)), classifyStripped, false, true, func(prefix string, kind frozenPrefixKind) bool {
			return checkB64(seenB64Std, prefix, kind, base64.StdEncoding, base64.RawStdEncoding)
		}) {
			return 0, false
		}
	}
	if !freezeCodecOnSmallGraph(sg, projectTokenChunks(sg.chunks, int(encodedTokenBase32)), classifyStripped, false, false, func(prefix string, kind frozenPrefixKind) bool {
		return checkB32(seenB32Std, prefix, kind, base32Alphabets)
	}) {
		return 0, false
	}
	if !freezeCodecOnSmallGraph(sg, projectTokenChunks(sg.chunks, int(encodedTokenBase32Hex)), classifyStripped, false, false, func(prefix string, kind frozenPrefixKind) bool {
		return checkB32(seenB32Hex, prefix, kind, base32HexAlphabet)
	}) {
		return 0, false
	}
	return assembledTotal, true
}

func proveSmallGraphHexCardDisqualified(sg *receiptSmallGraph) bool {
	type chunkHex struct {
		disq   bool
		hexCnt int
	}
	info := make([]chunkHex, len(sg.chunks))
	for i, ch := range sg.chunks {
		var h chunkHex
		for j := range len(ch) {
			c := ch[j]
			if (c >= 'g' && c <= 'z' && c != 'x') || (c >= 'G' && c <= 'Z' && c != 'X') {
				h.disq = true
			}
			if isHexDigitByte(c) {
				h.hexCnt++
			}
		}
		info[i] = h
	}
	// maxHex[u] = max hex digits along a path from 0..u avoiding disq (-1 = unreachable).
	maxHex := make([]int, sg.nodeCount)
	for i := range maxHex {
		maxHex[i] = -1
	}
	maxHex[0] = 0
	for u := range sg.nodeCount {
		if maxHex[u] < 0 {
			continue
		}
		if sg.final[u] && maxHex[u] >= 2*carddlp.MinDigits {
			return false
		}
		for _, e := range sg.edges[u] {
			hi := info[e.chunk]
			if hi.disq {
				continue
			}
			nh := maxHex[u] + hi.hexCnt
			if nh > maxHex[e.to] {
				maxHex[e.to] = nh
			}
		}
	}
	return true
}

// verifyCardDecodedViewFast proves a single decoded URL-card byte slice dec
// cannot match any 14+ digit Luhn card, recursively decode to one, or admit
// card-only reassembly. Fast path uses zero locks and falls back to the cached
// card-only memo only on the rare views that contain real escape triggers or
// >= 19 Base64 symbols.
func (s *Scanner) verifyCardDecodedViewFast(ctx context.Context, plan *receiptFragmentPlan, dec []byte) (int, bool) {
	if len(dec) < carddlp.MinDigits {
		return 0, true
	}
	hasEscapeTrigger := false
	hasAmp := false
	b64Syms := 0
	digits := 0
	n := len(dec)
	for i, b := range dec {
		switch b {
		case '&':
			hasAmp = true
		case '%':
			if i+2 < n && isHexDigitByte(dec[i+1]) && isHexDigitByte(dec[i+2]) {
				hasEscapeTrigger = true
			}
		case '=':
			if i+2 < n && isHexDigitByte(dec[i+1]) && isHexDigitByte(dec[i+2]) {
				hasEscapeTrigger = true
			} else if i+1 < n && (dec[i+1] == '\r' || dec[i+1] == '\n') {
				hasEscapeTrigger = true
			}
		case '\\':
			if i+5 < n && dec[i+1] == 'u' && isHexDigitByte(dec[i+2]) && isHexDigitByte(dec[i+3]) && isHexDigitByte(dec[i+4]) && isHexDigitByte(dec[i+5]) {
				hasEscapeTrigger = true
			}
		}
		if b >= '0' && b <= '9' {
			digits++
			b64Syms++
		} else if isBase64DataByte(b) {
			b64Syms++
		}
	}
	str := string(dec)
	hasCardRaw := plan.cardHasRaw[0] || plan.cardHasRaw[1] || plan.cardHasRaw[2] || plan.cardHasRaw[3] || plan.cardHasRaw[4]
	if !hasCardRaw && !hasEscapeTrigger && b64Syms < 19 && digits < 8 &&
		(!hasAmp || func() bool { dec, ok := decodeHTMLEntitiesChecked(str); return ok && dec == str }()) &&
		!mayHaveCardDigitsAfterForDLP(str) &&
		!normalize.ContainsTags(str) &&
		!strings.Contains(str, textURLTokenSeparator) {
		// Neither direct card matching nor any recursive decode (at most 18
		// symbols -> <= 13 bytes < MinDigits, no escape transform) nor card-only
		// reassembly can fire.
		return 0, true
	}
	ck := plan.decodeCache.digest(4, str, false)
	if cached, ok := plan.decodeCache.lookup(ck); ok {
		return cached.bytes, true
	}
	asm, ok := s.verifyConcreteURLCardCandidateClean(ctx, str)
	if !ok {
		return 0, false
	}
	if ctx.Err() == nil {
		plan.decodeCache.put(ck, receiptDecodeCacheEntry{bytes: asm, cands: 1})
	}
	return asm, true
}

// verifyConcreteURLCardCandidateClean verifies one concrete URL-card target
// string using a real card-only urlCardDecodes memo.
func (s *Scanner) verifyConcreteURLCardCandidateClean(ctx context.Context, cand string) (int, bool) {
	if decodedViewIsWrapper([]byte(cand)) {
		return 0, false
	}
	memo := textDecodingMemo(nil, false, &assembledAllowance{}, s.reassemblyPlan.kindInsensitive)
	defer memo.releaseTextDecodingMemo()
	memo.inbound = true
	memo.scanCtx = ctx
	memo.scanStop = true
	memo.receiptCards = true
	memo.cardText = true
	memo.minimumDecodedBytes = carddlp.MinDigits
	memo.reassemblyPlan = s.reassemblyPlan
	memo.reassemblyPatternLimit = textDLPCardPatterns
	memo.reassemblyPatterns = textDLPCardPatterns
	memo.reassemblyPatternSelected = true

	views := memo.decode(cand, true)
	if memo.inspectionIncomplete() || memo.reassemblyIncomplete || ctx.Err() != nil {
		return 0, false
	}
	checkText := func(txt string) bool {
		if !mayHaveCardDigitsAfterForDLP(txt) {
			return true
		}
		view := normalize.ForDLP(txt)
		if !hasMinimumASCIIDigits(view, carddlp.MinDigits) {
			return true
		}
		for _, id := range s.dlpCardPatternIndices {
			p := *s.dlpPatterns[id]
			p.cardURL = true
			p.cardReceipt = true
			var example textByteSpan
			pattern := p.withPublicExamples(view, &example)
			_, _, found := pattern.matchSpanWithDecodes(view, txt, memo)
			if example.end > 0 || found {
				return false
			}
		}
		return true
	}
	if !checkText(cand) {
		return 0, false
	}
	for _, d := range views {
		if d.encoding == encodingCompressed || decodedViewIsWrapper([]byte(d.text)) {
			return 0, false
		}
		if normalize.ContainsTags(d.text) || strings.Contains(d.text, textURLTokenSeparator) {
			return 0, false
		}
		if !checkText(d.text) {
			return 0, false
		}
		if h := memo.decodeHTML(d.text); h != d.text && !checkText(h) {
			return 0, false
		}
	}
	// Always run terminal finalization even when ordinary decode returned 0
	// views: memo.decode registers cand itself for deferred terminal inspection.
	if res := finishAssembled(TextDLPResult{Clean: true}, memo); !res.Clean || res.Incomplete || len(res.Matches) > 0 || len(res.InformationalMatches) > 0 {
		return 0, false
	}
	return memo.assembledAllowance.used, true
}

// provePlaintextSeedAbsent tracks consecutive BIP-39 English words across g.
// On printable ASCII, words are maximal ASCII alphabetic runs of length 3..8.
func provePlaintextSeedAbsent(g *receiptProofGraph, minWords int) bool {
	if minWords <= 1 {
		return false
	}
	// word holds a run of letters only while some seed word starts with it, so
	// distinct ordinary words share one state.
	type seedSt struct {
		word [8]byte
		size uint8 // 0..8; 9 means the run is not a seed word
		run  uint8
	}
	flushWord := func(st *seedSt) bool {
		if st.size == 0 {
			return true
		}
		if st.size >= 3 && st.size <= 8 && seedprotect.IsWord(string(st.word[:st.size])) {
			st.run++
			if int(st.run) >= minWords {
				return false
			}
		} else {
			st.run = 0
		}
		st.word, st.size = [8]byte{}, 0
		return true
	}
	var reached [receiptProofMaxNodes][]seedSt
	var seen [receiptProofMaxNodes]map[seedSt]struct{}
	reached[0] = []seedSt{{}}
	for u := range g.nodeCount {
		if g.final[u] {
			for _, st := range reached[u] {
				cp := st
				if !flushWord(&cp) {
					return false
				}
			}
		}
		for _, e := range g.edges[u] {
			ch := g.chunks[e.chunk]
			for _, st := range reached[u] {
				cur := st
				for i := range len(ch) {
					b := ch[i]
					if b >= 'A' && b <= 'Z' {
						b += 'a' - 'A'
					}
					if b >= 'a' && b <= 'z' {
						if cur.size < 8 {
							cur.word[cur.size] = b
							cur.size++
							if !seedprotect.IsWordPrefix(string(cur.word[:cur.size])) {
								cur.size = 9
							}
						} else {
							cur.size = 9
						}
						if cur.size == 9 {
							cur.word, cur.run = [8]byte{}, 0
						}
					} else {
						if !flushWord(&cur) {
							return false
						}
					}
				}
				if seen[e.to] == nil {
					seen[e.to] = make(map[seedSt]struct{}, 16)
				}
				if _, ok := seen[e.to][cur]; !ok {
					if len(reached[e.to]) >= receiptProofMaxSeedStates {
						return false
					}
					seen[e.to][cur] = struct{}{}
					reached[e.to] = append(reached[e.to], cur)
				}
			}
		}
	}
	return true
}

// proveTerminalReassemblyAndBudgets proves for all 5 codecs across g:
// (1) zero kind==0 raw literal cues in assembled.raw[codec],
// (2) all necessary decoded-byte run classes (shapes + Discord 23 + Twilio 32)
//
//	stay strictly below their thresholds across every initial phase 0..quantum-1,
//
// (3) outer nested hex cannot admit OR both outer-decoded hex phases stay clean
//
//	through escape exclusion and all 5 inner codecs,
//
// (4) conservative budget upper bounds fit well within maxDecodeTotalBytes and
//
//	maxDecodeCandidates (for both parent decodes and shared assembledAllowance).
func (s *Scanner) proveTerminalReassemblyAndBudgets(plan *receiptFragmentPlan, g *receiptProofGraph, decodeWorkBytes, decodeWorkCands, decodeAssembledBytes int) bool {
	ap := s.reassemblyPlan.assembled
	sg := graphAsSmall(g)
	var maxHexSyms int
	allKind0 := [5]bool{true, true, true, true, true}

	extraKind0Budget := 0
	for codec := range reassemblyCodecs {
		if codec == 2 && !sg.hasURLB64 {
			continue // base64url identical to base64 when no '+', '/', '-', '_'
		}
		c := &reassemblyCodecs[codec]
		w := uint8(c.width & 0xff)
		q := c.quantum

		syms := make([][]uint8, len(sg.chunks))
		for i, ch := range sg.chunks {
			buf := make([]uint8, 0, len(ch))
			for j := range len(ch) {
				if v := c.values[ch[j]]; v >= 0 && v <= 0xff {
					buf = append(buf, uint8(v))
				}
			}
			syms[i] = buf
		}

		if extra, ok := proveSmallGraphKind0Clean(plan, &ap.raw[codec], plan.reassemblyKind0Out[codec], &sg, syms, w, q); !ok {
			return false
		} else {
			extraKind0Budget += extra
		}
		if !proveSmallGraphRunMonoid(&plan.reassemblyClassMask, &plan.reassemblyClassReq, plan.reassemblyClassCount, &sg, syms, w, q) {
			return false
		}
		if codec == 0 && ap.nestedHex {
			var ok bool
			maxHexSyms, ok = proveSmallGraphOuterNestedHexExcluded(ap.nestedMinimum, &sg, syms)
			if !ok {
				maxHexSyms = smallGraphMaxSyms(&sg, syms)
				if extra, ok := s.proveSmallGraphNestedHexInner(plan, &plan.reassemblyClassMask, &plan.reassemblyClassReq, plan.reassemblyClassCount, allKind0, &sg, syms); !ok {
					return false
				} else {
					extraKind0Budget += extra
				}
			}
		}
	}

	nestedChargeBound := extraKind0Budget
	if maxHexSyms > 1 {
		nestedChargeBound += 4 * (maxHexSyms - 1)
	}
	if decodeWorkBytes >= maxDecodeTotalBytes/2 {
		return false
	}
	if decodeAssembledBytes+nestedChargeBound >= maxDecodeTotalBytes/2 {
		return false
	}
	if decodeWorkCands >= maxDecodeCandidates/2 {
		return false
	}
	return true
}

func smallGraphMaxSyms(sg *receiptSmallGraph, syms [][]uint8) int {
	maxSyms := make([]int, sg.nodeCount)
	for u := range sg.nodeCount {
		for _, e := range sg.edges[u] {
			if ns := maxSyms[u] + len(syms[e.chunk]); ns > maxSyms[e.to] {
				maxSyms[e.to] = ns
			}
		}
	}
	best := 0
	for u := range sg.nodeCount {
		if sg.final[u] && maxSyms[u] > best {
			best = maxSyms[u]
		}
	}
	return best
}

func proveSmallGraphKind0Clean(plan *receiptFragmentPlan, raw *literalAutomaton[reassemblyNeedle], kind0Out []bool, sg *receiptSmallGraph, syms [][]uint8, w uint8, q int) (int, bool) {
	type memoKey struct {
		st    uint32
		chunk uint16
	}
	stepMemo := make(map[memoKey]uint32, len(syms)*4)
	reached := make([][]uint32, sg.nodeCount)
	seen := make([]map[uint32]struct{}, sg.nodeCount)
	reached[0] = []uint32{0}
	var minHitReq uint16
	hasHit := false
	for u := range sg.nodeCount {
		for _, e := range sg.edges[u] {
			sv := syms[e.chunk]
			dst := int(e.to)
			for _, st := range reached[u] {
				mk := memoKey{st: st, chunk: e.chunk}
				cur, ok := stepMemo[mk]
				if !ok {
					cur = st
					for _, v := range sv {
						cur = raw.step(cur, int16(v))
						if cur&literalAutomatonOutBit != 0 && kind0Out[cur&literalAutomatonStateMask] {
							// Rare accidental kind==0 raw cue: verify every hit pattern
							// has a provable raw-byte minimum run length in kind0ByteMask.
							for _, h := range raw.out[cur&literalAutomatonStateMask] {
								if h.pattern < 0 || h.kind != 0 {
									continue
								}
								if h.pattern >= len(plan.kind0PatternMin) || plan.kind0PatternMin[h.pattern] == 0 {
									return 0, false
								}
								req := plan.kind0PatternMin[h.pattern]
								if !hasHit || req < minHitReq {
									minHitReq = req
								}
								hasHit = true
							}
						}
					}
					stepMemo[mk] = cur
				}
				if seen[dst] == nil {
					seen[dst] = make(map[uint32]struct{}, 8)
				}
				if _, ok := seen[dst][cur]; !ok {
					if len(reached[dst]) >= 256 {
						return 0, false
					}
					seen[dst][cur] = struct{}{}
					reached[dst] = append(reached[dst], cur)
				}
			}
		}
	}
	if !hasHit {
		return 0, true
	}
	// Verify that NO decoded lane across any phase 0..q-1 of this codec can
	// form a contiguous raw run of minHitReq bytes in plan.kind0ByteMask.
	// Because reassembly_terminal.go matches lane.view (raw decoded bytes)
	// directly without ForDLP normalization, this guarantees zero matches, and
	// we conservatively charge all q decoded phases into the caller's budget.
	var reqArr [8]uint16
	reqArr[0] = minHitReq
	if !proveSmallGraphRunMonoid(&plan.kind0ByteMask, &reqArr, 1, sg, syms, w, q) {
		return 0, false
	}
	maxSyms := smallGraphMaxSyms(sg, syms)
	laneBytes := (maxSyms*int(w))/8 + 1
	return q * laneBytes, true
}

func proveSmallGraphRunMonoid(maskTable *[256]uint8, classReq *[8]uint16, nClasses int, sg *receiptSmallGraph, syms [][]uint8, w uint8, q int) bool {
	if nClasses == 0 {
		return true
	}
	type chunkEffect struct {
		nextRem uint8
		seam    uint16
		prefix  [8]uint16
		suffix  [8]uint16
		peak    [8]uint16
		allMask uint8
	}
	effects := make([][8]chunkEffect, len(syms))
	allBits := uint8((1 << uint(nClasses)) - 1)
	for i, sv := range syms {
		for rem := range 8 {
			bitsAvail := rem
			idx := 0
			var seam uint16
			if rem > 0 {
				for idx < len(sv) && bitsAvail < 8 {
					bitsAvail += int(w)
					idx++
				}
				if bitsAvail >= 8 {
					seam = 1
					bitsAvail -= 8
				}
			}
			var acc uint16
			if seam == 1 {
				acc = uint16(sv[idx-1]) & ((1 << uint(bitsAvail)) - 1)
			}
			nBits := bitsAvail
			var ef chunkEffect
			ef.seam = seam
			ef.allMask = allBits
			var run [8]uint16
			for ; idx < len(sv); idx++ {
				acc = (acc << w) | uint16(sv[idx])
				nBits += int(w)
				if nBits >= 8 {
					nBits -= 8
					b := byte((acc >> uint(nBits)) & 0xff)
					acc &= (1 << uint(nBits)) - 1
					m := maskTable[b]
					ef.allMask &= m
					for ci := range nClasses {
						if m&(uint8(1)<<uint(ci)) != 0 {
							run[ci]++
							if ef.allMask&(uint8(1)<<uint(ci)) != 0 {
								ef.prefix[ci] = run[ci]
							}
							if run[ci] > ef.peak[ci] {
								ef.peak[ci] = run[ci]
							}
						} else {
							run[ci] = 0
						}
					}
				}
			}
			ef.nextRem = uint8(nBits & 0xff)
			ef.suffix = run
			for ci := range nClasses {
				if ef.peak[ci] >= classReq[ci] {
					return false
				}
			}
			effects[i][rem] = ef
		}
	}

	const maxSlots = 16
	active := make([]uint16, sg.nodeCount)
	dp := make([][maxSlots][8]uint16, sg.nodeCount)

	active[0] |= 1 << 0
	for p0 := 1; p0 < q; p0++ {
		active[0] |= 1 << uint(7+p0)
	}

	mergeSlot := func(dstNode int, slot int, vals *[8]uint16) {
		bit := uint16(1) << uint(slot)
		if active[dstNode]&bit == 0 {
			active[dstNode] |= bit
			dp[dstNode][slot] = *vals
			return
		}
		dst := &dp[dstNode][slot]
		for ci := range nClasses {
			if vals[ci] > dst[ci] {
				dst[ci] = vals[ci]
			}
		}
	}

	var tmp [8]uint16
	for u := range sg.nodeCount {
		act := active[u]
		if act == 0 {
			continue
		}
		for _, e := range sg.edges[u] {
			sv := syms[e.chunk]
			dst := int(e.to)
			for slot := range 7 + q {
				if act&(uint16(1)<<uint(slot)) == 0 {
					continue
				}
				if slot >= 8 {
					skip := slot - 7
					if skip >= len(sv) {
						remSkip := skip - len(sv)
						dstSlot := 0
						if remSkip > 0 {
							dstSlot = 7 + remSkip
						}
						mergeSlot(dst, dstSlot, &dp[u][slot])
						continue
					}
					var acc uint16
					nBits := 0
					clear(tmp[:nClasses])
					for idx := skip; idx < len(sv); idx++ {
						acc = (acc << w) | uint16(sv[idx])
						nBits += int(w)
						if nBits >= 8 {
							nBits -= 8
							b := byte((acc >> uint(nBits)) & 0xff)
							acc &= (1 << uint(nBits)) - 1
							m := maskTable[b]
							for ci := range nClasses {
								if m&(uint8(1)<<uint(ci)) != 0 {
									tmp[ci]++
									if tmp[ci] >= classReq[ci] {
										return false
									}
								} else {
									tmp[ci] = 0
								}
							}
						}
					}
					mergeSlot(dst, nBits, &tmp)
					continue
				}
				ef := &effects[e.chunk][slot]
				suf := &dp[u][slot]
				for ci := range nClasses {
					in := suf[ci] + ef.seam
					if in+ef.prefix[ci] >= classReq[ci] {
						return false
					}
					if ef.allMask&(uint8(1)<<uint(ci)) != 0 {
						tmp[ci] = in + ef.suffix[ci]
					} else {
						tmp[ci] = ef.suffix[ci]
					}
				}
				mergeSlot(dst, int(ef.nextRem), &tmp)
			}
		}
	}
	return true
}

// proveSmallGraphOuterNestedHexExcluded proves assembledOuterAdmits returns
// false across every path in sg for both hex phases (0 and 1).
func proveSmallGraphOuterNestedHexExcluded(nestedMinimum int, sg *receiptSmallGraph, hexSyms [][]uint8) (int, bool) {
	if nestedMinimum <= 0 {
		return 0, false
	}
	const hexSlots = 65
	active := make([][hexSlots]bool, sg.nodeCount)
	maxAlpha := make([][hexSlots]int, sg.nodeCount)
	maxSyms := make([]int, sg.nodeCount)

	active[0][0] = true  // phase 0, no nib
	active[0][64] = true // phase 1, skip=true

	setSlot := func(dst int, slot, alpha int) bool {
		if alpha >= nestedMinimum {
			return false
		}
		if !active[dst][slot] || alpha > maxAlpha[dst][slot] {
			active[dst][slot] = true
			maxAlpha[dst][slot] = alpha
		}
		return true
	}

	for u := range sg.nodeCount {
		for _, e := range sg.edges[u] {
			sv := hexSyms[e.chunk]
			dst := int(e.to)
			if ns := maxSyms[u] + len(sv); ns > maxSyms[dst] {
				maxSyms[dst] = ns
			}
			for slot := range hexSlots {
				if !active[u][slot] {
					continue
				}
				alpha := maxAlpha[u][slot]
				idx := 0
				phase := 0
				hasNib := false
				var nib uint8
				if slot == 64 {
					phase = 1
					if len(sv) == 0 {
						if !setSlot(dst, 64, alpha) {
							return 0, false
						}
						continue
					}
					idx = 1
				} else {
					if slot >= 32 {
						phase = 1
						slot -= 32
					}
					if slot > 0 {
						hasNib = true
						nib = uint8(slot - 1)
					}
				}
				for ; idx < len(sv); idx++ {
					v := sv[idx]
					if !hasNib {
						hasNib = true
						nib = v
					} else {
						b := (nib << 4) | v
						hasNib = false
						if b == '&' || b == '\\' {
							return 0, false
						}
						if decoderAlphabetClasses[b] != 0 {
							alpha++
							if alpha >= nestedMinimum {
								return 0, false
							}
						}
					}
				}
				dstSlot := phase * 32
				if hasNib {
					dstSlot += 1 + int(nib)
				}
				if !setSlot(dst, dstSlot, alpha) {
					return 0, false
				}
			}
		}
	}
	bestSyms := 0
	for u := range sg.nodeCount {
		if sg.final[u] && maxSyms[u] > bestSyms {
			bestSyms = maxSyms[u]
		}
	}
	return bestSyms, true
}

// proveSmallGraphNestedHexInner builds exact outer-decoded hex byte DAGs for
// both hex phases (0 and 1), verifies neither HTML entity unescaping nor JSON
// \uXXXX unescaping can change any decoded byte stream, and proves all 5 inner
// codecs clean under the supplied kind0 flags and run-monoid class mask.
func (s *Scanner) proveSmallGraphNestedHexInner(
	plan *receiptFragmentPlan,
	maskTable *[256]uint8,
	classReq *[8]uint16,
	nClasses int,
	checkKind0 [5]bool,
	sg *receiptSmallGraph,
	hexSyms [][]uint8,
) (int, bool) {
	ap := s.reassemblyPlan.assembled
	extraBudget := 0
	type hNodeKey struct {
		u    uint16
		slot uint8
	}
	for outerPhase := range 2 {
		nodeIndex := make(map[hNodeKey]uint16, 32)
		var innerSG receiptSmallGraph
		chunkIndex := make(map[string]uint16, 32)

		addNode := func(k hNodeKey) (uint16, bool) {
			if id, ok := nodeIndex[k]; ok {
				return id, true
			}
			if innerSG.nodeCount >= 256 {
				return 0, false
			}
			id := uint16(innerSG.nodeCount & 0xffff)
			nodeIndex[k] = id
			innerSG.nodeCount++
			innerSG.final = append(innerSG.final, sg.final[k.u])
			innerSG.edges = append(innerSG.edges, nil)
			return id, true
		}
		addChunk := func(b []byte) (uint16, bool) {
			str := string(b)
			if id, ok := chunkIndex[str]; ok {
				return id, true
			}
			if len(innerSG.chunks) >= 512 {
				return 0, false
			}
			id := uint16(len(innerSG.chunks) & 0xffff)
			chunkIndex[str] = id
			innerSG.chunks = append(innerSG.chunks, str)
			return id, true
		}

		startSlot := uint8(0)
		if outerPhase == 1 {
			startSlot = 17
		}
		_, _ = addNode(hNodeKey{u: 0, slot: startSlot})

		var decBuf []byte
		for u := uint16(0); int(u) < sg.nodeCount; u++ {
			for slot := uint8(0); slot <= 17; slot++ {
				srcID, ok := nodeIndex[hNodeKey{u: u, slot: slot}]
				if !ok {
					continue
				}
				for _, e := range sg.edges[u] {
					sv := hexSyms[e.chunk]
					decBuf = decBuf[:0]
					idx := 0
					hasNib := false
					var nib uint8
					nextSlot := uint8(0)
					if slot == 17 {
						if len(sv) == 0 {
							nextSlot = 17
						} else {
							idx = 1
						}
					} else if slot > 0 {
						hasNib = true
						nib = slot - 1
					}
					if nextSlot != 17 {
						for ; idx < len(sv); idx++ {
							v := sv[idx]
							if !hasNib {
								hasNib = true
								nib = v
							} else {
								b := (nib << 4) | v
								hasNib = false
								decBuf = append(decBuf, b)
							}
						}
						if hasNib {
							nextSlot = 1 + nib
						}
					}
					dstID, ok := addNode(hNodeKey{u: e.to, slot: nextSlot})
					if !ok {
						return 0, false
					}
					cid, ok := addChunk(decBuf)
					if !ok {
						return 0, false
					}
					innerSG.edges[srcID] = append(innerSG.edges[srcID], receiptSmallEdge{to: dstID, chunk: cid})
				}
			}
		}

		// Topologically sort innerSG so every edge strictly satisfies u < int(e.to)
		// even when direct edges discover a destination before an intermediate
		// pending-nibble state joins it.
		if !toposortSmallGraph(&innerSG) {
			return 0, false
		}

		// Verify exact escape absence on the outer-decoded hex byte DAG:
		// (a) HTML entity unescaping (assembledUnescapeString escape==1):
		//     every '&...' entity window is unchanged by decodeHTMLEntitiesChecked.
		// (b) JSON \uXXXX unescaping (assembledUnescapeString escape==2):
		//     no '\' followed by 'u' and 4 hex digits.
		if !proveSmallGraphEscapesIdentity(&innerSG) {
			return 0, false
		}

		innerSG.hasURLB64 = true // decoded binary bytes may include + / - _
		for codec := range reassemblyCodecs {
			c := &reassemblyCodecs[codec]
			w := uint8(c.width & 0xff)
			innerSyms := make([][]uint8, len(innerSG.chunks))
			for i, ch := range innerSG.chunks {
				buf := make([]uint8, 0, len(ch))
				for j := range len(ch) {
					if v := c.values[ch[j]]; v >= 0 && v <= 0xff {
						buf = append(buf, uint8(v))
					}
				}
				innerSyms[i] = buf
			}
			if checkKind0[codec] {
				if extra, ok := proveSmallGraphKind0Clean(plan, &ap.raw[codec], plan.reassemblyKind0Out[codec], &innerSG, innerSyms, w, c.quantum); !ok {
					return 0, false
				} else {
					extraBudget += extra
				}
			}
			if !proveSmallGraphRunMonoid(maskTable, classReq, nClasses, &innerSG, innerSyms, w, c.quantum) {
				return 0, false
			}
		}
	}
	return extraBudget, true
}

// toposortSmallGraph remaps the nodes of sg in place using Kahn's algorithm so
// root 0 stays at index 0 and every edge strictly satisfies u < int(e.to).
// Returns false (fail closed) on any cycle or non-zero root in-degree.
func toposortSmallGraph(sg *receiptSmallGraph) bool {
	n := sg.nodeCount
	if n <= 1 {
		return true
	}
	indeg := make([]int, n)
	for u := range n {
		for _, e := range sg.edges[u] {
			if int(e.to) >= n {
				return false
			}
			indeg[e.to]++
		}
	}
	if indeg[0] != 0 {
		return false
	}
	order := make([]int, 0, n)
	order = append(order, 0)
	for u := 1; u < n; u++ {
		if indeg[u] == 0 {
			order = append(order, u)
		}
	}
	for head := 0; head < len(order); head++ {
		u := order[head]
		for _, e := range sg.edges[u] {
			indeg[e.to]--
			if indeg[e.to] == 0 {
				order = append(order, int(e.to))
			}
		}
	}
	if len(order) != n {
		return false // cycle -> fail closed
	}
	remap := make([]uint16, n)
	for newIdx, oldIdx := range order {
		remap[oldIdx] = uint16(newIdx & 0xffff)
	}
	if remap[0] != 0 {
		return false
	}
	newFinal := make([]bool, n)
	newEdges := make([][]receiptSmallEdge, n)
	for oldU := range n {
		nu := remap[oldU]
		newFinal[nu] = sg.final[oldU]
		if len(sg.edges[oldU]) == 0 {
			continue
		}
		edges := make([]receiptSmallEdge, len(sg.edges[oldU]))
		for i, e := range sg.edges[oldU] {
			nv := remap[e.to]
			if nu >= nv {
				return false
			}
			edges[i] = receiptSmallEdge{to: nv, chunk: e.chunk}
		}
		newEdges[nu] = edges
	}
	sg.final = newFinal
	sg.edges = newEdges
	return true
}

// proveSmallGraphEscapesIdentity proves both html.UnescapeString and
// normalize.DecodeJSONUnicodeEscapes are identity on every path of sg.
func proveSmallGraphEscapesIdentity(sg *receiptSmallGraph) bool {
	hasAmp, hasBackslash := false, false
	for _, ch := range sg.chunks {
		if strings.IndexByte(ch, '&') >= 0 {
			hasAmp = true
		}
		if strings.IndexByte(ch, '\\') >= 0 {
			hasBackslash = true
		}
	}
	if hasAmp {
		isBody := func(b byte) bool {
			return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '#'
		}
		nodeTails := make([][]string, sg.nodeCount)
		nodeSeen := make([]map[string]struct{}, sg.nodeCount)
		pushTail := func(dst int, tail string) bool {
			if dec, ok := decodeHTMLEntitiesChecked(tail); !ok || dec != tail {
				return false
			}
			if len(tail) >= 48 {
				return true
			}
			if nodeSeen[dst] == nil {
				nodeSeen[dst] = make(map[string]struct{}, 4)
			}
			if _, ok := nodeSeen[dst][tail]; ok {
				return true
			}
			if len(nodeTails[dst]) >= 64 {
				return false
			}
			nodeSeen[dst][tail] = struct{}{}
			nodeTails[dst] = append(nodeTails[dst], tail)
			return true
		}
		advanceTail := func(dst int, prefix, ch string) bool {
			need := 48 - len(prefix)
			if need <= 0 {
				return true
			}
			limit := min(len(ch), need)
			for i := range limit {
				if !isBody(ch[i]) {
					win := prefix + ch[:i+1]
					if dec, ok := decodeHTMLEntitiesChecked(win); !ok || dec != win {
						return false
					}
					return true
				}
			}
			ext := prefix + ch[:limit]
			if limit == need && len(ch) >= need {
				if dec, ok := decodeHTMLEntitiesChecked(ext); !ok || dec != ext {
					return false
				}
				return true
			}
			return pushTail(dst, ext)
		}
		for u := range sg.nodeCount {
			for _, e := range sg.edges[u] {
				ch := sg.chunks[e.chunk]
				dst := int(e.to)
				for _, prev := range nodeTails[u] {
					if !advanceTail(dst, prev, ch) {
						return false
					}
				}
				for off := 0; off < len(ch); {
					idx := strings.IndexByte(ch[off:], '&')
					if idx < 0 {
						break
					}
					pos := off + idx
					if !advanceTail(dst, "&", ch[pos+1:]) {
						return false
					}
					off = pos + 1
				}
			}
		}
	}
	if hasBackslash {
		// 6-state machine: 0=ground, 1='\', 2="\u", 3="\uX", 4="\uXX", 5="\uXXX" -> hit on 4th hex.
		mask := make([]uint8, sg.nodeCount)
		mask[0] = 1 << 0
		for u := range sg.nodeCount {
			m := mask[u]
			if m == 0 {
				continue
			}
			for _, e := range sg.edges[u] {
				ch := sg.chunks[e.chunk]
				dst := int(e.to)
				for st := uint8(0); st < 6; st++ {
					if m&(1<<st) == 0 {
						continue
					}
					cur := st
					for i := range len(ch) {
						b := ch[i]
						switch cur {
						case 0:
							if b == '\\' {
								cur = 1
							}
						case 1:
							switch b {
							case 'u':
								cur = 2
							case '\\':
								cur = 1
							default:
								cur = 0
							}
						case 2, 3, 4:
							if isHexDigitByte(b) {
								cur++
							} else if b == '\\' {
								cur = 1
							} else {
								cur = 0
							}
						case 5:
							if isHexDigitByte(b) {
								return false // \uXXXX hit!
							} else if b == '\\' {
								cur = 1
							} else {
								cur = 0
							}
						}
					}
					mask[dst] |= 1 << cur
				}
			}
		}
	}
	return true
}

// Keep unused-import safety clean if config isn't referenced directly.
var _ = config.SeverityHigh
