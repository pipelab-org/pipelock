// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/luckyPipewrench/pipelock/internal/carddlp"
	"github.com/luckyPipewrench/pipelock/internal/extract"
	"github.com/luckyPipewrench/pipelock/internal/fileinspect"
	"github.com/luckyPipewrench/pipelock/internal/jsonnumber"
	"github.com/luckyPipewrench/pipelock/internal/normalize"
)

// cleanText proves short texts clean. Its screens need the whole text to fit a
// few hundred bytes. Without this proof, a request body or a long field always pays
// for the full scan: every pattern over every view, and every decoder over every
// word.
//
// largeText proves the same contract for a text of any size. It checks the same
// views as cleanView in passes that read each view a fixed number of times, and
// it settles what a screen cannot rule out with the scanner's own function for
// that one question. So it declines when something may be there, not when a text
// is long or happens to contain a common word.
//
// Contract: when prove returns provedClean, the full scan of the field under policy
// returns a clean, complete result without findings, informational matches or
// warnings, apart from the refusal it gives when it runs out of decode allowance on
// such a text. When it returns provedReadable, the scan finds nothing beyond what
// its readable half does; see scanTextDLPParts. When it returns unproved nothing is
// known and the caller runs the full scan. TestLargeTextMatchesScan holds it to
// that.
type largeText struct {
	v      *inertVerdicts
	c      *inertSegments
	caller context.Context
	ctx    *sparseContext // the caller's with the proof's own record, asked less often
	policy cleanTextPolicy

	fields    []largeField
	views     []largeView // texts to prove, in the order they were derived
	queued    map[largeKey]largeRole
	urls      map[string]struct{} // proved
	stretches stretchReads
	cuts      stretchCuts
	passing   bool // the view being read is let go of afterwards
	copied    int  // bytes of the stretches kept from such views
	pending   bool // a check relied on a text that is still queued
	bytes     int
	bound     int
	next      int // first view not proved yet
	facts     *largeTextFacts

	upload     *uploadCompression // the caller's record, if the text is of an upload
	reads      *uploadCompression // the proof's own, booked there at the end
	compressed bool               // the proof met compressed data, or what looks like it

	cardsOnly bool   // prove the card class alone
	readable  bool   // the readable half of the scan may find something
	why       string // the check that declined, for tests
}

// textProof says what the proofs established about a field.
type textProof uint8

const (
	unproved textProof = iota
	provedReadable
	provedClean
)

// decline records which check could not prove the text.
func (t *largeText) decline(check string) bool {
	if t.why == "" {
		t.why = check
	}
	return false
}

// finds deals with something a check found, or could not rule out, in a text of role
// itself. The scan makes the same check in its readable half when it reads that text
// there, so the proof goes on. Otherwise it ends.
func (t *largeText) finds(role largeRole, check string) bool {
	if role&largeReadable == 0 {
		return t.decline(check)
	}
	t.readable = true
	return true
}

type largeView struct {
	key  largeKey
	text string // empty while a large one waits with remake, and once it is proved
	role largeRole
	// remake makes the text again, so that copies of a large body do not all wait in
	// memory at the same time.
	remake func() string
}

// largeKey stands for a derived text. Stacked escapes make one nearly whole copy of
// a text after another, so a large one is known by its digest and does not stay in
// memory to be compared with.
type largeKey struct {
	text   string // empty for a large one
	digest [sha256.Size]byte
}

func largeKeyOf(text string) largeKey {
	if len(text) <= largeKeyBytes {
		return largeKey{text: text}
	}
	return largeKey{digest: sum256String(text)}
}

// largeRole says which checks the scan applies to a text.
type largeRole uint8

const (
	// largeMatched: patterns, cards, embedded URLs, whole-view decodes,
	// terminal reassembly and further escapes. Every view gets these.
	largeMatched largeRole = 0
	// largeSegments: also the decodes of each segment, with and without the
	// whitespace between segments. The scan does this for the normalized text
	// and for its HTML decode, and known-value matching for its URL decodes.
	largeSegments largeRole = 1 << iota
	// largeRoot: also the joins without dots and without whitespace, and the
	// hostname checks. The scan does this for the normalized text alone.
	largeRoot
	// largeRaw: the text before normalization. Its bytes are matched only after
	// normalization, but split hex and seed phrases are read from it directly.
	largeRaw
	// largeLeaf: matched, but not decoded further.
	largeLeaf
	// largeCards: for the card class alone.
	largeCards
	// largeCompressed: proved in a text with compressed data, for largeTextFacts.
	largeCompressed
	// largeReadable: the readable half of the scan matches this text itself. A
	// finding in it leaves the rest of the proof as good as it was.
	largeReadable
)

const (
	// largeTextMinBytes is where this proof comes first. Below it cleanField is
	// tried before it, which is cheaper and proves most short texts.
	largeTextMinBytes = 2 * inertTokenMaxSymbols
	// largeTextGrowth bounds what one text can derive, as a multiple of its size.
	// Each derived text costs its length and largeTextViewCost, so many tiny ones
	// are bounded too: a log line can spell several. Logs, forms, source code and
	// JSON inside JSON derive up to eleven times their size, and a conversation with
	// files of many kinds up to 25 times, for each order in which escapes are undone.
	largeTextViewCost = 64
	largeTextGrowth   = 32
	largeTextSlack    = 1 << 18 // for short texts
	// largeTextMost bounds it for texts of several megabytes, whatever they hold.
	largeTextMost = 32 * maxDecodeTotalBytes
	// largeKeyBytes is the longest derived text that is kept as it is.
	largeKeyBytes = 1 << 10
	// largeCopiedBytes bounds the stretches one proof keeps of larger ones.
	largeCopiedBytes = maxDecodeTotalBytes
)

// largeTextPayoff is how much text a scanner sees before it builds the automata of
// this proof. That takes tens of milliseconds, as much as the full scan of about
// this much text costs more than the proof. So a process that scans one command and
// ends never waits for them, and no process waits long.
const largeTextPayoff = 1 << 14

// paysOff counts a text and reports whether the scanner has seen enough of them.
func (c *inertSegments) paysOff(size int) bool {
	return c.offered.Load() >= largeTextPayoff || c.offered.Add(int64(size)) >= largeTextPayoff
}

// prepare builds what only this proof uses. Whoever reads plan.screen calls it
// first.
func (c *inertSegments) prepare() {
	c.prepareOnce.Do(func() { c.plan.screen = newPatternScreen(c.plan, c.s.core.dlpPatterns, c.s.dlpPatterns) })
}

// proveLargeField is cleanField without a size limit.
func (s *Scanner) proveLargeField(ctx context.Context, text, cards string, policy cleanTextPolicy) textProof {
	if policy.receipt || len(text) > maxDecodeTotalBytes || len(cards) > maxDecodeTotalBytes {
		return unproved
	}
	if mostlyDigits(text) || hidesAWSKey(ctx, text) {
		return unproved
	}
	c := s.inertSegmentsFor("")
	if c == nil || c.plan.minNormalizedMatchLen <= 0 || c.hasSecrets && (c.knownMin <= 0 || c.plan.secretPlan == nil) {
		return unproved
	}
	facts := s.largeTextFacts(ctx, policy)
	verdicts := &inertVerdicts{c: c, copies: true}
	if facts != nil && !facts.stream {
		verdicts = facts.verdicts
	}
	t := newLargeText(ctx, verdicts, policy, len(text)+len(cards))
	t.facts = facts
	proof := t.prove(text, cards)
	if proof != unproved {
		facts.learn(t)
	}
	return proof
}

// mostlyDigits reports a table of numbers. Its digits can spell cards almost
// anywhere, which the proof and the scan settle one by one alike, so the proof
// would only add to the scan.
func mostlyDigits(text string) bool {
	digits := 0
	for i := range len(text) {
		if isASCIIDigit(text[i]) {
			digits++
		}
	}
	return 3*digits > 2*len(text)
}

// largeField is a text that clean has proved.
type largeField struct {
	text      string
	cardsOnly bool
}

// largeTextFacts is what the proofs of one request body share. A body is scanned
// field by field, joined in two orders and as a document, so the same segments,
// URLs and derived texts come up again and again. What is proved about one does
// not depend on the text around it.
//
// It lives in the memo of one body, message or stream, so no request can tell from
// its scan time what another one sent. Stretches are borrowed from the texts being
// scanned, except in a stream and from the texts a proof lets go of.
//
// A stream shows the scanner its newest text over and over, in windows that move
// on with each event. Only the stretches at their ends are new. A stream may go
// on for hours, so it keeps its stretches alone, in copies of its own, and drops
// the older half when they reach largeStreamBytes.
type largeTextFacts struct {
	stream bool
	bytes  int          // in stretches, for a stream
	older  stretchReads // for a stream

	// known holds the stretches of a bound requester's earlier bodies, by digest,
	// or those of an owner's request history. An agent sends its whole conversation
	// again with every model call.
	known *requesterStretches

	// fields are the last few texts proved whole. A caller may scan two windows
	// of a stream with one and the same card text.
	fields [8]largeField
	next   int

	verdicts *inertVerdicts // of segments; locks itself

	mu         sync.RWMutex
	views      map[largeKey]largeRole // proved together with everything derived from them
	compressed bool                   // some are largeCompressed
	upload     *uploadCompression     // the record their reads are booked in, if any
	urls       map[string]struct{}
	stretches  stretchReads
}

const (
	largeFactsMaxViews     = 1 << 14
	largeFactsMaxVerdicts  = 1 << 15
	largeFactsMaxStretches = 1 << 15
	largeFactsMaxReads     = 8 // of one stretch
	largeStreamBytes       = 1 << 19
	largeStreamReadCost    = 512 // of one reading, besides its text and hits
)

// largeTextFacts returns the store of the body, message or stream being scanned,
// if any.
func (s *Scanner) largeTextFacts(ctx context.Context, policy cleanTextPolicy) *largeTextFacts {
	if scope, ok := cleanScanContext(ctx); ok && scope.passes != nil && scope.passes.owner == s {
		scope.passes.mu.Lock()
		defer scope.passes.mu.Unlock()
		facts := s.factsIn(&scope.passes.facts, policy, false)
		if scope.body == nil && facts.known == nil {
			facts.known = &requesterStretches{memo: &s.cleanStretches, requester: scope.requester, policy: policy}
			if scope.history {
				facts.known.memo = &s.historyStretches
			}
		}
		return facts
	}
	shared := contextDecodes(ctx, true)
	if shared == nil {
		return nil
	}
	defer shared.endScan()
	shared.mu.Lock()
	defer shared.mu.Unlock()
	if shared.proofsScanner != s { // another configuration proves other things
		shared.proofsScanner, shared.proofs = s, nil
	}
	return s.factsIn(&shared.proofs, policy, shared.streamScoped)
}

func (s *Scanner) factsIn(proofs *map[cleanTextPolicy]*largeTextFacts, policy cleanTextPolicy, stream bool) *largeTextFacts {
	facts := (*proofs)[policy]
	if facts == nil {
		facts = &largeTextFacts{stream: stream, stretches: make(stretchReads)}
		if !stream {
			facts.verdicts = &inertVerdicts{c: s.inertSegmentsFor(""), limit: largeFactsMaxVerdicts, copies: true}
			facts.views, facts.urls = make(map[largeKey]largeRole), make(map[string]struct{})
		}
		if *proofs == nil {
			*proofs = make(map[cleanTextPolicy]*largeTextFacts)
		}
		(*proofs)[policy] = facts
	}
	return facts
}

// learn records what a finished proof established. A view is only proved once
// every text derived from it is, so nothing is recorded before the end.
//
// Every scan of compressed data has to be seen to read it: each upload has a limit
// to charge, and no clean result with such data in it is kept for later. So of a
// proof that met any, only this body learns, and only which texts are proved.
func (f *largeTextFacts) learn(t *largeText) {
	if f == nil || t.compressed && f.stream {
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	met := largeRole(0)
	if t.compressed {
		if f.compressed && f.upload != t.upload {
			return
		}
		f.compressed, f.upload, met = true, t.upload, largeCompressed
	}
	for _, view := range t.views {
		if f.stream || len(f.views) >= largeFactsMaxViews {
			break
		}
		if t.readable && view.role&largeReadable != 0 {
			continue // it may have a finding
		}
		role := view.role &^ largeReadable
		if known, ok := f.views[view.key]; !ok || !known.covers(role) {
			f.views[view.key] = role | met
		}
	}
	if t.compressed {
		return
	}
	for _, field := range t.fields {
		if !t.readable && !slices.Contains(f.fields[:], field) {
			f.fields[f.next] = field
			f.next = (f.next + 1) % len(f.fields)
		}
	}
	for token := range t.urls {
		if f.stream || len(f.urls) >= largeFactsMaxViews {
			break
		}
		f.urls[token] = struct{}{}
	}
	for text, reads := range t.stretches {
		for _, read := range reads {
			if f.keepStretch(text, read) {
				f.known.remember(text, read)
			}
		}
	}
}

// learnStretch records a stretch that led to no text still to be proved.
func (f *largeTextFacts) learnStretch(text stretchText, read stretchRead) {
	if f == nil {
		return
	}
	f.mu.Lock()
	kept := f.keepStretch(text, read)
	f.mu.Unlock()
	if kept {
		f.known.remember(text, read)
	}
}

// keepStretch reports whether the stretch was new to f.
func (f *largeTextFacts) keepStretch(text stretchText, read stretchRead) bool {
	if len(f.stretches) >= largeFactsMaxStretches || len(f.stretches[text]) >= largeFactsMaxReads || f.stretches.find(text, read.role, read.in) != nil {
		return false
	}
	if f.stream {
		if cost := len(text.text) + largeStreamReadCost + read.facts.hitBytes(); f.bytes+cost > largeStreamBytes {
			f.older, f.stretches, f.bytes = f.stretches, make(stretchReads), cost
		} else {
			f.bytes += cost
		}
		text.text = strings.Clone(text.text)
	}
	f.stretches[text] = append(f.stretches[text], read)
	return true
}

func (f *largeTextFacts) stretch(text stretchText, role largeRole, in stretchState) *stretchFacts {
	if f == nil {
		return nil
	}
	if f.stream {
		f.mu.Lock()
		defer f.mu.Unlock()
		facts := f.stretches.find(text, role, in)
		if facts == nil {
			if facts = f.older.find(text, role, in); facts != nil {
				f.keepStretch(text, stretchRead{role, in, facts}) // still in use
			}
		}
		return facts
	}
	f.mu.RLock()
	facts := f.stretches.find(text, role, in)
	f.mu.RUnlock()
	if facts != nil || f.known == nil {
		return facts
	}
	if facts = f.known.recall(text, role, in); facts != nil {
		f.mu.Lock()
		f.keepStretch(text, stretchRead{role, in, facts})
		f.mu.Unlock()
	}
	return facts
}

func (f *largeTextFacts) knowsField(field largeField) bool {
	if f == nil {
		return false
	}
	f.mu.RLock()
	defer f.mu.RUnlock()
	return slices.Contains(f.fields[:], field) || field.cardsOnly && slices.Contains(f.fields[:], largeField{text: field.text})
}

// knownView reports whether this body's proofs cover a derived text.
func (t *largeText) knownView(key largeKey, role largeRole) bool {
	if t.facts == nil {
		return false
	}
	t.facts.mu.RLock()
	known, ok := t.facts.views[key]
	booked := t.facts.upload == t.upload
	t.facts.mu.RUnlock()
	if !ok || !known.covers(role) || known&largeCompressed != 0 && !booked {
		return false
	}
	if known&largeCompressed != 0 {
		t.compressed, t.pending = true, true
		markCleanScanCompressionTouched(t.caller)
	}
	return true
}

func (f *largeTextFacts) knowsURL(token string) bool {
	if f == nil {
		return false
	}
	f.mu.RLock()
	defer f.mu.RUnlock()
	_, ok := f.urls[token]
	return ok
}

// covers reports that a text proved as r needs no further proof as want. The
// leaf, card and readable roles prove less, so they never stand for a view without
// them.
func (r largeRole) covers(want largeRole) bool {
	const less = largeLeaf | largeCards | largeReadable
	return r&want&^less == want&^less && r&less&^want == 0
}

func newLargeText(ctx context.Context, v *inertVerdicts, policy cleanTextPolicy, size int) *largeText {
	v.c.prepare()
	t := &largeText{v: v, c: v.c, caller: ctx, policy: policy, bound: min(largeTextGrowth*size, largeTextMost) + largeTextSlack}
	if t.upload = httpUploadCompressionFrom(ctx); t.upload != nil {
		// The full scan records what it read of an upload's attachments and what it
		// could not read. The proof reads with a record of its own, which has room
		// for words that look like a file by chance and for nothing larger.
		t.reads = &uploadCompression{remaining: zlibConfirmBytes}
		ctx = context.WithValue(ctx, uploadCompressionKey{}, t.reads)
	}
	t.ctx = &sparseContext{Context: ctx}
	return t
}

// sparseContext asks its parent for an error on the first call and then on every
// sparseContextCalls-th. The checks below each take microseconds, and there may be
// one for every word. An error stays once it is seen. Whoever relies on the whole
// proof asks the parent.
type sparseContext struct {
	context.Context
	calls atomic.Uint32
	ended atomic.Bool
}

const sparseContextCalls = 64

func (c *sparseContext) Err() error {
	if c.ended.Load() || c.calls.Add(1)%sparseContextCalls == 1 && c.Context.Err() != nil {
		c.ended.Store(true)
		return c.Context.Err()
	}
	return nil
}

// prove proves a field. In an upload it also books what it read of anything that
// looks compressed. When that is a real file, or does not fit the upload's limit, the
// field is left to the full scan.
func (t *largeText) prove(text, cards string) textProof {
	switch {
	case !t.cleanTexts(text, cards) || t.upload != nil && !t.upload.adopt(t.reads) && !t.decline("attachment"):
		return unproved
	case t.readable:
		return provedReadable
	}
	return provedClean
}

// cleanTexts proves text for every detector and then cards for the card class.
// The two mostly derive the same texts, which are proved once.
func (t *largeText) cleanTexts(text, cards string) bool {
	if text == "" || !t.clean(text) {
		return false
	}
	if cards == text || cards == "" {
		return true // no second text, or one that holds nothing
	}
	t.cardsOnly = true
	return t.clean(cards)
}

func (t *largeText) clean(text string) bool {
	field := largeField{text, t.cardsOnly}
	if t.facts.knowsField(field) {
		return t.caller.Err() == nil
	}
	t.fields = append(t.fields, field)
	// The scan judges number runs one by one, whatever it finds elsewhere.
	t.readable = t.readable || !t.cleanNumbers(text)
	// It reads a verified picture's bytes in place of its base64.
	pictured := exciseImagesRetainingDecodedForDLP(text)
	if pictured != text {
		// Reassembly also takes the text without either. The readable half reads that
		// one only as the start of the other, so not when picture headers follow it.
		without := exciseVerifiedImageDataURLs(text)
		role := largeRole(0)
		if strings.HasPrefix(pictured, without) {
			role = largeReadable
		}
		if !t.cleanScanned(without, role) {
			return false
		}
	}
	return t.cleanScanned(pictured, largeReadable)
}

// hasTags reports that text holds a whole tag character. normalize.ContainsTags goes by
// the three bytes one starts with, which random data also decodes to by chance; see
// addEscapes for what the scan makes of those.
func hasTags(text string) bool {
	if !normalize.ContainsTags(text) {
		return false
	}
	for _, r := range text {
		if r >= 0xe0000 && r <= 0xe007f {
			return true
		}
	}
	return false
}

// cleanScanned proves a text the scan reads as it is. The role is largeReadable when
// the readable half reads it too.
func (t *largeText) cleanScanned(text string, readable largeRole) bool {
	if text == "" {
		return true
	}
	if hasTags(text) {
		return t.decline("tags")
	}
	if redactOfficialAWSExampleCredentialsForDocs(text) != text {
		return t.decline("example") // the scan reads another text
	}
	if !t.addRoots(text, readable) {
		return false // no room left, so something would go unchecked
	}
	for ; t.next < len(t.views); t.next++ {
		view := t.views[t.next]
		large := view.key.text == ""
		if view.remake != nil {
			view.text = view.remake()
		}
		t.passing = large && view.text != text
		if t.ctx.Err() != nil || !t.cleanView(view) {
			return false
		}
		if large {
			t.views[t.next].text, t.views[t.next].remake = "", nil
		}
	}
	return t.caller.Err() == nil
}

// addRoots queues the texts the scan starts from.
func (t *largeText) addRoots(text string, readable largeRole) bool {
	root := normalize.ForDLP(text)
	if root == text {
		if !t.add(root, largeRoot|largeSegments|largeRaw|readable) {
			return false
		}
	} else {
		raw := largeRaw | readable
		if t.c.hasSecrets {
			// Known values are also looked for in the segments of the raw text
			// when it holds a textual encoding, whose line breaks matter.
			raw |= largeSegments
		}
		if !t.add(root, largeRoot|largeSegments|readable) || !t.add(text, raw) {
			return false
		}
	}
	// A separate card text keeps its line and column breaks from the start.
	return !t.cardsOnly || t.add(normalize.ForCardText(text), largeRoot|largeSegments|readable)
}

// cleanNumbers proves the cards that numbers spell across JSON syntax or across
// the typed joins of a card text. The scan reads each such run on its own.
func (t *largeText) cleanNumbers(text string) bool {
	if !t.cardsOnly && len(t.c.s.corroboratedCardMatches(text)) != 0 {
		return false
	}
	runs, limit := jsonnumber.CardRunsWithLimit(text, extract.MaxExtractDepth)
	if limit != jsonnumber.CardRunWithinBudget {
		trimmed := strings.TrimSpace(text)
		if trimmed != "" && (trimmed[0] == '{' || trimmed[0] == '[') {
			return false
		}
		runs = jsonnumber.ScalarIntegerCardRuns(trimmed)
	}
	seen := make(map[string]struct{})
	for _, run := range append(runs, jsonnumber.BoundaryCardRuns(text)...) {
		if _, ok := seen[run.Digits]; ok {
			continue
		}
		seen[run.Digits] = struct{}{}
		if t.ctx.Err() != nil {
			return false
		}
		if free := t.c.cleanCardRuns(run.Digits) && t.v.cardFreeSource(t.ctx, run.Digits); !free && !t.cleanAlone(run.Digits) {
			return false
		}
	}
	return true
}

// add queues a derived text unless one with the same checks is already there.
func (t *largeText) add(text string, role largeRole) bool {
	if text == "" {
		return true
	}
	if t.cardsOnly {
		role |= largeCards
	}
	key := largeKeyOf(text)
	if t.knownView(key, role) {
		return true
	}
	t.pending = true
	if done, ok := t.queued[key]; ok && done.covers(role) {
		return true
	}
	if t.bytes+len(text)+largeTextViewCost > t.bound {
		return t.decline("too many derived texts")
	}
	if t.queued == nil {
		t.queued = make(map[largeKey]largeRole)
	}
	t.queued[key] = role
	t.views = append(t.views, largeView{key: key, text: text, role: role})
	t.bytes += len(text) + largeTextViewCost
	return true
}

// addDecoded queues what decode makes, or nothing when that is empty.
func (t *largeText) addDecoded(role largeRole, decode func() string) bool {
	if scanContextDone(t.caller) {
		return false
	}
	queued := len(t.views)
	if !t.add(decode(), role) {
		return false
	}
	if len(t.views) > queued && t.views[queued].key.text == "" {
		t.views[queued].text, t.views[queued].remake = "", decode
	}
	return true
}

// unlessSame is decoded, or empty when it is text again.
func unlessSame(decoded, text string) string {
	if decoded == text {
		return ""
	}
	return decoded
}

// cleanView proves one text and queues the texts its escapes produce.
func (t *largeText) cleanView(view largeView) bool {
	c, text, role := t.c, view.text, view.role
	read, ok := t.readStretches(text, role)
	if !ok || !t.settleStretches(text, role, &read) {
		return false
	}
	if role&(largeRaw|largeRoot) != 0 {
		// A user name is scanned in full, not only in the readable half.
		if !t.cleanUserinfo(text) {
			return t.decline("user name in a URL")
		}
		if !t.settled(role) && !t.cleanHosts(text) && !t.finds(role, "hostname") {
			return false
		}
	}
	if !t.cardsOnly && c.hasSecrets && !t.cleanLeadingRun(text) {
		return t.decline("known value at the start")
	}
	if role&largeRaw != 0 && !t.cleanSplitHex(text) {
		return t.decline("split hex or encoded seed phrase")
	}
	if role&largeLeaf != 0 {
		return true
	}
	if !t.addEscapes(text, read.census.flags, role) {
		return t.decline("escapes")
	}
	return t.cleanWhole(text, &read) || t.decline("whole decode or reassembly")
}

// settled reports that nothing more has to be known about what is in a text of role
// itself: the readable half of the scan runs already.
func (t *largeText) settled(role largeRole) bool { return t.readable && role&largeReadable != 0 }

// cleanMatched proves that no pattern, card or embedded URL is reported in view,
// the normalized form of source.
func (t *largeText) cleanMatched(view, source string) bool {
	if !t.c.plan.foreignAlike && !onlyReplaced(view) {
		return t.decline("other scripts")
	}
	if !t.cleanPatterns(view, "") {
		return t.decline("pattern")
	}
	if !t.cleanCards(view) {
		return t.decline("card digits")
	}
	if check := t.breaksFinding(source); check != "" {
		return t.decline(check)
	}
	return t.cleanURLs(view) || t.decline("URL")
}

// breaksFinding names the check of the card class that fails on text with its line
// and column breaks, which end a number and a URL. ForDLP removes them.
func (t *largeText) breaksFinding(text string) string {
	if !strings.ContainsAny(text, "\t\r\n") {
		return ""
	}
	projected := normalize.ForCardText(text)
	if hasMinimumASCIIDigits(projected, carddlp.MinDigits) && !t.cleanCards(projected) {
		return "card digits"
	}
	// A URL can carry its digits encoded, so it is checked however few there are.
	if !t.cleanURLs(projected) {
		return "URL"
	}
	return ""
}

// cleanHosts asks the scan's own check about the hostnames of the URLs in text. Both
// the raw and the normalized text are read, because a character normalization folds
// can decide where a URL starts.
func (t *largeText) cleanHosts(text string) bool {
	if !strings.Contains(text, textURLTokenSeparator) {
		return true
	}
	for _, host := range extractHostsFromTextViews(spanTextView{text: text, viewLabel: ViewDLPNormalized}) {
		if !t.v.remembered(t.ctx, inertHostCacheTag, host.host, func() bool { return t.c.s.checkSubdomainEntropy(host.host).Allowed }) {
			return false
		}
	}
	return t.ctx.Err() == nil
}

// cleanUserinfo does the same for the user names in them.
func (t *largeText) cleanUserinfo(text string) bool {
	return len(t.c.s.textURLUserinfoMatches(t.ctx, text, nil, textDLPOptions{scanSecretLeak: !t.policy.inbound})) == 0 && t.ctx.Err() == nil
}

// addEscapes queues every text the scan's textual decoders make of text. The
// decode walk follows all of them again; views of malformed percent escapes are
// matched only. The scan reads those of a whole text in its readable half too.
func (t *largeText) addEscapes(text string, has byteFlags, role largeRole) bool {
	matched, root := largeMatched|role&largeReadable, role&(largeSegments|largeReadable)
	if has&byteBackslash != 0 && !t.addDecoded(matched, func() string { return normalize.DecodeJSONUnicodeEscapes(text) }) {
		return false
	}
	if has&byteAmpersand != 0 {
		converged := true
		if !t.addDecoded(root, func() (decoded string) {
			decoded, converged = decodeHTMLEntitiesChecked(text)
			return unlessSame(decoded, text)
		}) || !converged {
			return false
		}
	}
	if has&(bytePercent|bytePlus) != 0 {
		known := matched
		if t.c.hasSecrets {
			known = root // known values are also looked for in each segment
		}
		if !t.addDecoded(known, func() string { return unlessSame(IterativeDecode(text), text) }) {
			return false
		}
		if t.c.hasSecrets && has&bytePercent != 0 {
			if !t.addDecoded(known, func() string { return unlessSame(iterativePercentDecode(text), text) }) {
				return false
			}
		}
	}
	if has&bytePercent != 0 && role&largeRoot != 0 {
		for _, extra := range invalidPercentExtras {
			if !t.addDecoded(matched|largeLeaf, func() string {
				return IterativeDecode(unlessSame(dropInvalidPercent(text, extra), text))
			}) {
				return false
			}
		}
	}
	spelled := []string{text}
	if has&byteForeign != 0 && normalize.ContainsTags(text) {
		// The scan also reads these without what is invisible.
		spelled = append(spelled, normalize.StripZeroWidth(text))
	}
	for _, text := range spelled {
		if hasTextEncoding(text) || hasUniformByteGlueRun(text) {
			for _, decoded := range textEncodingViews(text) {
				if !t.add(decoded.text, matched) {
					return false
				}
			}
		}
	}
	return true
}

// cleanLeadingRun reports that known-value recovery reads nothing from the start
// of view. A base64 decoder skips line breaks and keeps the bytes before the
// first character outside its alphabet; the widest alphabet has six bits.
func (t *largeText) cleanLeadingRun(view string) bool {
	symbols, end := 0, 0
	for end < len(view) && (isBase64DataByte(view[end]) || view[end] == '=' || view[end] == '\r' || view[end] == '\n') {
		if view[end] != '\r' && view[end] != '\n' {
			symbols++
		}
		end++
	}
	if symbols*6/8 < t.c.knownMin {
		return true
	}
	// Recovery keeps what decodes before the first other character. Check every
	// view of that run, and what the known-value walk decodes from each.
	return t.addDecodes(view[:end], t.c.knownMin)
}

// cleanPatterns proves that no pattern outside the card class matches view.
// source is the text view was joined from, or empty.
func (t *largeText) cleanPatterns(view, source string) bool {
	if t.cardsOnly {
		return true
	}
	if plan := t.c.plan; plan.screen != nil {
		state := plan.screen.start()
		hits := plan.screen.read(view, &state)
		return plan.cleanWIF(view) && t.settleFound(view, source, hits, plan.screen.accepted(&state), plan.checkIBAN && !cleanIBAN(view))
	}
	if t.c.cleanPatterns(view) {
		return true
	}
	return t.settlePatterns(view, source)
}

// settleFound judges what the pattern screen read in the whole of view: literals,
// the automata that accept it, and a token shaped like an account number.
func (t *largeText) settleFound(view, source string, hits []screenHit, loose [screenMaxLoose]bool, iban bool) bool {
	plan := t.c.plan
	settle := func(p *compiledPattern) bool { return t.ctx.Err() == nil && !t.matches(p, view, source) }
	finding := func(p *compiledPattern, start, end int) bool {
		// Without a boundary rule of its own, a rejected candidate is only
		// that. Every other pattern is settled over the whole view.
		return p.withoutLeftBoundary != nil || p.wifOverlapRetry || p.xprvOverlapRetry || p.accepts(view, start, end)
	}
	return plan.screen.clean(view, hits, loose, true, finding, settle) &&
		(!iban || !slices.ContainsFunc(plan.ibanRules, func(p *compiledPattern) bool { return !settle(p) }))
}

// settlePatterns asks the scanner's own matcher about every pattern the automata
// could not rule out.
func (t *largeText) settlePatterns(view, source string) bool {
	lazy := &lazyDFAs{}
	for _, patterns := range [][]*compiledPattern{t.c.s.core.dlpPatterns, t.c.s.dlpPatterns} {
		for _, p := range patterns {
			if p.genericCard || t.ctx.Err() != nil {
				continue
			}
			proof := t.c.plan.proofFor(p)
			dfas := proof.automata()
			possible := len(dfas) == 0
			for i := range dfas {
				possible = possible || !dfas[i].rejects(view, lazy)
			}
			if possible && t.matches(p, view, source) {
				return false
			}
		}
	}
	return t.ctx.Err() == nil
}

// matches reports whether p has an accepted match in view under any of the ways
// the scan may call it.
func (t *largeText) matches(p *compiledPattern, view, source string) bool {
	if source != "" {
		var offsets []int
		ensure := func() []int {
			if offsets == nil {
				_, offsets = compactTextDLPWhitespaceWithOffsets(source)
			}
			return offsets
		}
		_, _, ok := p.matchSpanInPositionedJoinLazy(view, source, nil, ensure, nil)
		return ok
	}
	// A left boundary counts against the text a view was made from. That text
	// either holds the candidate too or does not.
	if _, _, ok := p.matchSpanInPositionedView(view, view, nil); ok {
		return true
	}
	if p.withoutLeftBoundary == nil {
		return false
	}
	_, _, ok := p.matchSpanInPositionedView(view, "", nil)
	return ok
}

// cleanCards reports that no card number can be read from view.
func (t *largeText) cleanCards(view string) bool {
	return t.c.cleanTrafficCards(view) || t.matchesNoCard(view)
}

// matchesNoCard asks the scan's own matcher about the card class.
func (t *largeText) matchesNoCard(view string) bool {
	return len(t.c.s.matchDLPPatternsLoweredWithDecodes(view, "", view, nil, textDLPCardPatterns, nil)) == 0
}

// cleanURLs proves every embedded URL, scanning on its own one that has a user
// name, an unusual host or many digits.
func (t *largeText) cleanURLs(view string) bool {
	if !strings.Contains(view, textURLTokenSeparator) {
		return true
	}
	for _, loc := range textURLTokens(view) {
		token := view[loc.start:loc.end]
		if _, proved := t.urls[token]; proved || t.facts.knowsURL(token) {
			continue
		}
		if t.ctx.Err() != nil || !t.v.cleanURL(t.ctx, token, t.policy) && !t.cleanAlone(token) {
			return false
		}
		if t.urls == nil {
			t.urls = make(map[string]struct{})
		}
		t.urls[strings.Clone(token)] = struct{}{}
	}
	return true
}

// cleanWhole proves every binary decode of a whole view. The scan strips
// separators only from views with at most maxReassembledTokenLen symbols, so a
// longer view has no binary decode unless it is one unbroken token.
func (t *largeText) cleanWhole(text string, view *stretchedView) bool {
	if decodedViewIsWrapper([]byte(text)) && !t.addFalseHeader(text) || view.open&openWrapper != 0 && !t.addWrapped(text) {
		return false
	}
	if view.census.kept <= segmentMaxBytes {
		if screen := t.c.segmentScreen(); screen != nil {
			defer t.c.segments.Put(screen)
			if screen.provesDecodes(text, view.census.kept) {
				return true
			}
		}
	}
	// If any alphabet's symbols may fit a token, or the view is one, take the
	// scan's own first step.
	if view.census.flags&byteOther == 0 || view.census.joins() {
		if !t.addDecodes(text, 0) || t.c.hasSecrets && !t.addDecodes(text, t.c.knownMin) {
			return false
		}
	}
	return t.cleanTerminal(text)
}

// cleanTerminal proves terminal reassembly of one text. The scan of a separate
// card text admits nothing there but cards.
func (t *largeText) cleanTerminal(view string) bool {
	patterns := textDLPAllPatterns
	if t.cardsOnly {
		patterns = textDLPCardPatterns
	}
	return t.c.quietTerminal(t.ctx, view, patterns) ||
		!t.c.s.reassemblyPlan.admitsAssembledViewFor(view, patterns) || t.c.cleanTerminal(t.ctx, view)
}

// addDecodes queues what one step of the scan's decoder makes of view with the
// binary codecs. A positive minimum also keeps what decoded before an error, as
// known-value recovery does.
func (t *largeText) addDecodes(view string, minimum int) bool {
	var buf [16]decodedResult
	for _, d := range decodeEncodingsByClass(buf[:0], view, minimum, decoderClasses(view)) {
		if (d.encoding == encodingHex || d.encoding == encodingBase64 || d.encoding == encodingBase32) && !t.add(d.text, largeMatched) {
			return false
		}
	}
	return true
}

// uncompressed deals with compressed files in view, in the view itself and in the
// encoded runs in it.
func (t *largeText) uncompressed(view string) bool {
	return (!decodedViewIsWrapper([]byte(view)) || t.addFalseHeader(view)) && (carriesNoWrapper(view) || t.addWrapped(view))
}

// addWrapped queues the contents of the compressed files in view's encoded runs,
// which a few ordinary words can spell by chance, as the scan's own walk reads
// them. One the walk could not read to the end declines.
func (t *largeText) addWrapped(view string) bool {
	// The scan's walk looks further inside what came out of a compressed stream
	// than inside other binary text, and it stops early at a text that starts
	// with a header. This proof does not track where a text came from, so it
	// takes the reading that inspects more, and both where they differ.
	origins := []compressionParent{{raw: true}}
	if fileinspect.PrefixKind([]byte(view)) != "" {
		origins = append(origins, compressionParent{})
	}
	for _, origin := range origins {
		walk := compressionWalk{ctx: t.ctx}
		walk.remember(view, origin)
		found := walk.expandDLP(nil, view, 0, 0)
		if !t.readCompressed(&walk) {
			return false
		}
		for _, d := range found {
			if !t.add(d.text, largeMatched) {
				return false
			}
		}
	}
	return t.ctx.Err() == nil
}

// addFalseHeader queues what the scan recovers from a view that starts with the
// two bytes of a zlib header and is no zlib stream. It reports false for any
// real file, and for a read that stopped at its limit.
func (t *largeText) addFalseHeader(view string) bool {
	if fileinspect.PrefixKind([]byte(view)) != "zlib" {
		return false
	}
	walk := compressionWalk{ctx: t.ctx}
	read := walk.inspect([]byte(view), 0, maxDecodeTotalBytes-zlibConfirmBytes, 0)
	if !t.readCompressed(&walk) || read.Recognized || read.Limited || t.ctx.Err() != nil {
		return false
	}
	for _, text := range read.Texts {
		if text != view && !t.add(text, largeMatched) {
			return false
		}
	}
	return true
}

// readCompressed notes that walk may have met compressed data. It reports false for
// data walk could not read to the end.
func (t *largeText) readCompressed(walk *compressionWalk) bool {
	if walk.touched {
		// A stretch that led here is as good as one with texts still to be proved.
		t.compressed, t.pending = true, true
	}
	return walk.issue.kind == ""
}

// cleanSplitHex proves the decodes of neighbouring hex pieces joined together.
func (t *largeText) cleanSplitHex(view string) bool {
	if cleanSplitHex(view) {
		return true
	}
	for _, run := range adjacentHexRuns(textDLPFlatSegments(view)) {
		for offset := range 2 {
			body := run[offset:]
			body = body[:len(body)-len(body)%2]
			if len(body) < 10 {
				continue
			}
			decoded, err := hex.DecodeString(body)
			if err != nil {
				continue // the scan skips it too
			}
			// Matched only: the scan does not decode these further.
			if text := string(decoded); !t.cleanMatched(normalize.ForDLP(text), text) {
				return false
			}
		}
	}
	return true
}

// cleanPieces proves the decodes of every segment of view, except one of length
// whole. source is empty, or the text view was joined from without its whitespace
// and whose segments are proved: those view shares with it need no second look.
func (t *largeText) cleanPieces(view, source string, whole int) bool {
	c, clean := t.c, true
	shortest := dlpMinSegmentLen
	if c.hasSecrets {
		shortest = min(shortest, c.s.minEnvSecretLen)
	}
	screen, shared := c.segmentScreen(), segmentShared{source: source}
	if screen != nil {
		defer c.segments.Put(screen)
	}
	walkTextDLPSegments(view, func(piece string, start int) bool {
		if len(piece) >= shortest && len(piece) != whole && !shared.has(piece, start) {
			clean = t.inertPiece(screen, piece) || t.cleanLongPiece(piece)
		}
		return clean
	})
	return clean && t.ctx.Err() == nil
}

func (t *largeText) inertPiece(screen *segmentScreen, piece string) bool {
	return len(piece) <= segmentMaxBytes && t.v.remembered(t.ctx, inertSegmentCacheTag, piece, func() bool {
		return screen.proves(piece) || len(piece) <= inertViewMaxBytes && t.v.proveInert(t.ctx, piece)
	})
}

// cleanLongPiece proves a segment the packed screen could not, by queueing every
// text one step of the scan's decoders makes of it. Its own characters belong to the
// view it was cut from, except for terminal reassembly: that reads the segment as
// a text of its own, where a value may end that runs on in the view.
func (t *largeText) cleanLongPiece(piece string) bool {
	if t.c.hasSecrets && !t.cleanLeadingRun(piece) || !t.uncompressed(piece) || !t.cleanTerminal(piece) {
		return false
	}
	var census textCensus
	census.read(piece)
	if !t.addEscapes(piece, census.flags, largeMatched) {
		return false
	}
	if census.kept != len(piece) && !census.joins() {
		return true
	}
	return t.addDecodes(piece, 0) && (!t.c.hasSecrets || t.addDecodes(piece, t.c.knownMin))
}

// cleanAlone runs the full scan on one short piece of the text. A piece with data
// that looks compressed is left to the scan of the whole text, which charges the
// upload for it. What this one reads goes to the proof's own record.
func (t *largeText) cleanAlone(piece string) bool {
	if len(piece) > 2*maxReassembledTokenLen {
		return false
	}
	ctx, compressed := withCleanScanCompressionObserver(t.ctx.Context)
	result := t.c.s.scanTextDLPViewsFull(ctx, piece, piece, textDLPOptions{scanSecretLeak: !t.policy.inbound}, &assembledAllowance{})
	return result.Clean && !result.Incomplete && len(result.InformationalMatches) == 0 && !compressed.Load()
}

// cleanSeedPieces proves that no segment of the raw text decodes to a seed phrase. A
// phrase needs seedPieceMinLen characters even in the widest codec. An inert
// segment decodes to nothing any detector finds, and cleanWhole proves the decodes
// of a text that is one segment.
func (t *largeText) cleanSeedPieces(text string, whole bool) bool {
	if !t.c.s.seedEnabled || t.cardsOnly {
		return true
	}
	clean := true
	screen := t.c.segmentScreen()
	if screen != nil {
		defer t.c.segments.Put(screen)
	}
	walkTextDLPSegments(normalize.ForMatching(text), func(piece string, _ int) bool {
		if len(piece) < seedPieceMinLen || whole && piece == text {
			return true
		}
		if t.inertPiece(screen, piece) {
			return t.ctx.Err() == nil
		}
		for _, d := range decodeEncodings(piece) {
			clean = clean && !t.c.s.textRunsHaveSeed(d.text)
		}
		return clean && t.ctx.Err() == nil
	})
	return clean && t.ctx.Err() == nil
}

// seedPieceMinLen is the shortest base64 text of inertSeedWords words with a
// separator between them.
const seedPieceMinLen = (inertSeedWords*(inertSeedWordLetters+1) - 1) * 8 / 6
