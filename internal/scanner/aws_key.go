// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"context"
	"html"
	"maps"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/normalize"
)

// The AWS Access ID pattern only finds candidates. It ignores letter case and
// needs no edge, so chance text in pictures, tokens and prose matches it. The
// code here decides which candidates have the format of an access key ID.
//
// AWS's IAM identifier reference names AKIA for access keys and ASIA for
// temporary ones. The reference also names prefixes for users, groups, roles,
// policies and instance profiles, which are not credentials:
// https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_identifiers.html
// The examples AWS publishes are 20 characters long.

const (
	awsKeyIDPrefixLen = 4
	awsKeyIDLen       = 20
)

// awsKeyView says how a view was made from its source.
type awsKeyView uint8

const (
	awsKeyNormalized awsKeyView = iota // ForDLP deleted characters
	awsKeyUnspaced                     // spaces were deleted as well
	// awsKeyRebuilt is a view the scanner put together from pieces, such as
	// query values or hostname labels, or stripped of punctuation.
	awsKeyRebuilt
)

// awsKeyContext is the text an AWS candidate's view was made from. A pattern
// without one accepts every candidate, so a proof that text is clean, or a join
// that can't show its pieces, never misses a key.
type awsKeyContext struct {
	source   string
	view     awsKeyView
	plus     bool // URL decoding made the view, so a space may have been a plus sign
	junk     bool // the view dropped malformed percent escapes
	requests bool // the source was put together from several requests
	// noDigitUntil is where a run of letters ends that digitFollows has read.
	noDigitUntil int
	scanned      bool
	keys         map[string]struct{} // the key IDs in source
	alnum        string              // the letters and digits of source, for a rebuilt view
	sourceRuns   map[string]struct{} // source candidates, including embedded ones
	alnumRuns    map[string]struct{} // the same for alnum
	// decoded is a rebuilt view as it was before normalization, when the caller
	// has it. decodedKeys are the key IDs in it, once decodedRead is set.
	decoded     string
	decodedRead bool
	decodedKeys map[string]struct{}
}

// withAWSKeySource returns p ready to judge candidates in a view of source,
// which is the text before ForDLP or a join deleted anything from it.
func (p *compiledPattern) withAWSKeySource(source string, view awsKeyView, decodes *decodingMemo) *compiledPattern {
	// Deleted spaces join words in a text from several requests as in any other,
	// so that view keeps a check.
	if !p.awsKeyID || decodes != nil && decodes.joinedRequests && view != awsKeyUnspaced {
		return p
	}
	if decodes != nil && decodes.awsJoinSource != "" && source == decodes.awsJoinText {
		source = decodes.awsJoinSource
		if view == awsKeyNormalized {
			view = awsKeyRebuilt
		}
	}
	pattern := *p
	pattern.awsKey = &awsKeyContext{source: source, view: view, requests: decodes != nil && decodes.joinedRequests}
	return &pattern
}

// withAWSKeyDecoded is withAWSKeySource for a view an encoding label names.
// changed says the source differs from the view by more than normalization.
func (p *compiledPattern) withAWSKeyDecoded(source, encoding string, changed bool, decodes *decodingMemo) *compiledPattern {
	view := awsKeyNormalized
	if encoding == "subdomain" || encoding == encodingURL && changed {
		view = awsKeyRebuilt
	}
	// Decode the separated pieces too, or a decoded join loses its seams.
	if decode := awsKeyJoinDecoder(encoding); decode != nil && p.awsKeyID && decodes != nil && decodes.awsJoinSource != "" && source == decode(decodes.awsJoinText) {
		marked := decode(decodes.awsJoinSource)
		if strings.ReplaceAll(marked, "\n", "") != strings.ReplaceAll(source, "\n", "") {
			var ok bool
			marked, ok = awsKeyDecodedJoin(decodes.awsJoinText, decodes.awsJoinSource, source, encoding)
			if !ok {
				return p
			}
		}
		source, view = marked, awsKeyRebuilt
	}
	pattern := p.withAWSKeySource(source, view, decodes)
	if pattern.awsKey != nil {
		pattern.awsKey.plus = encoding == encodingURL
		pattern.awsKey.junk = encoding == encodingURL && changed
	}
	return pattern
}

// awsKeyJoinDecoder returns the decoder of an encoding that is decoded in place,
// so that the text around an escape stays in the decoded view. It returns nil
// for any other encoding.
func awsKeyJoinDecoder(encoding string) func(string) string {
	switch encoding {
	case encodingURL:
		return IterativeDecode
	case encodingHTML:
		return func(text string) string {
			decoded, _ := decodeHTMLEntitiesChecked(text)
			return decoded
		}
	case encodingJSONUnicode:
		return normalize.DecodeJSONUnicodeEscapes
	}
	return nil
}

// awsKeyDecodedJoin projects value boundaries through the existing escape
// decoder. Inserting a newline inside an escape before decoding would stop the
// escape from decoding. A boundary inside one decoded byte follows that byte.
// Unknown mappings retain the conservative candidate check at the caller.
func awsKeyDecodedJoin(text, marked, decoded, encoding string) (string, bool) {
	offsets := keywordDecodeOffsets(text, decoded, encoding)
	if offsets == nil {
		return "", false
	}
	var gaps []int
	at := 0
	for i := range len(marked) {
		if at < len(text) && marked[i] == text[at] {
			at++
			continue
		}
		if marked[i] != '\n' {
			return "", false
		}
		gaps = append(gaps, at)
	}
	if at != len(text) {
		return "", false
	}
	var b strings.Builder
	b.Grow(len(decoded) + len(gaps))
	next := 0
	for i, span := range offsets {
		gap := false
		for next < len(gaps) && gaps[next] <= span.start {
			gap = true
			next++
		}
		if gap {
			b.WriteByte('\n')
		}
		b.WriteByte(decoded[i])
	}
	if next < len(gaps) {
		b.WriteByte('\n')
	}
	return b.String(), true
}

// withAWSKeyTarget is withAWSKeySource for a URL view. pieces is empty for a
// view that is one component of the URL.
func (p *compiledPattern) withAWSKeyTarget(text, pieces string) *compiledPattern {
	if pieces == "" || pieces == text {
		return p.withAWSKeySource(text, awsKeyNormalized, nil)
	}
	pattern := p.withAWSKeySource(pieces, awsKeyRebuilt, nil)
	if pattern.awsKey != nil {
		pattern.awsKey.decoded = text
	}
	return pattern
}

// acceptsAWSKey reports whether the candidate at view[start:end] holds a key ID
// that stands alone in the source. A deleted line break joins a key to the next
// line, so the view alone can't rule a key out. It can't rule one in either:
// words on several lines may only look like a key once they are joined.
func (c *awsKeyContext) acceptsAWSKey(view string, start, end int) bool {
	for i := start; i+awsKeyIDLen <= end; i++ {
		if !isAWSKeyIDPrefix(view[i:end]) {
			continue
		}
		// Each request may bring text of its own, such as the name of an argument,
		// that stands between the halves of a key. Words seldom hold the prefix
		// in capitals, so there it is enough, with a digit after ASIA.
		if c.requests && (strings.HasPrefix(view[i:], "AKIA") || strings.HasPrefix(view[i:], "ASIA") && c.digitFollows(view, i)) {
			return true
		}
		id := view[i : i+awsKeyIDLen]
		alone := func() bool {
			return standsAlone(view, i, i+awsKeyIDLen, keyBefore(view, i), isAWSKeyIDPrefix(view[i+awsKeyIDLen:]), c.plus)
		}
		if !c.scanned {
			c.scanned, c.keys = true, awsKeyIDsIn(c.source, c.plus)
			if c.view == awsKeyRebuilt {
				c.addRebuilt()
			}
		}
		if _, ok := c.keys[id]; ok {
			return true
		}
		// Nobody can say how much of a malformed escape a receiver drops, so
		// letters left over from one don't hide a key it was put into.
		if c.junk && !c.sourceHasKey(id) {
			return true
		}
		// A key that only decoding brought out isn't in the source at all, so
		// its own edges decide. Normalization deleted line breaks and invisible
		// characters from the view, and those are edges in the decoded text.
		if c.view == awsKeyRebuilt && !c.alnumHasKey(id) && (alone() || c.decodedHasKey(id)) {
			return true
		}
	}
	return false
}

// digitFollows reports whether a digit stands in the run of letters and digits
// that goes on at i. It remembers a run without one, which can hold many
// candidates.
func (c *awsKeyContext) digitFollows(view string, i int) bool {
	if i < c.noDigitUntil {
		return false
	}
	for ; i < len(view) && isASCIIAlnum(view[i]); i++ {
		if view[i] <= '9' {
			return true
		}
	}
	c.noDigitUntil = i
	return false
}

// sourceHasKey indexes candidate-sized source runs once. A malformed-escape
// view can contain many distinct embedded candidates; searching the full source
// separately for each would make their rejection quadratic.
func (c *awsKeyContext) sourceHasKey(id string) bool {
	if c.sourceRuns == nil {
		c.sourceRuns = awsKeyRuns(c.source)
	}
	_, ok := c.sourceRuns[id]
	return ok
}

// alnumHasKey is sourceHasKey for the letters and digits of the source. A
// rebuilt view can hold many candidates that stand alone in it and are no key
// in the source, and each one asks.
func (c *awsKeyContext) alnumHasKey(id string) bool {
	if c.alnumRuns == nil {
		c.alnumRuns = awsKeyRuns(c.alnum)
	}
	_, ok := c.alnumRuns[id]
	return ok
}

// decodedHasKey reports whether id stands alone in the view as it was before
// normalization.
func (c *awsKeyContext) decodedHasKey(id string) bool {
	if c.decoded == "" {
		return false
	}
	if !c.decodedRead {
		c.decodedRead, c.decodedKeys = true, awsKeyIDsIn(c.decoded, c.plus)
	}
	_, ok := c.decodedKeys[id]
	return ok
}

// awsKeyRuns returns every run of text that is as long as a key ID and starts
// with a key prefix. A candidate always starts with one, so looking it up here
// answers whether text contains it.
func awsKeyRuns(text string) map[string]struct{} {
	runs := make(map[string]struct{})
	for i := 0; i+awsKeyIDLen <= len(text); i++ {
		if isAWSKeyIDPrefix(text[i:]) {
			runs[text[i:i+awsKeyIDLen]] = struct{}{}
		}
	}
	return runs
}

// addRebuilt adds the keys that stand alone once every character a rebuilt view
// may have dropped counts as a gap. The place where two pieces meet is a gap
// like a space, so the pieces around a key don't hide it, and words that meet
// there need a digit before they count as an ASIA key.
func (c *awsKeyContext) addRebuilt() {
	gapped := []byte(spacedForDLP(c.source))
	alnum := make([]byte, 0, len(gapped))
	for i, b := range gapped {
		if isASCIIAlnum(b) {
			alnum = append(alnum, b)
		} else {
			gapped[i] = ' '
		}
	}
	c.alnum = string(alnum)
	// A dropped character may have been a mark of base64, as a plus sign is.
	for id := range awsKeyIDsIn(string(gapped), true) {
		if c.keys == nil {
			c.keys = make(map[string]struct{})
		}
		c.keys[id] = struct{}{}
	}
}

type joinedRequestsKey struct{}

// withJoinedRequests marks the scan of text put together from several requests.
// Its caller reports only what crosses from one request into another, so a key
// needs no edge there. Where a space splits the text as well, a key needs its edges
// or a prefix in capitals.
func withJoinedRequests(ctx context.Context) context.Context {
	return context.WithValue(ctx, joinedRequestsKey{}, true)
}

func scansJoinedRequests(ctx context.Context) bool {
	joined, _ := ctx.Value(joinedRequestsKey{}).(bool)
	return joined
}

type joinedTextKey struct{}

type joinedText struct{ text, source string }

// WithJoinedText marks the scan of separate values put together, such as the
// arguments of a tool call. The place where two values meet counts as a gap for
// an AWS key, as a space does. Text that was only cut up, such as a stream, needs
// no mark, because the joined text is the real one.
func WithJoinedText(ctx context.Context, pieces ...string) context.Context {
	return context.WithValue(ctx, joinedTextKey{}, joinedText{text: strings.Join(pieces, ""), source: strings.Join(pieces, "\n")})
}

func joinedTextFrom(ctx context.Context) joinedText {
	joined, _ := ctx.Value(joinedTextKey{}).(joinedText)
	return joined
}

// awsKeyIDsIn returns the key IDs that stand alone in text. Spaces, line breaks
// and other characters a view deletes may split the key or stand beside it. So
// may an escaped line break.
//
// A key in scrambled letter case counts only unbroken, and not beside the
// punctuation of base64. A split ASIA key needs a digit, because words after
// the name of a continent can add up to the length of a key.
//
// plus says that a space in text may have been a plus sign, which is no edge for
// a key in scrambled case.
func awsKeyIDsIn(text string, plus bool) map[string]struct{} {
	var keys map[string]struct{}
	spaced := spacedForDLP(text)
	if plus {
		// Only a real space may have been a plus sign. A line break that
		// normalization deletes was never one, so it must not read as a space.
		spaced = normalize.ForDLP(escapedBreaksForDropped(text))
	}
	joined := make([]byte, 0, len(spaced))
	// Both have one entry more than spaced has bytes, for the end of the text.
	cut := append(make([]bool, len(spaced)), false)
	space := append(make([]bool, len(spaced)), false) // the cut may have been a plus sign
	for i := 0; i < len(spaced); {
		n, gap := gapLen(spaced[i:])
		if gap {
			cut[len(joined)] = true
			space[len(joined)] = plus && spaced[i] == ' '
		} else {
			joined = append(joined, spaced[i:i+n]...)
		}
		i += n
	}
	cut[0], cut[len(joined)] = true, true
	space[0], space[len(joined)] = false, false
	for i := 0; i+awsKeyIDLen <= len(joined); i++ {
		if joined[i]|0x20 != 'a' {
			continue
		}
		end := i + awsKeyIDLen
		if !isAWSKeyIDPrefix(string(joined[i:end])) ||
			!standsAlone(string(joined[max(0, i-1):min(len(joined), end+1)]), min(i, 1), min(i, 1)+awsKeyIDLen,
				cut[i] || keyBefore(string(joined[max(0, i-awsKeyIDLen):i]), i-max(0, i-awsKeyIDLen)),
				cut[end] || isAWSKeyIDPrefix(string(joined[end:min(len(joined), end+awsKeyIDPrefixLen)])), false) {
			continue
		}
		split := false
		for j := i + 1; j < end; j++ {
			split = split || cut[j]
		}
		id := string(joined[i:end])
		one := oneLetterCase(id)
		if split && one && (strings.EqualFold(id[:awsKeyIDPrefixLen], "AKIA") || strings.ContainsAny(id, "0123456789")) ||
			!split && (one || !space[i] && !space[end]) {
			if keys == nil {
				keys = make(map[string]struct{})
			}
			keys[id] = struct{}{}
		}
	}
	return keys
}

// keyBefore reports whether a text the length of a key, with its prefix, ends at i.
func keyBefore(text string, i int) bool {
	return i >= awsKeyIDLen && isAWSKeyIDPrefix(text[i-awsKeyIDLen:i])
}

// spacedForDLP is ForDLP with a space for each character it would remove.
func spacedForDLP(text string) string {
	return normalize.ForDLP(strings.Map(func(r rune) rune {
		if normalize.DroppedByDLP(r) {
			return ' '
		}
		return r
	}, text))
}

// escapedBreaksForDropped writes an escaped line break, which gapLen reads as a
// gap, for each character ForDLP would remove.
func escapedBreaksForDropped(text string) string {
	var b strings.Builder
	b.Grow(len(text))
	for _, r := range text {
		if normalize.DroppedByDLP(r) {
			b.WriteString(`\n`)
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// standsAlone reports whether text[start:end] is made of letters and digits and
// has an edge on both sides. left and right mark an edge the caller knows of.
//
// The ends of the text and punctuation are edges, and callers pass another key
// right beside this one as an edge. A key in one letter case also
// ends at a letter in the other case. A key in scrambled case has no such edge,
// and the punctuation of base64 is none for it: random data looks like that.
// plus says that a space may have been a plus sign.
func standsAlone(text string, start, end int, left, right, plus bool) bool {
	id := text[start:end]
	for i := range len(id) {
		if !isASCIIAlnum(id[i]) {
			return false
		}
	}
	upper, lower := id == strings.ToUpper(id), id == strings.ToLower(id)
	edge := func(b byte) bool {
		switch {
		case b >= '0' && b <= '9':
			return false
		case b >= 'a' && b <= 'z':
			return upper
		case b >= 'A' && b <= 'Z':
			return lower
		}
		return upper || lower || !isBase64Mark(b) && (!plus || b != ' ')
	}
	return (left || start == 0 || edge(text[start-1])) && (right || end == len(text) || edge(text[end]))
}

// gapLen returns the length of the gap or of the backslashes text starts with,
// and whether it is a gap. A run of backslashes comes back whole even when it is
// no gap, so a caller reads a long one only once.
func gapLen(text string) (n int, gap bool) {
	switch text[0] {
	case ' ':
		return 1, true
	case '\\':
		// A line break or tab escaped once or more in JSON or source code.
		n = 1
		for n < len(text) && text[n] == '\\' {
			n++
		}
		if n < len(text) && (text[n] == 'n' || text[n] == 'r' || text[n] == 't') {
			return n + 1, true
		}
		return n, false
	}
	return 1, false
}

// mayHoldAWSAccessKeyID reports whether text holds the prefix of an AWS access
// key ID in any letter case. It is a cheap first look.
func mayHoldAWSAccessKeyID(text string) bool {
	for i := 0; i+awsKeyIDPrefixLen <= len(text); i++ {
		if text[i]|0x20 == 'a' && isAWSKeyIDPrefix(text[i:]) {
			return true
		}
	}
	return false
}

func isAWSKeyIDPrefix(text string) bool {
	return len(text) >= awsKeyIDPrefixLen &&
		(strings.EqualFold(text[:awsKeyIDPrefixLen], "AKIA") || strings.EqualFold(text[:awsKeyIDPrefixLen], "ASIA"))
}

func isASCIIAlnum(b byte) bool {
	return b >= '0' && b <= '9' || b|0x20 >= 'a' && b|0x20 <= 'z'
}

func isBase64Mark(b byte) bool { return b == '+' || b == '/' || b == '-' || b == '_' }

func oneLetterCase(id string) bool {
	return id == strings.ToUpper(id) || id == strings.ToLower(id)
}

// HeaderNameForDLP returns a header name as DLP should read it. Go rewrites the
// letter case of a name to "Like-This", which makes a key in it look scrambled.
// So does an escape in the name, which decodes to a letter in its own case.
func HeaderNameForDLP(name string) string {
	for _, text := range []string{name, resolveEscapes(name)} {
		if lower := strings.ToLower(text); HoldsAWSAccessKeyID(lower) {
			return lower
		}
	}
	return name
}

// HeaderPairForDLP is HeaderNameForDLP for a name and value that are joined. A
// key split between them would mix the name's new letter case with the value's.
func HeaderPairForDLP(name, value string) (string, string) {
	holds := func(text string) bool { return HoldsAWSAccessKeyID(strings.ToLower(text)) }
	if holds(name+value) && !holds(name) && !holds(value) {
		return strings.ToLower(name), strings.ToLower(value)
	}
	// An escape may start in the name and end in the value.
	if joined := resolveEscapes(name + value); holds(joined) && !holds(resolveEscapes(name)) && !holds(resolveEscapes(value)) {
		return strings.ToLower(joined), ""
	}
	return name, value
}

// SplitAWSAccessKeyIDs returns the key IDs split over values that follow one
// another. Neither a key that one value holds nor the value "asia" beside one
// other value is among them: the second is a region beside an ID. It reads the
// values as they are and with their escapes resolved, so a caller can try
// several orders.
func SplitAWSAccessKeyIDs(values []string) []string {
	return SplitAWSAccessKeyIDsWithContext(context.Background(), values)
}

// SplitAWSAccessKeyIDsWithContext uses the caller's decode allowance and cancellation.
func SplitAWSAccessKeyIDsWithContext(ctx context.Context, values []string) []string {
	if len(values) < 2 {
		return nil
	}
	joined := strings.Join(values, "\n")
	ids := splitAWSKeyIDs(joined, values)
	// Resolve the joined values, because an escape may go on in the next one.
	if text := resolveEscapesWithContext(ctx, joined); text != joined {
		resolved := make([]string, len(values))
		for i, value := range values {
			resolved[i] = resolveEscapesWithContext(ctx, value)
		}
		ids = append(ids, splitAWSKeyIDs(text, resolved)...)
	}
	slices.Sort(ids)
	return slices.Compact(ids)
}

// splitAWSKeyIDs returns the key IDs in text, which is values put together, that
// no value holds alone.
func splitAWSKeyIDs(text string, values []string) []string {
	joined := awsKeyIDsIn(text, false)
	if len(joined) == 0 {
		return nil
	}
	for i, value := range values {
		for id := range awsKeyIDsIn(value, false) {
			delete(joined, id)
		}
		if i > 0 && strings.EqualFold(values[i-1], "ASIA") {
			delete(joined, values[i-1]+value)
		}
	}
	return slices.Collect(maps.Keys(joined))
}

// resolveEscapes decodes the escapes that stand for single characters inside a
// text: JSON, HTML and percent escapes, also one inside another.
func resolveEscapes(text string) string {
	return resolveEscapesWithContext(context.Background(), text)
}

func resolveEscapesWithContext(ctx context.Context, text string) string {
	for spent, round := 0, 0; round < maxDecodeRounds; round++ {
		// Share the work limit of the other decoders, which refuse outbound
		// text that runs past it.
		if spent += len(text); scanContextDone(ctx) || spent > maxDecodeTotalBytes || !strings.ContainsAny(text, `%&\`) {
			break
		}
		// One pass per round: the bounded HTML decoder here would multiply
		// its own pass limit by maxDecodeRounds on deeply nested input.
		decoded := resolveReferences(prepareEscapes(text))
		if decoded == text {
			break
		}
		text = decoded
	}
	return text
}

// prepareEscapes is the first half of a round: what is left to resolve are the
// character references and percent escapes.
func prepareEscapes(text string) string {
	return normalize.DecodeJSONUnicodeEscapes(joinCutEscapes(text))
}

func resolveReferences(prepared string) string {
	return normalize.PercentUnescapePartial(html.UnescapeString(prepared))
}

// joinCutEscapes moves spaces and the characters ForDLP would remove from inside
// an escape to right after it. They may be the edge of a key, so they must not be lost.
func joinCutEscapes(text string) string {
	var b strings.Builder
	from := 0
	for i := 0; i < len(text); i++ {
		if text[i] != '%' && text[i] != '&' && text[i] != '\\' {
			continue
		}
		escape, gaps, end := cutEscape(text[i:])
		if gaps == "" {
			continue
		}
		b.WriteString(text[from:i])
		b.WriteString(escape)
		b.WriteString(gaps)
		from = i + end
		i = from - 1
	}
	if from == 0 {
		return text
	}
	b.WriteString(text[from:])
	return b.String()
}

func cutsEscape(r rune) bool { return r == ' ' || normalize.DroppedByDLP(r) }

// cutEscape reads the escape that text starts with. When removed characters
// stand inside it, it returns the escape without them, those characters, and
// where the escape ends in text. Otherwise gaps is empty.
func cutEscape(text string) (escape, gaps string, end int) {
	const longestName = 40 // no HTML name is longer
	var out, removed []byte
	var entity numericEntity
	i := 0
	for i < len(text) {
		r, size := utf8.DecodeRuneInString(text[i:])
		if cutsEscape(r) {
			rest := strings.TrimLeftFunc(text[i:], cutsEscape)
			if entity.isAlnum() && !strings.HasPrefix(rest, ";") {
				break // whole, and a digit after the gap is text
			}
			gap := text[i : len(text)-len(rest)]
			removed = append(removed, gap...)
			i += len(gap)
			continue
		}
		if size > 1 {
			return "", "", 0
		}
		out = append(out, text[i])
		state := escapeState(out)
		if state == escapeNone {
			out = out[:len(out)-1]
			if !entity.isAlnum() {
				return "", "", 0
			}
			break // a numeric entity may do without its semicolon
		}
		i++
		if state == escapeWhole {
			if out[0] == '&' && html.UnescapeString(string(out)) == string(out) {
				return "", "", 0 // no such character
			}
			return string(out), string(removed), i
		}
		entity.add(out)
		if len(out) > longestName && out[1] != '#' {
			return "", "", 0
		}
	}
	// The text may end where a numeric entity does.
	if entity.isAlnum() {
		return string(out), string(removed), i
	}
	return "", "", 0
}

// numericEntity is the character a numeric HTML escape stands for so far. It is
// kept up to date digit by digit, because zeros may pad the number to any length.
type numericEntity struct{ value, base int }

// add reads the last byte of text, the part of the escape before a semicolon.
func (e *numericEntity) add(text []byte) {
	last := text[len(text)-1]
	switch {
	case len(text) < 3 || text[1] != '#':
		return
	case len(text) == 3 && last|0x20 == 'x':
		e.base = 16
		return
	case len(text) == 3:
		e.base = 10
	}
	digit := int(last - '0')
	if last > '9' {
		digit = int(last|0x20-'a') + 10
	}
	e.value = min(e.value*e.base+digit, utf8.MaxRune+1)
}

// isAlnum reports whether the escape already stands for an ASCII letter or digit.
func (e numericEntity) isAlnum() bool {
	return e.value >= '0' && e.value <= '9' || e.value >= 'A' && e.value <= 'Z' || e.value >= 'a' && e.value <= 'z'
}

const (
	escapeNone  = iota // not the start of an escape
	escapeStart        // one may go on
	escapeWhole
)

// escapeState tells how far text, which has no gaps, is a percent, JSON or HTML
// escape.
func escapeState(text []byte) int {
	last := text[len(text)-1]
	hex := last >= '0' && last <= '9' || last|0x20 >= 'a' && last|0x20 <= 'f'
	width := 0
	switch text[0] {
	case '%':
		width = 3
	case '\\':
		width = 6
		if len(text) == 2 {
			hex = last == 'u'
		}
	case '&':
		if last == ';' && len(text) > 2 {
			return escapeWhole
		}
		switch {
		case len(text) == 1, len(text) == 2 && last == '#':
			return escapeStart
		case text[1] != '#':
			hex = isASCIIAlnum(last) // the name of a character
		case len(text) == 3 && last|0x20 == 'x':
			return escapeStart
		case text[2]|0x20 != 'x':
			hex = last >= '0' && last <= '9'
		}
	}
	switch {
	case len(text) == 1:
		return escapeStart
	case !hex:
		return escapeNone
	case len(text) == width:
		return escapeWhole
	}
	return escapeStart
}

// escapedAWSKeyIDs returns the key IDs that only resolving the escapes of a text
// brings out. The decoded views start from a text whose line breaks are gone, or
// from values joined without a mark between them. This reads the text as it came
// in, so the edges of a key are still there.
func escapedAWSKeyIDs(text string, decodes *decodingMemo) []string {
	if decodes == nil {
		return keysBehindEscapes(text)
	}
	if decodes.awsJoinSource != "" && text == decodes.awsJoinText {
		text = decodes.awsJoinSource
	}
	// The core rule and its configured copy ask about the same text.
	if !decodes.awsEscapedRead || decodes.awsEscapedText != text {
		decodes.awsEscapedRead, decodes.awsEscapedText, decodes.awsEscapedKeys = true, text, keysBehindEscapesWithContext(decodes.scanCtx, text)
	}
	return decodes.awsEscapedKeys
}

// hidesAWSKey reports whether escapedAWSKeyIDs finds a key in text. The proofs
// that a text is clean don't model that check, so they ask here first.
func hidesAWSKey(ctx context.Context, text string) bool {
	if joined := joinedTextFrom(ctx); joined.source != "" && joined.text == text {
		text = joined.source
	}
	return len(keysBehindEscapesWithContext(ctx, text)) > 0
}

func keysBehindEscapes(text string) []string {
	return keysBehindEscapesWithContext(context.Background(), text)
}

func keysBehindEscapesWithContext(ctx context.Context, text string) []string {
	resolved := resolveEscapesWithContext(ctx, text)
	if resolved == text {
		return nil
	}
	keys := awsKeyIDsIn(resolved, true) // a resolved space may have been a plus sign
	if len(keys) == 0 {
		return nil
	}
	for id := range awsKeyIDsIn(text, false) {
		delete(keys, id)
	}
	return slices.Sorted(maps.Keys(keys))
}

// HoldsAWSAccessKeyID reports whether text holds an AWS access key ID that
// stands alone, also once its escapes are resolved. It is for scans of plain
// lines, which decode nothing else.
func HoldsAWSAccessKeyID(text string) bool {
	return len(awsKeyIDsIn(text, false)) > 0 || len(keysBehindEscapes(text)) > 0
}

// IsAWSAccessIDPattern reports whether regex is the built-in AWS Access ID
// pattern, which only finds candidates.
func IsAWSAccessIDPattern(regex string) bool { return regex == config.AWSAccessIDRegex }

// Offsets in this view refer to the recovered ID alone.
const encodingRecoveredAWS = "aws_recovered"
