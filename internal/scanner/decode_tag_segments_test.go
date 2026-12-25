// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/normalize"
)

const flagEmoji = "\U0001f3f4\U000e0067\U000e0062\U000e0065\U000e006e\U000e0067\U000e007f" // England

// longOrdinaryText has more segments than one decode walk admits.
func longOrdinaryText() string {
	var b strings.Builder
	for i := range maxDecodeCandidates + 200 {
		fmt.Fprintf(&b, "\"documentation%05d\",", i)
	}
	return b.String()
}

func hasEnforcedAWSKey(matches []TextDLPMatch) bool {
	return slices.ContainsFunc(matches, func(m TextDLPMatch) bool { return strings.Contains(m.PatternName, "AWS Access ID") })
}

// The hidden text of a flag is a few letters. The ordinary words around it get the
// checks they always get, so their number is no reason to refuse the text.
func TestTagSegments_FlagInLongText(t *testing.T) {
	s := tagsScanner(t)
	long := longOrdinaryText()
	if got := s.ScanTextForDLP(t.Context(), long); !got.Clean {
		t.Fatalf("the text is not clean without a flag: %v", matchNames(got.Matches))
	}
	for _, text := range []string{flagEmoji + long, long + flagEmoji, long[:len(long)/2] + flagEmoji + long[len(long)/2:], strings.ReplaceAll(long, "documentation00", flagEmoji)} {
		if got := s.ScanTextForDLP(t.Context(), text); !got.Clean || got.Incomplete {
			t.Fatalf("clean=%v incomplete=%v matches=%v", got.Clean, got.Incomplete, matchNames(got.Matches))
		}
	}
}

// Hidden text is read before the ordinary words, so a long text cannot crowd it out.
func TestTagSegments_HiddenTextInLongText(t *testing.T) {
	s := tagsScanner(t)
	key := inspectionLimitAWSKey()
	b64, hexed := base64.StdEncoding.EncodeToString([]byte(key)), hex.EncodeToString([]byte(key))
	long := longOrdinaryText()
	middle := strings.Index(long[len(long)/2:], ",") + len(long)/2 + 1
	for name, hidden := range map[string]string{
		"tags":             unicodeTags(key),
		"tags of base64":   unicodeTags(b64),
		"tags of hex":      unicodeTags("note " + hexed + " end"),
		"half hidden":      b64[:10] + unicodeTags(b64[10:]),
		"base64 of tags":   base64.StdEncoding.EncodeToString([]byte("see " + unicodeTags(b64+" "))),
		"tags inside tags": unicodeTags(base64.StdEncoding.EncodeToString([]byte(unicodeTags(hexed)))),
	} {
		t.Run(name, func(t *testing.T) {
			texts := []string{long + hidden, hidden + "," + long, long[:middle] + hidden + "," + long[middle:], flagEmoji + long + hidden}
			if raceEnabled {
				texts = texts[:1] // the place in the text changes no concurrency
			}
			for _, text := range texts {
				if got := s.ScanTextForDLP(t.Context(), text); got.Clean || !hasEnforcedAWSKey(got.Matches) {
					t.Fatalf("clean=%v matches=%v", got.Clean, matchNames(got.Matches))
				}
			}
		})
	}
}

// More hidden text than the walk can read leaves the scan incomplete, however much
// ordinary text there is. Hidden words that are also in the open are read there.
func TestTagSegments_TooMuchHiddenTextIsRefused(t *testing.T) {
	s := tagsScanner(t)
	long := longOrdinaryText()
	hidden := unicodeTags(strings.ReplaceAll(long, "documentation", "encyclopaedia"))
	for name, text := range map[string]string{
		"alone":           hidden,
		"after a word":    "ordinary words " + hidden,
		"after long text": long + hidden,
		"before it":       hidden + long,
		"after a flag":    flagEmoji + long + hidden,
	} {
		if got := s.ScanTextForDLP(t.Context(), text); got.Clean || !HasInspectionLimit(got.Matches) {
			t.Errorf("%s: clean=%v matches=%v", name, got.Clean, matchNames(got.Matches))
		}
	}
	if got := s.ScanTextForDLP(t.Context(), long+unicodeTags(long)); !got.Clean {
		t.Errorf("words that are also in the open: %v", matchNames(got.Matches))
	}
}

func TestTagSegments_HiddenSegmentsComeFirst(t *testing.T) {
	hidden := "hiddenvalue12345"
	text := `"ordinaryvalue1","ordinaryvalue2","` + unicodeTags(hidden) + `","ordinaryvalue3"`
	seen := newDecodeSeen(text)
	views, complete := decodeTagSegmentViews(text, []decodedResult{{text: strings.ReplaceAll(text, unicodeTags(hidden), hidden), encoding: encodingUnicodeTags}}, seen, decodePhaseOptions{})
	if !complete || len(views) == 0 || views[0].text != hidden {
		t.Fatalf("complete=%v views=%+v, want the hidden segment first", complete, views)
	}
	for _, ordinary := range []string{"ordinaryvalue1", "ordinaryvalue2", "ordinaryvalue3"} {
		if !slices.ContainsFunc(views, func(d decodedResult) bool { return d.text == ordinary }) {
			t.Fatalf("%q was left out though there was room for it", ordinary)
		}
	}
	if views, complete := decodeTagSegmentViews("plain", []decodedResult{{text: "other", encoding: encodingHex}}, newDecodeSeen(), decodePhaseOptions{}); views != nil || !complete {
		t.Fatal("a text without tag views was walked")
	}
}

// A flag in an encoded long text counts for as little as one in the open.
func TestTagSegments_FlagInEncodedLongText(t *testing.T) {
	s := tagsScanner(t)
	long := longOrdinaryText()
	for name, encode := range map[string]func([]byte) string{"hex": hex.EncodeToString, "base64": base64.StdEncoding.EncodeToString} {
		if got := s.ScanTextForDLP(t.Context(), "file: "+encode([]byte(long+flagEmoji))); !got.Clean {
			t.Errorf("%s with a flag: %v", name, matchNames(got.Matches))
		}
		if got := s.ScanTextForDLP(t.Context(), "file: "+encode([]byte(long+unicodeTags(inspectionLimitAWSKey())))); !hasEnforcedAWSKey(got.Matches) {
			t.Errorf("%s with a hidden key: %v", name, matchNames(got.Matches))
		}
	}
}

// Decoding a segment can reveal more hidden text, whose own segments are decoded
// too. That holds for hidden and for ordinary segments.
func TestTagSegments_HiddenTextInsideSegments(t *testing.T) {
	const secret = "innermost value of the text"
	nested := base64.StdEncoding.EncodeToString([]byte("note " + unicodeTags("word "+base64.StdEncoding.EncodeToString([]byte(secret))+" end")))
	for name, text := range map[string]string{
		"hidden":   `"ordinaryvalue1","` + unicodeTags(nested) + `"`,
		"ordinary": `"ordinaryvalue1","` + nested + `",` + flagEmoji,
	} {
		tagged := decodedResult{text: normalize.DecodeTags(text), encoding: encodingUnicodeTags}
		views, complete := decodeTagSegmentViews(text, []decodedResult{tagged}, newDecodeSeen(text, tagged.text), decodePhaseOptions{})
		if !complete || !slices.ContainsFunc(views, func(d decodedResult) bool { return d.text == secret }) {
			t.Errorf("%s: complete=%v, the innermost text is missing from %d views", name, complete, len(views))
		}
	}
}

// Hidden text revealed while an ordinary segment is decoded still has to be
// read. A later ordinary segment that does not fit is not a reason to drop
// the hidden text and call the walk complete.
func TestTagSegments_HiddenTextFoundWhileReadingOrdinary(t *testing.T) {
	key := inspectionLimitAWSKey()
	inner := base64.StdEncoding.EncodeToString([]byte(key))
	// The tag view is not itself an encoding. Only its middle segment is.
	special := base64.StdEncoding.EncodeToString([]byte(unicodeTags("noise " + inner + " tail")))
	huge := strings.Repeat("q", maxDecodeTotalBytes)
	text := special + "," + huge + "," + flagEmoji
	tagged := decodedResult{text: normalize.DecodeTags(text), encoding: encodingUnicodeTags}
	views, complete := decodeTagSegmentViews(text, []decodedResult{tagged}, newDecodeSeen(text, tagged.text), decodePhaseOptions{})
	if !slices.ContainsFunc(views, func(d decodedResult) bool { return strings.Contains(d.text, key) }) || !complete {
		t.Fatalf("complete=%v, hidden value missing from %d views", complete, len(views))
	}
	if raceEnabled {
		return // the whole scan of this text takes a minute and a half there
	}
	if got := tagsScanner(t).ScanTextForDLP(t.Context(), text); got.Clean || !hasEnforcedAWSKey(got.Matches) {
		t.Fatalf("clean=%v incomplete=%v matches=%v", got.Clean, got.Incomplete, matchNames(got.Matches))
	}
}

// The allowance can end in an ordinary segment once its hidden text has turned up:
// at the text around it, or before the hidden text is a view of its own.
func TestTagSegments_AllowanceEndsAtHiddenText(t *testing.T) {
	inner := base64.StdEncoding.EncodeToString([]byte(inspectionLimitAWSKey()))
	special := strings.TrimRight(base64.StdEncoding.EncodeToString([]byte("plain words "+unicodeTags("noise "+inner+" tail"))), "=")
	ordinary := base64.RawStdEncoding.EncodeToString([]byte("plain words and nothing else, however long they may go on"))
	for _, tc := range []struct {
		name     string
		consumed func(segment string) int
		views    int
	}{
		{"bytes", func(segment string) int { return maxDecodeTotalBytes - len(segment) - 16 }, 0},
		{"views", func(string) int { return 0 }, maxDecodeCandidates - 2},
	} {
		for segment, want := range map[string]bool{special: false, ordinary: true} {
			text := segment + "," + flagEmoji
			w := &tagSegmentWalk{
				seen: *newDecodeSeen(text), ordinary: make(map[string]struct{}),
				out: make([]decodedResult, tc.views), consumed: tc.consumed(segment),
			}
			w.addOrdinary(text)
			w.note([]decodedResult{{text: normalize.DecodeTags(text), encoding: encodingUnicodeTags}})
			if complete := w.finish(); complete != want {
				t.Errorf("%s: complete=%v for %q", tc.name, complete, segment)
			}
			if !slices.ContainsFunc(w.out, func(d decodedResult) bool { return d.text == segment }) {
				t.Errorf("%s: %q was not reached", tc.name, segment)
			}
		}
	}
}

// Hidden segments past the byte allowance leave the walk incomplete. Ordinary ones
// past it do not.
func TestTagSegments_ByteAllowance(t *testing.T) {
	var parts []string
	for i := range 3 {
		parts = append(parts, strings.Repeat(string(rune('p'+i)), maxDecodeTotalBytes/2-1))
	}
	long := strings.Join(parts, ",")
	tagged := []decodedResult{{text: long, encoding: encodingUnicodeTags}}
	if views, complete := decodeTagSegmentViews("short", tagged, newDecodeSeen(), decodePhaseOptions{}); complete {
		t.Errorf("hidden text past the allowance counts as read, with %d views", len(views))
	}
	views, complete := decodeTagSegmentViews(long+unicodeTags(" "), tagged, newDecodeSeen(), decodePhaseOptions{})
	size := 0
	for _, d := range views {
		size += len(d.text)
	}
	if !complete || size > maxDecodeTotalBytes {
		t.Errorf("ordinary text past the allowance: complete=%v with %d bytes of views", complete, size)
	}
}

// A flag spells letters into the word that it stands in. No other pass reads that
// word, so it comes before the ordinary words of a text that has more of them than
// a walk decodes. Telling such words from hidden text by their letters would leave
// them unread in a scan that calls itself complete.
func TestTagSegments_WordAroundFlagIsRead(t *testing.T) {
	var b strings.Builder
	for i := range 3 * maxDecodeCandidates {
		fmt.Fprintf(&b, "ordinaryword%07d ", i)
	}
	text := b.String() + "firsthalf" + flagEmoji + "secondhalf"
	tagged := decodedResult{text: normalize.DecodeTags(text), encoding: encodingUnicodeTags}
	views, complete := decodeTagSegmentViews(text, []decodedResult{tagged}, newDecodeSeen(text, tagged.text), decodePhaseOptions{})
	if !complete {
		t.Error("the ordinary words made the walk incomplete")
	}
	word := func(d decodedResult) bool {
		return strings.Contains(d.text, "gbeng") && strings.Contains(d.text, "secondhalf")
	}
	if !slices.ContainsFunc(views, word) {
		t.Error("the word around the flag was not read")
	}
}

// An ordinary segment can be admitted and then run out of room before its
// decoding is kept. The walk still finishes. Remembering the segment would
// make a resumed decode skip that decoding.
func TestTagSegments_PartialOrdinaryDecodeIsNotRemembered(t *testing.T) {
	child := strings.Repeat("m", 24)
	encoded := base64.StdEncoding.EncodeToString([]byte(child))
	w := &tagSegmentWalk{
		seen:     *newDecodeSeen(),
		ordinary: map[string]struct{}{encoded: {}},
		consumed: maxDecodeTotalBytes - len(encoded),
		opts:     decodePhaseOptions{},
	}
	if w.expand(tagSegment{text: encoded, view: encoded, tagged: encoded}) {
		t.Fatal("the decoding fit in the remaining allowance")
	}
	if w.hiddenCut {
		t.Fatal("the partial segment was treated as hidden text")
	}
	if w.seen.has(encoded) || w.seen.has(child) {
		t.Fatal("a resumed decode would skip a text this walk did not finish")
	}
	if slices.ContainsFunc(w.out, func(d decodedResult) bool { return d.text == child }) {
		t.Fatal("the decoding was kept, so the set may name it")
	}
}

// The same holds for compressed text, which a scan opens only once.
func TestTagSegments_UnreadCompressedTextIsOpenedAgain(t *testing.T) {
	child := strings.Repeat("compressed words ", 40)
	carrier := base64.StdEncoding.EncodeToString(gzipBytes(t, child))
	opened := func(views []decodedResult) bool {
		return slices.ContainsFunc(views, func(d decodedResult) bool { return d.text == child })
	}
	for _, fits := range []bool{true, false} {
		compression := &compressionWalk{ctx: t.Context(), source: &compressionSourceRef{text: carrier}}
		w := &tagSegmentWalk{
			seen:     *newDecodeSeen(),
			ordinary: map[string]struct{}{carrier: {}},
			opts:     decodePhaseOptions{mode: decodeBudgetMode{ctx: t.Context(), compression: compression}},
		}
		if !fits {
			w.consumed = maxDecodeTotalBytes - len(carrier) - len(child)/2
		}
		if walked := w.expand(tagSegment{text: carrier, view: carrier, tagged: carrier}); walked != fits || opened(w.out) != fits || w.hiddenCut {
			t.Fatalf("fits=%v: walked=%v opened=%v hidden=%v", fits, walked, opened(w.out), w.hiddenCut)
		}
		again, _ := decodeEncodingsOnceInto(nil, carrier, decodeStepOptions{compression: compression})
		if opened(again) == fits {
			t.Errorf("fits=%v: a resumed decode opens the text: %v", fits, opened(again))
		}
	}
}

// The caller may go on decoding with the set after a pause.
func TestTagSegments_CallerSeesDecodedTexts(t *testing.T) {
	hidden := "hiddenvalue12345"
	text := `"ordinaryvalue1","` + unicodeTags(hidden) + `"`
	tagged := decodedResult{text: `"ordinaryvalue1","` + hidden + `"`, encoding: encodingUnicodeTags}
	seen := newDecodeSeen(text, tagged.text)
	if _, complete := decodeTagSegmentViews(text, []decodedResult{tagged}, seen, decodePhaseOptions{}); !complete {
		t.Fatal("the walk did not finish")
	}
	for _, want := range []string{hidden, "ordinaryvalue1"} {
		if !seen.has(want) {
			t.Errorf("a resumed walk would decode %q again", want)
		}
	}
}

// Wherever the allowance ends, the caller's set gains only texts that the walk
// returned with all their decodings. A resumed decode reads the others.
func TestTagSegments_CallerSkipsOnlyWhatWasRead(t *testing.T) {
	unread := 0
	for _, size := range []int{3 << 17, 3 << 18, 3 << 19} { // no padding
		var values, words []string
		for _, letter := range []string{"k", "m", "w"} {
			values = append(values, strings.Repeat(letter+" ", size))
			words = append(words, base64.StdEncoding.EncodeToString([]byte(values[len(values)-1])))
		}
		text := `"` + strings.Join(words, `","`) + `"` + flagEmoji
		tagged := decodedResult{text: normalize.DecodeTags(text), encoding: encodingUnicodeTags}
		seen := newDecodeSeen(text, tagged.text)
		views, complete := decodeTagSegmentViews(text, []decodedResult{tagged}, seen, decodePhaseOptions{})
		if !complete {
			t.Errorf("%d: ordinary text past the allowance made the walk incomplete", size)
		}
		for i, word := range words {
			read := slices.ContainsFunc(views, func(d decodedResult) bool { return d.text == values[i] })
			if seen.has(word) && !read {
				t.Errorf("%d: a resumed decode would skip word %d, whose value was not read", size, i)
			}
			if !read && slices.ContainsFunc(views, func(d decodedResult) bool { return d.text == word }) {
				unread++
			}
		}
	}
	if unread == 0 {
		t.Error("the allowance never ended between a word and its value")
	}
}
