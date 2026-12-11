// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"slices"
	"strings"
)

// decodeKnownPrefixDelta replays the completed base walk's admissions in BFS
// order. A separate set marks base nodes, but only the canonical seen state
// decides admission and recursive byte charges. A new edge into the base
// graph may change which parent first admits a node. In that case the omitted
// duplicate edges are no longer proven redundant, so restart canonically.
func decodeKnownPrefixDelta(key decodingMemoKey, base decodedRun) (memoDecode, bool) {
	steps := base.knownSteps
	minimum := key.minPrefix
	if minimum <= 0 || key.knownCredit <= 0 || int(base.key.knownMinimum) != minimum ||
		!base.complete || len(base.views) >= maxDecodeCandidates || len(steps) != len(base.views)+1 {
		return memoDecode{}, false
	}

	var baseSeen, seen decodeSeen
	for _, view := range base.views {
		if len(view.text) >= minimum {
			baseSeen.add(view.text)
		}
	}
	seen.add(key.text)
	var collected [32]decodedResult
	out := collected[:0]
	var scratch [16]decodedResult
	views := scratch[:0]
	baseHead, baseEnd, consumed := 0, 0, 0
	for head := -1; head < len(out); head++ {
		text := key.text
		if head >= 0 {
			text = out[head].text
		}
		var expected []decodedResult
		if head < 0 || baseSeen.has(text) {
			// The probe rejected traces with any short parent that leads
			// back to an eligible view. Binary prefix recovery only shrinks
			// its input, so removing these parents removes no eligible edge.
			for baseHead > 0 && len(base.views[baseHead-1].text) < minimum {
				baseEnd = int(steps[baseHead].end)
				baseHead++
			}
			step := steps[baseHead]
			baseHead++
			expected = base.views[baseEnd:step.end]
			baseEnd = int(step.end)
			views = decodeKnownPrefixDeltaOnceInto(views[:0], text, expected, step, minimum)
		} else {
			var complete bool
			views, complete = decodeEncodingsOnceInto(views[:0], text, key.includeURL, key.minPrefix, false)
			if !complete || !deltaDecodePhasesClosed(text, views) {
				return memoDecode{}, false
			}
		}

		charged := head < 0
		for _, view := range views {
			if len(view.text) < minimum || seen.has(view.text) {
				continue
			}
			if baseSeen.has(view.text) {
				expected = skipShortDecodeViews(expected, minimum)
				if len(expected) == 0 || expected[0] != view {
					return memoDecode{}, false
				}
				expected = expected[1:]
			}
			if !charged {
				if len(text) > maxDecodeTotalBytes-consumed {
					return memoDecode{}, false
				}
				consumed += len(text)
				charged = true
			}
			// The canonical path owns phase ordering, transferred slots and
			// the resumed flag whenever the original candidate cap is hit.
			if len(out)+1 == maxDecodeCandidates {
				return memoDecode{}, false
			}
			seen.add(view.text)
			out = append(out, view)
		}
		if len(skipShortDecodeViews(expected, minimum)) > 0 {
			return memoDecode{}, false
		}
	}
	return memoDecode{views: slices.Clip(append([]decodedResult(nil), out...)), complete: true}, true
}

func skipShortDecodeViews(views []decodedResult, minimum int) []decodedResult {
	for len(views) > 0 && len(views[0].text) < minimum {
		views = views[1:]
	}
	return views
}

func deltaDecodePhasesClosed(text string, views []decodedResult) bool {
	if strings.IndexByte(text, '&') >= 0 {
		if decoded, complete := decodeHTMLEntitiesChecked(text); !complete || decoded != text && decoded != "" {
			return false
		}
	}
	for _, view := range views {
		if view.encoding == encodingUnicodeTags {
			return false
		}
	}
	return true
}

// Only a codec flagged by the base walk can need prefix recovery. Rebuild that
// codec's candidates in variant order: for example a raw base32 prefix can
// replace a shorter EOF decode. All other views are copied from the base step.
// The extra stripped hex alphabet is last among the binary decodes.
func decodeKnownPrefixDeltaOnceInto(out []decodedResult, text string, base []decodedResult, step knownPrefixStep, minimum int) []decodedResult {
	if step.recovery == 0 && !step.extraHex {
		return append(out, base...)
	}
	for len(base) > 0 && decodedBinaryClass(base[0].encoding) == 0 &&
		base[0].encoding != encodingJSONUnicode && base[0].encoding != encodingURL {
		out = append(out, base[0])
		base = base[1:]
	}
	for _, class := range [...]decoderClass{decoderHex, decoderBase64, decoderBase32} {
		end := 0
		for end < len(base) && decodedBinaryClass(base[end].encoding) == class {
			end++
		}
		if step.recovery&class == 0 {
			out = append(out, base[:end]...)
		} else {
			switch class {
			case decoderHex:
				out = appendHexDecodes(out, text, minimum, nil)
			case decoderBase64:
				out = appendBase64Decodes(out, text, minimum, nil)
			case decoderBase32:
				out = appendKnownBase32Views(out, text, minimum)
			}
		}
		base = base[end:]
	}
	if step.extraHex && step.recovery&decoderBase32 == 0 {
		if token := normalizeFoldedToken(text, encodedTokenBase32Hex); token != "" {
			out = appendBase32AlphabetDecodes(out, token, minimum, base32HexAlphabet, nil)
		}
	}
	return append(out, base...)
}

func decodedBinaryClass(encoding string) decoderClass {
	switch encoding {
	case encodingHex:
		return decoderHex
	case encodingBase64:
		return decoderBase64
	case encodingBase32:
		return decoderBase32
	default:
		return 0
	}
}
