// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"context"
	"slices"
	"strings"

	"github.com/luckyPipewrench/pipelock/internal/fileinspect"
)

// decodeKnownPrefixDelta replays the completed base walk's admissions in BFS
// order. Each base step k omitted only views already in the base walk's seen
// set before step k began — i.e. key.text and base.views[:steps[k-1].end].
// Tracking a monotonic watermark basePrefix of base.views already present in
// canonical seen proves when all eligible omitted duplicates of step k are
// guaranteed to already be in seen: whenever steps[k-1].end <= basePrefix,
// replaying step k via decodeKnownPrefixDeltaOnceInto is exact. Any node that
// is new or popped before its prior base views are in seen falls back to
// decodeEncodingsOnceInto for that single node rather than restarting the
// entire walk; budget/cap boundaries and phase-closure doubts still fall back
// to the canonical walk.
func decodeKnownPrefixDelta(key decodingMemoKey, base decodedRun) (memoDecode, bool) {
	return decodeKnownPrefixDeltaWithArena(context.Background(), key, base, nil, nil)
}

func decodeKnownPrefixDeltaWithArena(ctx context.Context, key decodingMemoKey, base decodedRun, arenaWin *arenaWindowBinding, shared *sharedDecodes) (memoDecode, bool) {
	steps := base.knownSteps
	minimum := key.minPrefix
	if minimum <= 0 || (!key.inbound && key.knownCredit <= 0) || (key.inbound && len(key.text) > decodeLimitsFor(ctx).bytes) ||
		int(base.key.knownMinimum) != minimum ||
		!base.complete || len(base.views) >= decodeLimitsFor(ctx).candidates || len(steps) != len(base.views)+1 {
		return memoDecode{}, false
	}

	baseIdx := make(map[string]int, len(base.views))
	for i, view := range base.views {
		if requestDecodeStopped(ctx) {
			return memoDecode{}, false
		}
		if len(view.text) >= minimum {
			baseIdx[view.text] = i + 1
		}
	}
	var seen decodeSeen
	seen.add(key.text)
	var collected [32]decodedResult
	out := collected[:0]
	var scratch [16]decodedResult
	views := scratch[:0]
	basePrefix, consumed := 0, 0
	for head := -1; head < len(out); head++ {
		if requestDecodeStopped(ctx) {
			return memoDecode{}, false
		}
		text := key.text
		if head >= 0 {
			text = out[head].text
		}
		for basePrefix < len(base.views) && (len(base.views[basePrefix].text) < minimum || seen.has(base.views[basePrefix].text)) {
			basePrefix++
		}
		reusedStep := false
		if head < 0 {
			step := steps[0]
			expected := base.views[:step.end]
			if !deltaStepMayShiftTrailing(text, expected, step) {
				views = decodeKnownPrefixDeltaOnceIntoWithArena(views[:0], text, expected, step, minimum, arenaWin)
				reusedStep = true
			}
		} else if k, isBase := baseIdx[text]; isBase {
			stepStart := int(steps[k-1].end)
			step := steps[k]
			expected := base.views[stepStart:step.end]
			if stepStart <= basePrefix && !deltaStepMayShiftTrailing(text, expected, step) {
				views = decodeKnownPrefixDeltaOnceInto(views[:0], text, expected, step, minimum)
				reusedStep = true
			}
		}
		if !reusedStep {
			var complete bool
			var stepArena *arenaWindowBinding
			if head >= 0 && shared != nil && len(text) >= 256 {
				if w, ok := shared.lookupArenaWindowFor(text, nil); ok {
					stepArena = &w
				}
			}
			views, complete = decodeEncodingsOnceInto(views[:0], text, decodeStepOptions{ctx: ctx, includeURL: key.includeURL, minPrefix: key.minPrefix, arenaWin: stepArena})
			if !complete || !deltaDecodePhasesClosed(text, views) {
				return memoDecode{}, false
			}
		}

		charged := head < 0
		for _, view := range views {
			if len(view.text) < minimum || seen.has(view.text) {
				continue
			}
			// The base walk looked for compressed files in its own views. This replay
			// does not, so the canonical walk reads a recovered one that may hold one.
			if baseIdx[view.text] == 0 && (fileinspect.PrefixKind([]byte(view.text)) != "" || !carriesNoWrapper(view.text)) {
				return memoDecode{}, false
			}
			if key.inbound {
				if len(view.text) > decodeLimitsFor(ctx).bytes-consumed {
					return memoDecode{}, false
				}
				consumed += len(view.text)
				if consumed >= decodeLimitsFor(ctx).bytes || len(out)+1 >= decodeLimitsFor(ctx).candidates {
					return memoDecode{}, false
				}
			} else {
				if !charged {
					if len(text) > decodeLimitsFor(ctx).bytes-consumed {
						return memoDecode{}, false
					}
					consumed += len(text)
					charged = true
				}
				// The canonical path owns phase ordering, transferred slots and
				// the resumed flag whenever the original candidate cap is hit.
				if len(out)+1 == decodeLimitsFor(ctx).candidates {
					return memoDecode{}, false
				}
			}
			seen.add(view.text)
			out = append(out, view)
		}
	}
	return memoDecode{views: slices.Clip(append([]decodedResult(nil), out...)), complete: true}, true
}

// deltaStepMayShiftTrailing guards the rare case where raw base32 prefix
// recovery replaces a shorter EOF base32 view and a later JSON-unicode or URL
// phase on the same node could previously have been deduplicated against that
// replaced view. If this step added no base32 view to seen, no view can vanish
// from seen before the trailing phases.
func deltaStepMayShiftTrailing(text string, expected []decodedResult, step knownPrefixStep) bool {
	if step.recovery&decoderBase32 == 0 {
		return false
	}
	hasBase32 := false
	for _, v := range expected {
		if v.encoding == encodingBase32 {
			hasBase32 = true
			break
		}
	}
	if !hasBase32 {
		return false
	}
	return strings.IndexByte(text, '%') >= 0 || strings.IndexByte(text, '+') >= 0 || strings.Contains(text, `\u`)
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
	return decodeKnownPrefixDeltaOnceIntoWithArena(out, text, base, step, minimum, nil)
}

func decodeKnownPrefixDeltaOnceIntoWithArena(out []decodedResult, text string, base []decodedResult, step knownPrefixStep, minimum int, arenaWin *arenaWindowBinding) []decodedResult {
	if step.recovery == 0 && !step.extraHex {
		return append(out, base...)
	}
	useArena := arenaWin != nil && arenaWin.live() && !arenaWin.arena.failed && arenaWin.text == text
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
				if useArena {
					out = appendBase64WithArena(out, text, minimum, nil, arenaWin)
				} else {
					out = appendBase64Decodes(out, text, minimum, nil)
				}
			case decoderBase32:
				if useArena {
					out = appendKnownBase32WithArena(out, text, minimum, arenaWin)
				} else {
					out = appendKnownBase32Views(out, text, minimum)
				}
			}
		}
		base = base[end:]
	}
	if step.extraHex && step.recovery&decoderBase32 == 0 {
		if useArena {
			if paddedHex, rawHex, _, _, ok := arenaWin.arena.ArenaStrippedCarrierDecodesFull(4, arenaWin.rawL, arenaWin.rawR, minimum, arenaWin.shared); ok {
				if paddedHex != "" {
					out = append(out, decodedResult{text: paddedHex, encoding: encodingBase32})
				}
				if rawHex != "" {
					out = append(out, decodedResult{text: rawHex, encoding: encodingBase32})
				}
				return append(out, base...)
			}
		}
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
