// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"net/url"
	"strings"
	"unicode/utf8"

	"github.com/luckyPipewrench/pipelock/internal/carddlp"
	"github.com/luckyPipewrench/pipelock/internal/normalize"
)

// Verbatim origin/main copies (5a5a0e2807) of functions this change rewrote,
// kept only so the micro-differentials can compare old and new behavior.

func oldAppendBase32AlphabetDecodes(out []decodedResult, value string, minPrefix int, alphabets []base32Alphabet) []decodedResult {
	if minPrefix > 0 {
		// DecodeString ignores these bytes before reporting an error offset.
		// Keep prefix recovery in that same input coordinate space.
		value = strings.ReplaceAll(strings.ReplaceAll(value, "\r", ""), "\n", "")
	}
	for _, alphabet := range alphabets {
		prefix := value
		if minPrefix > 0 {
			// RFC 4648 needs this many symbols to produce the minimum
			// matchable byte count. Reject impossible prefixes before allocation.
			prefix = value[:min(len(value), alphabet.raw.EncodedLen(minPrefix))]
		}
		if !base32PrefixPossible(prefix, alphabet.hex) {
			continue
		}
		// Both decoders stop at the first plain invalid byte, with the same
		// count and error offset, before reading anything after it.
		value := value[:base32DecodeEnd(value, alphabet.hex, false)]
		paddedText := ""
		decoded, err := alphabet.padded.DecodeString(value)
		paddedComplete := err == nil
		switch {
		case err == nil:
			if len(decoded) >= max(minPrefix, 1) {
				paddedText = string(decoded)
			}
		case minPrefix > 0:
			paddedText = recoverKnownValuePrefix(value, decoded, minPrefix, 8, 5, err, alphabet.padded.DecodeString)
		}
		if paddedText != "" {
			out = append(out, decodedResult{text: paddedText, encoding: encodingBase32})
		}
		if paddedComplete && paddedText != "" && strings.IndexByte(value, '=') < 0 && strings.IndexByte(value, 0xff) < 0 {
			out = append(out, decodedResult{text: paddedText, encoding: encodingBase32})
			continue
		}
		rawText := ""
		decoded, err = alphabet.raw.DecodeString(value)
		switch {
		case minPrefix > 0 && (err != nil || len(decoded) < alphabet.raw.DecodedLen(len(value))):
			rawText = recoverKnownValuePrefix(value, decoded, minPrefix, 8, 5, err, alphabet.raw.DecodeString)
		case err == nil && len(decoded) >= max(minPrefix, 1):
			rawText = string(decoded)
		}
		if rawText != "" {
			out = append(out, decodedResult{text: rawText, encoding: encodingBase32})
		}
	}
	return out
}

func oldURLDLPTargets(parsed *url.URL, decodes *decodingMemo) []dlpTarget {
	// parsed.Path is already URL-decoded by Go's url.Parse.
	// For query strings, iteratively decode to catch multi-layer encoding.
	decodedQuery := IterativeDecode(parsed.RawQuery)

	targets := []dlpTarget{
		{parsed.Path, dlpViewLabel("url_path"), ""},
		{decodedQuery, dlpViewLabel("url_query"), ""},
	}
	for _, target := range urlUserinfoDLPTargets(parsed, decodes) {
		target.viewLabel = dlpViewLabel(target.viewLabel)
		targets = append(targets, target)
	}
	fragmentTargets := urlFragmentDLPTargets(parsed, decodes)
	for _, target := range fragmentTargets {
		target.viewLabel = dlpViewLabel(target.viewLabel)
		targets = append(targets, target)
		if stripped := stripURLNoise(target.text); stripped != target.text {
			targets = append(targets, dlpTarget{stripped, dlpViewLabel("url_noise_stripped"), target.text})
		}
	}

	// Also check decoded query keys and values individually.
	// Noise-strip each value to catch dot-separated keys (e.g. "s.k.-.a.n.t.-..." → "sk-ant-...").
	// Try hex/base64/base32 decoding to catch encoded secrets
	// (e.g. ?key=736b2d616e742d... is hex-encoded sk-ant-...).
	for _, pair := range rawQuerySecurityPairs(parsed.RawQuery) {
		key := pair.key
		decodedKey := IterativeDecode(key)
		onceKey := normalize.QueryUnescapePartial(key)
		targets = append(targets, dlpTarget{onceKey, dlpViewLabel("url_query_key"), ""})
		targets = append(targets, oldQueryValueDecodedTargetsWithDecodes(onceKey, decodes)...)
		if decodedKey != key {
			targets = append(targets, oldQueryValueDecodedTargetsWithDecodes(key, decodes)...)
		}
		targets = append(targets, dlpTarget{decodedKey, dlpViewLabel("url_query_key"), ""})
		targets = append(targets, oldQueryValueDecodedTargetsWithDecodes(decodedKey, decodes)...)
		if stripped := stripURLNoise(decodedKey); stripped != decodedKey {
			targets = append(targets, dlpTarget{stripped, dlpViewLabel("url_noise_stripped"), decodedKey})
		}
		{
			v := pair.value
			once := normalize.QueryUnescapePartial(v)
			targets = append(targets, dlpTarget{once, dlpViewLabel("url_query_value"), ""})
			targets = append(targets, oldQueryValueDecodedTargetsWithDecodes(once, decodes)...)
			decoded := IterativeDecode(v)
			if decoded != v {
				targets = append(targets, oldQueryValueDecodedTargetsWithDecodes(v, decodes)...)
			}
			targets = append(targets, dlpTarget{decoded, dlpViewLabel("url_query_value"), ""})
			targets = append(targets, oldQueryValueDecodedTargetsWithDecodes(decoded, decodes)...)
			if stripped := stripURLNoise(decoded); stripped != decoded {
				targets = append(targets, dlpTarget{stripped, dlpViewLabel("url_noise_stripped"), decoded})
			}
		}
	}

	// Also apply iterative decode to the escaped path for double-encoded path segments.
	rawPath := parsed.RawPath
	if rawPath == "" {
		rawPath = parsed.EscapedPath()
	}
	formPath, percentPath := urlComponentDecodes(rawPath)
	for _, decoded := range []dlpTarget{
		{formPath, dlpViewLabel("url_path_decoded"), ""},
		{percentPath, dlpViewLabel(spanViewLabel("percent_decoded", "url_path")), ""},
	} {
		if decoded.text != "" && decoded.text != parsed.Path {
			targets = append(targets, decoded)
		}
	}

	// Try hex/base64/base32 decoding on path segments to catch encoded secrets
	// in URL paths (e.g. /73732d616e742d... is hex-encoded sk-ant-...).
	// Recover the escaped spelling of each decoded segment before its walk.
	pathSegments := urlPathDecodeSegments(parsed.Path, parsed.EscapedPath())
	if decodes.keywordsActive() {
		decodes.registerKeywordURLSegments(rawPath, append(pathSegments, parsed.Path))
	}
	for _, segment := range pathSegments {
		if len(segment) >= 10 { // minimum viable encoded secret length
			for _, d := range decodes.decode(segment, true) {
				targets = append(targets, dlpTarget{d.text, dlpViewLabel(d.encoding), ""})
			}
		}
	}

	targets = appendHostnameDLPTargets(targets, parsed.Hostname(), decodes)

	// Strip URL noise from path to catch secrets split by dots, slashes, and
	// other separators (e.g., "/sk-ant-api03-AAAA.AAAA/AAAA" → "sk-ant-api03-AAAAAAAAAAAA").
	// Covers both dot-split and encoded-slash attacks (%2f splitting path segments).
	if stripped := stripURLNoise(parsed.Path); stripped != parsed.Path {
		targets = append(targets, dlpTarget{stripped, dlpViewLabel("url_noise_stripped"), parsed.Path})
	}

	// Concatenate all query values in URL order to catch secrets split across
	// query parameters (e.g. "?part1=sk-ant-api03-&part2=AAAA..." → "sk-ant-api03-AAAA...").
	// Uses RawQuery to preserve parameter order (url.Values is a map with random iteration).
	// Also noise-strip the concatenation to defeat inserted garbage params
	// (e.g., "?part1=sk-ant-&mid=%20&part2=AAAA" → "sk-ant-AAAA...").
	targets = appendQueryConcatTargets(targets, parsed.Path, parsed.RawQuery, decodes)
	for _, view := range dnsQueryDLPTexts(parsed.RawQuery) {
		targets = append(targets, dlpTarget{view.text, dlpViewLabel("doh"), view.pieces})
		for _, d := range decodes.decode(view.text, true) {
			targets = append(targets, dlpTarget{d.text, dlpViewLabel(d.encoding), ""})
		}
	}

	// Coarse full-URL fallback runs after component targets so path/query spans
	// keep their more precise view labels when both views match.
	targets = append(targets, dlpTarget{parsed.String(), dlpViewLabel("url"), ""})

	return appendHostnameCardTargets(targets, parsed.Hostname())
}

func oldQueryValueDecodedTargetsWithDecodes(decoded string, decodes *decodingMemo) []dlpTarget {
	var targets []dlpTarget
	addDecoded := func(text string) {
		for _, d := range decodes.decode(text, true) {
			targets = append(targets, dlpTarget{d.text, dlpViewLabel(d.encoding), ""})
			if d.encoding == encodingUnicodeTags {
				for _, segment := range textDLPSegments(decodes.normalize(d.text)) {
					for _, nested := range decodes.decode(segment, true) {
						targets = append(targets, dlpTarget{nested.text, dlpViewLabel(nested.encoding), ""})
					}
				}
			}
			if h := decodes.decodeHTML(d.text); h != d.text {
				targets = append(targets, dlpTarget{h, dlpViewLabel(encodingHTML), d.text})
			}
		}
	}
	addDecoded(decoded)
	for _, segment := range textDLPSegments(decoded) {
		if segment != decoded {
			addDecoded(segment)
		}
	}
	// A malformed escape delimits independently encoded query runs. Keep
	// the intact view too; this does not filter arbitrary encoding junk.
	start := 0
	for i := 0; i < len(decoded); i++ {
		if decoded[i] != '%' {
			continue
		}
		if i+2 < len(decoded) && isHexDigitByte(decoded[i+1]) && isHexDigitByte(decoded[i+2]) {
			continue
		}
		if i > start {
			addDecoded(decoded[start:i])
		}
		start = min(i+3, len(decoded))
		i = start - 1
	}
	if start > 0 && start < len(decoded) {
		addDecoded(decoded[start:])
	}

	if htmlDecoded := decodes.decodeHTML(decoded); htmlDecoded != decoded {
		targets = append(targets, dlpTarget{htmlDecoded, dlpViewLabel(encodingHTML), decoded})
		addDecoded(htmlDecoded)
	}
	return targets
}

func oldMayContainStrictReceiptCardASCII(text string) bool {
	digits := 0
	hasBackslash := false
	for i := range len(text) {
		b := text[i]
		if b >= utf8.RuneSelf {
			return true
		}
		if b >= '0' && b <= '9' {
			digits++
			if digits >= carddlp.MinDigits {
				return true
			}
		} else if b == '\\' {
			hasBackslash = true
		}
	}
	return hasBackslash && strings.Contains(text, `\u`) && receiptCardJSONCandidate(text)
}
