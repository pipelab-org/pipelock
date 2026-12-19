// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

func assembledMerge(result *reassemblyResult, more reassemblyResult) {
	result.findings = append(result.findings, more.findings...)
	result.incomplete = result.incomplete || more.incomplete
	result.stopped = result.stopped || more.stopped
}

// RFC 4648 hex has two nibble alignments. Adjacent raw alphabet symbols
// generate both byte streams in one pass; separators never advance symbols.
// The shared allowance charges each emitted byte before it enters a view.
func assembledHexViews(text string, budget *assembledBudget) (views [2]string) {
	charges := budget.chargesFor(text)
	var data [2][]byte
	var stackBuf [2][256]byte
	capacity := min(len(text)/2, (maxDecodeTotalBytes-budget.used)/2)
	for phase := range data {
		if capacity <= len(stackBuf[phase]) {
			data[phase] = stackBuf[phase][:0]
		} else {
			data[phase] = make([]byte, 0, capacity)
		}
	}
	previous := byte(0)
	symbols := 0
	// Fast path when text is below one cancel stride and the remaining decode
	// allowance comfortably fits all possible emitted bytes across both phases.
	if len(text) < responseBodyContextCheckBytes && budget.used+len(text) <= maxDecodeTotalBytes {
		hexValues := &reassemblyCodecs[0].values
		for i := range len(text) {
			v := hexValues[text[i]]
			if v < 0 {
				continue
			}
			nibble := byte(v & 15)
			if symbols > 0 {
				phase := (symbols - 1) & 1
				data[phase] = append(data[phase], previous<<4|nibble)
			}
			previous = nibble
			symbols++
		}
		if symbols > 1 && !budget.chargeHexPhases(charges, len(data[0]), len(data[1])) {
			return views
		}
		for phase := range views {
			views[phase] = string(data[phase])
		}
		return views
	}
	nextCancel := responseBodyContextCheckBytes
	for i := range len(text) {
		if i >= nextCancel {
			nextCancel = i + responseBodyContextCheckBytes
			if budget.strideCanceled() {
				return views
			}
		}
		v := reassemblyCodecs[0].values[text[i]]
		if v < 0 {
			continue
		}
		nibble := byte(v & 15)
		if symbols > 0 {
			phase := (symbols - 1) & 1
			if !budget.charge(charges, 0, phase, (symbols-1)/2) {
				return views
			}
			data[phase] = append(data[phase], previous<<4|nibble)
		}
		previous = nibble
		symbols++
	}
	for phase := range views {
		views[phase] = string(data[phase])
	}
	return views
}

// This terminal adds one outer hex layer, with one shipped HTML or JSON
// escape transform after it. Inner search stays at one RFC layer. It does
// not recurse into another outer layer or claim other outer alphabets.
// The caller has proved the existing outer admission condition.
func assembledNestedHexAdmitted(p *reassemblyPlan, text string, budget *assembledBudget) (result reassemblyResult) {
	previousPolicy := budget.decoderOnly
	budget.decoderOnly = true
	defer func() { budget.decoderOnly = previousPolicy }()
	if len(text) >= assembledDeltaMinBytes {
		return assembledNestedHexIncremental(p, text, budget)
	}
	return assembledNestedHexFull(p, text, "", budget, false)
}

func assembledCountHexSymbols(text string) int {
	c := &reassemblyCodecs[0]
	n := 0
	for i := range len(text) {
		if c.values[text[i]] >= 0 {
			n++
		}
	}
	return n
}

// assembledChargeOuterHexOnly replays the exact outer-hex byte charges of
// assembledHexViews for a short (< assembledDeltaMinBytes) view whose inner
// nested-hex layers have already been proven to admit zero lanes.
func assembledChargeOuterHexOnly(text string, hexSyms int, budget *assembledBudget) reassemblyResult {
	charges := budget.chargesFor(text)
	for s := 1; s < hexSyms; s++ {
		if !budget.charge(charges, 0, (s-1)&1, (s-1)/2) {
			return reassemblyResult{incomplete: budget.incomplete, stopped: budget.stopped}
		}
	}
	return reassemblyResult{incomplete: budget.incomplete, stopped: budget.stopped}
}

// RFC 4648 packs symbols most-significant-bit first. These overlapping raw
// windows test every possible outer byte alignment without retaining decoded
// streams. A true inner encoding needs nestedMinimum alphabet bytes. Any escape
// transform that changes a view needs '&' or '\\', so those bytes always admit.
// Separators never advance the outer symbol index or the inner-byte count.
func assembledOuterAdmits(p *reassemblyPlan, text string) bool {
	minimum := p.assembled.nestedMinimum
	if minimum == 0 {
		return true
	}
	c := &reassemblyCodecs[0]
	var counts [8]int
	var window uint32
	symbols := 0
	for i := range len(text) {
		v := c.values[text[i]]
		if v < 0 {
			continue
		}
		window = window<<uint(c.width) | uint32(v)
		symbols++
		for phase := range c.quantum {
			bits := ((symbols - phase) & 7) * c.width
			// Every RFC alphabet here needs two symbols for its first byte.
			if symbols-phase < 2 || bits%8 >= c.width {
				continue
			}
			b := byte(window >> uint(bits%8) & 255)
			if b == '&' || b == '\\' {
				return true
			}
			// All five RFC alphabets are subsets of this exact byte union.
			if decoderAlphabetClasses[b] != 0 {
				counts[phase]++
				if counts[phase] >= minimum {
					return true
				}
			}
		}
	}
	return false
}
