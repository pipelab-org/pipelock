// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"fmt"
	"regexp/syntax"
	"strings"
	"sync"
	"unicode"
)

type reassemblyCodec struct {
	name, alphabet string
	width, quantum int
	values         [256]int16
}

var reassemblyCodecs = func() [5]reassemblyCodec {
	a := [5]reassemblyCodec{{name: "hex", alphabet: "0123456789abcdef", width: 4, quantum: 2}, {name: "base64", alphabet: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/", width: 6, quantum: 4}, {name: "base64url", alphabet: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_", width: 6, quantum: 4}, {name: "base32", alphabet: "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", width: 5, quantum: 8}, {name: "base32hex", alphabet: "0123456789ABCDEFGHIJKLMNOPQRSTUV", width: 5, quantum: 8}}
	for k := range a {
		for j := range a[k].values {
			a[k].values[j] = -1
		}
		for j, c := range []byte(a[k].alphabet) {
			a[k].values[c] = int16(j)
			if k == 0 || k >= 3 {
				if c >= 'a' && c <= 'z' {
					a[k].values[c-32] = int16(j)
				}
				if c >= 'A' && c <= 'Z' {
					a[k].values[c+32] = int16(j)
				}
			}
		}
	}
	return a
}()

type reassemblyNeedle struct{ pattern, length, delta, kind int }

func reassemblyRequired(tree *syntax.Regexp) []string {
	switch tree.Op {
	case syntax.OpLiteral:
		return []string{string(tree.Rune)}
	case syntax.OpCharClass:
		values, ok := smallCharClassAlternatives(tree.Rune)
		if ok {
			return values
		}
		return nil
	case syntax.OpCapture, syntax.OpPlus:
		return reassemblyRequired(tree.Sub[0])
	case syntax.OpRepeat:
		if tree.Min > 0 {
			return reassemblyRequired(tree.Sub[0])
		}
	case syntax.OpConcat:
		var best []string
		for _, sub := range tree.Sub {
			if v := reassemblyRequired(sub); betterAnchorSet(v, best) {
				best = v
			}
		}
		return best
	case syntax.OpAlternate:
		var result []string
		for _, sub := range tree.Sub {
			v := reassemblyRequired(sub)
			if len(v) == 0 {
				return nil
			}
			result = append(result, v...)
		}
		return result
	}
	return nil
}

func reassemblyVariants(value string) []string {
	runes := []rune(value)
	runes = runes[:min(4, len(runes))]
	out := []string{""}
	for _, r := range runes {
		next := make([]string, 0, len(out)*3)
		for _, s := range out {
			next = append(next, s+string(r))
			for v := unicode.SimpleFold(r); v != r; v = unicode.SimpleFold(v) {
				next = append(next, s+string(v))
			}
		}
		out = next
	}
	return out
}

func reassemblyCore(value string, codec, pad int) ([]byte, int) {
	c := &reassemblyCodecs[codec]
	data := append(make([]byte, pad), []byte(value)...)
	var acc uint32
	nb := 0
	var symbols []byte
	for _, b := range data {
		acc = acc<<8 | uint32(b)
		nb += 8
		for nb >= c.width {
			nb -= c.width
			symbols = append(symbols, c.alphabet[(acc>>uint(nb))&uint32((1<<c.width)-1)])
		}
	}
	left := (pad*8 + c.width - 1) / c.width
	right := (pad + len(value)) * 8 / c.width
	if right <= left {
		return nil, 0
	}
	return symbols[left:right], left*c.width - pad*8
}

type reassemblyRef struct {
	raw  int
	skip uint8
}

const (
	emptyTerminalShards     = 16
	emptyTerminalShardCap   = maxDecodeCandidates / emptyTerminalShards
	emptyTerminalShardBytes = maxDecodeTotalBytes / emptyTerminalShards
)

const (
	emptyTerminalFlagNoNested    uint8 = 1 << iota // main layer clean and outerAdmits == false
	emptyTerminalFlagLayerClean                    // main layer (skip==0) admits 0 lanes (0 bytes charged, 0 findings)
	emptyTerminalFlagNestedClean                   // nested hex admits 0 inner lanes (outer hex charge only)
)

type emptyTerminalEntry struct {
	flags   uint8
	hexSyms uint32
}

type emptyTerminalShard struct {
	mu    sync.RWMutex
	cur   map[assembledEmptyKey]emptyTerminalEntry
	prev  map[assembledEmptyKey]emptyTerminalEntry
	bytes int
}

type reassemblyPlan struct {
	emptyShards     [emptyTerminalShards]emptyTerminalShard
	keywords        bool
	kindInsensitive bool
	patterns        []*compiledPattern
	required        [][]string
	assembled       *assembledPlan
}

func newReassemblyPlan(patterns []*compiledPattern) (*reassemblyPlan, error) {
	p := &reassemblyPlan{patterns: patterns}
	for _, pattern := range patterns {
		p.keywords = p.keywords || pattern.keywords != nil
		tree, err := syntax.Parse(strings.TrimPrefix(pattern.re.String(), "(?i)"), syntax.Perl)
		if err != nil {
			return nil, fmt.Errorf("parse required literals: %w", err)
		}
		literals := reassemblyCueAnchors(tree)
		if leading, _ := leadingLiteralAnchors(tree); betterAnchorSet(leading, literals) {
			literals = leading
		}
		p.required = append(p.required, literals)
	}
	var err error
	p.assembled, err = newAssembledPlan(p)
	if err != nil {
		return nil, fmt.Errorf("compile reassembly plan: %w", err)
	}
	p.assembled.quietCards = newCardLaneScreen(p, p.assembled)
	p.kindInsensitive = !p.keywords
	for id, active := range p.assembled.active {
		if active && !p.assembled.decoderAllowed[id] {
			p.kindInsensitive = false
		}
	}
	return p, nil
}
