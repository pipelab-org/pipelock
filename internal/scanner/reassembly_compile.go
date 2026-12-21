// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"slices"
	"sync"
)

type assembledSyntaxKey struct{ name, expression string }

type assembledSyntaxCacheEntry struct {
	key  []assembledSyntaxKey
	plan *assembledPlan
}

// Keep only the two most recently compiled syntaxes (core floor and latest
// combined DLP plan), rather than a registry of past configurations. Regex
// syntax and rule order completely determine the raw automata and shape masks.
// No scanner, validator, keyword context, finding or inspection budget is
// retained here.
var assembledSyntaxCache struct {
	sync.Mutex
	entries [2]assembledSyntaxCacheEntry
}

func newAssembledPlan(p *reassemblyPlan) (*assembledPlan, error) {
	key := make([]assembledSyntaxKey, len(p.patterns))
	for id, pattern := range p.patterns {
		key[id] = assembledSyntaxKey{pattern.name, pattern.re.String()}
	}
	assembledSyntaxCache.Lock()
	defer assembledSyntaxCache.Unlock()
	var cached *assembledPlan
	switch {
	case assembledSyntaxCache.entries[0].plan != nil && slices.Equal(key, assembledSyntaxCache.entries[0].key):
		cached = assembledSyntaxCache.entries[0].plan
	case assembledSyntaxCache.entries[1].plan != nil && slices.Equal(key, assembledSyntaxCache.entries[1].key):
		assembledSyntaxCache.entries[0], assembledSyntaxCache.entries[1] = assembledSyntaxCache.entries[1], assembledSyntaxCache.entries[0]
		cached = assembledSyntaxCache.entries[0].plan
	default:
		plan, err := compileAssembledPlan(p)
		if err != nil {
			return nil, err
		}
		assembledSyntaxCache.entries[1] = assembledSyntaxCache.entries[0]
		assembledSyntaxCache.entries[0] = assembledSyntaxCacheEntry{key: key, plan: plan}
		cached = plan
	}
	// Share immutable tables, but bind shape validation and card partitions to
	// this scanner. Identical regexes can have different validators or policy.
	a := *cached
	a.shapes = make([]*assembledShape, 0, len(a.shapes))
	for _, template := range cached.shapes {
		shape := *template
		pattern := p.patterns[shape.id]
		if shape.validateRule || pattern.cardPrefixRetry {
			validation := *pattern
			validation.keywords = nil
			validation.keywordContext = nil
			shape.validate = &validation
		}
		if pattern.relaxSingleGluedBoundary {
			glued := *pattern
			glued.keywords = nil
			glued.keywordContext = nil
			shape.glued = &glued
		}
		a.shapes = append(a.shapes, &shape)
	}
	a.buildShapeGroups(p)
	return &a, nil
}
