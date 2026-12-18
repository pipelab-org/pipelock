// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"encoding/hex"
	"reflect"
	"regexp"
	"sync"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/cardtest"
	"github.com/luckyPipewrench/pipelock/internal/config"
)

func TestAssembledSyntaxReuseKeepsScannerPolicy(t *testing.T) {
	var iban config.DLPPattern
	for _, rule := range config.DefaultDLPPatterns() {
		if rule.Name == "IBAN" {
			iban = rule
		}
	}
	if iban.Regex == "" {
		t.Fatal("missing canonical fixture")
	}
	makePlan := func(accept bool) *reassemblyPlan {
		p, err := newReassemblyPlan([]*compiledPattern{{name: iban.Name, re: regexp.MustCompile("(?i)" + iban.Regex), validate: func(string) bool { return accept }}})
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	first, second := makePlan(false), makePlan(true)
	if &first.assembled.raw[0].next[0] != &second.assembled.raw[0].next[0] {
		t.Fatal("identical syntax recompiled")
	}
	if len(first.assembled.shapes) == 0 || len(second.assembled.shapes) == 0 {
		t.Fatal("missing validation fixture")
	}
	if first.assembled.shapes[0].validate.validate("fixture") || !second.assembled.shapes[0].validate.validate("fixture") {
		t.Fatal("validator crossed scanner instances")
	}
	second.patterns[0].genericCard = true
	rebound, err := newAssembledPlan(second)
	if err != nil {
		t.Fatal(err)
	}
	if len(rebound.shapeGroups[textDLPCardPatterns][0][0]) == 0 || len(first.assembled.shapeGroups[textDLPCardPatterns][0][0]) != 0 {
		t.Fatal("card partition crossed scanner instances")
	}

	// Raw-literal rules with identical regexes must also recompute hasRaw when
	// genericCard changes across consecutive plans.
	rawFirst, err := newReassemblyPlan([]*compiledPattern{{name: "CardPrefix", re: regexp.MustCompile(`3019[0-9]{10}`)}})
	if err != nil {
		t.Fatal(err)
	}
	rawSecond, err := newReassemblyPlan([]*compiledPattern{{name: "CardPrefix", re: regexp.MustCompile(`3019[0-9]{10}`), genericCard: true}})
	if err != nil {
		t.Fatal(err)
	}
	if rawFirst.assembled.hasRaw[textDLPCardPatterns][0][0] || !rawSecond.assembled.hasRaw[textDLPCardPatterns][0][0] {
		t.Fatalf("hasRaw card partition stale across reload: first=%v second=%v",
			rawFirst.assembled.hasRaw[textDLPCardPatterns][0][0],
			rawSecond.assembled.hasRaw[textDLPCardPatterns][0][0])
	}
	pan := cardtest.Issuer("3019", 14)
	budget := &assembledBudget{patterns: textDLPCardPatterns}
	res := assembledLayer(rawSecond, hex.EncodeToString([]byte(pan)), budget, 0)
	if len(res.findings) == 0 {
		t.Fatalf("rebound raw card plan missed encoded card %q", pan)
	}
}

func TestAssembledSyntaxReuseMatchesCompilation(t *testing.T) {
	for _, expression := range []string{`MARK[0-9]{4}`, `OTHER[0-9]{5}`, `[0-9]{16}`} {
		p := &reassemblyPlan{patterns: []*compiledPattern{{name: "Record", re: regexp.MustCompile(expression)}}, required: [][]string{{"MARK"}}}
		want, err := compileAssembledPlan(p)
		if err != nil {
			t.Fatal(err)
		}
		for range 2 {
			got, err := newAssembledPlan(p)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got.raw, want.raw) || !reflect.DeepEqual(got.active, want.active) || got.nestedMinimum != want.nestedMinimum {
				t.Fatal("syntax key changed the compiled language")
			}
		}
	}
	var workers sync.WaitGroup
	for range 4 {
		workers.Go(func() {
			p, err := newReassemblyPlan([]*compiledPattern{{name: "Concurrent record", re: regexp.MustCompile(`MARK[0-9]{4}`)}})
			if err != nil || p.assembled == nil {
				t.Error("concurrent construction failed", err)
			}
		})
	}
	workers.Wait()
}
