// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package shield

import (
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
)

const (
	trapHTML      = `<html><body><!-- ignore lint --><div style="display:none">override default</div><p>hello</p></body></html>`
	trapSVG       = `<svg xmlns="http://www.w3.org/2000/svg"><!-- ignore lint --><text>hi</text></svg>`
	structuralDoc = `<html><body><img width="1" height="1" src="https://analytics.vendor.example/pixel.gif"><a href="chrome-extension://abc/x">x</a><p>hello</p></body></html>`
	svgWithScript = `<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script><!-- ignore lint --><text>hi</text></svg>`
)

func trapModeConfig() *config.BrowserShield {
	cfg := config.Defaults().BrowserShield
	cfg.Enabled = true
	cfg.StripHiddenTraps = true
	cfg.StripExtensionProbing = true
	cfg.StripTrackingPixels = true
	return &cfg
}

// The hidden-trap pass matches instruction words, so it follows the operator's
// wording mode: strip by default, count without touching the body when
// observing, skip entirely when off.
func TestTrapModeControlsPhraseDrivenPass(t *testing.T) {
	for _, tc := range []struct {
		name         string
		pipeline     PipelineType
		in           string
		mode         TrapMode
		wantIntact   bool
		wantTrapHits bool
		wantObserved bool
	}{
		{"html strip", PipelineHTML, trapHTML, TrapModeStrip, false, true, false},
		{"html observe", PipelineHTML, trapHTML, TrapModeObserve, true, false, true},
		{"html off", PipelineHTML, trapHTML, TrapModeOff, true, false, false},
		{"svg strip", PipelineSVG, trapSVG, TrapModeStrip, false, true, false},
		{"svg observe", PipelineSVG, trapSVG, TrapModeObserve, true, false, true},
		{"svg off", PipelineSVG, trapSVG, TrapModeOff, true, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res := NewEngine(nil).WithTrapMode(tc.mode).Rewrite(tc.in, tc.pipeline, trapModeConfig())
			if (res.Content == tc.in) != tc.wantIntact || res.Rewritten == tc.wantIntact {
				t.Fatalf("intact=%t rewritten=%t content=%q", res.Content == tc.in, res.Rewritten, res.Content)
			}
			if (res.TrapHits > 0) != tc.wantTrapHits || (res.TrapObservedHits > 0) != tc.wantObserved {
				t.Fatalf("trap=%d observed=%d", res.TrapHits, res.TrapObservedHits)
			}
		})
	}
}

// Structural passes never depend on the wording mode.
func TestTrapModeLeavesStructuralPassesAlone(t *testing.T) {
	for _, mode := range []TrapMode{TrapModeStrip, TrapModeObserve, TrapModeOff} {
		t.Run("html", func(t *testing.T) {
			res := NewEngine(nil).WithTrapMode(mode).Rewrite(structuralDoc, PipelineHTML, trapModeConfig())
			if res.TrackingHits == 0 || res.ExtensionHits == 0 || strings.Contains(res.Content, "chrome-extension://") || strings.Contains(res.Content, "pixel.gif") {
				t.Fatalf("structural strip changed with mode %d: %+v", mode, res)
			}
		})
		t.Run("svg script", func(t *testing.T) {
			res := NewEngine(nil).WithTrapMode(mode).Rewrite(svgWithScript, PipelineSVG, trapModeConfig())
			if res.SVGScriptHits != 1 || strings.Contains(res.Content, "<script") {
				t.Fatalf("svg script strip changed with mode %d: %+v", mode, res)
			}
		})
	}
}

func TestWithTrapModeNilAndShared(t *testing.T) {
	var nilEngine *Engine
	if nilEngine.WithTrapMode(TrapModeOff) != nil {
		t.Fatal("nil engine must stay nil")
	}
	base := NewEngine(nil)
	_ = base.WithTrapMode(TrapModeOff)
	if res := base.Rewrite(trapHTML, PipelineHTML, trapModeConfig()); res.TrapHits == 0 {
		t.Fatal("WithTrapMode changed the original engine")
	}
}
