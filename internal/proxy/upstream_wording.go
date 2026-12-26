// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"context"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/decide"
	"github.com/luckyPipewrench/pipelock/internal/mcp"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
	"github.com/luckyPipewrench/pipelock/internal/session"
	"github.com/luckyPipewrench/pipelock/internal/shield"
)

// shieldHiddenTrapFinding names the warn-only Browser Shield finding. It carries no
// matched text.
const shieldHiddenTrapFinding = "Browser Shield Hidden Trap"

// shieldEngineForWording applies the one prompt-injection wording switch to the
// phrase-driven hidden-trap pass. It uses built-in words, so it runs only when
// the config asks for the built-in rules: off skips it, warn observes without
// rewriting, and block strips. Structural Browser Shield passes are not
// affected.
func shieldEngineForWording(engine *shield.Engine, cfg *config.Config) *shield.Engine {
	return engine.WithTrapMode(shield.TrapModeForWording(cfg.BuiltInLanguageMode()))
}

// reportShieldTrapObserved reports one warn-only wording finding when the
// observing engine matched hidden traps it left in place.
func reportShieldTrapObserved(ctx context.Context, sc *scanner.Scanner, observed int) {
	if observed > 0 && sc != nil {
		if ctx == nil {
			ctx = context.Background()
		}
		sc.ReportInjectionWarnings(ctx, []string{shieldHiddenTrapFinding})
	}
}

// upstreamWordingSignal is the adaptive observation for a wording match in a
// response the upstream server wrote. The caller still blocks, strips or warns
// as configured. The signal adds no session points: a phrase match is
// suspicion about text the agent did not author, so it must not tighten later
// unrelated calls. Requests, DLP, destinations and other agent-originated
// findings keep their own signals.
func upstreamWordingSignal() session.SignalType {
	return session.WordingRefusalSignal()
}

// a2aResponseIsWordingOnly reports whether an A2A response finding is made up
// of wording matches alone. A result that also carries DLP, URL, entropy,
// budget or incomplete-inspection evidence is not phrase-only and keeps the
// signal it already had.
func a2aResponseIsWordingOnly(r mcp.A2AScanResult) bool {
	return r.IsWordingOnly()
}

// auditUpgradedBody carries the inputs auditUpgradedWordingBodySignal needs.
type auditUpgradedBody struct {
	Ctx            context.Context
	Config         *config.Config
	Scanner        *scanner.Scanner
	Result         BodyScanResult
	OriginalAction string
	Hostname       string
	A2A            bool
	Body           []byte
	Inspected      []byte
}

// auditUpgradedWordingBodySignal scores a request-body warning that
// escalation upgraded to a block while enforce is off. Wording alone leaves
// recovery alone. This refusal returns before the later A2A scan, and the
// generic scan does not read A2A structure, so an incomplete or core-floor
// A2A result keeps the zero-point reset this branch uses for a body that was
// not wording-only. It does not become a scored block; the enforce path
// records that score.
func auditUpgradedWordingBodySignal(in auditUpgradedBody) session.SignalType {
	base := decide.UpgradedWarningSignal(in.OriginalAction, session.SignalBlock)
	sig := bodyRefusalSignal(in.Result, base)
	if in.Config == nil || in.Scanner == nil || !in.A2A || in.Body == nil || !in.Result.IsWordingOnly() {
		return sig
	}
	a2aResult := mcp.ScanA2ARequestBody(in.Ctx, in.Inspected, in.Scanner, &in.Config.A2AScanning, a2aContentEntropyOptions(in.Hostname, in.Config))
	a2aAction := a2aResult.Action
	if a2aAction == "" {
		a2aAction = in.Config.A2AScanning.Action
	}
	if a2aResult.Clean || (a2aAction != config.ActionAsk && !a2aResultBlocks(in.Config, a2aAction, a2aResult)) {
		return sig
	}
	if a2aRescanSignal(a2aResult, sig) == sig {
		return sig
	}
	return base
}

// a2aRescanSignal scores a refusing A2A result found by rescanning a body the
// generic scan refused for wording only, the way the A2A path scores it.
// An incomplete or canceled scan keeps the block signal. Otherwise neutral and
// wording-only results keep the wording signal and a configuration mismatch
// is a near miss.
func a2aRescanSignal(r mcp.A2AScanResult, wordingSig session.SignalType) session.SignalType {
	switch {
	case r.ScanError != "" || r.InspectionIncomplete:
		return session.SignalBlock
	case r.IsAdaptiveNeutral(), r.IsWordingOnly():
		return wordingSig
	case r.IsConfigMismatch():
		return session.SignalNearMiss
	default:
		return session.SignalBlock
	}
}
