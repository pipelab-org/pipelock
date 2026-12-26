// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package runtime

import (
	"context"
	"fmt"

	"github.com/luckyPipewrench/pipelock/internal/audit"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/metrics"
	"github.com/luckyPipewrench/pipelock/internal/proxy"
	"github.com/luckyPipewrench/pipelock/internal/receipt"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

// scanWarningContext keeps the request's routing evidence even when the
// scanner lacks the metadata to build a complete transport log entry.
func scanWarningContext(ctx context.Context, wc scanner.DLPWarnContext) (audit.LogContext, error) {
	lctx, err := dlpWarnLogContext(wc)
	if err != nil {
		lctx = dlpWarnFallbackLogContext(wc)
	}
	return lctx.WithAttribution(proxy.AttributionFromContext(ctx)), err
}

func emitDLPWarn(
	logger *audit.Logger,
	m *metrics.Metrics,
	receiptEmitter *receipt.Emitter,
	ctx context.Context,
	patternName, severity string,
) {
	wc := scanner.DLPWarnContextFromCtx(ctx)
	transport := wc.Transport
	if transport == "" {
		transport = transportUnknown
	}
	if m != nil {
		m.RecordDLPWarnMatch(patternName, transport)
	}

	lctx, lctxErr := scanWarningContext(ctx, wc)
	if lctxErr != nil {
		logger.LogError(lctx, fmt.Errorf("build DLP warn audit context: %w", lctxErr))
	}

	receipt.EmitDLPWarning(ctx, receiptEmitter, dlpWarnReceiptOpts(wc, patternName, severity, transport), func(err error) {
		logger.LogError(lctx, fmt.Errorf("emit DLP warn receipt: %w", err))
	})

	logger.LogDLPWarn(lctx, patternName, severity, transport)
}

func dlpWarnReceiptOpts(
	wc scanner.DLPWarnContext,
	patternName, severity, transport string,
) receipt.EmitOpts {
	opts := receipt.EmitOpts{
		ActionID:   receipt.NewActionID(),
		Verdict:    config.ActionWarn,
		Layer:      scanner.ScannerDLP,
		Pattern:    patternName,
		Severity:   severity,
		Transport:  transport,
		RequestID:  wc.RequestID,
		Agent:      wc.Agent,
		PolicyHash: wc.PolicyHash,
	}

	switch {
	case wc.Resource != "":
		opts.Target = wc.Resource
		opts.MCPMethod = wc.Resource
	case wc.URL != "":
		opts.Target = wc.URL
		opts.Method = wc.Method
	case wc.Target != "":
		opts.Target = wc.Target
		opts.Method = wc.Method
	default:
		opts.Target = transport
		opts.Method = wc.Method
	}

	return receipt.WithPromptInjectionMode(opts, wc.PromptInjectionMode)
}
