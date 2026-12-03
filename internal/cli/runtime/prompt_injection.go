// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package runtime

import (
	"context"
	"fmt"
	"io"
	"strings"

	"github.com/luckyPipewrench/pipelock/internal/audit"
	"github.com/luckyPipewrench/pipelock/internal/checker"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

func wirePromptInjectionAudit(sc *scanner.Scanner, logger *audit.Logger) {
	if sc == nil || logger == nil {
		return
	}
	sc.SetInjectionWarnHook(func(ctx context.Context, names []string) {
		wc := scanner.DLPWarnContextFromCtx(ctx)
		lctx, err := dlpWarnLogContext(wc)
		if err != nil {
			lctx = dlpWarnFallbackLogContext(wc)
		}
		logger.LogResponseScan(lctx.WithScanRoute(wc.Transport, wc.ServerName, wc.Agent), config.ActionWarn, len(names), names, nil)
	})
	sc.SetInjectionCheckerHook(func(ctx context.Context, ev scanner.InjectionCheckerEvent) {
		wc := scanner.DLPWarnContextFromCtx(ctx)
		lctx, err := dlpWarnLogContext(wc)
		if err != nil {
			lctx = dlpWarnFallbackLogContext(wc)
		}
		logger.LogInjectionChecker(lctx.WithScanRoute(wc.Transport, wc.ServerName, wc.Agent), ev.Checker, ev.Surface, ev.Mode, ev.State, ev.Reason, ev.Watch, ev.Dropped)
	})
	// Known-answer self-test for every external checker of this snapshot,
	// off the startup and reload path. A failure is recorded, never acted on:
	// each item is still assessed and fails closed on its own.
	if set := sc.InjectionCheckers(); len(sc.InjectionPolicy().CheckerNames()) > 0 {
		go func() {
			for _, name := range set.SelfTest(context.Background()) {
				logger.LogInjectionChecker(audit.LogContext{}, name, "self_test", "", "self_test_failed", "known_answer_mismatch", false, false)
			}
		}()
	}
}

// wirePromptInjectionStderr reports warn-only wording observations by pattern
// name for runtimes without a structured audit sink.
func wirePromptInjectionStderr(sc *scanner.Scanner, stderr io.Writer) {
	if sc == nil || stderr == nil {
		return
	}
	sc.SetInjectionWarnHook(func(ctx context.Context, names []string) {
		wc := scanner.DLPWarnContextFromCtx(ctx)
		suffix := ""
		if wc.Transport != "" {
			suffix += fmt.Sprintf(" transport=%q", wc.Transport)
		}
		if wc.URL != "" {
			suffix += fmt.Sprintf(" destination=%q", audit.RedactContentBearingURL(wc.URL))
		}
		if wc.ServerName != "" {
			suffix += fmt.Sprintf(" mcp_server=%q", wc.ServerName)
		}
		if wc.Agent != "" {
			suffix += fmt.Sprintf(" agent=%q", wc.Agent)
		}
		_, _ = fmt.Fprintf(stderr, "pipelock: warn-only prompt-injection wording match: %s%s\n", strings.Join(names, ", "), suffix)
	})
	// External checker outcomes need the same visibility as wording matches:
	// a finding, a failed or incomplete assessment, or a dropped watch call
	// must not vanish in runtimes without an audit sink. A complete benign
	// watch result is the expected case and is not printed. Every field is
	// proxy-owned (the reason is already flattened), and values are quoted.
	sc.SetInjectionCheckerHook(func(ctx context.Context, ev scanner.InjectionCheckerEvent) {
		if ev.Watch && !ev.Dropped && ev.State == string(checker.StateBenign) {
			return
		}
		wc := scanner.DLPWarnContextFromCtx(ctx)
		suffix := ""
		if wc.Transport != "" {
			suffix += fmt.Sprintf(" transport=%q", wc.Transport)
		}
		if wc.ServerName != "" {
			suffix += fmt.Sprintf(" mcp_server=%q", wc.ServerName)
		}
		_, _ = fmt.Fprintf(stderr, "pipelock: injection checker outcome: checker=%q surface=%q mode=%q state=%q reason=%q watch=%t dropped=%t%s\n",
			ev.Checker, ev.Surface, ev.Mode, ev.State, ev.Reason, ev.Watch, ev.Dropped, suffix)
	})
}

func logPromptInjectionPolicy(cfg *config.Config, logger *audit.Logger) {
	if notice := cfg.PromptInjectionNotice(); notice != "" {
		logger.LogConfigReload("prompt_injection_policy", notice, cfg.Hash())
	}
}

// announcePromptInjectionPolicy discloses a reduced wording policy on stderr
// and in the audit log for runtimes whose startup does not print config
// validation warnings. Either sink may be nil.
func announcePromptInjectionPolicy(cfg *config.Config, logger *audit.Logger, stderr io.Writer) {
	notice := cfg.PromptInjectionNotice()
	if notice == "" {
		return
	}
	if logger != nil {
		logPromptInjectionPolicy(cfg, logger)
	}
	if stderr != nil {
		_, _ = fmt.Fprintln(stderr, "WARNING: "+notice)
	}
}
