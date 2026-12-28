// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package decide

import (
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/blockreason"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

func TestURLBlockReason(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		result scanner.Result
		want   blockreason.Reason
	}{
		{scanner.Result{Scanner: scanner.ScannerScheme}, blockreason.SchemeBlocked},
		{scanner.Result{Scanner: scanner.ScannerAllowlist}, blockreason.DomainNotAllowed},
		{scanner.Result{Scanner: scanner.ScannerBlocklist}, blockreason.DomainBlocklist},
		{scanner.Result{Scanner: scanner.ScannerSSRFMetadata}, blockreason.SSRFMetadata},
		{scanner.Result{Scanner: scanner.ScannerSSRF}, blockreason.SSRFPrivateIP},
		{scanner.Result{Scanner: scanner.ScannerCoreSSRF}, blockreason.SSRFPrivateIP},
		{scanner.Result{Scanner: scanner.ScannerEntropy}, blockreason.PathEntropy},
		{scanner.Result{Scanner: scanner.ScannerEntropy, Reason: `high entropy query param "sig"`}, blockreason.QueryEntropy},
		{scanner.Result{Scanner: scanner.ScannerSubdomainEntropy}, blockreason.SubdomainEntropy},
		{scanner.Result{Scanner: scanner.ScannerLength}, blockreason.URLLength},
		{scanner.Result{Scanner: scanner.ScannerRateLimit}, blockreason.RateLimit},
		{scanner.Result{Scanner: scanner.ScannerDataBudget}, blockreason.DataBudget},
		{scanner.Result{Scanner: scanner.ScannerDLP}, blockreason.DLPMatch},
		{scanner.Result{Scanner: scanner.ScannerCoreDLP}, blockreason.DLPMatch},
		{scanner.Result{Scanner: scanner.ScannerParser}, blockreason.ParseError},
		{scanner.Result{Scanner: scanner.ScannerContext}, blockreason.ParseError},
		{scanner.Result{Scanner: "unknown"}, blockreason.ParseError},
	} {
		t.Run(tt.result.Scanner+"_"+string(tt.want), func(t *testing.T) {
			if got := URLBlockReason(tt.result); got != tt.want {
				t.Fatalf("URLBlockReason(%#v) = %s, want %s", tt.result, got, tt.want)
			}
		})
	}
}
