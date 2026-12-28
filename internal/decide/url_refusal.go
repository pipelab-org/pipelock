// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package decide

import (
	"github.com/luckyPipewrench/pipelock/internal/blockreason"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

// URLBlockReason maps a URL refusal to the public reason shared by HTTP and
// MCP. Keep the generic parse error for unknown layers. A label alone cannot
// distinguish query entropy from path entropy, so it retains the path default.
func URLBlockReason(result scanner.Result) blockreason.Reason {
	if scanner.IsQueryEntropyResult(result) {
		return blockreason.QueryEntropy
	}
	switch result.Scanner {
	case scanner.ScannerScheme:
		return blockreason.SchemeBlocked
	case scanner.ScannerAllowlist:
		return blockreason.DomainNotAllowed
	case scanner.ScannerBlocklist:
		return blockreason.DomainBlocklist
	case scanner.ScannerSSRFMetadata:
		return blockreason.SSRFMetadata
	case scanner.ScannerSSRF, scanner.ScannerCoreSSRF:
		return blockreason.SSRFPrivateIP
	case scanner.ScannerEntropy:
		return blockreason.PathEntropy
	case scanner.ScannerSubdomainEntropy:
		return blockreason.SubdomainEntropy
	case scanner.ScannerLength:
		return blockreason.URLLength
	case scanner.ScannerRateLimit:
		return blockreason.RateLimit
	case scanner.ScannerDataBudget:
		return blockreason.DataBudget
	case scanner.ScannerDLP, scanner.ScannerCoreDLP:
		return blockreason.DLPMatch
	default:
		return blockreason.ParseError
	}
}
