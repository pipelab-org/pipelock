// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package config

// SingleCaseAWSKeyScan returns the settings for a scan whose one configured rule,
// ruleName, is the AWS key pattern in one letter case. Network checks, rate
// limits and unrelated heuristics are off, and it needs no upkeep. The core
// credential floor always runs, so pair these settings with the scanner's
// FullDLPDecode option to keep a core match from ending the decoding early.
func SingleCaseAWSKeyScan(ruleName string) *Config {
	off := false
	cfg := Defaults()
	cfg.Internal = nil
	cfg.FetchProxy.Monitoring.EntropyThreshold = 0
	cfg.FetchProxy.Monitoring.SubdomainEntropyThreshold = 0
	cfg.FetchProxy.Monitoring.MaxReqPerMinute = NoRequestLimit
	cfg.SeedPhraseDetection.Enabled = &off
	cfg.ResponseScanning.Enabled = false
	cfg.DLP.ScanEnv = false
	cfg.DLP.Patterns = []DLPPattern{{Name: ruleName, Regex: AWSAccessIDSingleCaseRegex, Severity: SeverityCritical}}
	return cfg
}
