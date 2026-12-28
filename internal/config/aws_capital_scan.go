// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package config

// CapitalAWSKeyScan returns the settings for a scan whose one configured rule,
// ruleName, is the AWS key pattern in capital letters. Network checks, rate
// limits and unrelated heuristics are off, so nothing else can end the scan
// early and it needs no upkeep. The core credential floor always runs.
func CapitalAWSKeyScan(ruleName string) *Config {
	off := false
	cfg := Defaults()
	cfg.Internal = nil
	cfg.FetchProxy.Monitoring.EntropyThreshold = 0
	cfg.FetchProxy.Monitoring.SubdomainEntropyThreshold = 0
	cfg.FetchProxy.Monitoring.MaxReqPerMinute = NoRequestLimit
	cfg.SeedPhraseDetection.Enabled = &off
	cfg.ResponseScanning.Enabled = false
	cfg.DLP.ScanEnv = false
	cfg.DLP.Patterns = []DLPPattern{{Name: ruleName, Regex: AWSAccessIDCapitalRegex, Severity: SeverityCritical}}
	return cfg
}
