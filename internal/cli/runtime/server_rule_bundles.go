// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package runtime

import (
	"fmt"
	"io"
	"slices"
	"sort"
	"strings"

	"github.com/luckyPipewrench/pipelock/internal/audit"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/mcp/tools"
	"github.com/luckyPipewrench/pipelock/internal/rules"
)

const (
	ruleBundlePhaseStartup = "startup"
	ruleBundlePhaseReload  = "reload"

	ruleBundleOutcomeDegraded = "degraded"
	ruleBundleOutcomeRefused  = "refused"
	ruleBundleOutcomeRejected = "rejected"
)

func (s *Server) reportStartupRuleBundleResult(cfg *config.Config, result *rules.LoadResult) error {
	if result == nil {
		return nil
	}
	applyDegradedRuleBundleState(cfg, result.DegradedBundleNames())
	publishDegradedRuleBundleMetrics(s.metrics, cfg)

	for _, e := range result.Errors {
		class := e.ClassOrDefault()
		outcome := ruleBundleOutcomeDegraded
		severity := config.SeverityWarn
		if cfg.Mode == config.ModeStrict && class == rules.BundleErrorClassIntegrity && !cfg.Rules.AllowDegraded {
			outcome = ruleBundleOutcomeRefused
			severity = config.SeverityCritical
		}
		_, _ = fmt.Fprintf(s.opts.Stderr, "pipelock: SECURITY WARNING: rule bundle %s degraded (%s): %s\n", e.Name, class, e.Reason)
		s.logger.LogRuleBundleDegraded(audit.RuleBundleDegradedEvent{
			Bundle:        e.Name,
			FailureClass:  string(class),
			Reason:        e.Reason,
			Phase:         ruleBundlePhaseStartup,
			Outcome:       outcome,
			Severity:      severity,
			AllowDegraded: cfg.Rules.AllowDegraded,
		})
	}
	for _, w := range result.Warnings {
		_, _ = fmt.Fprintf(s.opts.Stderr, "pipelock: %s\n", w)
	}
	if result.Degraded {
		_, _ = fmt.Fprintf(s.opts.Stderr, "pipelock: DEGRADED — %d rule bundle(s) unavailable: %s\n",
			len(cfg.Rules.DegradedBundles), strings.Join(cfg.Rules.DegradedBundles, ", "))
		if cfg.Mode == config.ModeStrict && cfg.Rules.AllowDegraded && len(result.IntegrityErrors()) > 0 {
			_, _ = fmt.Fprintln(s.opts.Stderr, "pipelock: SECURITY WARNING: rules.allow_degraded=true; strict mode is booting with degraded rule-bundle integrity after explicit operator opt-in")
		}
	}
	return strictRuleBundleIntegrityError(cfg, result)
}

// strictRuleBundleIntegrityError returns a non-nil error when strict mode must
// refuse to start because an installed bundle failed INTEGRITY verification and
// the operator has not opted into rules.allow_degraded. It forwards to
// rules.StrictIntegrityError, the one startup decision shared by every runtime
// that merges rule bundles (the main proxy server, `pipelock mcp proxy` and the
// one-shot hooks), so a tampered installed bundle cannot silently boot a strict
// deployment on core patterns only. Availability failures (missing optional
// stores, transient read errors) never refuse — only integrity loss does.
func strictRuleBundleIntegrityError(cfg *config.Config, result *rules.LoadResult) error {
	return rules.StrictIntegrityError(cfg, result)
}

func reportReloadRuleBundleResult(stderr io.Writer, logger ruleBundleAuditLogger, cfg *config.Config, result *rules.LoadResult) {
	if result == nil {
		return
	}
	for _, e := range result.Errors {
		class := e.ClassOrDefault()
		_, _ = fmt.Fprintf(stderr, "WARNING: config reload: rule bundle %s degraded (%s): %s\n", e.Name, class, e.Reason)
		logger.LogRuleBundleDegraded(audit.RuleBundleDegradedEvent{
			Bundle:        e.Name,
			FailureClass:  string(class),
			Reason:        e.Reason,
			Phase:         ruleBundlePhaseReload,
			Outcome:       ruleBundleOutcomeDegraded,
			Severity:      config.SeverityWarn,
			AllowDegraded: cfg.Rules.AllowDegraded,
		})
	}
	for _, w := range result.Warnings {
		_, _ = fmt.Fprintf(stderr, "WARNING: config reload: %s\n", w)
	}
	if result.Degraded {
		names := result.DegradedBundleNames()
		_, _ = fmt.Fprintf(stderr, "WARNING: config reload: DEGRADED — %d rule bundle(s) unavailable: %s\n", len(names), strings.Join(names, ", "))
	}
}

type ruleBundleAuditLogger interface {
	LogRuleBundleDegraded(audit.RuleBundleDegradedEvent)
}

func applyDegradedRuleBundleState(cfg *config.Config, names []string) {
	if cfg == nil {
		return
	}
	copied := append([]string(nil), names...)
	sort.Strings(copied)
	cfg.Rules.DegradedBundles = copied
}

func publishDegradedRuleBundleMetrics(m ruleBundleMetrics, cfg *config.Config) {
	if m == nil || cfg == nil {
		return
	}
	m.SetRuleBundlesDegraded(cfg.Rules.DegradedBundles)
}

type ruleBundleMetrics interface {
	SetRuleBundlesDegraded(names []string)
}

type bundleCoverageDrop struct {
	Name       string
	DLP        int
	Response   int
	ToolPoison int
}

func (d bundleCoverageDrop) Total() int {
	return d.DLP + d.Response + d.ToolPoison
}

func (d bundleCoverageDrop) Reason() string {
	var parts []string
	if d.DLP > 0 {
		parts = append(parts, fmt.Sprintf("dlp=%d", d.DLP))
	}
	if d.Response > 0 {
		parts = append(parts, fmt.Sprintf("response=%d", d.Response))
	}
	if d.ToolPoison > 0 {
		parts = append(parts, fmt.Sprintf("tool_poison=%d", d.ToolPoison))
	}
	return "clean bundle removal dropped live patterns: " + strings.Join(parts, ", ")
}

// filterInertWordingWarning drops the phrase-setting downgrade when no phrase
// rule was running: with nothing to weaken, strict mode must not refuse it.
func filterInertWordingWarning(oldCfg, newCfg *config.Config, oldToolPoison []*tools.ExtraPoisonPattern, warnings []config.ReloadWarning) []config.ReloadWarning {
	if oldCfg.BuiltInLanguageMode() != config.ActionAllow || (oldCfg.ResponseScanning.Enabled && len(oldCfg.ResponseScanning.Patterns) > 0) || len(oldToolPoison) > 0 ||
		newCfg.OperatorLanguageMode() == oldCfg.OperatorLanguageMode() {
		return warnings
	}
	return slices.DeleteFunc(slices.Clone(warnings), func(w config.ReloadWarning) bool { return w.Field == "prompt_injection_detection" })
}

// filterRevokedRulesSignerPinWarnings refines rules.trusted_keys pin-removal
// warnings using the runtime's embedded keyring so revoking a compromised
// third-party signer succeeds on strict reload while dropping a pin on any
// still-trusted explicit or embedded signer remains blocked.
func filterRevokedRulesSignerPinWarnings(oldCfg, newCfg *config.Config, warnings []config.ReloadWarning) []config.ReloadWarning {
	if !newCfg.Rules.TrustEmbeddedKeys {
		return warnings
	}
	exact := config.RulesTrustPinRemovalWarnings(oldCfg.Rules, newCfg.Rules, func(pubKeyHex string) bool {
		for _, k := range rules.EmbeddedKeyring() {
			if rules.KeyFingerprint(k) == pubKeyHex {
				return true
			}
		}
		return false
	})
	out := slices.DeleteFunc(slices.Clone(warnings), func(w config.ReloadWarning) bool {
		return w.Field == "rules.trusted_keys"
	})
	return append(out, exact...)
}

// runningBundleToolRules returns the bundle tool rules in use. Only the MCP
// listener scans tool definitions here, and only while tool scanning is on.
func (s *Server) runningBundleToolRules(cfg *config.Config) []*tools.ExtraPoisonPattern {
	if !s.hasMCPListen || !cfg.MCPToolScanning.Enabled {
		return nil
	}
	return s.currentMCPToolExtraPoison()
}

// bundlePhraseRulesToKeep returns the phrase rules a reload must not lose to a
// missing or broken bundle. When the new config turns the built-in phrase rules
// off, those in official bundles stop too. The setting did that, not the
// bundle, and config.ValidateReload reports it.
func bundlePhraseRulesToKeep(oldCfg, newCfg *config.Config, oldToolPoison []*tools.ExtraPoisonPattern) ([]config.ResponseScanPattern, []*tools.ExtraPoisonPattern) {
	response := oldCfg.ResponseScanning.Patterns
	if newCfg.BuiltInLanguageMode() != config.ActionAllow {
		return response, oldToolPoison
	}
	return slices.DeleteFunc(slices.Clone(response), func(p config.ResponseScanPattern) bool { return rules.IsOfficialBundle(p.Bundle) }),
		slices.DeleteFunc(slices.Clone(oldToolPoison), func(p *tools.ExtraPoisonPattern) bool { return p != nil && rules.IsOfficialBundle(p.Bundle) })
}

func cleanBundleCoverageDrops(oldCfg, newCfg *config.Config, oldToolPoison []*tools.ExtraPoisonPattern, newToolPoison []rules.CompiledToolPoisonRule) []bundleCoverageDrop {
	if oldCfg == nil || newCfg == nil {
		return nil
	}
	oldResponse, oldToolPoison := bundlePhraseRulesToKeep(oldCfg, newCfg, oldToolPoison)
	dropsByBundle := make(map[string]*bundleCoverageDrop)
	for _, dropped := range removedBundleDLPPatternDrops(oldCfg.DLP.Patterns, newCfg.DLP.Patterns) {
		drop := coverageDropForBundle(dropsByBundle, dropped.Bundle)
		drop.DLP++
	}
	for _, dropped := range removedBundleResponsePatternDrops(oldResponse, newCfg.ResponseScanning.Patterns) {
		drop := coverageDropForBundle(dropsByBundle, dropped.Bundle)
		drop.Response++
	}
	for _, dropped := range removedBundleToolPoisonPatternDrops(oldToolPoison, rules.ConvertToolPoison(newToolPoison)) {
		drop := coverageDropForBundle(dropsByBundle, dropped.Bundle)
		drop.ToolPoison++
	}
	drops := make([]bundleCoverageDrop, 0, len(dropsByBundle))
	for _, drop := range dropsByBundle {
		drops = append(drops, *drop)
	}
	sort.Slice(drops, func(i, j int) bool {
		return drops[i].Name < drops[j].Name
	})
	return drops
}

func coverageDropForBundle(drops map[string]*bundleCoverageDrop, name string) *bundleCoverageDrop {
	drop := drops[name]
	if drop == nil {
		drop = &bundleCoverageDrop{Name: name}
		drops[name] = drop
	}
	return drop
}

func appendBundleDropNames(base []string, drops []bundleCoverageDrop) []string {
	seen := make(map[string]struct{}, len(base)+len(drops))
	for _, name := range base {
		if name != "" {
			seen[name] = struct{}{}
		}
	}
	for _, drop := range drops {
		if drop.Name != "" {
			seen[drop.Name] = struct{}{}
		}
	}
	names := make([]string, 0, len(seen))
	for name := range seen {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

func bundleCoverageDropSummary(drops []bundleCoverageDrop) string {
	parts := make([]string, 0, len(drops))
	for _, drop := range drops {
		parts = append(parts, fmt.Sprintf("%s dropped %d pattern(s)", drop.Name, drop.Total()))
	}
	return strings.Join(parts, ", ")
}

func filterAllowedRuleBundleCoverageWarnings(oldCfg, newCfg *config.Config, warnings []config.ReloadWarning) []config.ReloadWarning {
	if len(warnings) == 0 {
		return warnings
	}
	dlpBundleOnly := removedOrWeakenedDLPIsBundleOnly(oldCfg.DLP.Patterns, newCfg.DLP.Patterns)
	responseBundleOnly := removedOrWeakenedResponseIsBundleOnly(oldCfg.ResponseScanning.Patterns, newCfg.ResponseScanning.Patterns)
	filtered := make([]config.ReloadWarning, 0, len(warnings))
	for _, w := range warnings {
		switch w.Field {
		case "dlp.patterns":
			if dlpBundleOnly {
				continue
			}
		case "sentry":
			if dlpBundleOnly && strings.Contains(w.Message, "DLP patterns changed") {
				continue
			}
		case "response_scanning.patterns":
			if responseBundleOnly {
				continue
			}
		}
		filtered = append(filtered, w)
	}
	return filtered
}

func removedOrWeakenedDLPIsBundleOnly(old, updated []config.DLPPattern) bool {
	updatedByName := make(map[string]config.DLPPattern, len(updated))
	for _, p := range updated {
		updatedByName[p.Name] = p
	}
	var bundleOnlyChange, nonBundleChange bool
	for _, p := range old {
		updatedPattern, ok := updatedByName[p.Name]
		if ok && dlpPatternCoverageIdentity(updatedPattern) == dlpPatternCoverageIdentity(p) {
			continue
		}
		if p.Bundle == "" {
			nonBundleChange = true
			continue
		}
		bundleOnlyChange = true
	}
	return bundleOnlyChange && !nonBundleChange
}

func removedOrWeakenedResponseIsBundleOnly(old, updated []config.ResponseScanPattern) bool {
	updatedByName := make(map[string]config.ResponseScanPattern, len(updated))
	for _, p := range updated {
		updatedByName[p.Name] = p
	}
	var bundleOnlyChange, nonBundleChange bool
	for _, p := range old {
		updatedPattern, ok := updatedByName[p.Name]
		if ok && responsePatternCoverageIdentity(updatedPattern) == responsePatternCoverageIdentity(p) {
			continue
		}
		if p.Bundle == "" {
			nonBundleChange = true
			continue
		}
		bundleOnlyChange = true
	}
	return bundleOnlyChange && !nonBundleChange
}

func dlpPatternCoverageIdentity(p config.DLPPattern) string {
	return p.Regex + "\x00" + dlpPatternEnforcementIdentity(p) + "\x00" + p.Bundle
}

func responsePatternCoverageIdentity(p config.ResponseScanPattern) string {
	return p.Regex + "\x00" + p.Bundle
}
