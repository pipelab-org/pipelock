//go:build enterprise

// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Elastic-2.0
// Licensed under the Elastic License 2.0. See enterprise/LICENSE.

package enterprise

import (
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"slices"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/edition"
	"github.com/luckyPipewrench/pipelock/internal/license"
	"gopkg.in/yaml.v3"
)

// canonicalizeAddr normalizes a listen address so equivalent forms collide.
// All "bind all interfaces" forms (empty host, "0.0.0.0", "::") are treated
// as equivalent because on dual-stack Linux, [::] grabs IPv4 too, causing
// EADDRINUSE. Loopback addresses (127.0.0.1, ::1) stay distinct.
// Non-canonical IP representations (e.g. [0000::1]) are normalized via
// net.ParseIP so string comparison catches them.
func canonicalizeAddr(addr string) string {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return addr // invalid; let downstream validation catch it
	}
	if host == "" {
		return net.JoinHostPort("0.0.0.0", port)
	}
	ip := net.ParseIP(host)
	if ip != nil && ip.IsUnspecified() {
		// All unspecified addresses (0.0.0.0, ::, ::ffff:0.0.0.0) collapse
		// to a single form so they collide in the reserved map.
		return net.JoinHostPort("0.0.0.0", port)
	}
	if ip != nil {
		// Normalize parsed IP to canonical string (e.g. 0000::1 -> ::1).
		return net.JoinHostPort(ip.String(), port)
	}
	return net.JoinHostPort(host, port)
}

// wildcardPortConflict checks whether a canonicalized address conflicts with
// any existing reserved address via wildcard-vs-specific binding. On Linux,
// binding 0.0.0.0:PORT grabs all interfaces including loopback, so a
// subsequent 127.0.0.1:PORT would fail with EADDRINUSE.
// Returns the source label of the conflicting address, or "" if no conflict.
func wildcardPortConflict(canon string, reserved map[string]string) string {
	host, port, err := net.SplitHostPort(canon)
	if err != nil {
		return ""
	}
	ip := net.ParseIP(host)
	isWildcard := ip != nil && ip.IsUnspecified()

	for existingCanon, source := range reserved {
		existingHost, existingPort, err2 := net.SplitHostPort(existingCanon)
		if err2 != nil || existingPort != port {
			continue
		}
		existingIP := net.ParseIP(existingHost)
		existingIsWildcard := existingIP != nil && existingIP.IsUnspecified()

		// Same port, one side wildcard and the other specific: conflict.
		if isWildcard != existingIsWildcard {
			return source
		}
	}
	return ""
}

// ValidateAgents validates agent profiles in config. This is the implementation
// behind edition.ValidateAgentsFunc. Called during config.Validate().
func ValidateAgents(cfg *config.Config) error {
	if len(cfg.Agents) == 0 {
		return nil
	}

	// Collect all reserved addresses for collision detection.
	// Addresses are canonicalized so ":8888" and "0.0.0.0:8888" collide.
	reserved := make(map[string]string)
	reserved[canonicalizeAddr(cfg.FetchProxy.Listen)] = "fetch_proxy.listen"
	if cfg.MetricsListen != "" {
		reserved[canonicalizeAddr(cfg.MetricsListen)] = "metrics_listen"
	}
	if cfg.KillSwitch.APIListen != "" {
		reserved[canonicalizeAddr(cfg.KillSwitch.APIListen)] = "kill_switch.api_listen"
	}

	// Track parsed CIDRs for cross-agent containment-based overlap detection.
	type cidrOwner struct {
		network *net.IPNet
		agent   string
		label   string
	}
	var cidrNets []cidrOwner

	// Sort agent names for deterministic validation order.
	agentNames := make([]string, 0, len(cfg.Agents))
	for name := range cfg.Agents {
		agentNames = append(agentNames, name)
	}
	slices.Sort(agentNames)

	for _, name := range agentNames {
		profile := cfg.Agents[name]

		// Validate name against the request-side sanitizer. Names that
		// would be rewritten by ExtractAgent silently fall back to
		// _default at runtime; reject them at config load instead.
		if name != edition.ProfileDefault {
			if err := edition.ValidateAgentName(name); err != nil {
				return err
			}
		}

		// Validate mode if set.
		if profile.Mode != "" {
			switch profile.Mode {
			case config.ModeStrict, config.ModeBalanced, config.ModeAudit:
				// valid
			default:
				return fmt.Errorf("agent %q: invalid mode %q: must be strict, balanced, or audit", name, profile.Mode)
			}
		}

		// Validate listeners: no duplicates, valid format.
		for _, addr := range profile.Listeners {
			if _, _, err := net.SplitHostPort(addr); err != nil {
				return fmt.Errorf("agent %q: invalid listener address %q: %w", name, addr, err)
			}
			canon := canonicalizeAddr(addr)
			if source, exists := reserved[canon]; exists {
				return fmt.Errorf("agent %q: listener %q collides with %s", name, addr, source)
			}
			// Wildcard-vs-specific port conflict: on Linux, 0.0.0.0:P
			// binds all interfaces including loopback, so 127.0.0.1:P
			// would EADDRINUSE. Detect both directions.
			if source := wildcardPortConflict(canon, reserved); source != "" {
				return fmt.Errorf("agent %q: listener %q collides with %s (wildcard binds all interfaces)", name, addr, source)
			}
			reserved[canon] = fmt.Sprintf("agent %q listener", name)
		}

		// Validate DLP patterns in agent profile.
		if profile.DLP != nil {
			for _, p := range profile.DLP.Patterns {
				if err := p.Validate(); err != nil {
					return fmt.Errorf("agent %q: %w", name, err)
				}
			}
		}

		// Validate source CIDRs: parseable and non-overlapping across agents.
		for _, cidr := range profile.SourceCIDRs {
			_, network, err := net.ParseCIDR(cidr)
			if err != nil {
				return fmt.Errorf("agent %q: invalid source_cidrs entry %q: %w", name, cidr, err)
			}
			for _, prev := range cidrNets {
				if prev.agent == name {
					continue // same agent, overlap is harmless
				}
				if prev.network.Contains(network.IP) || network.Contains(prev.network.IP) {
					return fmt.Errorf("agent %q: source_cidrs %q overlaps with %s", name, cidr, prev.label)
				}
			}
			cidrNets = append(cidrNets, cidrOwner{network: network, agent: name, label: fmt.Sprintf("agent %q source_cidrs", name)})
		}

		// Validate budget fields are non-negative.
		if profile.Budget.MaxRequestsPerSession < 0 {
			return fmt.Errorf("agent %q: budget.max_requests_per_session must be >= 0", name)
		}
		if profile.Budget.MaxBytesPerSession < 0 {
			return fmt.Errorf("agent %q: budget.max_bytes_per_session must be >= 0", name)
		}
		if profile.Budget.MaxUniqueDomainsPerSession < 0 {
			return fmt.Errorf("agent %q: budget.max_unique_domains_per_session must be >= 0", name)
		}
		if profile.Budget.WindowMinutes < 0 {
			return fmt.Errorf("agent %q: budget.window_minutes must be >= 0", name)
		}

		// Validate rate limit fields are non-negative.
		if profile.RateLimit != nil {
			if profile.RateLimit.MaxRequestsPerMinute < 0 {
				return fmt.Errorf("agent %q: rate_limit.max_requests_per_minute must be >= 0", name)
			}
			if profile.RateLimit.MaxDataPerMinute < 0 {
				return fmt.Errorf("agent %q: rate_limit.max_data_per_minute must be >= 0", name)
			}
		}

		// Validate trusted_domains in agent profile (same rules as top-level).
		if err := config.ValidateTrustedDomains(profile.TrustedDomains, fmt.Sprintf("agent %q trusted_domains", name)); err != nil {
			return err
		}

		// A per-agent api_allowlist REPLACES the base list rather than merging
		// into it, so it never passed through the top-level check. In strict
		// mode this list decides what may leave at all, so both failure
		// directions matter: a value that folds into a different host is an
		// egress grant the operator never wrote, and a malformed one matches
		// nothing and denies traffic they meant to permit. Breadth is
		// deliberately not judged here.
		if err := config.ValidateHostGrantList(profile.APIAllowlist, fmt.Sprintf("agent %q api_allowlist", name)); err != nil {
			return err
		}

		// Validate sandbox filesystem paths (reject empty entries).
		if profile.Sandbox != nil && profile.Sandbox.FS != nil {
			for _, p := range profile.Sandbox.FS.AllowRead {
				if p == "" {
					return fmt.Errorf("agent %q: sandbox filesystem allow_read contains empty path", name)
				}
			}
			for _, p := range profile.Sandbox.FS.AllowWrite {
				if p == "" {
					return fmt.Errorf("agent %q: sandbox filesystem allow_write contains empty path", name)
				}
			}
		}
	}

	return nil
}

// EnforceLicenseGate verifies the license_key using Ed25519 signature
// verification. If the license is missing, invalid, expired, or lacks the
// "agents" feature, named agent profiles are disabled with a warning.
//
// The _default profile is exempted: it represents single-agent config
// customization (mode, allowlist overrides) which works without a license.
//
// This is the implementation behind edition.EnforceLicenseGateFunc.
func EnforceLicenseGate(c *config.Config) {
	if len(c.Agents) == 0 {
		return
	}

	// Check if there are any non-default agent profiles.
	hasNonDefault := false
	for name := range c.Agents {
		if name != "_default" {
			hasNonDefault = true
			break
		}
	}
	if !hasNonDefault {
		return
	}

	if c.LicenseKey == "" {
		_, _ = fmt.Fprintf(os.Stderr, "WARNING: agents: section requires a license key. "+
			"Multi-agent profiles disabled. Single-agent protection is active.\n"+
			"Get a license key at https://pipelab.org/pricing\n")
		stripNamedAgents(c, "no license key is configured")
		return
	}

	// Resolve public key: embedded build-time key > config field.
	pubKey := resolvePublicKey(c)
	if pubKey == nil {
		_, _ = fmt.Fprintf(os.Stderr, "WARNING: no license public key available. "+
			"Set license_public_key in config or build with embedded key.\n"+
			"Multi-agent profiles disabled.\n")
		stripNamedAgents(c, "no license public key is available")
		return
	}

	crl, crlLoaded, err := loadLicenseCRL(c, pubKey)
	if err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "WARNING: license CRL validation failed: %v\n"+
			"Multi-agent profiles disabled. Single-agent protection is active.\n", err)
		stripNamedAgents(c, fmt.Sprintf("license CRL validation failed: %v", err))
		return
	}
	if c.LicenseIntermediateLoadError != "" {
		_, _ = fmt.Fprintf(os.Stderr, "WARNING: license intermediate validation failed: %s\n"+
			"Multi-agent profiles disabled. Single-agent protection is active.\n", c.LicenseIntermediateLoadError)
		stripNamedAgents(c, "license intermediate validation failed: "+c.LicenseIntermediateLoadError)
		return
	}

	// Verify the license token signature, expiration, optional intermediate
	// chain, require-intermediate mode, and revocation status. The CRL was
	// already loaded above (with freshness handled by loadLicenseCRL); pass it
	// through VerifyOptions so require mode is honoured here too.
	lic, err := license.VerifyTokenWithOptions(c.LicenseKey, license.VerifyOptions{
		Intermediate:        c.LicenseIntermediateCert,
		RequireIntermediate: c.LicenseRequireIntermediateResolved,
		CRL:                 crl,
		RootPub:             pubKey,
		Now:                 time.Now(),
		MaxAge:              c.LicenseCRLMaxAgeResolved,
	})
	if err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "WARNING: license verification failed: %v\n"+
			"Multi-agent profiles disabled. Single-agent protection is active.\n", err)
		if crlLoaded && errors.Is(err, license.ErrLicenseRevoked) {
			c.LicenseRevoked = true
			if revoked, ok := crl.RevocationFor(lic.ID); ok {
				c.LicenseID = lic.ID
				c.LicenseRevocationReason = revoked.Reason
			}
		}
		stripNamedAgents(c, fmt.Sprintf("license verification failed: %v", err))
		return
	}

	// Check that the license includes the "agents" feature.
	if !lic.HasFeature(license.FeatureAgents) {
		_, _ = fmt.Fprintf(os.Stderr, "WARNING: license %s does not include the 'agents' feature.\n"+
			"Multi-agent profiles disabled.\n", lic.ID)
		stripNamedAgents(c, fmt.Sprintf("license %s does not include the agents feature", lic.ID))
		return
	}

	// Store verified claims for runtime enforcement and expiry warnings.
	// A zero expiry means perpetual.
	c.LicenseExpiresAt = lic.ExpiresAt
	c.LicenseIssuedAt = lic.IssuedAt
	c.LicenseTier = lic.Tier
	c.LicenseID = lic.ID
	c.LicenseAgentsFeature = true
	if crlLoaded {
		c.LicenseCRLExpiresAt = crl.Payload.ExpiresAt
		c.LicenseCRLSHA256 = crl.SHA256
	}
}

func loadLicenseCRL(c *config.Config, pubKey ed25519.PublicKey) (*license.CRL, bool, error) {
	require := c.LicenseRequireIntermediateResolved
	if c.LicenseCRLFile == "" {
		if require {
			// Under require-intermediate a CRL is the revocation floor; without
			// one a revoked intermediate could be re-validated. Fail closed (the
			// caller strips named agents, free single-agent protection survives).
			return nil, true, errors.New("license_require_intermediate is on but no license_crl_file is configured (a signed CRL is required)")
		}
		return nil, false, nil
	}
	// Freshness (IssuedAt-age) is enforced only under require mode, matching the
	// resolver: a stale-but-unexpired CRL is a compromise-response gap that
	// require mode must close.
	var crl license.CRL
	var err error
	if require {
		crl, err = license.LoadAndVerifyCRLMonotonicFresh(c.LicenseCRLFile, pubKey, time.Now(), c.LicenseCRLMaxAgeResolved)
	} else {
		crl, err = license.LoadAndVerifyCRLMonotonic(c.LicenseCRLFile, pubKey, time.Now())
	}
	if err != nil {
		return nil, true, err
	}
	return &crl, true, nil
}

// stripNamedAgents removes all agent profiles except _default.
// The _default profile provides single-agent protection (free tier)
// and must survive license gate rejection. It records each removed
// profile's listeners and the reason, so a setting that refers to a
// removed profile can be refused with the license cause rather than as
// an undeclared reference.
func stripNamedAgents(c *config.Config, reason string) {
	c.LicenseAgentsFeature = false
	disabled := make(map[string][]string, len(c.Agents))
	for name, profile := range c.Agents {
		if name == "_default" {
			continue
		}
		disabled[name] = append([]string(nil), profile.Listeners...)
	}
	c.LicenseDisabledAgents = disabled
	c.LicenseDisabledReason = reason
	def, hasDefault := c.Agents["_default"]
	if hasDefault {
		c.Agents = map[string]config.AgentProfile{"_default": def}
	} else {
		c.Agents = nil
	}
}

// resolvePublicKey returns the Ed25519 public key for license verification.
// Priority: embedded build-time key > config field.
// The embedded key (set via ldflags in official releases) always wins to
// prevent users from supplying their own public key to self-sign licenses.
func resolvePublicKey(c *config.Config) ed25519.PublicKey {
	if key := license.EmbeddedPublicKey(); key != nil {
		return key
	}
	if c.LicensePublicKey != "" {
		keyBytes, err := hex.DecodeString(c.LicensePublicKey)
		if err == nil && len(keyBytes) == ed25519.PublicKeySize {
			return ed25519.PublicKey(keyBytes)
		}
	}
	return nil
}

// MergeAgentProfile creates a new Config by deep-merging profile overrides
// into a deep copy of the base config. The base config is not modified.
// A nil profile adds no overrides. The YAML round-trip still strips compiled
// audience hosts, and the restore below puts those hosts back.
//
// This is the implementation behind edition.MergeAgentProfileFunc.
func MergeAgentProfile(base *config.Config, profile *config.AgentProfile) (*config.Config, error) {
	merged, err := deepCopyConfig(base)
	if err != nil {
		return nil, err
	}

	if profile == nil {
		profile = &config.AgentProfile{}
	}
	// The YAML round-trip drops per-pattern runtime provenance such as Bundle
	// and BuiltInCreditCard. Start from the base patterns themselves so each
	// keeps the provenance the loader derived for it.
	merged.DLP.Patterns = config.CloneDLPPatterns(base.DLP.Patterns)

	if profile.Mode != "" {
		merged.Mode = profile.Mode
	}
	if profile.Enforce != nil {
		merged.Enforce = profile.Enforce
	}
	if profile.APIAllowlist != nil {
		merged.APIAllowlist = profile.APIAllowlist // replace
	}
	if profile.TrustedDomains != nil {
		merged.TrustedDomains = profile.TrustedDomains // replace
	}
	if profile.RateLimit != nil {
		// Wholesale replacement: setting rate_limit on an agent replaces
		// both fields, so explicit zero means "unlimited" (no inherited limit).
		merged.FetchProxy.Monitoring.MaxReqPerMinute = profile.RateLimit.MaxRequestsPerMinute
		merged.FetchProxy.Monitoring.MaxDataPerMinute = profile.RateLimit.MaxDataPerMinute
	}
	if profile.DLP != nil {
		includeDefaults := profile.DLP.IncludeDefaults == nil || *profile.DLP.IncludeDefaults
		// Profile patterns earn built-in card provenance only as exact shipped
		// copies, and only when both the profile and the base keep defaults.
		profilePatterns := config.CloneDLPPatterns(profile.DLP.Patterns)
		profileDefaults := includeDefaults && (merged.DLP.IncludeDefaults == nil || *merged.DLP.IncludeDefaults)
		config.RestoreBuiltInCreditCard(&profileDefaults, profilePatterns)
		if includeDefaults {
			// Build a set of agent pattern names for dedup.
			agentNames := make(map[string]struct{}, len(profile.DLP.Patterns))
			for _, p := range profile.DLP.Patterns {
				agentNames[p.Name] = struct{}{}
			}
			// Keep base patterns that aren't overridden by agent.
			filtered := make([]config.DLPPattern, 0, len(merged.DLP.Patterns))
			for _, p := range merged.DLP.Patterns {
				if _, overridden := agentNames[p.Name]; !overridden {
					filtered = append(filtered, p)
				}
			}
			merged.DLP.Patterns = append(filtered, profilePatterns...)
		} else {
			merged.DLP.Patterns = profilePatterns
		}
	}
	if profile.SessionProfiling != nil {
		// Wholesale replacement: agent values unconditionally override all
		// per-agent fields (even zero values win). Global-only fields
		// (MaxSessions, SessionTTLMinutes, CleanupIntervalSeconds) are
		// preserved from the base config.
		merged.SessionProfiling.DomainBurst = profile.SessionProfiling.DomainBurst
		merged.SessionProfiling.AnomalyAction = profile.SessionProfiling.AnomalyAction
	}
	if profile.MCPToolPolicy != nil {
		if err := profile.MCPToolPolicy.ValidateNoCallerSelectors("agent profile mcp_tool_policy"); err != nil {
			return nil, err
		}
		// Wholesale replacement: setting mcp_tool_policy on an agent
		// replaces the entire base section, consistent with rate_limit
		// and session_profiling behavior.
		merged.MCPToolPolicy = *profile.MCPToolPolicy
	}

	if profile.Sandbox != nil {
		// Selective merge: override non-nil fields, append filesystem paths.
		if profile.Sandbox.Enabled != nil {
			merged.Sandbox.Enabled = *profile.Sandbox.Enabled
		}
		if profile.Sandbox.Strict != nil {
			merged.Sandbox.Strict = *profile.Sandbox.Strict
		}
		if profile.Sandbox.BestEffort != nil {
			merged.Sandbox.BestEffort = *profile.Sandbox.BestEffort
			// The authorization travels with the override that enables it.
			// Validation already required both fields when the profile sets
			// best_effort: true; when it sets false, the top-level reason and
			// expiry describe an override this agent no longer has.
			merged.Sandbox.BestEffortReason = profile.Sandbox.BestEffortReason
			merged.Sandbox.BestEffortExpiry = profile.Sandbox.BestEffortExpiry
		}
		if profile.Sandbox.Workspace != "" {
			merged.Sandbox.Workspace = profile.Sandbox.Workspace
		}
		if profile.Sandbox.FS != nil {
			// Append per-agent paths to the base policy (never replace).
			if merged.Sandbox.FS == nil {
				merged.Sandbox.FS = &config.SandboxFilesystem{}
			}
			merged.Sandbox.FS.AllowRead = append(merged.Sandbox.FS.AllowRead, profile.Sandbox.FS.AllowRead...)
			merged.Sandbox.FS.AllowWrite = append(merged.Sandbox.FS.AllowWrite, profile.Sandbox.FS.AllowWrite...)
		}
	}

	// Profile patterns arrive without yaml-excluded audience metadata. Restore
	// exact shipped pattern identities after every profile merge; custom
	// same-name patterns remain ineligible. Built-in card provenance was set
	// per origin above and is not re-derived here, so a bundle rule or a
	// profile that opts out of defaults cannot gain it.
	merged.DLP.Patterns = config.CloneDLPPatterns(merged.DLP.Patterns)
	config.RestoreBuiltInCredentialAudienceHosts(merged.DLP.Patterns)

	return merged, nil
}

// ValidateMergedAgent validates a merged agent config.
func ValidateMergedAgent(name string, cfg *config.Config) error {
	for _, p := range cfg.DLP.Patterns {
		if err := p.Validate(); err != nil {
			return fmt.Errorf("agent %q scanner: %w", name, err)
		}
	}
	// Validate trusted_domains inherited or overridden by the agent profile.
	if err := config.ValidateTrustedDomains(cfg.TrustedDomains, fmt.Sprintf("agent %q trusted_domains", name)); err != nil {
		return err
	}
	if cfg.Mode == config.ModeStrict && len(cfg.APIAllowlist) == 0 {
		return fmt.Errorf("agent %q: strict mode requires at least one domain in api_allowlist", name)
	}
	if cfg.SessionProfiling.Enabled && cfg.SessionProfiling.AnomalyAction != "" {
		validActions := map[string]bool{config.ActionBlock: true, config.ActionWarn: true}
		if !validActions[cfg.SessionProfiling.AnomalyAction] {
			return fmt.Errorf("agent %q: session_profiling.anomaly_action must be %q or %q, got %q", name, config.ActionBlock, config.ActionWarn, cfg.SessionProfiling.AnomalyAction)
		}
	}
	if cfg.MCPToolPolicy.Enabled && cfg.MCPToolPolicy.Action != "" {
		validActions := map[string]bool{
			config.ActionBlock:    true,
			config.ActionWarn:     true,
			config.ActionRedirect: true,
			config.ActionDefer:    cfg.Defer.Enabled,
		}
		if !validActions[cfg.MCPToolPolicy.Action] {
			if cfg.MCPToolPolicy.Action == config.ActionDefer {
				return fmt.Errorf("agent %q: mcp_tool_policy.action %q requires defer.enabled: true", name, config.ActionDefer)
			}
			return fmt.Errorf("agent %q: mcp_tool_policy.action must be %q, %q, %q, or %q, got %q", name, config.ActionBlock, config.ActionWarn, config.ActionRedirect, config.ActionDefer, cfg.MCPToolPolicy.Action)
		}
	}
	// Validate redirect profiles and rule references in agent policy.
	if cfg.MCPToolPolicy.Enabled {
		for pname, profile := range cfg.MCPToolPolicy.RedirectProfiles {
			if len(profile.Exec) == 0 || profile.Exec[0] == "" {
				return fmt.Errorf("agent %q: redirect_profile %q has empty exec", name, pname)
			}
		}
		for _, r := range cfg.MCPToolPolicy.Rules {
			effectiveAction := r.Action
			if effectiveAction == "" {
				effectiveAction = cfg.MCPToolPolicy.Action
			}
			if effectiveAction == config.ActionRedirect {
				if r.RedirectProfile == "" {
					return fmt.Errorf("agent %q: mcp_tool_policy rule %q has action=redirect but no redirect_profile", name, r.Name)
				}
				if _, ok := cfg.MCPToolPolicy.RedirectProfiles[r.RedirectProfile]; !ok {
					return fmt.Errorf("agent %q: mcp_tool_policy rule %q references unknown redirect_profile %q", name, r.Name, r.RedirectProfile)
				}
			}
		}
	}
	return nil
}

// deepCopyConfig creates an independent deep copy of a Config via
// YAML round-trip. This ensures no shared pointers between base and merged.
func deepCopyConfig(cfg *config.Config) (*config.Config, error) {
	licenseIntermediateCert := append([]byte(nil), cfg.LicenseIntermediateCert...)
	licenseIntermediateLoadError := cfg.LicenseIntermediateLoadError

	data, err := yaml.Marshal(cfg)
	if err != nil {
		return nil, fmt.Errorf("deep copy marshal: %w", err)
	}
	var out config.Config
	if err := yaml.Unmarshal(data, &out); err != nil {
		return nil, fmt.Errorf("deep copy unmarshal: %w", err)
	}
	out.LicenseIntermediateCert = licenseIntermediateCert
	out.LicenseIntermediateLoadError = licenseIntermediateLoadError
	// The internal YAML copy does not run the config loader to recover
	// action-only built-in policy intent from the omitted enabled field.
	out.MCPToolPolicy.BuiltInRules = cfg.MCPToolPolicy.BuiltInRules
	out.CopyMCPCompatibilityWarningsFrom(cfg)
	out.CopyScannerExceptionDiagnosticsFrom(cfg)
	// LicenseAgentsFeature is a runtime-derived bit (yaml:"-"), so the
	// marshal/unmarshal round-trip above drops it. It must be preserved or the
	// per-agent scanner built from the merged config would treat a licensed
	// named agent as unlicensed and silently ignore its allowed_addresses.
	out.LicenseAgentsFeature = cfg.LicenseAgentsFeature
	return &out, nil
}
