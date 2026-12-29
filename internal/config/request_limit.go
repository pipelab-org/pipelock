// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"

	"gopkg.in/yaml.v3"
)

// RequestLimit is the per-site, per-minute request limit. A positive value is
// the limit. Zero means the setting was omitted, null or 0 and takes the
// default. NoRequestLimit is an operator's explicit choice to have no limit.
type RequestLimit int

const (
	// DefaultRequestLimit applies when the setting is omitted, null or 0.
	DefaultRequestLimit RequestLimit = 60
	// NoRequestLimit is the parsed form of `unlimited`.
	NoRequestLimit RequestLimit = -1

	requestLimitUnlimited = "unlimited"
	requestLimitField     = "fetch_proxy.monitoring.max_requests_per_minute"
)

var errRequestLimit = errors.New(requestLimitField + " must be a whole number of requests, 0 for the default, or " + requestLimitUnlimited)

// Limited reports whether the value caps requests.
func (l RequestLimit) Limited() bool { return l > 0 }

// String renders the value the way an operator writes it.
func (l RequestLimit) String() string {
	if l.Limited() {
		return strconv.Itoa(int(l))
	}
	return requestLimitUnlimited
}

// UnmarshalYAML accepts a non-negative whole number, null/blank, or `unlimited`.
// Mistyped tags and negative numbers are refused so none can silently become
// "no limit" or the default. A number written with a fraction or an exponent
// keeps the whole part, as it did when this field was a plain integer.
func (l *RequestLimit) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind != yaml.ScalarNode {
		return fmt.Errorf("line %d: %w", node.Line, errRequestLimit)
	}
	switch node.ShortTag() {
	case "!!null":
		*l = 0
		return nil
	case "!!str":
		if node.Value == requestLimitUnlimited {
			*l = NoRequestLimit
			return nil
		}
		return fmt.Errorf("line %d: %w", node.Line, errRequestLimit)
	case "!!int", "!!float":
		var n int
		if err := node.Decode(&n); err != nil || node.Value[0] == '-' {
			return fmt.Errorf("line %d: %w", node.Line, errRequestLimit)
		}
		// yaml.v3 can convert a positive float at the integer boundary to a
		// negative int. The previous field took the default in that case.
		// Keep that numeric compatibility without accepting negative input.
		if n < 0 {
			n = 0
		}
		*l = RequestLimit(n)
		return nil
	default:
		return fmt.Errorf("line %d: %w", node.Line, errRequestLimit)
	}
}

// MarshalYAML keeps `unlimited` readable by UnmarshalYAML, so a config that is
// copied through YAML keeps the operator's choice.
func (l RequestLimit) MarshalYAML() (any, error) {
	if l == NoRequestLimit {
		return requestLimitUnlimited, nil
	}
	return int(l), nil
}

// MarshalJSON encodes `unlimited` as a JSON string and numeric limits as JSON
// integers so canonical hashing and JSON consumers never expose the internal -1
// sentinel while preserving existing numeric hashes.
func (l RequestLimit) MarshalJSON() ([]byte, error) {
	if l == NoRequestLimit {
		return []byte(`"` + requestLimitUnlimited + `"`), nil
	}
	return []byte(strconv.Itoa(int(l))), nil
}

// UnmarshalJSON accepts a non-negative whole number, null, or "unlimited".
// Negative numbers, floats, and other types are refused.
func (l *RequestLimit) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if bytes.Equal(trimmed, []byte("null")) {
		*l = 0
		return nil
	}
	if len(trimmed) > 0 && trimmed[0] == '"' {
		var s string
		if err := json.Unmarshal(trimmed, &s); err != nil || s != requestLimitUnlimited {
			return errRequestLimit
		}
		*l = NoRequestLimit
		return nil
	}
	n, err := strconv.Atoi(string(trimmed))
	if err != nil || n < 0 {
		return errRequestLimit
	}
	*l = RequestLimit(n)
	return nil
}

// AgentLimits returns the per-minute limits that apply to a named agent. A
// profile's rate_limit block replaces both limits; without one the agent uses
// the base limits. An unknown name uses `_default` when that profile exists.
func (c *Config) AgentLimits(name string) (requests RequestLimit, dataBytes int) {
	profile, ok := c.Agents[name]
	if !ok {
		profile, ok = c.Agents["_default"]
	}
	if !ok || profile.RateLimit == nil {
		return c.FetchProxy.Monitoring.MaxReqPerMinute, c.FetchProxy.Monitoring.MaxDataPerMinute
	}
	return RequestLimit(profile.RateLimit.MaxRequestsPerMinute), profile.RateLimit.MaxDataPerMinute
}

// ValidateRequestLimit enforces bounds and the strict-mode non-unlimited
// invariant on the config's own request limit. Shared by config validation,
// reload, merged agent validation, and scanner construction.
func (c *Config) ValidateRequestLimit() error {
	if c.FetchProxy.Monitoring.MaxReqPerMinute < NoRequestLimit {
		return errRequestLimit
	}
	return c.validateStrictRequestLimit()
}

// HasStrictAgentInheritingRequestLimit reports whether any configured agent
// profile uses strict mode without its own rate_limit block, meaning setting
// the base request limit to `unlimited` would be refused.
func (c *Config) HasStrictAgentInheritingRequestLimit() bool {
	if c.hasStrictAgentInheritingRequestLimit {
		return true
	}
	for _, profile := range c.Agents {
		if profile.RateLimit == nil && profile.Mode == ModeStrict {
			return true
		}
	}
	return false
}

// ValidateAgentStrictRequestLimits refuses a strict agent profile that would
// inherit `unlimited` from the base setting. Runs both before license gating
// (so unlicensed builds cannot hide an invalid strict profile) and after
// restart-only preservation on reload.
func (c *Config) ValidateAgentStrictRequestLimits() error {
	if c.FetchProxy.Monitoring.MaxReqPerMinute != NoRequestLimit || len(c.Agents) == 0 {
		return nil
	}
	names := make([]string, 0, len(c.Agents))
	for name := range c.Agents {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		profile := c.Agents[name]
		if profile.RateLimit == nil && profile.Mode == ModeStrict {
			return fmt.Errorf("agent %q: strict mode needs a request limit: set rate_limit.max_requests_per_minute, because the base setting is unlimited", name)
		}
	}
	return nil
}

// validateStrictRequestLimit refuses strict mode without a request limit, for a
// mode set in the file or with --mode. A remote bundle that turns strict mode on
// gets the default limit instead; see PreserveConductorBundleLocalRuntimeState.
func (c *Config) validateStrictRequestLimit() error {
	if c.Mode == ModeStrict && c.FetchProxy.Monitoring.MaxReqPerMinute == NoRequestLimit {
		return fmt.Errorf("strict mode needs a request limit: set %s to a number, such as the strict preset's 30", requestLimitField)
	}
	return nil
}

func limitRelaxed(before, after int) bool {
	return before > 0 && (after <= 0 || after > before)
}

func limitText(n int) string {
	if n <= 0 {
		return requestLimitUnlimited
	}
	return strconv.Itoa(n)
}

// rateLimitReloadWarnings reports a raised or removed per-minute limit. Agents
// are compared on the limits that apply to them, so a profile that is removed,
// or that inherits the base, is covered. An agent whose limits move exactly as
// the base does is not repeated.
func rateLimitReloadWarnings(old, updated *Config) []ReloadWarning {
	type limits struct{ requests, data int }
	base := func(c *Config) limits {
		return limits{int(c.FetchProxy.Monitoring.MaxReqPerMinute), c.FetchProxy.Monitoring.MaxDataPerMinute}
	}
	agent := func(c *Config, name string) limits {
		requests, data := c.AgentLimits(name)
		return limits{int(requests), data}
	}
	var warnings []ReloadWarning
	add := func(prefix, requestsField, dataField string, before, after limits) {
		if limitRelaxed(before.requests, after.requests) {
			warnings = append(warnings, advisoryReloadWarning(requestsField,
				fmt.Sprintf("%srequest limit relaxed from %s to %s a minute per site", prefix, limitText(before.requests), limitText(after.requests))))
		}
		if limitRelaxed(before.data, after.data) {
			warnings = append(warnings, advisoryReloadWarning(dataField,
				fmt.Sprintf("%sdata limit relaxed from %s to %s bytes a minute per site", prefix, limitText(before.data), limitText(after.data))))
		}
	}
	oldBase, newBase := base(old), base(updated)
	add("", requestLimitField, "fetch_proxy.monitoring.max_data_per_minute", oldBase, newBase)
	if MergeAgentProfileFunc == nil {
		return warnings // profiles do not apply in this build
	}
	for _, name := range agentNames(old, updated) {
		_, licenseDisabled := updated.LicenseDisabledAgents[name]
		if _, kept := updated.Agents[name]; licenseDisabled && !kept {
			continue // the license gate removed it; no one relaxed a limit
		}
		before, after := agent(old, name), agent(updated, name)
		if before == oldBase && after == newBase {
			continue
		}
		field := "agents." + name + ".rate_limit."
		add(fmt.Sprintf("agent %q ", name), field+"max_requests_per_minute", field+"max_data_per_minute", before, after)
	}
	return warnings
}
