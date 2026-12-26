// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"errors"
	"fmt"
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

// UnmarshalYAML accepts a non-negative whole number or `unlimited`. A negative
// number is refused so that it can never be read as "no limit".
func (l *RequestLimit) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind == yaml.ScalarNode && node.Value == requestLimitUnlimited {
		*l = NoRequestLimit
		return nil
	}
	var n int
	if err := node.Decode(&n); err != nil {
		return fmt.Errorf("line %d: %w", node.Line, errRequestLimit)
	}
	if n < 0 {
		return fmt.Errorf("line %d: %w", node.Line, errRequestLimit)
	}
	*l = RequestLimit(n)
	return nil
}

// MarshalYAML keeps `unlimited` readable by UnmarshalYAML, so a config that is
// copied through YAML keeps the operator's choice.
func (l RequestLimit) MarshalYAML() (any, error) {
	if l == NoRequestLimit {
		return requestLimitUnlimited, nil
	}
	return int(l), nil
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

// validateStrictRequestLimit refuses strict mode without a request limit, for a
// mode set in the file or with --mode. A remote bundle that turns strict mode on
// gets the default limit instead; see PreserveConductorBundleLocalRuntimeState.
func (c *Config) validateStrictRequestLimit() error {
	if c.Mode == ModeStrict && c.FetchProxy.Monitoring.MaxReqPerMinute == NoRequestLimit {
		return fmt.Errorf("strict mode needs a request limit: set %s to a number", requestLimitField)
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
		before, after := agent(old, name), agent(updated, name)
		if before == oldBase && after == newBase {
			continue
		}
		field := "agents." + name + ".rate_limit."
		add(fmt.Sprintf("agent %q ", name), field+"max_requests_per_minute", field+"max_data_per_minute", before, after)
	}
	return warnings
}
