// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package diag

import (
	"fmt"
	"sort"
	"strings"

	"github.com/luckyPipewrench/pipelock/internal/config"
)

const doctorCheckRequestLimits = "request_limits"

// checkDoctorRequestLimits shows the per-minute limits that apply, to the base
// settings and to each agent profile that sets its own, and what one request
// means on this configuration. It informs; it never judges the number.
func checkDoctorRequestLimits(cfg *config.Config) doctorReportCheck {
	base := cfg.FetchProxy.Monitoring
	parts := []string{describeDoctorLimits("default", base.MaxReqPerMinute, base.MaxDataPerMinute)}
	if config.MergeAgentProfileFunc != nil {
		names := make([]string, 0, len(cfg.Agents))
		for name, profile := range cfg.Agents {
			if profile.RateLimit != nil {
				names = append(names, name)
			}
		}
		sort.Strings(names)
		for _, name := range names {
			requests, data := cfg.AgentLimits(name)
			line := describeDoctorLimits(fmt.Sprintf("agent %q", name), requests, data)
			if !requests.Limited() && data > 0 && base.MaxReqPerMinute.Limited() {
				line += " (its rate_limit block sets only the data limit, which removes the default request limit)"
			}
			parts = append(parts, line)
		}
	}
	unit := "HTTPS counts once per connection, because inspection is off"
	if cfg.TLSInterception.Enabled {
		unit = "each inspected HTTPS request counts, so one large web page can use up a low limit"
	}
	if !doctorGlobalEnforce(cfg) {
		unit += "; enforce=false, so a request over the limit is logged and let through"
	}
	next := "set fetch_proxy.monitoring.max_requests_per_minute to a positive integer"
	if cfg.Mode != config.ModeStrict && !cfg.HasStrictAgentInheritingRequestLimit() {
		next += " or `unlimited`"
	}
	if config.MergeAgentProfileFunc != nil {
		next += ", or set rate_limit on the agent's profile"
	}
	return doctorReportCheck{
		Name:       doctorCheckRequestLimits,
		Surface:    doctorSurfaceHTTP,
		Status:     doctorStatusInfo,
		Configured: true,
		Detail:     strings.Join(parts, "; ") + ". All subdomains of a site share one limit. " + strings.ToUpper(unit[:1]) + unit[1:],
		Next:       next,
	}
}

func describeDoctorLimits(who string, requests config.RequestLimit, dataBytes int) string {
	line := who + ": no request limit"
	if requests.Limited() {
		line = fmt.Sprintf("%s: %s requests a minute per site", who, requests)
	}
	if dataBytes > 0 {
		line += fmt.Sprintf(", %d bytes a minute per site", dataBytes)
	}
	return line
}
