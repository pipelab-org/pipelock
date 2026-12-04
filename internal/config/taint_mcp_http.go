// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"fmt"
	"net"
	"net/url"
	"slices"
	"strconv"
	"strings"
)

// MatchesMCPHTTPEndpoint reports whether parsedURL targets a configured
// remote Streamable HTTP MCP endpoint. Matching normalizes scheme, host, and
// default ports (:443 for https, :80 for http), requires an exact clean path,
// and ignores request query parameters. Requests with userinfo or non-clean
// paths never match.
func (c TaintConfig) MatchesMCPHTTPEndpoint(parsedURL *url.URL) bool {
	if parsedURL == nil || parsedURL.User != nil || len(c.MCPHTTPEndpoints) == 0 {
		return false
	}
	target, ok := canonicalMCPHTTPRequestTarget(parsedURL)
	if !ok {
		return false
	}
	for _, raw := range c.MCPHTTPEndpoints {
		configured, err := canonicalMCPHTTPEndpoint(raw)
		if err == nil && configured == target {
			return true
		}
	}
	return false
}

func validateMCPHTTPEndpoints(endpoints []string) error {
	seen := make(map[string]struct{}, len(endpoints))
	for i, raw := range endpoints {
		field := fmt.Sprintf("taint.mcp_http_endpoints[%d]", i)
		canonical, err := canonicalMCPHTTPEndpoint(raw)
		if err != nil {
			return fmt.Errorf("%s: %w", field, err)
		}
		if _, dup := seen[canonical]; dup {
			return fmt.Errorf("%s %q duplicates an earlier MCP HTTP endpoint", field, raw)
		}
		seen[canonical] = struct{}{}
	}
	return nil
}

func canonicalMCPHTTPEndpoint(raw string) (string, error) {
	if raw == "" || strings.TrimSpace(raw) != raw {
		return "", fmt.Errorf("endpoint URL must be non-empty without leading or trailing whitespace")
	}
	if strings.Contains(raw, "*") {
		return "", fmt.Errorf("endpoint URL %q must not contain wildcards", raw)
	}
	if strings.Contains(raw, "?") {
		return "", fmt.Errorf("endpoint URL %q must not include a query string", raw)
	}
	if strings.Contains(raw, "#") {
		return "", fmt.Errorf("endpoint URL %q must not include a fragment", raw)
	}
	parsed, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("invalid endpoint URL %q: %w", raw, err)
	}
	if parsed.User != nil {
		return "", fmt.Errorf("endpoint URL %q must not include userinfo", raw)
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", fmt.Errorf("endpoint URL %q must use http or https scheme", raw)
	}
	host, err := canonicalMCPHTTPHost(scheme, parsed)
	if err != nil {
		return "", fmt.Errorf("endpoint URL %q: %w", raw, err)
	}
	escapedPath := parsed.EscapedPath()
	if !isCleanMCPHTTPEndpointPath(escapedPath) {
		return "", fmt.Errorf("endpoint URL %q must specify a clean path starting with /", raw)
	}
	return scheme + "://" + host + escapedPath, nil
}

func canonicalMCPHTTPRequestTarget(parsed *url.URL) (string, bool) {
	if parsed == nil || parsed.User != nil {
		return "", false
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", false
	}
	host, err := canonicalMCPHTTPHost(scheme, parsed)
	if err != nil {
		return "", false
	}
	escapedPath := parsed.EscapedPath()
	if !isCleanMCPHTTPEndpointPath(escapedPath) {
		return "", false
	}
	return scheme + "://" + host + escapedPath, true
}

func canonicalMCPHTTPHost(scheme string, parsed *url.URL) (string, error) {
	hostname := strings.ToLower(parsed.Hostname())
	if hostname == "" || strings.HasSuffix(hostname, ".") || strings.ContainsAny(hostname, " \t\r\n/\\*") {
		return "", fmt.Errorf("invalid host %q", parsed.Host)
	}
	port := parsed.Port()
	if port != "" {
		portNum, err := strconv.Atoi(port)
		if err != nil || portNum < 1 || portNum > 65535 {
			return "", fmt.Errorf("invalid port %q", port)
		}
		if (scheme == "https" && port == "443") || (scheme == "http" && port == "80") {
			port = ""
		}
	}
	if port != "" {
		return net.JoinHostPort(hostname, port), nil
	}
	if strings.Contains(hostname, ":") {
		return "[" + hostname + "]", nil
	}
	return hostname, nil
}

func isCleanMCPHTTPEndpointPath(escapedPath string) bool {
	if escapedPath == "" || !strings.HasPrefix(escapedPath, "/") {
		return false
	}
	if strings.ContainsAny(escapedPath, "%\\ \t\r\n*") || strings.Contains(escapedPath, "//") {
		return false
	}
	for _, seg := range strings.Split(escapedPath, "/") {
		if seg == "." || seg == ".." {
			return false
		}
	}
	return true
}

func mcpHTTPEndpointsAdded(oldEndpoints, newEndpoints []string) []string {
	existing := make(map[string]struct{}, len(oldEndpoints))
	for _, raw := range oldEndpoints {
		if canonical, err := canonicalMCPHTTPEndpoint(raw); err == nil {
			existing[canonical] = struct{}{}
		}
	}
	var added []string
	seenAdded := make(map[string]struct{}, len(newEndpoints))
	for _, raw := range newEndpoints {
		canonical, err := canonicalMCPHTTPEndpoint(raw)
		if err != nil {
			canonical = strings.TrimSpace(raw)
		}
		if canonical == "" {
			continue
		}
		if _, ok := existing[canonical]; ok {
			continue
		}
		if _, dup := seenAdded[canonical]; dup {
			continue
		}
		seenAdded[canonical] = struct{}{}
		added = append(added, canonical)
	}
	return added
}

// canonicalMCPHTTPEndpointSet returns the sorted canonical endpoint forms, so
// list order, scheme or host case, and default ports never change the policy
// hash while the endpoints matched stay the same.
func canonicalMCPHTTPEndpointSet(endpoints []string) []string {
	if len(endpoints) == 0 {
		return nil
	}
	out := make([]string, 0, len(endpoints))
	for _, raw := range endpoints {
		if canonical, err := canonicalMCPHTTPEndpoint(raw); err == nil {
			raw = canonical
		}
		if !slices.Contains(out, raw) {
			out = append(out, raw)
		}
	}
	slices.Sort(out)
	return out
}
