// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"errors"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// EgressProxy selects an operator-controlled HTTP CONNECT proxy.
type EgressProxy struct {
	URL string `yaml:"url"`
}

// UnmarshalYAML accepts false as an explicit opt-out and checks nested keys
// because decoding a yaml.Node directly does not inherit KnownFields.
func (e *EgressProxy) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind == yaml.ScalarNode && node.Tag == "!!bool" && strings.EqualFold(node.Value, "false") {
		*e = EgressProxy{}
		return nil
	}
	if node.Kind != yaml.MappingNode {
		return errors.New("egress_proxy must be a mapping with a url, or false")
	}
	if len(node.Content) == 0 {
		*e = EgressProxy{}
		return nil
	}
	if len(node.Content) != 2 || node.Content[0].Value != "url" || node.Content[1].Tag != "!!str" {
		return errors.New("egress_proxy accepts one string field named url")
	}
	e.URL = node.Content[1].Value
	return nil
}

// DialAddress validates the configured origin and returns its TCP address.
// An empty address leaves the existing direct dial path enabled.
func (e EgressProxy) DialAddress() (string, error) {
	if e.URL == "" {
		return "", nil
	}
	invalid := errors.New("egress_proxy.url must be an http://host:port origin without credentials, path, query, or fragment")
	u, err := url.Parse(e.URL)
	if err != nil || u.Scheme != "http" || u.User != nil || u.Path != "" || u.Opaque != "" || strings.ContainsAny(e.URL, "?#") {
		return "", invalid
	}
	host, port, err := net.SplitHostPort(u.Host)
	number, portErr := strconv.ParseUint(port, 10, 16)
	if err != nil || host == "" || portErr != nil || number == 0 || strings.Contains(host, "%") {
		return "", invalid
	}
	if strings.HasPrefix(u.Host, "[") {
		ip, ipErr := netip.ParseAddr(host)
		if ipErr != nil || !ip.Is6() {
			return "", invalid
		}
	}
	return net.JoinHostPort(host, strconv.FormatUint(number, 10)), nil
}
