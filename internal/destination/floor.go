// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package destination

import (
	"net"
	"strings"
)

// metadataIPv4s lists the well-known cloud-provider instance-metadata IPv4
// endpoints. These are operationally distinct from generic private ranges: they
// serve short-lived credentials to anything that can reach them, so a hit gets
// its own block reason rather than the generic private-IP one.
var metadataIPv4s = map[string]struct{}{
	"169.254.169.254": {}, // AWS / Azure / GCP IMDS
	"168.63.129.16":   {}, // Azure WireServer
	"100.100.100.200": {}, // Alibaba Cloud ECS metadata
	"192.0.0.192":     {}, // Oracle Cloud Infrastructure Compute Classic
}

// metadataHosts lists the published names of instance-metadata endpoints.
// Google documents metadata.google.internal for Compute Engine; it resolves only
// inside Google Cloud. A check that resolves names reaches the address floor
// anyway. Checks that don't, such as the agent hooks, need the name.
var metadataHosts = map[string]struct{}{
	"metadata.google.internal": {},
}

// IsCloudMetadataHost reports whether host is the published name of a cloud
// instance-metadata endpoint. Case, a trailing root dot and Unicode spellings
// that IDNA maps to the name don't matter.
func IsCloudMetadataHost(host string) bool {
	_, ok := metadataHosts[strings.TrimSuffix(strings.ToLower(canonicalDomainForMatch(host)), ".")]
	return ok
}

// metadataIPv6 lists the canonical IPv6 instance-metadata endpoints.
var metadataIPv6 = map[string]struct{}{
	"fd00:ec2::254": {}, // AWS IMDSv6
}

// IsCloudMetadataIP reports whether ip, or an IPv4 address embedded in it by
// a fixed translation or tunnel layout, is a cloud instance-metadata endpoint.
// Callers use this to upgrade a generic SSRF block into the more specific
// metadata classification.
func IsCloudMetadataIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	for _, form := range SSRFForms(ip) {
		if cloudMetadataEndpoint(form) {
			return true
		}
	}
	return false
}

// cloudMetadataEndpoint reports whether ip itself is a listed metadata
// endpoint. It does not walk embeddings. IsCloudMetadataIP does that walk
// once; calling this from the walk keeps the two from recursing, because
// SSRFForms always includes its input.
func cloudMetadataEndpoint(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if v4 := ip.To4(); v4 != nil {
		_, ok := metadataIPv4s[v4.String()]
		return ok
	}
	_, ok := metadataIPv6[ip.String()]
	return ok
}

// IsNonOverridableSSRFTarget reports whether an address belongs to a class no
// configured allowlist may ever exempt: cloud instance-metadata endpoints,
// link-local ranges (which contain the IPv4 metadata address), multicast, and
// the unspecified address.
//
// Loopback and ordinary private ranges are deliberately NOT in this set —
// exempting a specific internal service address is the allowlist's intended
// use. This is the runtime floor that pairs with the config-load rejection, so
// a metadata endpoint cannot be allowlisted into reach by any path.
func IsNonOverridableSSRFTarget(ip net.IP) bool {
	if ip == nil {
		return false
	}
	for _, form := range SSRFForms(ip) {
		if IsCloudMetadataIP(form) ||
			form.IsLinkLocalUnicast() ||
			form.IsLinkLocalMulticast() ||
			form.IsInterfaceLocalMulticast() ||
			form.IsMulticast() ||
			form.IsUnspecified() {
			return true
		}
	}
	return false
}
