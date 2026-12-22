// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"slices"
	"testing"
)

func TestIgnoreHeadersForwardedDefaults(t *testing.T) {
	cfg := Defaults()
	cfg.ApplyDefaults()
	want := []string{"Connection", "Keep-Alive", "Proxy-Authenticate", "Te", "Trailer", "Transfer-Encoding", "Upgrade", "Host", "Content-Length", "Accept-Encoding"}
	if !slices.Equal(cfg.RequestBodyScanning.IgnoreHeaders, want) {
		t.Fatalf("ignore headers = %v, want %v", cfg.RequestBodyScanning.IgnoreHeaders, want)
	}
}
