// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package tlsfile_test

import (
	"crypto/tls"
	"os"
	"path/filepath"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/testtls"
	"github.com/luckyPipewrench/pipelock/internal/tlsfile"
)

func TestMLDSAPinnedPeerHandshakes(t *testing.T) {
	testtls.CheckMLDSAPeerHandshakes(t, func(path string) (*tls.Config, error) {
		raw, err := os.ReadFile(filepath.Clean(path))
		if err != nil {
			return nil, err
		}
		roots, err := tlsfile.PeerCAPool(raw)
		if err != nil {
			return nil, err
		}
		return &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots}, nil
	})
}
