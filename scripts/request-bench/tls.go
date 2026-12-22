// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/certgen"
	"gopkg.in/yaml.v3"
)

// Each side trusts only its local benchmark issuer.
func (f *fixture) startTLS(root string) error {
	ca, key, _, err := certgen.GenerateCA("Benchmark upstream", 24*time.Hour)
	if err != nil {
		return err
	}
	cache, err := certgen.NewCertCache(ca, key, time.Hour, 128)
	if err != nil {
		return err
	}
	f.secure = httptest.NewUnstartedServer(http.HandlerFunc(f.serve))
	f.secure.TLS = &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: func(info *tls.ClientHelloInfo) (*tls.Certificate, error) { return cache.Get(info.ServerName) }}
	f.secure.StartTLS()
	return os.WriteFile(filepath.Join(root, "upstream.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Raw}), 0o600)
}

func (x *instance) configureTLS(ctx context.Context, f *fixture) error {
	dir := filepath.Join(x.dir, "tls")
	if err := x.run(ctx, "tls", "init", "--out", dir); err != nil {
		return err
	}
	cert := filepath.Join(dir, "ca.pem")
	b, err := os.ReadFile(filepath.Clean(cert))
	if err != nil {
		return err
	}
	f.ca = x509.NewCertPool()
	if !f.ca.AppendCertsFromPEM(b) {
		return errors.New("invalid interception CA")
	}
	x.env = append(x.env, "SSL_CERT_FILE="+filepath.Join(filepath.Dir(x.dir), "upstream.pem"))
	cfg := filepath.Join(x.dir, "config.yaml")
	data, err := os.ReadFile(filepath.Clean(cfg))
	if err != nil {
		return err
	}
	var root map[string]any
	if err = yaml.Unmarshal(data, &root); err != nil {
		return err
	}
	root["tls_interception"] = map[string]any{"enabled": true, "ca_cert": cert, "ca_key": filepath.Join(dir, "ca-key.pem")}
	data, err = yaml.Marshal(root)
	if err != nil {
		return err
	}
	x.configSHA = digest(data)
	return os.WriteFile(cfg, data, 0o600)
}
