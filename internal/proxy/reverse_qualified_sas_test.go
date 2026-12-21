// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"crypto/sha256"
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/audit"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/metrics"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

// serveQualifiedAttestationSAS sends one legitimate GitHub attestation-bundle
// SAS download through a submit-profile reverse proxy and reports the status
// and whether the upstream transport ran.
func serveQualifiedAttestationSAS(t *testing.T, upstream string) (int, bool) {
	t.Helper()
	cfg := config.Defaults()
	cfg.DLP.ScanEnv = false
	cfg.ReverseProxy.Enabled = true
	cfg.ReverseProxy.Profile = config.ReverseProxyProfileSubmit
	cfg.ReverseProxy.Upstream = upstream
	cfg.ReverseProxy.AllowedMethods = []string{http.MethodGet}
	cfg.ReverseProxy.AllowedPaths = []config.ReverseProxyPathRule{{Exact: "/attestations/1152497359/2026/10/03/52325653.json.sn"}}
	cfg.RequestBodyScanning.Enabled = true
	cfg.RequestBodyScanning.Action = config.ActionBlock
	cfg.ApplyDefaults()
	cfg.Internal = nil

	sc := scanner.MustNew(cfg)
	t.Cleanup(sc.Close)
	upstreamURL, err := url.Parse(cfg.ReverseProxy.Upstream)
	if err != nil {
		t.Fatal(err)
	}
	var cfgPtr atomic.Pointer[config.Config]
	cfgPtr.Store(cfg)
	var scPtr atomic.Pointer[scanner.Scanner]
	scPtr.Store(sc)
	rp := NewReverseProxy(upstreamURL, &cfgPtr, &scPtr, audit.NewNop(), metrics.New(), nil, nil, nil)
	forwarded := false
	rp.proxy.Transport = roundTripperFunc(func(r *http.Request) (*http.Response, error) {
		forwarded = true
		return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("{}")), Request: r}, nil
	})

	now := time.Now().UTC().Truncate(time.Second)
	sum := sha256.Sum256([]byte("benign-attestation-bundle-sas"))
	v := url.Values{}
	v.Set("sp", "r")
	v.Set("sv", "2026-12-06")
	v.Set("sr", "b")
	v.Set("spr", "https")
	v.Set("st", now.Add(-5*time.Minute).Format(time.RFC3339))
	v.Set("se", now.Add(30*time.Minute).Format(time.RFC3339))
	v.Set("skoid", "322a4be5-8e0b-4548-9b48-4e436a2c7c75")
	v.Set("sktid", "398a6654-997b-47e9-b12b-9515b896b4de")
	v.Set("skt", now.Add(-5*time.Minute).Format(time.RFC3339))
	v.Set("ske", now.Add(45*time.Minute).Format(time.RFC3339))
	v.Set("sks", "b")
	v.Set("skv", "2026-12-06")
	v.Set("sig", base64.StdEncoding.EncodeToString(sum[:]))

	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/attestations/1152497359/2026/10/03/52325653.json.sn?"+v.Encode(), nil)
	w := httptest.NewRecorder()
	rp.ServeHTTP(w, req)
	return w.Code, forwarded
}

func TestReverseProxyQualifiedAttestationSASLegitimateDownloadRefused(t *testing.T) {
	for _, upstream := range []string{
		"https://tmaproduction.blob.core.windows.net",
		"https://tmaproduction.blob.core.windows.net?fixed=1",
	} {
		t.Run(upstream, func(t *testing.T) {
			status, forwarded := serveQualifiedAttestationSAS(t, upstream)
			if status != http.StatusForbidden || forwarded != false {
				t.Fatalf("legitimate attestation SAS download: status=%d forwarded=%v, want status=%d forwarded=%v", status, forwarded, http.StatusForbidden, false)
			}
		})
	}
}
