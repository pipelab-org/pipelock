// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/config"
)

// One large web page asks one site for hundreds of files. With inspection on, a
// new ordinary config lets all of them through. The strict presets still cap
// them, and so does a number an operator set.
func TestInspectedPageUnderShippedRequestLimits(t *testing.T) {
	const files = 200
	arrivals := func(t *testing.T, limit config.RequestLimit) (reached, refused int) {
		t.Helper()
		var hits atomic.Int32
		backend := newIPv4TLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			hits.Add(1)
			w.Header().Set("Content-Type", "text/plain")
			_, _ = io.WriteString(w, "ordinary file")
		}))
		defer backend.Close()
		pool := x509.NewCertPool()
		pool.AddCert(backend.Certificate())
		addr, roots, cleanup := setupForwardProxyWithTLS(t, func(cfg *config.Config) {
			cfg.FetchProxy.Monitoring.MaxReqPerMinute = limit
		}, pool)
		defer cleanup()
		proxyURL, err := url.Parse("http://" + addr)
		if err != nil {
			t.Fatal(err)
		}
		tr := &http.Transport{Proxy: http.ProxyURL(proxyURL), TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}, ForceAttemptHTTP2: true}
		defer tr.CloseIdleConnections()
		client := &http.Client{Transport: tr, Timeout: 8 * time.Second}
		for i := range files {
			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, fmt.Sprintf("%s/file%d.txt", backend.URL, i), nil)
			if err != nil {
				t.Fatal(err)
			}
			resp, err := client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			switch resp.StatusCode {
			case http.StatusOK:
			case http.StatusTooManyRequests:
				refused++
			default:
				t.Fatalf("file %d: status %d", i, resp.StatusCode)
			}
		}
		return int(hits.Load()), refused
	}
	for _, name := range []string{"balanced", "claude-code", "cursor", "generic-agent", "strict", "hostile-model"} {
		t.Run(name, func(t *testing.T) {
			preset, err := config.Load(filepath.Join("..", "..", "configs", name+".yaml"))
			if err != nil {
				t.Fatal(err)
			}
			limit, want := preset.FetchProxy.Monitoring.MaxReqPerMinute, files
			if preset.Mode == config.ModeStrict {
				want = int(limit)
			}
			if reached, refused := arrivals(t, limit); reached != want || refused != files-want {
				t.Errorf("limit %v: %d of %d files reached the site and %d were refused, want %d", limit, reached, files, refused, want)
			}
		})
	}
	t.Run("a number an operator set", func(t *testing.T) {
		if reached, refused := arrivals(t, 60); reached != 60 || refused != files-60 {
			t.Errorf("limit 60: %d reached the site, %d refused", reached, refused)
		}
	})
}
