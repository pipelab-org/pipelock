// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/recorder"
)

func TestFetchReservesOutcomeBeforeSend(t *testing.T) {
	for _, tc := range []struct {
		name     string
		families int64
	}{{"required", 1}, {"both", 2}, {"optional", 0}} {
		t.Run(tc.name, func(t *testing.T) {
			required := tc.families > 0
			var p *Proxy
			var dir string
			if tc.families == 2 {
				cfg := testScannerConfig()
				cfg.Internal = nil
				cfg.FlightRecorder.RequireReceipts = true
				cfg.DNS.HostOverrides = map[string][]string{"api.vendor.example": {"127.0.0.1"}}
				cfg.TrustedDomains = []string{"api.vendor.example"}
				f := newDualEmitFixtureWithConfig(t, false, cfg)
				p, dir = f.p, f.dir
			} else {
				p, _, dir = newNativeCapacityProxy(t, nativeRequestRecords+4, func(c *config.Config) { c.FlightRecorder.RequireReceipts = required })
			}
			observed := make(chan int64, 1)
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				paths, err := filepath.Glob(filepath.Join(dir, "evidence-*.jsonl"))
				if err != nil || len(paths) != 1 {
					t.Errorf("recorder files = %d, error = %v", len(paths), err)
					return
				}
				info, err := os.Stat(paths[0])
				if err != nil {
					t.Error(err)
					return
				}
				stat, ok := info.Sys().(*syscall.Stat_t)
				if !ok {
					t.Error("missing block count")
					return
				}
				observed <- (stat.Blocks*512 - info.Size()) / (recorder.MaxEntryLineBytes + 1)
				_, _ = w.Write([]byte("ok"))
			}))
			defer upstream.Close()
			_, port, err := net.SplitHostPort(upstream.Listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			response := httptest.NewRecorder()
			p.handleFetch(response, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/fetch?url="+url.QueryEscape("http://api.vendor.example:"+port+"/"), nil))
			if response.Code != http.StatusOK {
				t.Fatalf("fetch status = %d", response.Code)
			}
			select {
			case got := <-observed:
				if got < tc.families || !required && got > 0 {
					t.Fatalf("outcome slots at upstream = %d, need %d", got, tc.families)
				}
			default:
				t.Fatal("no upstream observation")
			}
		})
	}
}
