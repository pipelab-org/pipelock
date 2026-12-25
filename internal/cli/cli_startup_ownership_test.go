// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/testwait"
)

type cliStartupRoundTripper func(*http.Request) (*http.Response, error)

func (f cliStartupRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func TestRunHTTPWaitRequiresOwnedStartup(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const healthURL = "http://proxy.vendor.example/health"
		stderr := &cliTestBuffer{}
		errCh := make(chan error, 1)
		var requests atomic.Int32
		client := &http.Client{Transport: cliStartupRoundTripper(func(req *http.Request) (*http.Response, error) {
			requests.Add(1)
			return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: http.NoBody, Request: req}, nil
		})}
		done := make(chan error, 1)
		go func() {
			done <- waitForRunHTTPResult(t.Context(), client, cliTestRun{stderr: stderr, errCh: errCh, healthURL: healthURL}, healthURL, func(resp *http.Response) bool {
				return resp.StatusCode == http.StatusOK
			}, "owned health")
		}()

		_, _ = fmt.Fprint(stderr, "Pipelock starting\n  Health: http://other.vendor.example/health\n")
		// Use the same fake-clock poll ordering as the reload startup test.
		<-time.After(50 * time.Millisecond)
		synctest.Wait()
		if got := requests.Load(); got != 0 {
			t.Fatalf("contacted a listener before this command's post-bind banner: %d requests", got)
		}
		select {
		case err := <-done:
			t.Fatalf("health wait returned before the owned startup banner: %v", err)
		default:
		}

		_, _ = fmt.Fprintf(stderr, "  Health: %s\n", healthURL)
		select {
		case err := <-done:
			if err != nil {
				t.Fatal(err)
			}
		case <-time.After(testwait.Deadline(5 * time.Second)):
			t.Fatal("health wait did not finish after the owned startup banner")
		}
		if got := requests.Load(); got != 1 {
			t.Fatalf("requests after the owned startup banner = %d, want 1", got)
		}
	})
}

// A listener that already owns the port can answer the health probe. The wait
// must report the command's own bind error, not accept that answer.
func TestRunCmd_OccupiedPortIsNotOwnedHealth(t *testing.T) {
	foreign := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer foreign.Close()
	addr := foreign.Listener.Addr().String()

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	cfgPath := filepath.Join(t.TempDir(), "test.yaml")
	cfg := fmt.Sprintf("version: 1\nmode: balanced\nfetch_proxy:\n  listen: %q\n", addr)
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	stderr := &cliTestBuffer{}
	cmd := rootCmd()
	cmd.SetContext(ctx)
	cmd.SetArgs([]string{"run", "--config", cfgPath})
	cmd.SetOut(stderr)
	cmd.SetErr(stderr)
	errCh := make(chan error, 1)
	go func() { errCh <- cmd.Execute() }()
	healthURL := foreign.URL + "/health"
	err := waitForRunHTTPResult(ctx, foreign.Client(), cliTestRun{stderr: stderr, errCh: errCh, healthURL: healthURL}, healthURL, func(resp *http.Response) bool {
		return resp.StatusCode == http.StatusOK
	}, "owned health")
	if err == nil || !strings.Contains(err.Error(), "fetch_proxy.listen bind") {
		t.Fatalf("wait error = %v, want the command's bind error", err)
	}
}
