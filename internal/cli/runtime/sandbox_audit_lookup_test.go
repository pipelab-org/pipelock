// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package runtime

import (
	"bufio"
	"bytes"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/blockreason"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/receiptcontent"
	"github.com/luckyPipewrench/pipelock/internal/sandbox"
)

// refusalResult is the part of a refused response the tests read. The body is
// closed inside the launch stub, so nothing is left open here.
type refusalResult struct {
	StatusCode int
	Header     http.Header
}

// sandboxRefusal runs the sandbox command against config, sends one request that
// the proxy must refuse through the handler the sandbox would serve, and returns
// that response and the command's stderr. The launch itself is stubbed.
func sandboxRefusal(t *testing.T, configYAML string) (refusalResult, string) {
	t.Helper()
	var result refusalResult
	launched := false
	var stderr bytes.Buffer
	cmd := sandboxCmd(func(launch sandbox.StandaloneLaunchConfig) error {
		server, client := net.Pipe()
		go launch.ProxyHandler(server)
		// Built at runtime so the source holds no credential-shaped literal.
		key := "AKIA" + strings.Repeat("A", 16)
		if _, err := fmt.Fprintf(client, "GET http://api.vendor.example/x?token=%s HTTP/1.1\r\nHost: api.vendor.example\r\nConnection: close\r\n\r\n", key); err != nil {
			return err
		}
		resp, err := http.ReadResponse(bufio.NewReader(client), nil)
		_ = client.Close()
		if err != nil {
			return err
		}
		_ = resp.Body.Close()
		result = refusalResult{StatusCode: resp.StatusCode, Header: resp.Header}
		launched = true
		return nil
	})
	cmd.SetOut(&stderr)
	cmd.SetErr(&stderr)
	cmd.SetArgs([]string{"--config", writeServerTestConfig(t, configYAML), "--workspace", t.TempDir(), "--", "/usr/bin/true"})
	if err := cmd.ExecuteContext(t.Context()); err != nil {
		t.Fatalf("sandbox: %v\n%s", err, stderr.String())
	}
	if !launched {
		t.Fatal("the launch stub never ran")
	}
	return result, stderr.String()
}

// With an audit file configured the sandbox records the refusal under the
// request ID it hands out, so the printed explain command finds it.
func TestSandboxRefusalIsRecordedUnderItsRequestID(t *testing.T) {
	for _, output := range []string{"file", "both"} {
		t.Run(output, func(t *testing.T) {
			auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
			resp, stderr := sandboxRefusal(t, fmt.Sprintf("logging:\n  format: json\n  output: %s\n  file: %q\n  include_allowed: true\n  include_blocked: true\n", output, auditPath))
			if resp.StatusCode != http.StatusForbidden {
				t.Fatalf("status = %d, want 403", resp.StatusCode)
			}
			id := resp.Header.Get(blockreason.HeaderRequestID)
			if !receiptcontent.ValidRequestID(id) {
				t.Fatalf("refusal lacks a request ID: %q", id)
			}
			if got := resp.Header.Get(blockreason.HeaderOperator); got != "pipelock explain event "+id {
				t.Errorf("operator command = %q, want the explain command for %s", got, id)
			}
			data, err := os.ReadFile(filepath.Clean(auditPath))
			if err != nil {
				t.Fatalf("the sandbox wrote no audit file: %v", err)
			}
			if !strings.Contains(string(data), `"request_id":"`+id+`"`) || !strings.Contains(string(data), `"event":"blocked"`) {
				t.Errorf("audit file has no blocked event for %s:\n%s", id, data)
			}
			if strings.Contains(stderr, `"event":"blocked"`) {
				t.Errorf("audit lines leaked onto the sandbox's terminal output:\n%s", stderr)
			}
			if strings.Contains(stderr, "no audit file configured") {
				t.Errorf("warned about a missing audit file that exists:\n%s", stderr)
			}
		})
	}
}

// Without a file sink nothing is recorded, so the refusal must not print an
// explain command that cannot succeed. The request ID and the reason stay.
func TestSandboxRefusalWithoutAuditFileOmitsLookupCommand(t *testing.T) {
	resp, stderr := sandboxRefusal(t, "logging:\n  format: json\n  output: stdout\n")
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", resp.StatusCode)
	}
	if got := resp.Header.Get(blockreason.HeaderOperator); got != "" {
		t.Errorf("refusal offers a lookup that cannot succeed: %q", got)
	}
	if !receiptcontent.ValidRequestID(resp.Header.Get(blockreason.HeaderRequestID)) || resp.Header.Get(blockreason.HeaderReason) == "" {
		t.Errorf("request ID and reason must remain: %v", resp.Header)
	}
	if !strings.Contains(stderr, "no audit file configured") {
		t.Errorf("the operator was not told why refusals carry no lookup:\n%s", stderr)
	}
}

func TestSandboxAuditFile(t *testing.T) {
	tests := []struct {
		name         string
		output, file string
		want         string
	}{
		{"file sink", "file", "/var/log/pl/audit.jsonl", "/var/log/pl/audit.jsonl"},
		{"both sinks", "both", "/var/log/pl/../pl/audit.jsonl", "/var/log/pl/audit.jsonl"},
		{"stdout only", "stdout", "", ""},
		{"file named but stdout selected", "stdout", "/var/log/pl/audit.jsonl", ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := config.Defaults()
			cfg.Logging.Output, cfg.Logging.File = tc.output, tc.file
			if got := sandboxAuditFile(cfg); got != tc.want {
				t.Errorf("sandboxAuditFile = %q, want %q", got, tc.want)
			}
		})
	}
}

// The stripper sits in front of the proxy handler, which hijacks CONNECT
// tunnels and flushes streams through type assertions on the writer.
func TestLookupHintStripperKeepsHijackAndFlush(t *testing.T) {
	var (
		_ http.Hijacker = (*lookupHintStripper)(nil)
		_ http.Flusher  = (*lookupHintStripper)(nil)
	)
	srv := httptest.NewServer(withoutLookupHint(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set(blockreason.HeaderOperator, "pipelock explain event req-1")
		w.Header().Set(blockreason.HeaderRequestID, "req-1")
		hijacker, ok := w.(http.Hijacker)
		if !ok {
			http.Error(w, "writer cannot hijack", http.StatusInternalServerError)
			return
		}
		conn, buf, err := hijacker.Hijack()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_, _ = buf.WriteString("HTTP/1.1 200 OK\r\nX-Hijacked: yes\r\nContent-Length: 0\r\n\r\n")
		_ = buf.Flush()
	})))
	t.Cleanup(srv.Close)

	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.Header.Get("X-Hijacked") != "yes" {
		t.Errorf("hijack did not pass through: status %d, headers %v", resp.StatusCode, resp.Header)
	}
}

func TestLookupHintStripperRemovesOperatorOnEveryWritePath(t *testing.T) {
	tests := []struct {
		name  string
		write func(http.ResponseWriter)
	}{
		{"write header", func(w http.ResponseWriter) { w.WriteHeader(http.StatusForbidden) }},
		{"implicit header on write", func(w http.ResponseWriter) { _, _ = w.Write([]byte("blocked")) }},
		{"flush", func(w http.ResponseWriter) { w.(http.Flusher).Flush() }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			withoutLookupHint(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set(blockreason.HeaderOperator, "pipelock explain event req-1")
				w.Header().Set(blockreason.HeaderRequestID, "req-1")
				tc.write(w)
			})).ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil))
			if got := rec.Result().Header.Get(blockreason.HeaderOperator); got != "" {
				t.Errorf("operator header survived: %q", got)
			}
			if rec.Result().Header.Get(blockreason.HeaderRequestID) != "req-1" {
				t.Error("the request ID header must be kept")
			}
		})
	}
}
