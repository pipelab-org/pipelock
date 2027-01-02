// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package runtime

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"net"
	"net/http"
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
		go launch.ProxyHandler(t.Context(), server)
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

func TestSandboxRefusalWithBlockedAuditDisabledOmitsLookupCommand(t *testing.T) {
	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	resp, stderr := sandboxRefusal(t, fmt.Sprintf("logging:\n  output: file\n  file: %q\n  include_blocked: false\n", auditPath))
	if resp.StatusCode != http.StatusForbidden || !receiptcontent.ValidRequestID(resp.Header.Get(blockreason.HeaderRequestID)) {
		t.Fatal("expected a refused request with its request ID")
	}
	if resp.Header.Get(blockreason.HeaderOperator) != "" {
		t.Error("refusal offered an event lookup with blocked audit disabled")
	}
	if !strings.Contains(stderr, "logging.include_blocked") {
		t.Error("startup did not explain why refused requests lack a lookup command")
	}
}

func TestSandboxRequiresPrivateAuditFile(t *testing.T) {
	for _, directory := range []string{"workspace", "directory alias"} {
		t.Run(directory, func(t *testing.T) {
			workspace := t.TempDir()
			logDir := workspace
			if directory == "directory alias" {
				logDir = filepath.Join(workspace, "logs")
				if err := os.Symlink(t.TempDir(), logDir); err != nil {
					t.Fatal(err)
				}
			}
			auditPath := filepath.Join(logDir, "audit.jsonl")
			cfg := fmt.Sprintf("logging:\n  output: file\n  file: %q\n", auditPath)
			launched := false
			cmd := sandboxCmd(func(sandbox.StandaloneLaunchConfig) error {
				launched = true
				return nil
			})
			cmd.SetOut(io.Discard)
			cmd.SetErr(io.Discard)
			cmd.SetArgs([]string{"--config", writeServerTestConfig(t, cfg), "--workspace", workspace, "--", "/usr/bin/true"})
			err := cmd.ExecuteContext(t.Context())
			if err == nil || !strings.Contains(err.Error(), "outside sandbox filesystem grants") || launched {
				t.Errorf("sandbox did not reject the audit path before launch: launched=%v err=%v", launched, err)
			}
			if _, err := os.Stat(auditPath); !os.IsNotExist(err) {
				t.Errorf("audit path was opened before validation: %v", err)
			}
		})
	}
}

func TestSandboxRequiresSingleAuditFileLink(t *testing.T) {
	paths := t.TempDir()
	auditPath := filepath.Join(paths, "audit.jsonl")
	if err := os.WriteFile(auditPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(auditPath, filepath.Join(paths, "audit-copy.jsonl")); err != nil {
		t.Fatal(err)
	}
	cfg := fmt.Sprintf("logging:\n  output: file\n  file: %q\n", auditPath)
	launched := false
	cmd := sandboxCmd(func(sandbox.StandaloneLaunchConfig) error {
		launched = true
		return nil
	})
	cmd.SetOut(io.Discard)
	cmd.SetErr(io.Discard)
	cmd.SetArgs([]string{"--config", writeServerTestConfig(t, cfg), "--workspace", t.TempDir(), "--", "/usr/bin/true"})
	err := cmd.ExecuteContext(t.Context())
	if err == nil || !strings.Contains(err.Error(), "without hard links") || launched {
		t.Errorf("sandbox accepted an audit file with multiple names: launched=%v err=%v", launched, err)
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
