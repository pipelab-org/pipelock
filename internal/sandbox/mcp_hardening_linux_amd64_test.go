// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

//go:build linux && amd64

package sandbox

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/testwait"
)

const (
	mcpEnvironProofHelperEnv     = "PIPELOCK_MCP_ENVIRON_PROOF_HELPER"
	mcpEnvironProofBinaryEnv     = "PIPELOCK_MCP_ENVIRON_PROOF_BINARY"
	mcpEnvironProofWorkspaceEnv  = "PIPELOCK_MCP_ENVIRON_PROOF_WORKSPACE"
	mcpEnvironProofServerEnv     = "PIPELOCK_MCP_ENVIRON_PROOF_SERVER"
	mcpEnvironProofConfigEnv     = "PIPELOCK_MCP_ENVIRON_PROOF_CONFIG"
	mcpEnvironProofMarkerEnv     = "PIPELOCK_SANDBOX_HARDENING_PROOF_MARKER"
	mcpEnvironProofMarkerPathEnv = "PIPELOCK_MCP_ENVIRON_PROOF_MARKER_PATH"
)

const mcpEnvironProofDenied = `{"jsonrpc":"2.0","id":1,"result":{"proxy_environ":"permission-denied","parent_hardening":"released"}}` + "\n"

func TestIntegration_McpSandboxProxyEnvironDenied(t *testing.T) {
	if mode := os.Getenv(mcpEnvironProofHelperEnv); mode != "" {
		runMCPEnvironProofHelper(t, mode)
		return
	}

	requireSandboxPrimitives(t)
	requireAmbientProcEnvironReadable(t)
	binary := buildMCPEnvironProofBinary(t)
	for _, mode := range []string{
		"default",
		"default-rerun",
		"strict",
		"best-effort-with-namespaces",
	} {
		t.Run(mode, func(t *testing.T) {
			if mode == "strict" {
				requireStrictSandboxPrimitives(t)
			}
			runMCPEnvironProof(t, binary, mode)
		})
	}
}

func TestIntegration_McpSandboxBestEffortFallbackEnvironDenied(t *testing.T) {
	requireSandboxPrimitives(t)
	requireAmbientProcEnvironReadable(t)
	binary := buildMCPEnvironProofBinary(t)
	runMCPEnvironProof(t, binary, "best-effort-fallback")
}

func TestIntegration_StandaloneTargetCannotReadParentEnviron(t *testing.T) {
	skipIfStandaloneUnavailable(t)
	requireAmbientProcEnvironReadable(t)
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 is required for the standalone environ proof fixture")
	}
	workspace := t.TempDir()
	resultPath := filepath.Join(workspace, "parent-environ-result")
	scriptPath := filepath.Join(workspace, "parent-environ-proof.py")
	script := "import errno, os, sys\n" +
		"try:\n" +
		"    fd = os.open(f'/proc/{sys.argv[1]}/environ', os.O_RDONLY)\n" +
		"    os.close(fd)\n" +
		"    result = 'readable'\n" +
		"except OSError as err:\n" +
		"    result = 'permission-denied' if err.errno in (errno.EACCES, errno.EPERM) else f'error-{err.errno}'\n" +
		"open(sys.argv[2], 'w', encoding='utf-8').write(result)\n"
	if err := os.WriteFile(scriptPath, []byte(script), 0o600); err != nil {
		t.Fatalf("write standalone environ proof: %v", err)
	}
	err = LaunchStandalone(StandaloneLaunchConfig{
		Ctx:       t.Context(),
		Command:   []string{python, scriptPath, strconv.Itoa(os.Getpid()), resultPath},
		Workspace: workspace,
		ProxyHandler: func(_ context.Context, conn net.Conn) {
			_ = conn.Close()
		},
		RequireProxyHandler: true,
	})
	if err != nil {
		t.Fatalf("standalone environ proof launch: %v", err)
	}
	result, err := os.ReadFile(filepath.Clean(resultPath))
	if err != nil {
		t.Fatalf("read standalone environ proof: %v", err)
	}
	if got := string(result); got != "permission-denied" {
		t.Fatalf("standalone target read parent environ: got %q, want permission-denied", got)
	}
}

func runMCPEnvironProof(t *testing.T, binary, mode string) {
	t.Helper()
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 is required for the MCP environ proof fixture")
	}
	workspace := t.TempDir()
	marker := filepath.Join(workspace, "parent-hardened")
	server := filepath.Join(workspace, "mcp-environ-server.py")
	serverScript := "import errno\n" +
		"import os\n" +
		"import sys\n" +
		"proxy_pid = os.getppid()\n" +
		"marker = os.environ[\"" + mcpEnvironProofMarkerEnv + "\"]\n" +
		"try:\n" +
		"    fd = os.open(f\"/proc/{proxy_pid}/environ\", os.O_RDONLY)\n" +
		"    os.close(fd)\n" +
		"    result = 'readable'\n" +
		"except OSError as err:\n" +
		"    print(f'[mcp-environ-proof] errno={err.errno} uid={os.getuid()} ppid={os.getppid()} proxy={proxy_pid}', file=sys.stderr)\n" +
		"    result = 'permission-denied' if err.errno in (errno.EACCES, errno.EPERM) else f'error-{err.errno}'\n" +
		"parent_hardening = 'released' if os.path.exists(marker) else 'missing'\n" +
		"if not sys.stdin.readline():\n" +
		"    raise SystemExit(1)\n" +
		"sys.stdout.write('{\\\"jsonrpc\\\":\\\"2.0\\\",\\\"id\\\":1,\\\"result\\\":{\\\"proxy_environ\\\":\\\"' + result + '\\\",\\\"parent_hardening\\\":\\\"' + parent_hardening + '\\\"}}\\n')\n"
	if err := os.WriteFile(server, []byte(serverScript), 0o600); err != nil {
		t.Fatalf("write MCP environ proof server: %v", err)
	}
	config := filepath.Join(t.TempDir(), "pipelock.yaml")

	ctx, cancel := context.WithTimeout(t.Context(), testwait.Deadline(30*time.Second))
	defer cancel()
	var stdout, stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestIntegration_McpSandboxProxyEnvironDenied$") // #nosec G204 G702 -- test re-execs its own binary with a fixed run filter
	cmd.Env = append(os.Environ(),
		mcpEnvironProofHelperEnv+"="+mode,
		mcpEnvironProofBinaryEnv+"="+binary,
		mcpEnvironProofWorkspaceEnv+"="+workspace,
		mcpEnvironProofServerEnv+"="+server,
		mcpEnvironProofConfigEnv+"="+config,
		mcpEnvironProofMarkerEnv+"="+marker,
		mcpEnvironProofMarkerPathEnv+"="+marker,
	)
	cmd.Stdin = strings.NewReader(`{"jsonrpc":"2.0","method":"initialize","id":1,"params":{}}` + "\n")
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("%s sandbox environ proof failed: %v\nstderr: %s\nstdout: %s", mode, err, stderr.String(), stdout.String())
	}
	if got := stdout.String(); got != mcpEnvironProofDenied {
		t.Fatalf("%s sandbox target read proxy environ: got %q, want %q\nstderr: %s", mode, got, mcpEnvironProofDenied, stderr.String())
	}
	if !strings.Contains(stderr.String(), "[SANDBOXED]") {
		t.Fatalf("%s sandbox proof missing sandbox status:\n%s", mode, stderr.String())
	}
	if mode == "best-effort-fallback" && !strings.Contains(stderr.String(), "network: DEGRADED") {
		t.Fatalf("best-effort fallback did not take degraded namespace path:\n%s", stderr.String())
	}
}

func requireAmbientProcEnvironReadable(t *testing.T) {
	t.Helper()
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 is required for the MCP environ proof fixture")
	}
	probe := "import os, sys\n" +
		"try:\n" +
		"    fd = os.open(f'/proc/{sys.argv[1]}/environ', os.O_RDONLY)\n" +
		"    os.close(fd)\n" +
		"    print('readable')\n" +
		"except PermissionError:\n" +
		"    print('permission-denied')\n" +
		"except OSError as err:\n" +
		"    print(f'error-{err.errno}')\n"
	ctx, cancel := context.WithTimeout(t.Context(), testwait.Deadline(5*time.Second))
	defer cancel()
	out, err := exec.CommandContext(ctx, python, "-c", probe, strconv.Itoa(os.Getpid())).CombinedOutput() // #nosec G204 G702 -- fixed interpreter path and script; PID is decimal test state
	if err != nil {
		t.Fatalf("run non-sandbox ProcFS control: %v\n%s", err, out)
	}
	switch got := strings.TrimSpace(string(out)); got {
	case "readable":
		return
	case "permission-denied":
		t.Skip("host ProcFS policy blocks the non-sandbox control")
	default:
		t.Fatalf("non-sandbox ProcFS control = %q, want readable", got)
	}
}

func buildMCPEnvironProofBinary(t *testing.T) string {
	t.Helper()
	if errMCPEnvironProofBuild != nil {
		t.Fatalf("build MCP environ proof binary: %v\n%s", errMCPEnvironProofBuild, mcpEnvironProofBuildOutput)
	}
	if mcpEnvironProofBinaryPath == "" {
		t.Fatal("MCP environ proof binary was not prepared")
	}
	return mcpEnvironProofBinaryPath
}

func runMCPEnvironProofHelper(t *testing.T, mode string) {
	t.Helper()
	binary := os.Getenv(mcpEnvironProofBinaryEnv)
	workspace := os.Getenv(mcpEnvironProofWorkspaceEnv)
	server := os.Getenv(mcpEnvironProofServerEnv)
	config := os.Getenv(mcpEnvironProofConfigEnv)
	marker := os.Getenv(mcpEnvironProofMarkerPathEnv)
	if binary == "" || workspace == "" || server == "" || config == "" || marker == "" {
		t.Fatalf("MCP environ proof helper missing fixture path")
	}

	proxyPID := strconv.Itoa(os.Getpid())
	configBody := fmt.Sprintf("sandbox:\n  filesystem:\n    allow_read:\n      - /proc/%s\n", proxyPID)
	if err := os.WriteFile(config, []byte(configBody), 0o600); err != nil {
		t.Fatalf("write MCP environ proof config: %v", err)
	}

	if mode == "best-effort-fallback" {
		// Deny only namespace creation, not the whole production filter. See
		// applyUserNSDenyFilter for why: seccomp is inherited across fork and
		// exec, so ApplySeccomp here put the proxy and the CPython target under
		// a filter meant for a confined child and made this proof intermittent.
		applyUserNSDenyFilter(t)
	}

	args := []string{"mcp", "proxy", "--config", config, "--workspace", workspace}
	switch mode {
	case "default", "default-rerun":
		args = append(args, "--sandbox")
	case "strict":
		args = append(args, "--sandbox-strict")
	case "best-effort-with-namespaces", "best-effort-fallback":
		args = append(args, "--sandbox-best-effort", "--sandbox-best-effort-reason", "integration test", "--sandbox-best-effort-expiry", "1h")
	default:
		t.Fatalf("unknown MCP environ proof mode %q", mode)
	}
	args = append(args,
		"--env", mcpEnvironProofMarkerEnv+"="+marker,
		"--", "python3", server,
	)
	if err := syscall.Exec(binary, append([]string{binary}, args...), os.Environ()); err != nil { // #nosec G204 G702 -- controlled test helper re-execs its fixture binary
		t.Fatalf("exec MCP environ proof: %v", err)
	}
}
