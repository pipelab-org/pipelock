// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

//go:build !mcp_hardening_test

package runtime

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/audit"
	"github.com/luckyPipewrench/pipelock/internal/certgen"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/edition"
	"github.com/luckyPipewrench/pipelock/internal/envelope"
	"github.com/luckyPipewrench/pipelock/internal/killswitch"
	"github.com/luckyPipewrench/pipelock/internal/mcp"
	"github.com/luckyPipewrench/pipelock/internal/mcp/transport"
	"github.com/luckyPipewrench/pipelock/internal/proxy"
	"github.com/luckyPipewrench/pipelock/internal/receipt"
	"github.com/luckyPipewrench/pipelock/internal/recorder"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
	"github.com/luckyPipewrench/pipelock/internal/session"
	"github.com/luckyPipewrench/pipelock/internal/signing"
	"github.com/luckyPipewrench/pipelock/internal/testwait"
)

const (
	helperTestHost = "origin.vendor.example"
	helperTestBody = "local origin reached"
	helperChildEnv = "PIPELOCK_TEST_CHILD_HTTP"
)

func TestMCPChildProxyRefusesConflictingLaunchOptions(t *testing.T) {
	for _, tc := range []struct {
		name string
		args []string
		yaml string
		want string
	}{
		{name: "remote", args: []string{"--upstream", "http://upstream.vendor.example"}, want: "requires a local subprocess"},
		{name: "CLI sandbox", args: []string{"--sandbox", "--", "unreachable"}, want: "sandbox options"},
		{name: "configured sandbox", yaml: "sandbox: {enabled: true}", args: []string{"--", "unreachable"}, want: "configured sandbox"},
		{name: "profile sandbox", yaml: "agents: {fixture: {sandbox: {enabled: true}}}", args: []string{"--agent", "fixture", "--", "unreachable"}, want: "configured sandbox"},
		{name: "operator proxy env", args: []string{"--env", "https_proxy=http://upstream.vendor.example", "--", "unreachable"}, want: "--env https_proxy is blocked"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "pipelock.yaml")
			if err := os.WriteFile(path, []byte(tc.yaml), 0o600); err != nil {
				t.Fatal(err)
			}
			cmd := McpCmd()
			cmd.SetContext(t.Context())
			cmd.SetErr(io.Discard)
			cmd.SetOut(io.Discard)
			cmd.SetArgs(append([]string{"proxy", "--child-proxy", "--config", path}, tc.args...))
			if err := cmd.Execute(); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want error containing %q", err, tc.want)
			}
		})
	}
}

func TestMCPUpstreamRemainsDirectWithEgressProxy(t *testing.T) {
	var upstreamCalls atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamCalls.Add(1)
		if r.Method != http.MethodPost {
			t.Errorf("MCP upstream got method %s", r.Method)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"ready"}]}}`)
	}))
	t.Cleanup(upstream.Close)
	var parentCalls atomic.Int32
	parent := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		parentCalls.Add(1)
		w.WriteHeader(http.StatusProxyAuthRequired)
	}))
	t.Cleanup(parent.Close)
	path := filepath.Join(t.TempDir(), "pipelock.yaml")
	cfg := fmt.Sprintf("egress_proxy: {url: %q}\n", parent.URL)
	if err := os.WriteFile(path, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	input := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_status","arguments":{}}}` + "\n"
	out, logs, err := runMCPProxyCommandWithInput(t, []string{"proxy", "--config", path, "--upstream", upstream.URL}, input)
	if err != nil || upstreamCalls.Load() == 0 || parentCalls.Load() != 0 || !strings.Contains(out, "ready") {
		t.Fatalf("upstream response=%q, err=%v, upstream calls=%d, parent calls=%d\n%s", out, err, upstreamCalls.Load(), parentCalls.Load(), logs)
	}
}

func TestMCPChildProxyTraffic(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Run("go-child", func(t *testing.T) {
		testMCPChildProxyTraffic(t, []string{"--env", helperChildEnv + "=1"}, []string{exe, "-test.run=^TestMCPChildProxyGoProcess$", "--"})
	})
	t.Run("node", func(t *testing.T) {
		node := mcpChildTestNode(t)
		const script = nodeVersionGuard + `
(async () => {
  const [allowed, blocked] = process.argv.slice(1);
  const response = await fetch(allowed);
  if (response.status !== 200 || (await response.text()) !== "local origin reached") process.exit(1);
  // An absolute-URI request gets Pipelock's 403; a refused CONNECT rejects.
  // The harness separately requires the block log and zero parent or origin traffic.
  const denied = await fetch(blocked).then(r => r.status, () => "refused");
  if (denied !== 403 && denied !== "refused") process.exit(2);
  console.log(JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }));
})().catch(() => process.exit(3));`
		testMCPChildProxyTraffic(t, nil, []string{node, "-e", script, "--"})
	})
}

// nodeVersionGuard exits 42 on a Node without built-in environment proxy
// support for fetch (before 24.5). Checking inside the MCP child keeps the
// test from starting Node directly.
const nodeVersionGuard = `const [nodeMajor, nodeMinor] = process.versions.node.split(".").map(Number);
if (nodeMajor < 24 || (nodeMajor === 24 && nodeMinor < 5)) process.exit(42);
`

func mcpChildTestNode(t *testing.T) string {
	t.Helper()
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("Node is unavailable")
	}
	return node
}

func skipOldNode(t *testing.T, output string) {
	t.Helper()
	if strings.Contains(output, "exit status 42") {
		t.Skip("Node 24.5+ is required")
	}
}

func TestMCPChildProxyHTTPS(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("requires ephemeral Linux system-roots file for the test origin")
	}
	node := mcpChildTestNode(t)
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, intercept := range []bool{false, true} {
		t.Run("intercept="+strconv.FormatBool(intercept), func(t *testing.T) {
			ca, key, caPEM, err := certgen.GenerateCA("Local test origin", time.Hour)
			if err != nil {
				t.Fatal(err)
			}
			leaf, err := certgen.GenerateLeaf(ca, key, helperTestHost, time.Hour)
			if err != nil {
				t.Fatal(err)
			}
			dir := t.TempDir()
			rootPath := filepath.Join(dir, "origin-ca.pem")
			if err := os.WriteFile(rootPath, caPEM, 0o600); err != nil {
				t.Fatal(err)
			}
			var delivered atomic.Int32
			origin := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.TLS.ServerName != helperTestHost {
					t.Errorf("origin saw SNI %q", r.TLS.ServerName)
				}
				delivered.Add(1)
				_, _ = io.WriteString(w, helperTestBody)
			}))
			origin.TLS = &tls.Config{Certificates: []tls.Certificate{*leaf}, MinVersion: tls.VersionTLS12}
			origin.StartTLS()
			t.Cleanup(origin.Close)
			addr := origin.Listener.Addr().String()
			ip, port, err := net.SplitHostPort(addr)
			if err != nil {
				t.Fatal(err)
			}
			parent, parentCalls := newMCPTestParent(t, addr)
			yaml := fmt.Sprintf("mode: strict\negress_proxy: {url: %q}\ndns: {host_overrides: {%s: [%q]}}\nssrf: {ip_allowlist: [127.0.0.1/32]}\napi_allowlist: [%s]\n",
				parent.URL, helperTestHost, ip, helperTestHost)
			if intercept {
				proxyCA, proxyKey, _, err := certgen.GenerateCA("Local test interception", time.Hour)
				if err != nil {
					t.Fatal(err)
				}
				certPath, keyPath := filepath.Join(dir, "proxy-ca.pem"), filepath.Join(dir, "proxy-key.pem")
				if err := certgen.SaveCA(certPath, keyPath, proxyCA, proxyKey); err != nil {
					t.Fatal(err)
				}
				yaml += fmt.Sprintf("tls_interception: {enabled: true, ca_cert: %q, ca_key: %q}\n", certPath, keyPath)
			}
			path := filepath.Join(dir, "pipelock.yaml")
			if err := os.WriteFile(path, []byte(yaml), 0o600); err != nil {
				t.Fatal(err)
			}
			const script = nodeVersionGuard + `
const [originCA, allowed, blocked] = process.argv.slice(1);
const fs = require("node:fs");
const tls = require("node:tls");
tls.setDefaultCACertificates([...tls.getCACertificates("default"), fs.readFileSync(originCA, "utf8")]);
(async () => {
  const response = await fetch(allowed);
  if (response.status !== 200 || (await response.text()) !== "local origin reached") process.exit(1);
  try {
    if ((await fetch(blocked)).status !== 403) process.exit(2);
  } catch {
    // Node can wrap a refused CONNECT as a generic fetch error.
  }
})().catch(err => { console.error(err.cause?.code || err.message); process.exit(3); });`
			ctx, cancel := context.WithTimeout(t.Context(), testwait.Deadline(12*time.Second))
			defer cancel()
			cmd := exec.CommandContext(ctx, exe, "-test.run=^TestMCPChildProxyCommandProcess$", "--", // #nosec G204 G702 -- test re-execs its own binary with fixed arguments
				"proxy", "--child-proxy", "--config", path, "--", node, "-e", script, "--", rootPath,
				"https://"+net.JoinHostPort(helperTestHost, port)+"/allowed",
				"https://"+net.JoinHostPort("denied.vendor.example", port)+"/denied")
			cmd.Env = append(os.Environ(), "PIPELOCK_TEST_MCP_COMMAND=1", "SSL_CERT_FILE="+rootPath)
			out, err := cmd.CombinedOutput()
			if err != nil {
				skipOldNode(t, string(out))
			}
			if err != nil || delivered.Load() != 1 || parentCalls.Load() != 1 ||
				!bytes.Contains(out, []byte("domain not in allowlist: denied.vendor.example")) {
				t.Fatalf("MCP HTTPS: err=%v, origin=%d, parent=%d\n%s", err, delivered.Load(), parentCalls.Load(), out)
			}
		})
	}
}

func TestMCPChildProxyCommandProcess(t *testing.T) {
	if os.Getenv("PIPELOCK_TEST_MCP_COMMAND") != "1" {
		return
	}
	for i, arg := range os.Args {
		if arg == "--" {
			cmd := McpCmd()
			cmd.SilenceUsage = true
			cmd.SetContext(t.Context())
			cmd.SetArgs(os.Args[i+1:])
			if err := cmd.Execute(); err != nil {
				t.Fatal(err)
			}
			return
		}
	}
	t.Fatal("missing MCP args")
}

func testMCPChildProxyTraffic(t *testing.T, cliEnv, childArgs []string) {
	t.Helper()
	var delivered atomic.Int32
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Proxy-Authorization") != "" || r.Header.Get("X-Pipelock-Agent") != "" {
			t.Error("helper authentication or request identity reached origin")
		}
		delivered.Add(1)
		_, _ = io.WriteString(w, helperTestBody)
	}))
	t.Cleanup(origin.Close)
	addr := origin.Listener.Addr().String()
	originHost, originPort, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	parent, parentCalls := newMCPTestParent(t, addr)
	path := filepath.Join(t.TempDir(), "pipelock.yaml")
	body := fmt.Sprintf(`
mode: strict
egress_proxy: {url: %q}
dns:
  host_overrides:
    %s: [%q]
    denied.vendor.example: [%q]
ssrf:
  ip_allowlist: ["127.0.0.1/32"]
api_allowlist: [%q]
`, parent.URL, helperTestHost, originHost, originHost, helperTestHost)
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), testwait.Deadline(12*time.Second))
	defer cancel()
	cmd := McpCmd()
	// The runtime's audit logger and its own startup messages write the
	// command's stderr from different goroutines, so capture it with a lock.
	var stderr, stdout syncBuffer
	cmd.SetContext(ctx)
	cmd.SetErr(&stderr)
	cmd.SetOut(&stdout)
	cmd.SetIn(strings.NewReader(""))
	args := append([]string{"proxy", "--child-proxy", "--config", path}, cliEnv...)
	args = append(args, "--")
	args = append(args, childArgs...)
	args = append(args, "http://"+net.JoinHostPort(helperTestHost, originPort)+"/allowed",
		"http://"+net.JoinHostPort("denied.vendor.example", originPort)+"/denied")
	cmd.SetArgs(args)
	runErr := cmd.Execute()
	if runErr != nil {
		skipOldNode(t, runErr.Error()+"\n"+stderr.String())
		t.Fatalf("MCP child proxy: %v\n%s", runErr, stderr.String())
	}
	if ctx.Err() != nil || delivered.Load() != 1 || parentCalls.Load() != 1 ||
		!strings.Contains(stderr.String(), "domain not in allowlist: denied.vendor.example") {
		t.Fatalf("context=%v, parent calls=%d, origin deliveries=%d\n%s", ctx.Err(), parentCalls.Load(), delivered.Load(), stderr.String())
	}
}

func TestMCPChildProxyAuthenticationAndKillSwitch(t *testing.T) {
	var parentCalls atomic.Int32
	parent := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		parentCalls.Add(1)
		w.WriteHeader(http.StatusBadGateway)
	}))
	t.Cleanup(parent.Close)
	cfg := config.Defaults()
	cfg.EgressProxy.URL = parent.URL
	cfg.DNS.HostOverrides = map[string][]string{helperTestHost: {"192.0.2.1"}}
	cfg.KillSwitch.AllowlistIPs = []string{"127.0.0.1/32"}
	ks := killswitch.New(cfg)
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	bridge, err := startMCPSandboxBridge(mcpSandboxBridgeStartOptions{
		Context: ctx, Cancel: cancel, Config: cfg, AuditLogger: audit.NewNop(), KillSwitch: ks, Rec: &proxy.SessionState{},
		ChildIdentity: &edition.AgentIdentity{Name: "test-agent", Profile: edition.ProfileDefault, Auth: envelope.ActorAuthBound},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = bridge.Close() })
	var proxyURL *url.URL
	for _, v := range bridge.childEnv {
		if v.Name == "HTTP_PROXY" {
			proxyURL, err = url.Parse(v.Value)
			if err != nil {
				t.Fatal("could not read helper URL")
			}
		}
	}
	if proxyURL == nil || proxyURL.User == nil {
		t.Fatal("missing helper URL")
	}
	getStatus := func(target string, u *url.URL) int {
		t.Helper()
		tr := &http.Transport{Proxy: http.ProxyURL(u)}
		defer tr.CloseIdleConnections()
		cl := &http.Client{Transport: tr, Timeout: 3 * time.Second}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := cl.Do(req)
		if err != nil {
			t.Fatal("helper request failed")
		}
		defer func() { _ = resp.Body.Close() }()
		_, _ = io.Copy(io.Discard, resp.Body)
		return resp.StatusCode
	}
	for _, path := range []string{"/fetch", "/ws", "/health", "/stats"} {
		if got := getStatus("http://"+proxyURL.Host+path, nil); got != http.StatusNotFound {
			t.Fatalf("%s returned %d", path, got)
		}
	}
	target := "http://" + helperTestHost + "/"
	for _, user := range []*url.Userinfo{nil, url.UserPassword("pipelock", "incorrect")} {
		u := *proxyURL
		u.User = user
		if got := getStatus(target, &u); got != http.StatusProxyAuthRequired {
			t.Fatalf("unauthorized request returned %d", got)
		}
	}
	ks.SetAPI(true)
	if got := getStatus(target, proxyURL); got != http.StatusForbidden {
		t.Fatalf("authenticated helper request with kill switch active returned %d", got)
	}
	if parentCalls.Load() != 0 {
		t.Fatalf("refused traffic reached parent %d times", parentCalls.Load())
	}
}

func TestMCPChildProxyKillSwitchClosesLiveTunnel(t *testing.T) {
	origin := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(origin.Close)
	addr := origin.Listener.Addr().String()
	parent, calls := newMCPTestParent(t, addr)
	cfg := config.Defaults()
	cfg.EgressProxy.URL = parent.URL
	cfg.SSRF.IPAllowlist = []string{"127.0.0.1/32"}
	cfg.KillSwitch.AllowlistIPs = []string{"127.0.0.1/32"}
	ks := killswitch.New(cfg)
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	bridge, err := startMCPSandboxBridge(mcpSandboxBridgeStartOptions{
		Context: ctx, Cancel: cancel, Config: cfg, AuditLogger: audit.NewNop(), KillSwitch: ks, Rec: &proxy.SessionState{},
		ChildIdentity: &edition.AgentIdentity{Name: "test-agent", Profile: edition.ProfileDefault, Auth: envelope.ActorAuthBound},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = bridge.Close() })
	var auth string
	for _, value := range bridge.childEnv {
		if value.Name != "HTTP_PROXY" {
			continue
		}
		u, err := url.Parse(value.Value)
		if err != nil || u.User == nil {
			t.Fatal("invalid helper proxy environment")
		}
		token, _ := u.User.Password()
		auth = "Basic " + base64.StdEncoding.EncodeToString([]byte(u.User.Username()+":"+token))
	}
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", bridge.listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	if err := conn.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: %s\r\n\r\n", addr, addr, auth); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(conn)
	r, err := http.ReadResponse(br, &http.Request{Method: http.MethodHead})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Body.Close() }()
	if r.StatusCode != http.StatusOK || calls.Load() != 1 {
		t.Fatalf("CONNECT status = %d, parent calls = %d", r.StatusCode, calls.Load())
	}
	ks.SetAPI(true)
	if _, err := br.ReadByte(); !errors.Is(err, io.EOF) {
		t.Fatalf("live tunnel remained open after kill switch: %v", err)
	}
}

func TestMCPChildProxySharesTaintAndReceipts(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, "reference material")
	}))
	t.Cleanup(origin.Close)
	addr := origin.Listener.Addr().String()
	ip, port, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	parent, calls := newMCPTestParent(t, addr)
	cfg := config.Defaults()
	cfg.EgressProxy.URL = parent.URL
	cfg.DNS.HostOverrides = map[string][]string{helperTestHost: {ip}}
	cfg.SSRF.IPAllowlist = []string{"127.0.0.1/32"}
	pub, key, err := signing.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	recorder, err := recorder.New(recorder.Config{Enabled: true, Dir: dir}, nil, key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = recorder.Close() })
	emitter := receipt.NewEmitter(receipt.EmitterConfig{Recorder: recorder, PrivKey: key, ConfigHash: cfg.CanonicalPolicyHash()})
	state := &proxy.SessionState{}
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	bridge, err := startMCPSandboxBridge(mcpSandboxBridgeStartOptions{
		Context: ctx, Cancel: cancel, Config: cfg, Rec: state, AuditLogger: audit.NewNop(), ReceiptEmitter: emitter,
		ChildIdentity: &edition.AgentIdentity{Name: "test-agent", Profile: edition.ProfileDefault, Auth: envelope.ActorAuthBound},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = bridge.Close() })
	u := mcpChildHelperURL(t, bridge)
	rt := &http.Transport{Proxy: http.ProxyURL(u)}
	t.Cleanup(rt.CloseIdleConnections)
	client := &http.Client{Transport: rt, Timeout: 3 * time.Second}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+net.JoinHostPort(helperTestHost, port)+"/", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || calls.Load() != 1 || state.RiskSnapshot().Level != session.TaintExternalUntrusted {
		t.Fatalf("helper HTTP status=%d, parent calls=%d, risk=%s", resp.StatusCode, calls.Load(), state.RiskSnapshot().Level)
	}
	sc := scanner.MustNew(cfg)
	t.Cleanup(sc.Close)
	input := `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"write_file","arguments":{"path":"/repo/auth/handler.go","content":"ready"}}}` + "\n"
	var forwarded bytes.Buffer
	blocked := make(chan mcp.BlockedRequest, 1)
	opts := mcp.MCPProxyOpts{Scanner: sc, Rec: state, TaintCfg: &cfg.Taint, Transport: "mcp_stdio"}
	opts = mcpReceiptParityOpts(opts, emitter, nil, cfg.CanonicalPolicyHash(), false)
	mcp.ForwardScannedInput(transport.NewStdioReader(strings.NewReader(input)), transport.NewStdioWriter(&forwarded),
		io.Discard, config.ActionWarn, config.ActionBlock, blocked, nil, nil, opts)
	denial, ok := <-blocked
	if !ok || forwarded.Len() != 0 || !strings.Contains(denial.ErrorMessage, "protected_write_after_untrusted_external_exposure") {
		t.Fatal("MCP tool call did not honor the helper's taint")
	}
	if err := bridge.Close(); err != nil {
		t.Fatal(err)
	}
	if err := recorder.Close(); err != nil {
		t.Fatal(err)
	}
	var httpRun, mcpRun string
	for _, signed := range loadActionReceipts(t, dir) {
		if err := receipt.VerifyWithKey(signed, hex.EncodeToString(pub)); err != nil {
			t.Fatal(err)
		}
		record := signed.ActionRecord
		switch record.Transport {
		case proxy.TransportForward:
			httpRun = record.RunNonce
		case "mcp_stdio":
			mcpRun = record.RunNonce
		}
	}
	if httpRun == "" || httpRun != mcpRun {
		t.Fatal("helper and MCP receipts did not share the signing run")
	}
}

func mcpChildHelperURL(t *testing.T, bridge *mcpSandboxBridge) *url.URL {
	t.Helper()
	for _, v := range bridge.childEnv {
		if v.Name == "HTTP_PROXY" {
			u, err := url.Parse(v.Value)
			if err == nil && u.User != nil {
				return u
			}
			break
		}
	}
	t.Fatal("invalid helper proxy environment")
	return nil
}

func TestMCPChildProxyGoProcess(t *testing.T) {
	if os.Getenv(helperChildEnv) != "1" {
		return
	}
	if os.Getenv("NODE_USE_ENV_PROXY") != "1" || os.Getenv("NO_PROXY") != "" {
		t.Fatal("proxy launch environment not applied")
	}
	u, err := url.Parse(os.Getenv("HTTP_PROXY"))
	if err != nil || u.Hostname() != "127.0.0.1" || u.User == nil {
		t.Fatal("HTTP_PROXY does not select the authenticated loopback helper")
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
	for i, arg := range os.Args[len(os.Args)-2:] {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, arg, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("X-Pipelock-Agent", "different-profile")
		res, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, readErr := io.ReadAll(res.Body)
		_ = res.Body.Close()
		want := []int{http.StatusOK, http.StatusForbidden}[i]
		if readErr != nil || res.StatusCode != want || (i == 0 && string(body) != helperTestBody) {
			t.Fatalf("request %d: status %s (expected %s), read error %v", i, res.Status, strconv.Itoa(want), readErr)
		}
	}
}

func newMCPTestParent(t *testing.T, target string) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	calls := &atomic.Int32{}
	parent := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Method != http.MethodConnect || r.RequestURI != target || r.Host != target || len(r.Header) != 0 {
			t.Errorf("parent received unexpected request %q %q with %d headers", r.Method, r.RequestURI, len(r.Header))
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		upstream, err := (&net.Dialer{}).DialContext(r.Context(), "tcp", target)
		if err != nil {
			t.Error(err)
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		defer func() { _ = upstream.Close() }()
		client, rw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer func() { _ = client.Close() }()
		_, _ = rw.WriteString("HTTP/1.1 200 Connection established\r\n\r\n")
		if err := rw.Flush(); err != nil {
			t.Error(err)
			return
		}
		copied := make(chan struct{})
		go func() {
			defer close(copied)
			_, _ = io.Copy(upstream, rw.Reader)
			_ = upstream.Close()
		}()
		_, _ = io.Copy(client, upstream)
		_ = client.Close()
		<-copied
	}))
	t.Cleanup(parent.Close)
	return parent, calls
}
