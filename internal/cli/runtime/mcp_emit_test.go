// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package runtime

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/testport"
	"github.com/luckyPipewrench/pipelock/internal/testwait"
)

// webhookRecorder captures every body POSTed to it.
type webhookRecorder struct {
	mu          sync.Mutex
	bodies      []string
	arrived     chan struct{}
	release     <-chan struct{}
	arrivedOnce sync.Once
}

func (r *webhookRecorder) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	if r.arrived != nil {
		r.arrivedOnce.Do(func() { close(r.arrived) })
	}
	if r.release != nil {
		select {
		case <-r.release:
		case <-req.Context().Done():
			return
		case <-time.After(testwait.Deadline(10 * time.Second)):
			w.WriteHeader(http.StatusGatewayTimeout)
			return
		}
	}
	body, _ := io.ReadAll(req.Body)
	r.mu.Lock()
	r.bodies = append(r.bodies, string(body))
	r.mu.Unlock()
	w.WriteHeader(http.StatusOK)
}

func (r *webhookRecorder) snapshot() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.bodies...)
}

func writeMCPEmitConfig(t *testing.T, emitSection string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "pipelock.yaml")
	data := `mode: balanced
mcp_input_scanning:
  enabled: true
  action: block
mcp_tool_scanning:
  enabled: false
mcp_tool_policy:
  enabled: false
logging:
  format: json
  output: stdout
  include_blocked: true
` + emitSection
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func mcpEmitProxyArgs(configPath string) []string {
	return []string{
		"proxy",
		"--config", configPath,
		"--env", "PIPELOCK_TEST_MCP_HELPER=1",
		"--",
		os.Args[0],
		"-test.run=TestMCPRuntimeHelperProcess$",
	}
}

// TestMCPProxyDeliversBlockedEventToWebhook proves a wrapper honors emit:
// a blocked tool call reaches the configured webhook, and the event carries
// the finding rather than the secret that triggered it.
func TestMCPProxyDeliversBlockedEventToWebhook(t *testing.T) {
	arrived := make(chan struct{})
	release := make(chan struct{})
	recorder := &webhookRecorder{arrived: arrived, release: release}
	srv := httptest.NewServer(recorder)
	defer srv.Close()
	var releaseOnce sync.Once
	releaseDelivery := func() { releaseOnce.Do(func() { close(release) }) }
	// Release before closing the server, including every assertion failure.
	defer releaseDelivery()

	configPath := writeMCPEmitConfig(t, fmt.Sprintf(`emit:
  instance_id: mcp-emit-test
  webhook:
    url: %q
    min_severity: info
    timeout_seconds: %d
`, srv.URL, int(testwait.Deadline(10*time.Second)/time.Second)+1))

	// Built at runtime so the repository holds no credential-shaped literal.
	secret := "AKIA" + "Z7VRSQ5TJN2XMPLQ"
	input := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"runtime-test","version":"0"}}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"play_game","arguments":{"player":"` + secret + `"}}}`,
	}, "\n") + "\n"

	type commandResult struct {
		stdout, stderr string
		err            error
	}
	cmdDone := make(chan commandResult, 1)
	go func() {
		stdout, stderr, err := runMCPProxyCommandWithInput(t, mcpEmitProxyArgs(configPath), input)
		cmdDone <- commandResult{stdout: stdout, stderr: stderr, err: err}
	}()
	select {
	case <-arrived:
	case result := <-cmdDone:
		t.Fatalf("proxy returned before webhook arrival: %v\nstderr:\n%s", result.err, result.stderr)
	case <-time.After(testwait.Deadline(10 * time.Second)):
		t.Fatal("webhook delivery did not arrive")
	}
	// Give the proxy time to finish its other shutdown work while the send
	// remains in flight. A Close that does not wait must fail here, even if
	// the recorder could finish the delivery after the command returns.
	select {
	case result := <-cmdDone:
		t.Fatalf("proxy returned while webhook delivery was held: %v\nstderr:\n%s", result.err, result.stderr)
	case <-time.After(testwait.Deadline(2 * time.Second)):
	}
	releaseDelivery()
	var result commandResult
	select {
	case result = <-cmdDone:
	case <-time.After(testwait.Deadline(10 * time.Second)):
		t.Fatal("proxy did not finish after webhook delivery was released")
	}
	stdout, stderr, err := result.stdout, result.stderr, result.err
	if err != nil {
		t.Fatalf("mcp proxy: %v\nstderr:\n%s", err, stderr)
	}
	if !strings.Contains(stdout, `"id":2`) || !strings.Contains(stdout, `"error"`) {
		t.Fatalf("expected tool call 2 to be blocked, stdout:\n%s", stdout)
	}
	// A launch without --agent uses fallback policy. The launcher makes
	// no assertion about which client sent an individual protocol message.
	requireMCPAuditAttribution(t, stderr, "fallback", "fallback", "unreported")

	// The emitter is closed when the command returns, and the webhook sink
	// drains its queue on Close, so delivery has completed by now.
	bodies := recorder.snapshot()
	if len(bodies) == 0 {
		t.Fatalf("webhook received no events; emit section was ignored\nstderr:\n%s", stderr)
	}
	var sawBlocked bool
	for _, body := range bodies {
		if strings.Contains(body, `"selection_method"`) || strings.Contains(body, `"policy_binding"`) || strings.Contains(body, `"caller_authentication"`) {
			t.Fatal("webhook contains local attribution")
		}
		if strings.Contains(body, secret) {
			t.Fatalf("webhook event leaked the blocked secret: %s", body)
		}
		if strings.Contains(body, `"pipelock_instance":"mcp-emit-test"`) && strings.Contains(body, `"type":"blocked"`) {
			sawBlocked = true
		}
	}
	if !sawBlocked {
		t.Fatalf("no blocked event with the configured instance; got:\n%s", strings.Join(bodies, "\n"))
	}
}

func TestMCPLaunchWarningAttribution(t *testing.T) {
	path := writeMCPEmitConfig(t, `dlp:
  patterns:
    - name: Catalog observation
      regex: 'fixture-catalog'
      severity: medium
      action: warn
`)
	input := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_status","arguments":{"book":"fixture-catalog"}}}` + "\n"
	_, logs, err := runMCPProxyCommandWithInput(t, mcpEmitProxyArgs(path), input)
	if err != nil {
		t.Fatal(err)
	}
	requireMCPEventAttribution(t, logs, "dlp_warn", "fallback", "fallback", "unreported")
}

func requireMCPAuditAttribution(t *testing.T, logs, method, policy, caller string) {
	t.Helper()
	requireMCPEventAttribution(t, logs, "blocked", method, policy, caller)
}

func requireMCPEventAttribution(t *testing.T, logs, event, method, policy, caller string) {
	t.Helper()
	for line := range strings.SplitSeq(logs, "\n") {
		if !strings.Contains(line, `"event":"`+event+`"`) {
			continue
		}
		for key, want := range map[string]string{
			"selection_method": method, "policy_binding": policy, "caller_authentication": caller,
		} {
			if strings.Count(line, `"`+key+`":`) != 1 || !strings.Contains(line, `"`+key+`":"`+want+`"`) {
				t.Fatalf("%s event: want one %s=%s", event, key, want)
			}
		}
		return
	}
	t.Fatalf("missing local MCP %s event", event)
}

// TestMCPProxyRefusesStartWhenEmitSinkCannotBeBuilt proves the wrapper fails
// closed: a configured audit destination that cannot be created stops startup
// before the wrapped server is launched.
func TestMCPProxyRefusesStartWhenEmitSinkCannotBeBuilt(t *testing.T) {
	// A valid tcp syslog address with nothing listening: the sink dials at
	// construction, so building it fails with connection refused.
	closedAddr := testport.Addr(t)

	configPath := writeMCPEmitConfig(t, fmt.Sprintf(`emit:
  syslog:
    address: "tcp://%s"
`, closedAddr))
	input := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"runtime-test","version":"0"}}}` + "\n"

	stdout, stderr, err := runMCPProxyCommandWithInput(t, mcpEmitProxyArgs(configPath), input)
	if err == nil {
		t.Fatalf("expected startup to fail with an unusable syslog sink\nstdout:\n%s\nstderr:\n%s", stdout, stderr)
	}
	if !strings.Contains(err.Error(), "creating emit sinks") {
		t.Fatalf("unexpected error: %v", err)
	}
	if strings.Contains(stdout, "test-mcp-helper") {
		t.Fatalf("wrapped server answered initialize; startup did not abort before launch:\n%s", stdout)
	}
}

func TestRunMCPListenerToolPolicyEmitsOneBlock(t *testing.T) {
	testport.WithAddrs(t, 2, func(addrs []string) error {
		fetchAddr, mcpAddr := addrs[0], addrs[1]
		recorder := &webhookRecorder{}
		webhook := httptest.NewServer(recorder)
		defer webhook.Close()
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		defer upstream.Close()
		cfgPath := writeServerTestConfig(t, fmt.Sprintf(`version: 1
mode: balanced
mcp_tool_policy:
  enabled: true
  action: block
  rules:
    - name: deny-read
      tool_pattern: "^read_file$"
      action: block
fetch_proxy:
  listen: %q
logging:
  format: json
  output: stdout
  include_blocked: true
emit:
  webhook:
    url: %q
    min_severity: info
`, fetchAddr, webhook.URL))
		s, buf := newTestServerForStart(t, func(o *ServerOpts) {
			o.ConfigFile = cfgPath
			o.Listen = fetchAddr
			o.ListenChanged = true
			o.MCPListen = mcpAddr
			o.MCPUpstream = upstream.URL
		})
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		errCh := make(chan error, 1)
		go func() {
			defer close(errCh)
			errCh <- s.Start(ctx)
		}()
		defer func() {
			cancel()
			_ = s.Shutdown(context.Background())
			select {
			case err := <-errCh:
				t.Logf("goroutine result: %v", err)
			case <-time.After(testwait.Deadline(5 * time.Second)):
				t.Error("run MCP listener did not stop")
			}
		}()
		if err := waitForPortOrCommandExitResult(mcpAddr, errCh, buf); err != nil {
			return err
		}
		body := postTokenlessListenerToolCall(t, mcpAddr, 1)
		if !strings.Contains(body, `"error"`) {
			t.Fatalf("tool policy did not block: %s", body)
		}
		testwait.For(t, 3*time.Second, func() bool {
			return strings.Contains(strings.Join(recorder.snapshot(), "\n"), `"scanner":"mcp_tool_policy"`)
		}, "MCP listener webhook block event")
		got := strings.Join(recorder.snapshot(), "\n")
		if strings.Count(got, `"type":"blocked"`) != 1 || !strings.Contains(got, `"scanner":"mcp_tool_policy"`) || !strings.Contains(got, "mcp_tool_policy.rules") {
			t.Fatalf("run MCP listener event missing or mislabeled: %s", got)
		}
		return nil
	})
}
