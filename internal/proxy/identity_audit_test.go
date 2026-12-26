// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/audit"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/edition"
	"github.com/luckyPipewrench/pipelock/internal/emit"
	"github.com/luckyPipewrench/pipelock/internal/envelope"
	"github.com/luckyPipewrench/pipelock/internal/metrics"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

func identityAuditLogger(t *testing.T) (*audit.Logger, *auditLogBuffer, *reverseEmitSink) {
	t.Helper()
	logs := &auditLogBuffer{}
	logger, err := audit.NewWithStream("json", "stdout", "", true, true, logs)
	if err != nil {
		t.Fatal(err)
	}
	sink := &reverseEmitSink{}
	emitter := emit.NewEmitter("test", sink)
	logger.SetEmitter(emitter)
	t.Cleanup(func() { _ = emitter.Close() })
	return logger, logs, sink
}

func identityAuditProxy(t *testing.T, opts ...Option) (*Proxy, *auditLogBuffer, *reverseEmitSink) {
	t.Helper()
	logger, logs, sink := identityAuditLogger(t)
	cfg := config.Defaults()
	cfg.Internal = nil
	cfg.Mode = config.ModeStrict
	cfg.APIAllowlist = []string{"allowed.vendor.example"}
	cfg.ForwardProxy.Enabled = true
	cfg.WebSocketProxy.Enabled = true
	sc := scanner.MustNew(cfg)
	t.Cleanup(sc.Close)
	p, err := New(cfg, logger, sc, metrics.New(), opts...)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	return p, logs, sink
}

// Read the actual JSON lines, including duplicate keys that unmarshalling
// alone would hide. The parallel emitter map must keep its old contract.
func requireLocalAttribution(t *testing.T, line, method, policy, caller string, exported emit.Event) {
	t.Helper()
	var fields map[string]any
	if err := json.Unmarshal([]byte(line), &fields); err != nil {
		t.Fatal(err)
	}
	for key, want := range map[string]string{
		"selection_method": method, "policy_binding": policy, "caller_authentication": caller,
	} {
		if strings.Count(line, `"`+key+`":`) != 1 || fields[key] != want {
			t.Errorf("%s: want exactly one %s=%s, got %v", fields["event"], key, want, fields[key])
		}
		if _, ok := exported.Fields[key]; ok {
			t.Errorf("%s: exported local diagnostic %s", exported.Type, key)
		}
	}
	if fields["agent_auth"] != exported.Fields["agent_auth"] || fields["agent"] != exported.Fields["agent"] {
		t.Fatal("local and exported agent grades diverged")
	}
}

func identityAuditLine(t *testing.T, logs *auditLogBuffer, event string) string {
	t.Helper()
	for line := range strings.SplitSeq(logs.String(), "\n") {
		if strings.Contains(line, `"event":"`+event+`"`) {
			return line
		}
	}
	t.Fatalf("no %s audit event", event)
	return ""
}

func TestIdentityAuditTransports(t *testing.T) {
	upstream := okUpstream(t)
	addr := upstream.Listener.Addr().String()
	for _, tt := range []struct {
		name, verb, target, header, method string
	}{
		{"fetch", http.MethodGet, "/fetch?agent=hint&url=" + url.QueryEscape(upstream.URL), "", "query"},
		{"forward", http.MethodGet, upstream.URL + "/?agent=hint", "caller-a", "header"},
		{"connect", http.MethodConnect, addr, "", "fallback"},
		{"websocket", http.MethodGet, "/ws?url=ws://" + addr, "caller-a", "header"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			p, logs, sink := identityAuditProxy(t)
			req := httptest.NewRequestWithContext(t.Context(), tt.verb, tt.target, nil)
			req.Header.Set(edition.AgentHeader, tt.header)
			rec := httptest.NewRecorder()
			p.Handler().ServeHTTP(rec, req)
			if rec.Code != http.StatusForbidden {
				t.Fatalf("unexpected decision: %d", rec.Code)
			}
			event := waitForEvent(t, sink, emit.EventBlocked)
			if event.Fields["agent_auth"] != string(envelope.ActorAuthSelfDeclared) {
				t.Fatalf("legacy grade = %v", event.Fields["agent_auth"])
			}
			requireLocalAttribution(t, identityAuditLine(t, logs, event.Type), tt.method, "fallback", "unverified", event)
		})
	}
}

func TestIdentityAuditWebSocketLifetime(t *testing.T) {
	backend, stop := wsEchoServer(t)
	t.Cleanup(stop)
	logger, logs, sink := identityAuditLogger(t)
	addr, _, cleanup := setupWSProxyWithLogger(t, logger, func(cfg *config.Config) {
		cfg.DefaultAgentIdentity = "configured"
		cfg.BindDefaultAgentIdentity = true
	}, nil, nil)
	t.Cleanup(cleanup)
	conn, err := dialWSConnWithHeader(addr, backend, http.Header{edition.AgentHeader: {"caller-a"}})
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()
	for _, kind := range []string{emit.EventWSOpen, emit.EventWSClose} {
		ev := waitForEvent(t, sink, kind)
		requireLocalAttribution(t, identityAuditLine(t, logs, kind), "config_default", "fallback", "unverified", ev)
	}
}

func TestIdentityAuditInterceptInheritsConnect(t *testing.T) {
	backend := httptest.NewTLSServer(http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {
		t.Error("blocked request reached the origin")
	}))
	t.Cleanup(backend.Close)
	roots := x509.NewCertPool()
	roots.AddCert(backend.Certificate())
	logger, logs, sink := identityAuditLogger(t)
	addr, ca := setupCorrelationTLSProxy(t, logger, roots)
	tr := &http.Transport{
		TLSClientConfig:    &tls.Config{RootCAs: ca, MinVersion: tls.VersionTLS12},
		ProxyConnectHeader: http.Header{edition.AgentHeader: {"tunnel-caller"}},
	}
	status := doCorrelationGET(t, forwardProxyClient(t, addr, tr), backend.URL+"/?agent=inner&k="+corrTestAWSKey(), "")
	if status != http.StatusForbidden {
		t.Fatalf("unexpected intercept decision: %d", status)
	}
	event := waitForEvent(t, sink, emit.EventBlocked)
	if event.Fields["agent"] != "tunnel-caller" {
		t.Fatal("inner request changed the CONNECT identity")
	}
	requireLocalAttribution(t, identityAuditLine(t, logs, event.Type), "header", "fallback", "unverified", event)
}

func TestIdentityAuditConnectError(t *testing.T) {
	logger, logs, sink := identityAuditLogger(t)
	id := edition.AgentIdentity{Auth: envelope.ActorAuthBound, SelectionMethod: edition.SelectionListener}
	ctx := withResolvedAgent(t.Context(), id, &edition.ResolvedAgent{Name: "assigned"})
	// The missing target causes the constructor to log an error before
	// returning its fallback context. Both must keep the original resolution.
	got := newConnectAuditContext(ctx, logger, "", "192.0.2.1", "request", "assigned")
	if got.AgentAuth() != string(id.Auth) {
		t.Fatalf("constructor fallback lost the grade: %q", got.AgentAuth())
	}
	event := waitForEvent(t, sink, emit.EventError)
	requireLocalAttribution(t, identityAuditLine(t, logs, event.Type), "listener", "named_profile", "unverified", event)
}

func TestIdentityAuditConnectAddressMismatch(t *testing.T) {
	upstream := listenEcho(t)
	t.Cleanup(func() { _ = upstream.Close() })
	logger, logs, sink := identityAuditLogger(t)
	addr, _, cleanup := setupForwardProxyWithLogger(t, logger, func(cfg *config.Config) {
		addressHosts(cfg)
		cfg.DefaultAgentIdentity = "configured"
		cfg.BindDefaultAgentIdentity = true
	})
	t.Cleanup(cleanup)
	if got := connectHello(t, addr, upstream.Addr().String(), "elsewhere.example"); got != tunnelClosed {
		t.Fatalf("tunnel = %s, want %s", got, tunnelClosed)
	}
	event := waitForEvent(t, sink, emit.EventSNIMismatch)
	if got := event.Fields["category"]; got != sniCategoryAddressMismatch {
		t.Fatalf("category = %v, want %s", got, sniCategoryAddressMismatch)
	}
	requireLocalAttribution(t, identityAuditLine(t, logs, event.Type), "config_default", "fallback", "unverified", event)
}

func TestIdentityAuditReversePolicy(t *testing.T) {
	logger, logs, sink := identityAuditLogger(t)
	rp := newCaptureMetadataReverseProxy(t, captureMetadataConfig(), logger, nil, func(_ http.ResponseWriter, _ *http.Request) {
		t.Error("refused request reached the upstream")
	})
	ctx := edition.WithAgentOverride(t.Context(), "assigned")
	req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/submit", strings.NewReader("token="+corrTestAWSKey()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	rp.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("unexpected decision: %d", rec.Code)
	}
	// This event has always omitted the label and grade. Even an operator
	// binding must not add them or imply that the profile policy ran.
	event := waitForEvent(t, sink, emit.EventBodyDLP)
	if event.Fields["agent_auth"] != nil || event.Fields["agent"] != nil {
		t.Fatal("reverse body event acquired a label or grade")
	}
	requireLocalAttribution(t, identityAuditLine(t, logs, event.Type), "listener", "reverse", "unverified", event)
}

func TestIdentityAuditChildCredential(t *testing.T) {
	upstream := okUpstream(t)
	for _, method := range []string{http.MethodGet, http.MethodConnect} {
		t.Run(method, func(t *testing.T) {
			id := edition.AgentIdentity{Name: "assigned", Profile: "assigned", Auth: envelope.ActorAuthBound, SelectionMethod: edition.SelectionLaunch}
			p, logs, sink := identityAuditProxy(t, WithChildForwardIdentity(id, nil))
			target := upstream.URL
			if method == http.MethodConnect {
				target = upstream.Listener.Addr().String()
			}
			req := httptest.NewRequestWithContext(t.Context(), method, target, nil)
			authorization := "Basic " + base64.StdEncoding.EncodeToString([]byte("fixture:holder"))
			req.Header.Set("Proxy-Authorization", authorization)
			req.Header.Set(edition.AgentHeader, "ignored-label")
			// A configured identity and a header alone convey no proof.
			resolved, configured := p.resolveAgentFromRequest(req)
			ctx := withResolvedAgent(req.Context(), configured, resolved)
			if _, _, caller := AttributionFromContext(ctx).Fields(); caller != edition.CallerUnverified {
				t.Fatalf("unverified request claimed %q", caller)
			}
			rec := httptest.NewRecorder()
			p.ChildForwardHandler(authorization).ServeHTTP(rec, req)
			if rec.Code != http.StatusForbidden {
				t.Fatalf("unexpected scan decision: %d", rec.Code)
			}
			event := waitForEvent(t, sink, emit.EventBlocked)
			if event.Fields["agent"] != id.Name || event.Fields["agent_auth"] != string(id.Auth) {
				t.Fatal("child identity or grade changed")
			}
			line := identityAuditLine(t, logs, event.Type)
			if strings.Contains(line, authorization) || strings.Contains(line, "ignored-label") {
				t.Fatal("child event includes the credential or discarded label")
			}
			requireLocalAttribution(t, line, "launch", "named_profile", "child_proxy_credential", event)
			if _, _, caller := AttributionFromContext(ctx).Fields(); caller != edition.CallerUnverified {
				t.Fatal("credential verification altered a previous request")
			}
		})
	}
}
