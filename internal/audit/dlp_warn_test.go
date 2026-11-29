// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/emit"
)

const (
	wantMode             = "warn"
	wantTransportFetch   = "fetch"
	wantTransportBody    = "body"
	wantPatternStagedKey = "staged-key"
	wantPatternStagedTok = "staged-token"
	wantSeverityHigh     = "high"
	wantSeverityMedium   = "medium"
)

func TestLogDLPWarn_EmitsCorrectFields(t *testing.T) {
	var buf bytes.Buffer
	logger, err := New("json", "custom", "", true, true)
	if err != nil {
		t.Fatalf("failed to create logger: %v", err)
	}
	logger.zl = logger.zl.Output(&buf)

	ctx, ctxErr := NewHTTPLogContext("GET", "https://example.com/api", "10.0.0.1", "req-42", "test-agent")
	if ctxErr != nil {
		t.Fatalf("NewHTTPLogContext: %v", ctxErr)
	}
	logger.LogDLPWarn(ctx, wantPatternStagedKey, wantSeverityHigh, wantTransportFetch)

	output := buf.String()
	if output == "" {
		t.Fatal("expected log output, got empty")
	}

	var entry map[string]any
	if err := json.Unmarshal([]byte(strings.TrimSpace(output)), &entry); err != nil {
		t.Fatalf("failed to parse log entry: %v\nraw: %s", err, output)
	}

	checks := map[string]string{
		"event":     string(EventDLPWarn),
		"mode":      wantMode,
		"pattern":   wantPatternStagedKey,
		"severity":  wantSeverityHigh,
		"transport": wantTransportFetch,
		"method":    "GET",
		"url":       "https://example.com/[redacted]",
		"client_ip": "10.0.0.1",
	}
	for key, want := range checks {
		got, ok := entry[key]
		if !ok {
			t.Errorf("missing field %q in log entry", key)
			continue
		}
		if gotStr, ok := got.(string); !ok || gotStr != want {
			t.Errorf("field %q: want %q, got %v", key, want, got)
		}
	}
}

func TestLogDLPWarn_EventTypeConstant(t *testing.T) {
	if EventDLPWarn != "dlp_warn" {
		t.Errorf("EventDLPWarn should be %q, got %q", "dlp_warn", EventDLPWarn)
	}
}

func TestLogDLPCredentialAudienceAllow_EmitsBoundedFields(t *testing.T) {
	var buf bytes.Buffer
	logger, err := New("json", "custom", "", true, true)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	logger.zl = logger.zl.Output(&buf)
	ctx, err := NewHTTPLogContext("POST", "https://api.vendor.example/v1", "192.0.2.1", "req-audience", "agent")
	if err != nil {
		t.Fatalf("NewHTTPLogContext: %v", err)
	}
	logger.LogDLPCredentialAudienceAllow(ctx, "OpenAI API Key", "body", "api.openai.com")

	var entry map[string]any
	if err := json.Unmarshal([]byte(strings.TrimSpace(buf.String())), &entry); err != nil {
		t.Fatalf("decode audit event: %v", err)
	}
	if entry["event"] != string(EventDLPCredentialAudienceAllow) || entry["pattern"] != "OpenAI API Key" || entry["surface"] != "body" || entry["destination"] != "api.openai.com" || entry["request_id"] != "req-audience" {
		t.Fatalf("credential audience audit fields = %#v", entry)
	}
}

func TestLogDLPIssuerCookieAllow_EmitsBoundedFields(t *testing.T) {
	var buf bytes.Buffer
	logger, err := New("json", "custom", "", true, true)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	logger.zl = logger.zl.Output(&buf)
	ctx, err := NewHTTPLogContext("GET", "https://app.vendor.example/account", "192.0.2.5", "req-issuer-cookie", "agent-one")
	if err != nil {
		t.Fatalf("NewHTTPLogContext: %v", err)
	}
	logger.LogDLPIssuerCookieAllow(ctx, "AWS Access ID", "AWSALB", "app.vendor.example")

	var entry map[string]any
	if err := json.Unmarshal([]byte(strings.TrimSpace(buf.String())), &entry); err != nil {
		t.Fatalf("decode audit event: %v", err)
	}
	if entry["event"] != string(EventDLPIssuerCookieAllow) || entry["pattern"] != "AWS Access ID" ||
		entry["cookie"] != "AWSALB" || entry["surface"] != "header" || entry["destination"] != "app.vendor.example" ||
		entry["request_id"] != "req-issuer-cookie" {
		t.Fatalf("issuer cookie allow audit fields = %#v", entry)
	}
}

func TestLogDLPIssuerCookieAllow_EmitterReceivesEvent(t *testing.T) {
	var buf bytes.Buffer
	logger, err := New("json", "custom", "", true, true)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	logger.zl = logger.zl.Output(&buf)

	sink := &collectingSink{}
	emitter := emit.NewEmitter("test-dlp-issuer-cookie", sink)
	logger.SetEmitter(emitter)
	t.Cleanup(func() { _ = emitter.Close() })

	ctx, err := NewHTTPLogContext("GET", "https://app.vendor.example/account", "192.0.2.6", "req-issuer-cookie-2", "agent-two")
	if err != nil {
		t.Fatalf("NewHTTPLogContext: %v", err)
	}
	logger.LogDLPIssuerCookieAllow(ctx, "JWT Token", "session", "app.vendor.example")
	_ = emitter.Close()

	sink.mu.Lock()
	defer sink.mu.Unlock()
	if len(sink.events) == 0 {
		t.Fatal("emitter should have received an event")
	}
	ev := sink.events[0]
	if ev.Type != string(EventDLPIssuerCookieAllow) {
		t.Errorf("emitted event type: want %q, got %q", EventDLPIssuerCookieAllow, ev.Type)
	}
	if ev.Fields["cookie"] != "session" {
		t.Errorf("emitted cookie: want %q, got %v", "session", ev.Fields["cookie"])
	}
}

func TestLogDLPDropped_EmitsInformationalReason(t *testing.T) {
	var buf bytes.Buffer
	logger, err := New("json", "custom", "", true, true)
	if err != nil {
		t.Fatalf("failed to create logger: %v", err)
	}
	logger.zl = logger.zl.Output(&buf)
	ctx, err := NewHTTPLogContext("GET", "https://example.test/path", "192.0.2.1", "req-dropped", "")
	if err != nil {
		t.Fatalf("NewHTTPLogContext: %v", err)
	}
	logger.LogDLPDropped(ctx, "test-pattern", "informational", "fetch", "suppressed")
	var entry map[string]any
	if err := json.Unmarshal([]byte(strings.TrimSpace(buf.String())), &entry); err != nil {
		t.Fatalf("invalid audit event: %v", err)
	}
	if entry["reason"] != "suppressed" || entry["transport"] != "fetch" || entry["pattern"] != "test-pattern" {
		t.Fatalf("dropped audit fields = %#v", entry)
	}
}

func TestLogDLPInformational_SurfaceRemediation(t *testing.T) {
	for _, mode := range []string{"warn", "suppressed"} {
		for _, tc := range []struct {
			surface string
			want    string
		}{
			{"header", "false-positive header finding"},
			{"body", "Request body DLP matched"},
			{"fetch", "exempt_domains"},
			{"mcp_stdio", "exempt_domains"},
			{"unknown", "exempt_domains"},
		} {
			t.Run(mode+"/"+tc.surface, func(t *testing.T) {
				var buf bytes.Buffer
				logger, err := New("json", "custom", "", true, true)
				if err != nil {
					t.Fatal(err)
				}
				logger.zl = logger.zl.Output(&buf)
				sink := &collectingSink{}
				emitter := emit.NewEmitter("test-dlp-surface-hint", sink)
				logger.SetEmitter(emitter)
				t.Cleanup(func() { _ = emitter.Close() })
				ctx, err := NewHTTPLogContext("POST", "https://api.vendor.example/path", "192.0.2.1", "req-hint", "")
				if err != nil {
					t.Fatal(err)
				}
				if mode == "warn" {
					logger.LogDLPWarn(ctx, "test-pattern", "high", tc.surface)
				} else {
					logger.LogDLPDropped(ctx, "test-pattern", "high", tc.surface, mode)
				}
				var entry map[string]any
				if err := json.Unmarshal(bytes.TrimSpace(buf.Bytes()), &entry); err != nil {
					t.Fatal(err)
				}
				hint, ok := entry["remediation_hint"].(string)
				if !ok || !strings.Contains(hint, tc.want) {
					t.Fatalf("remediation_hint = %q, want %q", hint, tc.want)
				}
				if entry["transport"] != tc.surface || entry["reason"] != mode {
					t.Fatalf("surface/reason changed: %#v", entry)
				}
				_ = emitter.Close()
				sink.mu.Lock()
				defer sink.mu.Unlock()
				if len(sink.events) != 1 || sink.events[0].Fields["remediation_hint"] != hint {
					t.Fatalf("emitter disagrees with audit hint: %#v", sink.events)
				}
			})
		}
	}
}

func TestLogDLPWarn_EmitterReceivesEvent(t *testing.T) {
	var buf bytes.Buffer
	logger, err := New("json", "custom", "", true, true)
	if err != nil {
		t.Fatalf("failed to create logger: %v", err)
	}
	logger.zl = logger.zl.Output(&buf)

	sink := &collectingSink{}
	emitter := emit.NewEmitter("test-dlp-warn", sink)
	logger.SetEmitter(emitter)
	t.Cleanup(func() { _ = emitter.Close() })

	ctx, ctxErr := NewHTTPLogContext("POST", "https://api.example.com/v1", "10.0.0.2", "req-99", "my-agent")
	if ctxErr != nil {
		t.Fatalf("NewHTTPLogContext: %v", ctxErr)
	}
	logger.LogDLPWarn(ctx, wantPatternStagedTok, wantSeverityMedium, wantTransportBody)

	_ = emitter.Close() // flush

	sink.mu.Lock()
	defer sink.mu.Unlock()

	if len(sink.events) == 0 {
		t.Fatal("emitter should have received an event")
	}
	ev := sink.events[0]
	if ev.Type != string(EventDLPWarn) {
		t.Errorf("emitted event type: want %q, got %q", EventDLPWarn, ev.Type)
	}
	if ev.Fields["mode"] != wantMode {
		t.Errorf("emitted mode: want %q, got %v", wantMode, ev.Fields["mode"])
	}
	if ev.Fields["pattern"] != wantPatternStagedTok {
		t.Errorf("emitted pattern: want %q, got %v", wantPatternStagedTok, ev.Fields["pattern"])
	}
	if ev.Fields["transport"] != wantTransportBody {
		t.Errorf("emitted transport: want %q, got %v", wantTransportBody, ev.Fields["transport"])
	}
}

func TestLogDLPWarn_RedactsContentBearingFields(t *testing.T) {
	var buf bytes.Buffer
	logger, err := New("json", "custom", "", true, true)
	if err != nil {
		t.Fatalf("failed to create logger: %v", err)
	}
	logger.zl = logger.zl.Output(&buf)

	sink := &collectingSink{}
	emitter := emit.NewEmitter("test-dlp-warn-redact", sink)
	logger.SetEmitter(emitter)
	t.Cleanup(func() { _ = emitter.Close() })

	const secret = "sk-live-" + "0123456789abcdef0123456789abcdef"
	rawURL := "https://api.vendor.example/v1/chat?api_key=" + secret
	logger.LogDLPWarn(LogContext{
		method:    "GET",
		url:       rawURL,
		target:    rawURL,
		resource:  secret,
		clientIP:  "10.0.0.3",
		requestID: "req-dlp-warn-redact",
		agent:     "test-agent",
	}, wantPatternStagedKey, wantSeverityHigh, wantTransportFetch)

	if err := emitter.Close(); err != nil {
		t.Fatalf("emitter.Close: %v", err)
	}
	output := buf.String()
	if output == "" {
		t.Fatal("expected log output, got empty")
	}
	if strings.Contains(output, secret) {
		t.Fatalf("DLP warn log leaked the matched credential: %s", output)
	}

	var entry map[string]any
	if err := json.Unmarshal([]byte(strings.TrimSpace(output)), &entry); err != nil {
		t.Fatalf("failed to parse log entry: %v\nraw: %s", err, output)
	}
	if entry["url"] != "https://api.vendor.example/[redacted]" {
		t.Errorf("log url = %v, want redacted scheme+host", entry["url"])
	}
	if entry["target"] != "https://api.vendor.example/[redacted]" {
		t.Errorf("log target = %v, want redacted scheme+host", entry["target"])
	}
	if entry["resource"] != "[redacted]" {
		t.Errorf("log resource = %v, want redacted marker", entry["resource"])
	}

	ev := sink.onlyEvent(t)
	if ev.Type != string(EventDLPWarn) {
		t.Fatalf("emitted event type = %q, want %q", ev.Type, EventDLPWarn)
	}
	if ev.Fields["url"] != "https://api.vendor.example/[redacted]" {
		t.Errorf("emitted url = %v, want redacted scheme+host", ev.Fields["url"])
	}
	if ev.Fields["target"] != "https://api.vendor.example/[redacted]" {
		t.Errorf("emitted target = %v, want redacted scheme+host", ev.Fields["target"])
	}
	if ev.Fields["resource"] != "[redacted]" {
		t.Errorf("emitted resource = %v, want redacted marker", ev.Fields["resource"])
	}
	rawEvent, err := json.Marshal(ev)
	if err != nil {
		t.Fatalf("marshal emitted event: %v", err)
	}
	if strings.Contains(string(rawEvent), secret) {
		t.Fatalf("DLP warn emitted event leaked the matched credential: %s", rawEvent)
	}
}

// The audience-allow event carries operator context, and that context can hold
// credential material: an API key riding in a query string is the ordinary
// case. The event must record WHERE the allow happened without recording the
// secret that earned it, or the audit log becomes the leak it exists to detect.
func TestLogDLPCredentialAudienceAllow_RedactsCredentialBearingContext(t *testing.T) {
	// Built from parts at runtime so the repository secret scanner does not
	// match a literal provider key in test source; this is the convention the
	// contributor guide names for fake credentials.
	secret := "sk-" + "proj-" + strings.Repeat("a", 24)

	newLogger := func(t *testing.T) (*Logger, *bytes.Buffer) {
		t.Helper()
		var buf bytes.Buffer
		logger, err := New("json", "custom", "", true, true)
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		logger.zl = logger.zl.Output(&buf)
		return logger, &buf
	}

	t.Run("url context", func(t *testing.T) {
		logger, buf := newLogger(t)
		ctx, err := NewHTTPLogContext("POST", "https://api.openai.com/v1?key="+secret, "192.0.2.1", "req-url", "agent")
		if err != nil {
			t.Fatalf("NewHTTPLogContext: %v", err)
		}
		logger.LogDLPCredentialAudienceAllow(ctx, "OpenAI API Key", "url", "api.openai.com")
		if strings.Contains(buf.String(), secret) {
			t.Fatalf("audit event leaked the credential: %s", buf.String())
		}
	})

	// Deliberately NOT tested: a credential planted in the request ID. That
	// field is a locally generated counter (internal/proxy/proxy.go builds it as
	// "req-%d"), never client-supplied, so a secret cannot arrive in it and a
	// test asserting otherwise would encode a threat that does not exist.

	// CONTROL: the same logger DOES emit the non-secret context, so the
	// assertions above cannot pass by the event being empty.
	t.Run("control, context is still recorded", func(t *testing.T) {
		logger, buf := newLogger(t)
		ctx, err := NewHTTPLogContext("POST", "https://api.openai.com/v1", "192.0.2.1", "req-control", "agent")
		if err != nil {
			t.Fatalf("NewHTTPLogContext: %v", err)
		}
		logger.LogDLPCredentialAudienceAllow(ctx, "OpenAI API Key", "url", "api.openai.com")
		if !strings.Contains(buf.String(), "req-control") || !strings.Contains(buf.String(), "api.openai.com") {
			t.Fatalf("control failed: context missing from event: %s", buf.String())
		}
	})
}

func TestLogDLPIssuerJoinedViewAllow_EmitsBoundedFields(t *testing.T) {
	var buf bytes.Buffer
	logger, err := New("json", "custom", "", true, true)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	logger.zl = logger.zl.Output(&buf)
	targetURL := "https://records.vendor.example/detail?wo=" + strings.Repeat("4111", 1) + strings.Repeat("1111", 1) + "&site=" + strings.Repeat("1111", 2)
	ctx, err := NewHTTPLogContext("GET", targetURL, "192.0.2.7", "req-joined-view", "agent-one")
	if err != nil {
		t.Fatalf("NewHTTPLogContext: %v", err)
	}
	logger.LogDLPIssuerJoinedViewAllow(ctx, "records.vendor.example")

	line := strings.TrimSpace(buf.String())
	var entry map[string]any
	if err := json.Unmarshal([]byte(line), &entry); err != nil {
		t.Fatalf("decode audit event: %v", err)
	}
	if entry["event"] != "dlp_issuer_joined_view_allow" || entry["surface"] != "url_query_joined" ||
		entry["destination"] != "records.vendor.example" || entry["request_id"] != "req-joined-view" ||
		entry["mitre_technique"] != TechniqueForScanner("dlp") || entry["mitre_technique"] == "" {
		t.Fatalf("joined view allow audit fields = %#v", entry)
	}
	if _, named := entry["pattern"]; named {
		t.Fatalf("joined view allow named a pattern: %#v", entry)
	}
	for _, leaked := range []string{"41111111", "11111111", "wo=", "site=", "entropy"} {
		if strings.Contains(line, leaked) {
			t.Fatalf("joined view allow event leaked %q: %s", leaked, line)
		}
	}
}

func TestLogDLPIssuerJoinedViewAllow_EmitterReceivesEvent(t *testing.T) {
	var buf bytes.Buffer
	logger, err := New("json", "custom", "", true, true)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	logger.zl = logger.zl.Output(&buf)
	sink := &collectingSink{}
	emitter := emit.NewEmitter("test-dlp-issuer-joined-view", sink)
	logger.SetEmitter(emitter)
	t.Cleanup(func() { _ = emitter.Close() })

	ctx, err := NewHTTPLogContext("GET", "https://records.vendor.example/detail", "192.0.2.8", "req-joined-view-2", "agent-two")
	if err != nil {
		t.Fatalf("NewHTTPLogContext: %v", err)
	}
	logger.LogDLPIssuerJoinedViewAllow(ctx, "records.vendor.example")
	_ = emitter.Close()

	sink.mu.Lock()
	defer sink.mu.Unlock()
	if len(sink.events) != 1 {
		t.Fatalf("emitter received %d events, want 1", len(sink.events))
	}
	ev := sink.events[0]
	if ev.Type != string(EventDLPIssuerJoinedViewAllow) || ev.Fields["destination"] != "records.vendor.example" {
		t.Fatalf("emitted event = %+v", ev)
	}
}

func TestLogDLPIssuerJoinedViewAllow_NoEmitter(t *testing.T) {
	var buf bytes.Buffer
	logger, err := New("json", "custom", "", true, true)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	logger.zl = logger.zl.Output(&buf)
	logger.LogDLPIssuerJoinedViewAllow(LogContext{}, "records.vendor.example")
	if !strings.Contains(buf.String(), "dlp_issuer_joined_view_allow") {
		t.Fatalf("event not written without an emitter: %q", buf.String())
	}
	NewNop().LogDLPIssuerJoinedViewAllow(LogContext{}, "records.vendor.example")
}

func TestLogDLPIssuerNumericCardJoinAllow_EmitsBoundedFields(t *testing.T) {
	var buf bytes.Buffer
	logger, err := New("json", "custom", "", true, true)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	logger.zl = logger.zl.Output(&buf)
	halfA := "42000" + "123456"
	halfB := "7890" + "1239"
	ctx, err := NewHTTPLogContext("GET", "https://records.vendor.example/detail?wo="+halfA+"&site="+halfB, "192.0.2.9", "req-numeric-join", "agent-one")
	if err != nil {
		t.Fatalf("NewHTTPLogContext: %v", err)
	}
	logger.LogDLPIssuerNumericCardJoinAllow(ctx, "records.vendor.example")

	line := strings.TrimSpace(buf.String())
	var entry map[string]any
	if err := json.Unmarshal([]byte(line), &entry); err != nil {
		t.Fatalf("decode audit event: %v", err)
	}
	if entry["event"] != "dlp_issuer_numeric_card_join_allow" || entry["surface"] != "url_query_joined" ||
		entry["destination"] != "records.vendor.example" || entry["request_id"] != "req-numeric-join" ||
		entry["mitre_technique"] != TechniqueForScanner("dlp") || entry["mitre_technique"] == "" {
		t.Fatalf("numeric card join allow audit fields = %#v", entry)
	}
	if _, named := entry["pattern"]; named {
		t.Fatalf("numeric card join allow named a pattern: %#v", entry)
	}
	for _, leaked := range []string{halfA, halfB, "wo=", "site=", "entropy"} {
		if strings.Contains(line, leaked) {
			t.Fatalf("numeric card join allow event leaked %q: %s", leaked, line)
		}
	}
}

func TestLogDLPIssuerNumericCardJoinAllow_EmitterReceivesEvent(t *testing.T) {
	var buf bytes.Buffer
	logger, err := New("json", "custom", "", true, true)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	logger.zl = logger.zl.Output(&buf)
	sink := &collectingSink{}
	emitter := emit.NewEmitter("test-dlp-issuer-numeric-card-join", sink)
	logger.SetEmitter(emitter)
	t.Cleanup(func() { _ = emitter.Close() })

	ctx, err := NewHTTPLogContext("GET", "https://records.vendor.example/detail", "192.0.2.10", "req-numeric-join-2", "agent-two")
	if err != nil {
		t.Fatalf("NewHTTPLogContext: %v", err)
	}
	logger.LogDLPIssuerNumericCardJoinAllow(ctx, "records.vendor.example")
	_ = emitter.Close()

	sink.mu.Lock()
	defer sink.mu.Unlock()
	if len(sink.events) != 1 {
		t.Fatalf("emitter received %d events, want 1", len(sink.events))
	}
	ev := sink.events[0]
	if ev.Type != string(EventDLPIssuerNumericCardJoinAllow) || ev.Fields["destination"] != "records.vendor.example" {
		t.Fatalf("emitted event = %+v", ev)
	}
}

func TestLogDLPIssuerNumericCardJoinAllow_NoEmitter(t *testing.T) {
	var buf bytes.Buffer
	logger, err := New("json", "custom", "", true, true)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	logger.zl = logger.zl.Output(&buf)
	logger.LogDLPIssuerNumericCardJoinAllow(LogContext{}, "records.vendor.example")
	if !strings.Contains(buf.String(), "dlp_issuer_numeric_card_join_allow") {
		t.Fatalf("event not written without an emitter: %q", buf.String())
	}
	NewNop().LogDLPIssuerNumericCardJoinAllow(LogContext{}, "records.vendor.example")
}
