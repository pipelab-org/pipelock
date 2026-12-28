// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math/rand/v2"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/audit"
	"github.com/luckyPipewrench/pipelock/internal/config"
	ev "github.com/luckyPipewrench/pipelock/internal/egressevidence"
	"github.com/luckyPipewrench/pipelock/internal/metrics"
	"github.com/luckyPipewrench/pipelock/internal/redact"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

func makeDeflatedZIPBytes(t *testing.T, name, content string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, err := zw.CreateHeader(&zip.FileHeader{Name: name, Method: zip.Deflate})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(w, content); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func makeGzipBytes(t *testing.T, content []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gw, err := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := gw.Write(content); err != nil {
		t.Fatal(err)
	}
	if err := gw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func sseReply(data string) string { return "data: " + data + "\n\n" }

func TestIssuedOpaqueReviewRegressions(t *testing.T) {
	const host = "api.vendor.example"
	key := "AKIA" + "Q9W8E7R6T5Y4U3I2"
	chance := "aKiA" + "q9W8e7R6t5Y4u3I2"
	blob := issuedRun(7, chance)
	secretDoc := strings.Repeat("configuration block alpha beta gamma\n", 10) + "aws_access_key_id=" + key + "\n" + strings.Repeat("configuration block delta epsilon\n", 10)
	zipBytes := makeDeflatedZIPBytes(t, "creds.txt", secretDoc)
	if bytes.Contains(zipBytes, []byte(key)) {
		t.Fatal("fixture bug: raw deflated ZIP still contains literal key")
	}

	// 1a. Stub-prefixed deflated ZIP in another JSON field must stay blocked.
	t.Run("stub_deflated_zip_in_other_json_field_must_block", func(t *testing.T) {
		sfx := append([]byte("STUB-SELF-EXTRACTOR-PREFIX-0123456789"), zipBytes...)
		doc := base64.StdEncoding.EncodeToString(sfx)
		body := `{"sig":"` + blob + `","doc":"` + doc + `"}`
		cfg := testScannerConfig()
		cfg.DLP.ScanEnv = false
		sc := scanner.MustNew(cfg)
		t.Cleanup(sc.Close)
		_, baseRes := scanRequestBody(t.Context(), BodyScanRequest{
			Body: strings.NewReader(body), ContentType: "application/json", Host: host, Path: "/generate",
			MaxBytes: 1 << 20, Scanner: sc, Action: config.ActionWarn,
		})
		if !shouldHardBlockBodyCriticalDLP(baseRes, host, cfg) {
			t.Fatal("baseline without IssuedOpaque did not block stub-prefixed deflated ZIP")
		}
		_, withIssued := scanRequestBody(t.Context(), BodyScanRequest{
			Body: strings.NewReader(body), ContentType: "application/json", Host: host, Path: "/generate",
			MaxBytes: 1 << 20, Scanner: sc, Action: config.ActionWarn,
			IssuedOpaque: func(_, v string) bool { return v == blob },
		})
		if !shouldHardBlockBodyCriticalDLP(withIssued, host, cfg) {
			t.Errorf("real AWS key in stub-prefixed deflated ZIP was excused")
		}
	})

	// 1c. Multipart form with boundary=json carrying deflated ZIP + issued blob must stay blocked.
	t.Run("multipart_boundary_json_deflated_zip_must_block", func(t *testing.T) {
		var mp bytes.Buffer
		mw := multipart.NewWriter(&mp)
		if err := mw.SetBoundary("jsonboundary123"); err != nil {
			t.Fatal(err)
		}
		fw, err := mw.CreateFormFile("archive", "creds.zip")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := fw.Write(zipBytes); err != nil {
			t.Fatal(err)
		}
		if err := mw.WriteField("note", `"`+blob+`"`); err != nil {
			t.Fatal(err)
		}
		if err := mw.Close(); err != nil {
			t.Fatal(err)
		}
		cfg := testScannerConfig()
		cfg.DLP.ScanEnv = false
		sc := scanner.MustNew(cfg)
		t.Cleanup(sc.Close)
		_, withIssued := scanRequestBody(t.Context(), BodyScanRequest{
			Body: bytes.NewReader(mp.Bytes()), ContentType: mw.FormDataContentType(), Host: host, Path: "/upload",
			MaxBytes: 1 << 20, Scanner: sc, Action: config.ActionWarn,
			IssuedOpaque: func(_, v string) bool { return v == blob },
		})
		if !shouldHardBlockBodyCriticalDLP(withIssued, host, cfg) {
			t.Errorf("multipart/form-data boundary=json dropped real AWS key in deflated ZIP")
		}
	})

	// 1d. Non-JSON Content-Type with "json" in a parameter must not excuse.
	t.Run("text_plain_param_json_must_not_excuse", func(t *testing.T) {
		cfg := testScannerConfig()
		cfg.DLP.ScanEnv = false
		sc := scanner.MustNew(cfg)
		t.Cleanup(sc.Close)
		body := `plain text "` + blob + `" more text`
		_, res := scanRequestBody(t.Context(), BodyScanRequest{
			Body: strings.NewReader(body), ContentType: "text/plain; note=json", Host: host, Path: "/upload",
			MaxBytes: 1 << 20, Scanner: sc, Action: config.ActionWarn,
			IssuedOpaque: func(_, v string) bool { return v == blob },
		})
		if !shouldHardBlockBodyCriticalDLP(res, host, cfg) {
			t.Errorf("text/plain; note=json was treated as JSON and excused")
		}
	})

	// 2a. Issued value literally containing an uppercase AWS key in AWS's issued format must stay blocked.
	t.Run("issued_value_with_literal_uppercase_aws_key_must_block", func(t *testing.T) {
		literalUpper := issuedRun(7, key)
		if issuedExchange(t, host, sseReply(`{"sig":"`+literalUpper+`"}`), "text/event-stream", host, `{"sig":"`+literalUpper+`"}`) {
			t.Errorf("issued value literally containing uppercase AWS key %s was delivered", key)
		}
	})

	// 3b. Blocked SSE event must not record issued values.
	t.Run("blocked_sse_event_must_not_record", func(t *testing.T) {
		// The same reply under both actions: only a delivered event may count.
		for action, want := range map[string]bool{config.ActionWarn: true, config.ActionBlock: false} {
			got := issuedExchangeWith(t, io.Discard, func(cfg *config.Config) {
				cfg.ResponseScanning.SSEStreaming.Enabled = true
				cfg.ResponseScanning.SSEStreaming.Action = action
			}, host, sseReply(`{"sig":"`+blob+`"}`), "text/event-stream", host, `{"sig":"`+blob+`"}`)
			if got != want {
				t.Errorf("event-stream action %s: value came back = %v, want %v", action, got, want)
			}
		}
	})

	// 5. Redaction enabled: chance match alone is clean; real key beside it still reports RedactedDLPOnly.
	t.Run("redaction_enabled_interactions", func(t *testing.T) {
		cfg := testScannerConfig()
		cfg.DLP.ScanEnv = false
		sc := scanner.MustNew(cfg)
		t.Cleanup(sc.Close)

		_, cleanRes := scanRequestBody(t.Context(), BodyScanRequest{
			Body: strings.NewReader(`{"sig":"` + blob + `"}`), ContentType: "application/json", Host: host, Path: "/generate",
			MaxBytes: 1 << 20, Scanner: sc, Action: config.ActionWarn,
			RedactMatcher: redact.NewDefaultMatcher(),
			IssuedOpaque:  func(_, v string) bool { return v == blob },
		})
		if shouldHardBlockBodyCriticalDLP(cleanRes, host, cfg) || !cleanRes.Clean {
			t.Errorf("RedactMatcher resurrected excused chance match: clean=%v matches=%v", cleanRes.Clean, cleanRes.DLPMatches)
		}

		// Real AWS key beside issued blob: redaction rewrites the real key, so preRedactionDLP keeps AWS Access ID.
		_, redactedRes := scanRequestBody(t.Context(), BodyScanRequest{
			Body: strings.NewReader(`{"sig":"` + blob + `","text":"key ` + key + `"}`), ContentType: "application/json", Host: host, Path: "/generate",
			MaxBytes: 1 << 20, Scanner: sc, Action: config.ActionWarn,
			RedactMatcher: redact.NewDefaultMatcher(),
			IssuedOpaque:  func(_, v string) bool { return v == blob },
		})
		if !redactedRes.RedactedDLPOnly || len(redactedRes.DLPMatches) == 0 {
			t.Errorf("real AWS key redacted beside issued blob lost preRedactionDLP: RedactedDLPOnly=%v matches=%v", redactedRes.RedactedDLPOnly, redactedRes.DLPMatches)
		}
	})

	// 6. Parser parity: escaped quotes, escaped backslashes, object keys, SSE comments, chunk splits, escape cap.
	t.Run("parser_parity_and_boundaries", func(t *testing.T) {
		if issuedExchange(t, host, sseReply(`{"sig":"`+blob+`"}`), "text/event-stream", host, `{"text":"see \"`+blob+`"}`) {
			t.Errorf("escaped quote inside request JSON string allowed partial value to be excused")
		}
		if issuedExchange(t, host, sseReply(`{"text":"see \"`+blob+`"}`), "text/event-stream", host, `{"sig":"`+blob+`"}`) {
			t.Errorf("escaped quote inside response JSON string recorded partial value as issued")
		}
		if issuedExchange(t, host, "data: {\"text\":\"see \\\""+blob+"\"}\n\n", "text/event-stream", host, `{"sig":"`+blob+`"}`) {
			t.Errorf("escaped quote inside SSE JSON string recorded partial value as issued")
		}
		if issuedExchange(t, host, sseReply(`{"sig":"`+blob+`"}`), "text/event-stream", host, `{"`+blob+`":"val"}`) {
			t.Errorf("issued value in JSON object key position was excused")
		}
		if issuedExchange(t, host, sseReply(`{"`+blob+`":"val"}`), "text/event-stream", host, `{"sig":"`+blob+`"}`) {
			t.Errorf("JSON object key in buffered response was recorded as issued value")
		}
		if issuedExchange(t, host, "data: {\""+blob+"\":\"val\"}\n\n", "text/event-stream", host, `{"sig":"`+blob+`"}`) {
			t.Errorf("JSON object key in SSE response was recorded as issued value")
		}
		// Escaped backslash before closing quote + SSE comment with stray quote must still record real value.
		if !issuedExchange(t, host, ": \"stray quote in comment\ndata: {\"a\":\"foo\\\\\",\"sig\":\""+blob+"\"}\n\n", "text/event-stream", host, `{"sig":"`+blob+`"}`) {
			t.Errorf("valid SSE value after escaped backslash and stray-quote comment was not recorded")
		}
		// Duplicate JSON keys: real key alongside issued value must block; two issued values allow.
		if issuedExchange(t, host, sseReply(`{"sig":"`+blob+`"}`), "text/event-stream", host, `{"sig":"`+blob+`","sig":"`+key+`"}`) {
			t.Errorf("duplicate key with real AWS key was excused")
		}
		if !issuedExchange(t, host, sseReply(`{"sig":"`+blob+`"}`), "text/event-stream", host, `{"sig":"`+blob+`","sig":"`+blob+`"}`) {
			t.Errorf("duplicate key with same issued value was refused")
		}
		// Verify issuer isolation holds symmetrically from another origin too.
		if !issuedExchange(t, "api.other.example", sseReply(`{"sig":"`+blob+`"}`), "text/event-stream", "api.other.example", `{"sig":"`+blob+`"}`) {
			t.Errorf("symmetric origin round-trip failed for api.other.example")
		}
		if issuedExchange(t, "api.other.example", sseReply(`{"sig":"`+blob+`"}`), "text/event-stream", host, `{"sig":"`+blob+`"}`) {
			t.Errorf("cross-origin excuse from api.other.example to api.vendor.example")
		}
	})

	// 7. SigV4 credential route + issued opaque value.
	t.Run("sigv4_route_with_issued_opaque_must_allow", func(t *testing.T) {
		cfg := testScannerConfig()
		cfg.DLP.ScanEnv = false
		sc := scanner.MustNew(cfg)
		t.Cleanup(sc.Close)
		sigv4URL := "https://s3.us-east-1.amazonaws.com/bucket/obj?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=" + key + "%2F20261227%2Fus-east-1%2Fs3%2Faws4_request&X-Amz-Date=20261227T000000Z&X-Amz-Expires=300&X-Amz-SignedHeaders=host&X-Amz-Signature=" + strings.Repeat("a", 64)
		body := `{"sig":"` + blob + `","url":"` + sigv4URL + `"}`
		_, res := scanRequestBody(t.Context(), BodyScanRequest{
			Body: strings.NewReader(body), ContentType: "application/json", Scheme: "https", Method: http.MethodPost,
			Host: host, Path: "/generate", EntropyRoutePath: "/generate",
			MaxBytes: 1 << 20, Scanner: sc, Action: config.ActionWarn,
			SigV4CredentialRoutes: []config.RequestBodySigV4CredentialRoute{{
				Host: host, Path: "/generate", Methods: []string{http.MethodPost}, ContentTypes: []string{"application/json"}, Expires: time.Now().UTC().AddDate(0, 0, 7).Format(time.DateOnly),
			}},
			IssuedOpaque: func(_, v string) bool { return v == blob },
		})
		if shouldHardBlockBodyCriticalDLP(res, host, cfg) {
			t.Errorf("SigV4 credential route was blocked during issued-opaque rescan")
		}
	})

	// 8. Cross-session isolation and reload reset.
	t.Run("cross_session_isolation_and_reload", func(t *testing.T) {
		cfg := testScannerConfig()
		cfg.DLP.ScanEnv = false
		cfg.TLSInterception.Enabled = true
		cfg.DNS.HostOverrides = map[string][]string{host: {"93.184.216.34"}}
		cfg.RequestBodyScanning.Enabled = true
		cfg.RequestBodyScanning.ScanHeaders = true
		cfg.RequestBodyScanning.IssuerBoundSessionCookies = true
		cfg.RequestBodyScanning.Action = config.ActionWarn
		cfg.RequestBodyScanning.ContentEntropyEnabled = false
		cfg.AdaptiveEnforcement.Enabled = false
		cfg.ResponseScanning.Enabled = true
		cfg.ResponseScanning.Action = config.ActionWarn
		cfg.ResponseScanning.SSEStreaming.Action = config.ActionWarn // or the event is withheld
		logger, err := audit.NewWithStream("json", "stdout", "", true, true, io.Discard)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(logger.Close)
		sc := scanner.MustNew(cfg)
		t.Cleanup(sc.Close)
		m := metrics.New()
		p, err := New(cfg, logger, sc, m)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(p.Close)
		var got []byte
		rt := forwardBoundaryRoundTripper(func(r *http.Request) (*http.Response, error) {
			got, _ = io.ReadAll(r.Body)
			return &http.Response{StatusCode: http.StatusOK, Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1, Header: http.Header{"Content-Type": {"text/event-stream"}}, ContentLength: -1, Body: io.NopCloser(strings.NewReader(sseReply(`{"sig":"` + blob + `"}`))), Request: r}, nil
		})
		sendAs := func(clientIP, body string) bool {
			got = nil
			r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://"+host+"/generate", strings.NewReader(body))
			r.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()
			newInterceptHandler(&InterceptContext{TargetHost: host, TargetPort: "443", Config: p.cfgPtr.Load(), Scanner: p.scannerPtr.Load(), Logger: logger, Metrics: m, ClientIP: clientIP, RequestID: "issued", Proxy: p}, rt).ServeHTTP(w, r)
			return bytes.Equal(got, []byte(body))
		}
		// Agent A (192.0.2.1) receives blob.
		if !sendAs("192.0.2.1", `{"text":"hello"}`) {
			t.Fatal("agent A first request failed")
		}
		// Agent B (192.0.2.2) MUST NOT inherit Agent A's issued value.
		if sendAs("192.0.2.2", `{"sig":"`+blob+`"}`) {
			t.Errorf("cross-session leak: agent B excused value issued only to agent A")
		}
		// Agent A succeeds before reload.
		if !sendAs("192.0.2.1", `{"sig":"`+blob+`"}`) {
			t.Errorf("agent A could not return its own issued value")
		}
		// Unrelated reload preserves Agent A's evidence.
		cfgSame := *cfg
		sc2 := scanner.MustNew(&cfgSame)
		if !p.Reload(&cfgSame, sc2) {
			t.Fatal("unrelated reload failed")
		}
		if !sendAs("192.0.2.1", `{"sig":"`+blob+`"}`) {
			t.Errorf("unrelated reload unexpectedly cleared issued opaque evidence")
		}
		// Disabling TLS interception on reload clears evidence even if later re-enabled.
		cfgOff := *cfg
		cfgOff.TLSInterception.Enabled = false
		sc3 := scanner.MustNew(&cfgOff)
		if !p.Reload(&cfgOff, sc3) {
			t.Fatal("disable reload failed")
		}
		cfgOn := *cfg
		sc4 := scanner.MustNew(&cfgOn)
		if !p.Reload(&cfgOn, sc4) {
			t.Fatal("re-enable reload failed")
		}
		if sendAs("192.0.2.1", `{"sig":"`+blob+`"}`) {
			t.Errorf("evidence survived a reload that disabled TLS interception")
		}
	})

	// 9. Compressed JSON request body (Content-Encoding: gzip) works both ways.
	t.Run("compressed_json_request_body", func(t *testing.T) {
		cfg := testScannerConfig()
		cfg.DLP.ScanEnv = false
		sc := scanner.MustNew(cfg)
		t.Cleanup(sc.Close)
		gzClean := makeGzipBytes(t, []byte(`{"sig":"`+blob+`"}`))
		_, resClean := scanRequestBody(t.Context(), BodyScanRequest{
			Body: bytes.NewReader(gzClean), ContentType: "application/json", ContentEncoding: "gzip",
			Host: host, Path: "/generate", MaxBytes: 1 << 20, Scanner: sc, Action: config.ActionWarn,
			IssuedOpaque: func(_, v string) bool { return v == blob },
		})
		if shouldHardBlockBodyCriticalDLP(resClean, host, cfg) {
			t.Errorf("gzip JSON request with only issued blob was refused")
		}
		gzLeak := makeGzipBytes(t, []byte(`{"sig":"`+blob+`","k":"`+key+`"}`))
		_, resLeak := scanRequestBody(t.Context(), BodyScanRequest{
			Body: bytes.NewReader(gzLeak), ContentType: "application/json", ContentEncoding: "gzip",
			Host: host, Path: "/generate", MaxBytes: 1 << 20, Scanner: sc, Action: config.ActionWarn,
			IssuedOpaque: func(_, v string) bool { return v == blob },
		})
		if !shouldHardBlockBodyCriticalDLP(resLeak, host, cfg) {
			t.Errorf("gzip JSON request with real AWS key beside issued blob was allowed")
		}
	})

	// 10. Canceled context fails closed immediately without excusing.
	t.Run("canceled_context_fails_closed", func(t *testing.T) {
		cfg := testScannerConfig()
		cfg.DLP.ScanEnv = false
		sc := scanner.MustNew(cfg)
		t.Cleanup(sc.Close)
		canceledCtx, cancel := context.WithCancel(t.Context())
		cancel()
		matches := []scanner.TextDLPMatch{{PatternName: issuedOpaquePattern, Severity: config.SeverityCritical}}
		req := BodyScanRequest{
			ContentType: "application/json", Host: host, Path: "/generate", MaxBytes: 1 << 20, Scanner: sc,
			IssuedOpaque: func(_, v string) bool { return v == blob },
		}
		buf := []byte(`{"sig":"` + blob + `"}`)
		got := withoutIssuedOpaqueMatch(canceledCtx, req, issuedOpaqueRescan{
			buf:      buf,
			original: extractBodyTextForDLP(buf, req),
			matches:  matches,
			surface:  "body",
		})
		if len(got) != 1 || got[0].PatternName != issuedOpaquePattern {
			t.Errorf("canceled context excused match: got=%v", got)
		}
	})
}

// TestIssuedOpaqueExtendedProperty extends the author's property test to cover
// JSON numbers (which activate the ordered view), duplicate keys, JSON escapes,
// and split credentials interleaved with issued values.
func TestIssuedOpaqueExtendedProperty(t *testing.T) {
	cfg := testScannerConfig()
	cfg.DLP.ScanEnv = false
	sc := scanner.MustNew(cfg)
	t.Cleanup(sc.Close)
	clean, chance := issuedRun(7, ""), issuedRun(7, "aKiA"+"q9W8e7R6t5Y4u3I2")
	refused := func(body string, issued ...string) bool {
		_, r := scanRequestBody(t.Context(), BodyScanRequest{
			Body: strings.NewReader(body), ContentType: "application/json", Host: "api.vendor.example", Path: "/generate",
			MaxBytes: 1 << 20, Scanner: sc, Action: config.ActionWarn,
			IssuedOpaque: func(_, v string) bool { return slices.Contains(issued, v) },
		})
		return shouldHardBlockBodyCriticalDLP(r, "api.vendor.example", cfg)
	}
	key := "AKIA" + "Q9W8E7R6T5Y4U3I2"
	scrambled := "aKiA" + "Q9w8E7r6T5y4U3i2"
	r := rand.New(rand.NewPCG(42, 99)) // #nosec G404 -- repeatable test layouts
	forms := []func(string) []string{
		func(k string) []string { return []string{k} },
		func(k string) []string { n := 1 + r.IntN(len(k)-1); return []string{k[:n], k[n:]} },
		func(k string) []string { return []string{base64.StdEncoding.EncodeToString([]byte("id " + k + " x"))} },
		func(k string) []string { return []string{hex.EncodeToString([]byte(k))} },
		func(k string) []string { return []string{url.QueryEscape("%41" + k[1:])} },
		func(string) []string { return []string{"ordinary prose field"} },
	}
	// Include numeric fields (activating ordered scan), duplicate keys, and escapes.
	layouts := []string{
		`{"n":1,"parts":[%P],"s":"%V"}`,
		`[1,%P,"%V",2]`,
		`{"s":"%V","s":[%P],"count":42}`,
		`{"n":0,"a":{"s":"%V"},"b":[%P]}`,
		`{"escaped":"quote \" inside","n":7,"parts":[%P],"s":"%V"}`,
	}
	caught, total := 0, 0
	for i := range 200 {
		k := []string{key, scrambled, strings.ToLower(key)}[r.IntN(3)]
		pieces := forms[i%len(forms)](k)
		if r.IntN(2) == 0 && len(pieces) > 1 {
			pieces = []string{pieces[0], "%V", pieces[1]}
		}
		body := strings.ReplaceAll(layouts[r.IntN(len(layouts))], "%P", `"`+strings.Join(pieces, `","`)+`"`)
		want := refused(strings.ReplaceAll(body, "%V", clean), clean)
		got := refused(strings.ReplaceAll(body, "%V", chance), chance)
		total++
		if want {
			caught++
		}
		if want && !got {
			t.Errorf("lost catch on case %d: %s", i, body[:min(80, len(body))])
		}
	}
	if caught < total/4 || caught == total {
		t.Fatalf("%d of %d refused, unexpected ratio", caught, total)
	}
	t.Logf("extended property: %d of %d bodies refused, none lost", caught, total)
}

func TestIssuedOpaqueRound2Regressions(t *testing.T) {
	const host = "api.vendor.example"
	chance := "aKiA" + "q9W8e7R6t5Y4u3I2"

	// 1. Real uppercase AWS key split across a normal field and an issued opaque
	// value (both without and with a chance match inside the issued value) must
	// remain blocked just like on main.
	t.Run("split_real_aws_key_touching_issued_value_must_block", func(t *testing.T) {
		noChance := "Z" + issuedRun(7, "")[1:]
		withChanceMid := "Z" + issuedRun(7, chance)[1:]
		withChanceStart := chance + issuedRun(7, "")[len(chance):]
		endingAKIA := issuedRun(7, chance)
		endingAKIA = endingAKIA[:len(endingAKIA)-4] + "AKIA"

		for _, tc := range []struct {
			name  string
			field string
			blob  string
			body  string
		}{
			{
				name:  "no_chance_blob_completes_split_key_sorted",
				field: "A2",
				blob:  noChance,
				body:  `{"A1":"AKIA` + `Q9W8E7R6T5Y4U3I","A2":"` + noChance + `"}`,
			},
			{
				name:  "chance_mid_blob_completes_split_key_sorted",
				field: "A2",
				blob:  withChanceMid,
				body:  `{"A1":"AKIA` + `Q9W8E7R6T5Y4U3I","A2":"` + withChanceMid + `"}`,
			},
			{
				name:  "chance_start_blob_completes_split_key_sorted",
				field: "A2",
				blob:  withChanceStart,
				body:  `{"A1":"AKIA` + `Q9W8E7R6T5Y4U3I","A2":"` + withChanceStart + `"}`,
			},
			{
				name:  "trailing_akia_in_issued_blob_completes_split_key_ordered",
				field: "thoughtSignature",
				blob:  endingAKIA,
				body:  `{"n":1,"thoughtSignature":["` + endingAKIA + `","Q9W8E7R6T5Y4U3I2"]}`,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				// First prove baseline (without IssuedOpaque) blocks this body.
				cfg := testScannerConfig()
				cfg.DLP.ScanEnv = false
				sc := scanner.MustNew(cfg)
				t.Cleanup(sc.Close)
				_, baseRes := scanRequestBody(t.Context(), BodyScanRequest{
					Body: strings.NewReader(tc.body), ContentType: "application/json", Host: host, Path: "/generate",
					MaxBytes: 1 << 20, Scanner: sc, Action: config.ActionWarn,
				})
				if !shouldHardBlockBodyCriticalDLP(baseRes, host, cfg) {
					t.Fatalf("baseline without IssuedOpaque did not block split key")
				}
				if issuedExchange(t, host, sseReply(`{"`+tc.field+`":"`+tc.blob+`"}`), "text/event-stream", host, tc.body) {
					t.Errorf("real uppercase AWS key split across field and issued value was delivered")
				}
			})
		}
	})

	// 2. An open CONNECT tunnel retains its connect-time ic.Config snapshot.
	// Reloading to disable issuer_bound_session_cookies must immediately stop
	// that open tunnel from learning new values or excusing matches.
	t.Run("open_tunnel_stops_learning_and_excusing_after_disable_reload", func(t *testing.T) {
		blob := issuedRun(7, chance)
		cfg := issuedConfig()
		logger, err := audit.NewWithStream("json", "stdout", "", true, true, io.Discard)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(logger.Close)
		sc := scanner.MustNew(cfg)
		t.Cleanup(sc.Close)
		m := metrics.New()
		p, err := New(cfg, logger, sc, m)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(p.Close)

		// Capture connect-time snapshot (just like interceptTunnel does).
		tunnelIC := &InterceptContext{
			TargetHost:    host,
			TargetPort:    "443",
			Config:        cfg,
			Scanner:       sc,
			IssuerRuntime: p.issuerCookieRuntime.Load(),
			Logger:        logger,
			Metrics:       m,
			ClientIP:      "192.0.2.1",
			RequestID:     "tunnel",
			Proxy:         p,
		}
		var got []byte
		rt := forwardBoundaryRoundTripper(func(r *http.Request) (*http.Response, error) {
			got, _ = io.ReadAll(r.Body)
			return &http.Response{
				StatusCode: http.StatusOK, Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1,
				Header: http.Header{"Content-Type": {"text/event-stream"}}, ContentLength: -1,
				Body: io.NopCloser(strings.NewReader(sseReply(`{"thoughtSignature":"` + blob + `"}`))), Request: r,
			}, nil
		})
		sendOnTunnel := func(body string) bool {
			got = nil
			r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://"+host+"/generate", strings.NewReader(body))
			r.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()
			icCopy := *tunnelIC
			newInterceptHandler(&icCopy, rt).ServeHTTP(w, r)
			return bytes.Equal(got, []byte(body))
		}

		// Reload disables issuer_bound_session_cookies while tunnel stays open.
		cfgOff := *cfg
		cfgOff.RequestBodyScanning.IssuerBoundSessionCookies = false
		scOff := scanner.MustNew(&cfgOff)
		if !p.Reload(&cfgOff, scOff) {
			t.Fatal("disable reload failed")
		}
		// Open tunnel receives SSE response while setting is disabled.
		if !sendOnTunnel(`{"text":"hello"}`) {
			t.Fatal("first request on open tunnel failed")
		}
		// Open tunnel MUST NOT excuse the value while disabled.
		if sendOnTunnel(`{"thoughtSignature":"` + blob + `"}`) {
			t.Errorf("open tunnel learned and excused issued value after reload disabled issuer_bound_session_cookies")
		}
		// Even after re-enabling via reload, a fresh connection must NOT inherit
		// anything learned during the disabled window.
		cfgOn := *cfg
		scOn := scanner.MustNew(&cfgOn)
		if !p.Reload(&cfgOn, scOn) {
			t.Fatal("re-enable reload failed")
		}
		freshIC := &InterceptContext{
			TargetHost: host, TargetPort: "443", Config: p.cfgPtr.Load(), Scanner: p.scannerPtr.Load(),
			IssuerRuntime: p.issuerCookieRuntime.Load(), Logger: logger, Metrics: m,
			ClientIP: "192.0.2.1", RequestID: "fresh", Proxy: p,
		}
		got = nil
		r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://"+host+"/generate", strings.NewReader(`{"thoughtSignature":"`+blob+`"}`))
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		newInterceptHandler(freshIC, rt).ServeHTTP(w, r)
		if bytes.Equal(got, []byte(`{"thoughtSignature":"`+blob+`"}`)) {
			t.Errorf("value learned during disabled window survived re-enable reload")
		}
	})

	// 3. Refused requests must emit zero issued_value audit records, zero
	// dropped-match metric increments, and zero signed exemption decisions.
	t.Run("refused_request_emits_no_issued_value_audit_or_metric", func(t *testing.T) {
		blob := issuedRun(7, chance)
		ghToken := "ghp_" + strings.Repeat("A1b2C3d4", 4) + "XyZ9"
		for _, tc := range []struct {
			name   string
			body   string
			header map[string]string
		}{
			{
				name: "refused_by_other_body_secret",
				body: `{"thoughtSignature":"` + blob + `","token":"` + ghToken + `"}`,
			},
			{
				name:   "refused_by_header_secret",
				body:   `{"thoughtSignature":"` + blob + `"}`,
				header: map[string]string{"Authorization": "Bearer " + ghToken},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				var log bytes.Buffer
				cfg := issuedConfig()
				logger, err := audit.NewWithStream("json", "stdout", "", true, true, &log)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(logger.Close)
				sc := scanner.MustNew(cfg)
				t.Cleanup(sc.Close)
				m := metrics.New()
				p, err := New(cfg, logger, sc, m)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(p.Close)
				var got []byte
				rt := forwardBoundaryRoundTripper(func(r *http.Request) (*http.Response, error) {
					got, _ = io.ReadAll(r.Body)
					return &http.Response{
						StatusCode: http.StatusOK, Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1,
						Header: http.Header{"Content-Type": {"text/event-stream"}}, ContentLength: -1,
						Body: io.NopCloser(strings.NewReader(sseReply(`{"thoughtSignature":"` + blob + `"}`))), Request: r,
					}, nil
				})
				send := func(body string, hdrs map[string]string) bool {
					got = nil
					r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://"+host+"/generate", strings.NewReader(body))
					r.Header.Set("Content-Type", "application/json")
					for k, v := range hdrs {
						r.Header.Set(k, v)
					}
					w := httptest.NewRecorder()
					newInterceptHandler(&InterceptContext{
						TargetHost: host, TargetPort: "443", Config: cfg, Scanner: sc,
						IssuerRuntime: p.issuerCookieRuntime.Load(), Logger: logger, Metrics: m,
						ClientIP: "192.0.2.1", RequestID: "issued-refused", Proxy: p,
					}, rt).ServeHTTP(w, r)
					return bytes.Equal(got, []byte(body))
				}
				if !send(`{"text":"hello"}`, nil) {
					t.Fatal("first request failed")
				}
				if send(tc.body, tc.header) {
					t.Fatal("second request should have been refused")
				}
				records := 0
				for line := range strings.Lines(log.String()) {
					var event map[string]any
					if err := json.Unmarshal([]byte(line), &event); err != nil {
						t.Fatal(err)
					}
					if event["reason"] == dropIssued {
						records++
					}
				}
				if records != 0 {
					t.Errorf("refused request logged %d issued_value records, want 0", records)
				}
				mw := httptest.NewRecorder()
				m.PrometheusHandler().ServeHTTP(mw, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/metrics", nil))
				wantPrefix := fmt.Sprintf(`pipelock_dlp_dropped_matches_total{pattern=%q,reason=%q,surface="body"} `, awsAccessIDRule, dropIssued)
				if strings.Contains(mw.Body.String(), wantPrefix) {
					t.Errorf("refused request incremented %s", wantPrefix)
				}
			})
		}
	})

	// 4. SSE passthrough mode: CR-only line endings must not let an upstream
	// hide "jsonrpc":"2.0" from issuedOpaqueWriter, and leading BOM / CR-only
	// legitimate streams must parse identically to WHATWG SSE.
	t.Run("sse_cr_only_and_bom_parity", func(t *testing.T) {
		blob := issuedRun(7, chance)
		// Attack: JSON-RPC event where "jsonrpc":"2.0" follows a CR-terminated line.
		// Conforming WHATWG SSE clients assemble {"jsonrpc":"2.0","thoughtSignature":"<blob>"}.
		smuggledRPC := "data: {\nevent: x\rdata: \"jsonrpc\":\"2.0\",\ndata: \"thoughtSignature\":\"" + blob + "\"}\n\n"
		if issuedExchangeWith(t, io.Discard, func(cfg *config.Config) {
			cfg.ResponseScanning.SSEStreaming.Enabled = false
		}, host, smuggledRPC, "text/event-stream", host, `{"thoughtSignature":"`+blob+`"}`) {
			t.Errorf("CR-only line ending hid jsonrpc field in passthrough SSE and recorded value")
		}
		// Legitimate BOM-prefixed SSE stream in passthrough mode.
		bomStream := "\xef\xbb\xbfdata: {\"thoughtSignature\":\"" + blob + "\"}\n\n"
		if !issuedExchangeWith(t, io.Discard, func(cfg *config.Config) {
			cfg.ResponseScanning.SSEStreaming.Enabled = false
		}, host, bomStream, "text/event-stream", host, `{"thoughtSignature":"`+blob+`"}`) {
			t.Errorf("legitimate UTF-8 BOM-prefixed SSE event was not recorded")
		}
		// Legitimate CR-only SSE stream in passthrough mode.
		crStream := "data: {\"thoughtSignature\":\"" + blob + "\"}\r\r"
		if !issuedExchangeWith(t, io.Discard, func(cfg *config.Config) {
			cfg.ResponseScanning.SSEStreaming.Enabled = false
		}, host, crStream, "text/event-stream", host, `{"thoughtSignature":"`+blob+`"}`) {
			t.Errorf("legitimate CR-only SSE event was not recorded")
		}
		// Oversized first line followed by another non-empty line in the same
		// event must not reset w.over mid-event and allow a following data:
		// line in that same event to be learned.
		oversizedThenData := "data: {\"jsonrpc\":\"2.0\",\"pad\":\"" + strings.Repeat("x", issuedOpaqueMaxEvent) + "\"}\n" +
			"event: message\n" +
			"data: {\"thoughtSignature\":\"" + blob + "\"}\n\n"
		if issuedExchangeWith(t, io.Discard, func(cfg *config.Config) {
			cfg.ResponseScanning.SSEStreaming.Enabled = false
		}, host, oversizedThenData, "text/event-stream", host, `{"thoughtSignature":"`+blob+`"}`) {
			t.Errorf("oversized line reset event state mid-event and recorded following data line")
		}
	})

	// 5. Method override headers must not share an endpoint across effective methods.
	t.Run("method_override_headers_refused", func(t *testing.T) {
		blob := issuedRun(7, chance)
		for _, hdr := range []string{"X-HTTP-Method-Override", "X-HTTP-Method", "X-Method-Override"} {
			t.Run(hdr, func(t *testing.T) {
				cfg := issuedConfig()
				logger, err := audit.NewWithStream("json", "stdout", "", true, true, io.Discard)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(logger.Close)
				sc := scanner.MustNew(cfg)
				t.Cleanup(sc.Close)
				m := metrics.New()
				p, err := New(cfg, logger, sc, m)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(p.Close)
				var got []byte
				rt := forwardBoundaryRoundTripper(func(r *http.Request) (*http.Response, error) {
					got, _ = io.ReadAll(r.Body)
					return &http.Response{
						StatusCode: http.StatusOK, Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1,
						Header: http.Header{"Content-Type": {"text/event-stream"}}, ContentLength: -1,
						Body: io.NopCloser(strings.NewReader(sseReply(`{"thoughtSignature":"` + blob + `"}`))), Request: r,
					}, nil
				})
				send := func(override, body string) bool {
					got = nil
					r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://"+host+"/items", strings.NewReader(body))
					r.Header.Set("Content-Type", "application/json")
					if override != "" {
						r.Header.Set(hdr, override)
					}
					w := httptest.NewRecorder()
					newInterceptHandler(&InterceptContext{
						TargetHost: host, TargetPort: "443", Config: cfg, Scanner: sc,
						IssuerRuntime: p.issuerCookieRuntime.Load(), Logger: logger, Metrics: m,
						ClientIP: "192.0.2.1", RequestID: "override", Proxy: p,
					}, rt).ServeHTTP(w, r)
					return bytes.Equal(got, []byte(body))
				}
				if !send("GET", `{"text":"hello"}`) {
					t.Fatal("first request failed")
				}
				if send("PUT", `{"thoughtSignature":"`+blob+`"}`) {
					t.Errorf("%s allowed POST(GET) stream value to be excused on POST(PUT)", hdr)
				}
				if send("", `{"thoughtSignature":"`+blob+`"}`) {
					t.Errorf("%s allowed POST(GET) stream value to be excused on plain POST", hdr)
				}
			})
		}
	})

	// 6a. ?agent= query parameter stripped before upstream must not break endpoint match.
	t.Run("agent_query_param_endpoint_parity", func(t *testing.T) {
		blob := issuedRun(7, chance)
		place := host + "/generate?alt=sse&agent=coder"
		if !issuedExchange(t, place, sseReply(`{"thoughtSignature":"`+blob+`"}`), "text/event-stream", place, `{"thoughtSignature":"`+blob+`"}`) {
			t.Errorf("request with ?agent= failed to match its own streamed value due to stripInternalIdentity timing")
		}
	})

	// 6b. Root strings, root lists, and empty JSON keys must not collide or be
	// excused without a real JSON field name.
	t.Run("unnamed_root_and_empty_key_rejected", func(t *testing.T) {
		blob := issuedRun(7, chance)
		for _, tc := range []struct {
			name, reply, body string
		}{
			{"root_string_to_root_list", sseReply(`"` + blob + `"`), `["` + blob + `"]`},
			{"root_string_to_empty_key", sseReply(`"` + blob + `"`), `{"":"` + blob + `"}`},
			{"root_list_to_root_string", sseReply(`["` + blob + `"]`), `"` + blob + `"`},
			{"empty_key_to_empty_key", sseReply(`{"":"` + blob + `"}`), `{"":"` + blob + `"}`},
		} {
			t.Run(tc.name, func(t *testing.T) {
				if issuedExchange(t, host, tc.reply, "text/event-stream", host, tc.body) {
					t.Errorf("%s was unexpectedly excused without a non-empty JSON field name", tc.name)
				}
			})
		}
	})

	// 7. End-to-end signed egress evidence with RequireReceipts: true accepts
	// an excused request and records exactly one issuer.value exemption.
	t.Run("signed_egress_evidence_required_end_to_end", func(t *testing.T) {
		blob := issuedRun(7, chance)
		cfg := issuedConfig()
		cfg.FlightRecorder.Enabled = true
		cfg.FlightRecorder.Dir = t.TempDir()
		cfg.FlightRecorder.RequireReceipts = true
		cfg.ApplyDefaults()
		logger, err := audit.NewWithStream("json", "stdout", "", true, true, io.Discard)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(logger.Close)
		sc := scanner.MustNew(cfg)
		t.Cleanup(sc.Close)
		m := metrics.New()
		p, err := New(cfg, logger, sc, m)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(p.Close)

		p.receiptEmitterPtr.Store(newReceiptProxyHelper(t).emitter)
		var recorded []ev.Decision
		attachHTTPTestRunWithAuthorize(t, p, cfg, sc, 64, func(d ev.Decision) bool {
			recorded = append(recorded, d)
			return true
		})

		var got []byte
		rt := forwardBoundaryRoundTripper(func(r *http.Request) (*http.Response, error) {
			got, _ = io.ReadAll(r.Body)
			return &http.Response{
				StatusCode: http.StatusOK, Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1,
				Header: http.Header{"Content-Type": {"text/event-stream"}}, ContentLength: -1,
				Body: io.NopCloser(strings.NewReader(sseReply(`{"thoughtSignature":"` + blob + `"}`))), Request: r,
			}, nil
		})
		send := func(body string) (int, bool) {
			got = nil
			r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://"+host+"/generate", strings.NewReader(body))
			r.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()
			newInterceptHandler(&InterceptContext{
				TargetHost: host, TargetPort: "443", Config: cfg, Scanner: sc,
				IssuerRuntime: p.issuerCookieRuntime.Load(), Logger: logger, Metrics: m,
				ClientIP: "192.0.2.1", RequestID: "ev-e2e", Proxy: p,
			}, rt).ServeHTTP(w, r)
			return w.Code, bytes.Equal(got, []byte(body))
		}
		if code, ok := send(`{"text":"hello"}`); !ok {
			t.Fatalf("first request failed with status %d", code)
		}
		code, ok := send(`{"thoughtSignature":"` + blob + `"}`)
		if !ok {
			t.Fatalf("excused request failed under RequireReceipts=true (status %d)", code)
		}
		intentCount, outcomeCount := 0, 0
		for _, d := range recorded {
			if d.FindingDisposition == ev.FindingExempt && d.Authorization.Ref == issuedValueRef {
				switch d.Phase {
				case ev.PhaseIntent:
					intentCount++
				case ev.PhaseOutcome:
					outcomeCount++
				}
			}
		}
		if intentCount != 1 || outcomeCount != 1 {
			t.Errorf("recorded %d intent and %d outcome issuer.value signed decisions, want 1 and 1", intentCount, outcomeCount)
		}
		// A refused request carrying another secret must add zero issuer.value signed decisions.
		beforeRefused := len(recorded)
		ghToken := "ghp_" + strings.Repeat("A1b2C3d4", 4) + "XyZ9"
		if _, ok := send(`{"thoughtSignature":"` + blob + `","token":"` + ghToken + `"}`); ok {
			t.Fatal("request with second secret should have been refused")
		}
		for _, d := range recorded[beforeRefused:] {
			if d.FindingDisposition == ev.FindingExempt && d.Authorization.Ref == issuedValueRef {
				t.Errorf("refused request emitted signed issuer.value decision: %+v", d)
			}
		}
	})

	// 8. Concurrent remember, issued, clear, and bucket eviction stay race-free
	// and bounded.
	t.Run("store_eviction_and_concurrency", func(t *testing.T) {
		store := newIssuedOpaqueStore()
		remember := func(s *issuedOpaqueStore, session, endpoint, field, value string) {
			_, start, _ := s.snapshotKey()
			s.remember(start, session, endpoint, field, value)
		}
		blobs := make([]string, 8)
		for i := range blobs {
			blobs[i] = issuedRun(byte(20+i), chance)
		}
		var wg sync.WaitGroup
		for g := range 4 {
			wg.Add(1)
			go func(id int) {
				defer wg.Done()
				ep := fmt.Sprintf("api.vendor.example:443/v%d?", id)
				for i := range 40 {
					b := blobs[i%len(blobs)]
					remember(store, "sess", ep, "thoughtSignature", b)
					_ = store.issued("sess", ep, "thoughtSignature", b)
					if i%15 == 0 {
						store.clear()
					}
				}
			}(g)
		}
		wg.Wait()
		store.clear()
		// Bucket eviction: fill past issuedOpaqueMaxBuckets + 4 and verify bound.
		for i := range issuedOpaqueMaxBuckets + 4 {
			ep := fmt.Sprintf("api.vendor.example:443/ep%d?", i)
			remember(store, "sess", ep, "thoughtSignature", blobs[0])
		}
		store.mu.Lock()
		gotBuckets := len(store.buckets)
		gotTotal := store.total
		store.mu.Unlock()
		if gotBuckets > issuedOpaqueMaxBuckets || gotTotal > issuedOpaqueMaxTotal {
			t.Errorf("store bounds exceeded: buckets=%d total=%d", gotBuckets, gotTotal)
		}
		if store.issued("sess", "api.vendor.example:443/ep0?", "thoughtSignature", blobs[0]) {
			t.Errorf("oldest bucket ep0 was not evicted")
		}
		newest := fmt.Sprintf("api.vendor.example:443/ep%d?", issuedOpaqueMaxBuckets+3)
		if !store.issued("sess", newest, "thoughtSignature", blobs[0]) {
			t.Errorf("newest bucket %s missing after eviction", newest)
		}
	})
}

func TestIssuedOpaqueRound6Regressions(t *testing.T) {
	cfg := testScannerConfig()
	cfg.DLP.ScanEnv = false
	sc := scanner.MustNew(cfg)
	t.Cleanup(sc.Close)

	// 1. ProviderOpaqueTexts sorted join must keep original field order in both
	// move-up ('3'->'9') and move-down ('S'->'9') directions.
	t.Run("provider_opaque_texts_keeps_field_order", func(t *testing.T) {
		const host, path = "api.openai.com", "/v1/responses"
		cases := []struct {
			name, value, first, tail string
		}{
			{
				name:  "move_up",
				value: "A3t" + "q9W8e7R6t5Y4u3I2" + issuedRun(7, "")[19:],
				first: "A5" + issuedRun(9, "")[:260] + "AK",
				tail:  "IA" + "Q9W8E7R6T5Y4U3I2" + issuedRun(11, "")[:260],
			},
			{
				name:  "move_down",
				value: "ROASiA" + "q9W8e7R6t5Y4u3I2" + issuedRun(7, "")[22:],
				first: "ROA0" + issuedRun(9, "")[:260] + "A",
				tail:  "ROAQ9W8E7R6T5Y4U3I2" + issuedRun(11, "")[:260],
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				if _, ok := isIssuedOpaqueCandidate(tc.value); !ok {
					t.Fatal("value fixture is not an issued candidate")
				}
				if !isProviderOpaqueCiphertext(tc.first) || !isProviderOpaqueCiphertext(tc.tail) {
					t.Fatal("first/tail fixtures are not provider-opaque ciphertexts")
				}
				origOrder := []string{tc.first, tc.value, tc.tail}
				slices.Sort(origOrder)
				if i := slices.Index(origOrder, tc.first); i+1 >= len(origOrder) || origOrder[i+1] != tc.tail {
					t.Fatalf("fixture sort bug: origOrder not adjacent")
				}
				masked, ok := maskIssuedOpaqueAWSMatches(tc.value)
				if !ok {
					t.Fatal("masking did not match value")
				}
				maskedOrder := []string{tc.first, masked, tc.tail}
				slices.Sort(maskedOrder)
				if i := slices.Index(maskedOrder, tc.first); i+1 < len(maskedOrder) && maskedOrder[i+1] == tc.tail {
					t.Fatal("fixture bug: masked value did not move between first and tail")
				}
				body := `{"input":[{"content":[{"encrypted_content":"` + tc.first + `"},{"encrypted_content":"` + tc.value + `"},{"encrypted_content":"` + tc.tail + `"}]}]}`
				_, baseRes := scanRequestBody(t.Context(), BodyScanRequest{
					Body: strings.NewReader(body), ContentType: "application/json", Host: host, Path: path,
					MaxBytes: 1 << 20, Scanner: sc, Action: config.ActionWarn,
				})
				if !shouldHardBlockBodyCriticalDLP(baseRes, host, cfg) {
					t.Fatal("baseline without IssuedOpaque did not block split capital AWS key in ProviderOpaqueTexts")
				}
				_, withIssued := scanRequestBody(t.Context(), BodyScanRequest{
					Body: strings.NewReader(body), ContentType: "application/json", Host: host, Path: path,
					MaxBytes: 1 << 20, Scanner: sc, Action: config.ActionWarn,
					IssuedOpaque: func(field, v string) bool { return field == "encrypted_content" && v == tc.value },
				})
				if !shouldHardBlockBodyCriticalDLP(withIssued, host, cfg) {
					t.Errorf("real capital AWS key split across two ProviderOpaqueTexts fields was excused")
				}
			})
		}
	})

	// 2. Masking with a digit ('9') preserves case validation for split uppercase
	// IAM resource IDs (AROA/AIDA/AGPA/AIPA/ANPA/ANVA/A3T) and split lowercase
	// akia/asia keys touching the start of an issued value.
	t.Run("split_aws_ids_touching_issued_value_preserve_case_validation", func(t *testing.T) {
		const host = "api.vendor.example"
		for _, tc := range []struct {
			name, head, tailPrefix string
		}{
			{"upper_AROA", "AR", "OAA3" + "TQ9W8E7R6T5Y4U3i2"},
			{"upper_AIDA", "AI", "DAA3" + "TQ9W8E7R6T5Y4U3i2"},
			{"upper_AGPA", "AG", "PAA3" + "TQ9W8E7R6T5Y4U3i2"},
			{"upper_AIPA", "AI", "PAA3" + "TQ9W8E7R6T5Y4U3i2"},
			{"upper_ANPA", "AN", "PAA3" + "TQ9W8E7R6T5Y4U3i2"},
			{"upper_ANVA", "AN", "VAA3" + "TQ9W8E7R6T5Y4U3i2"},
			{"upper_A3T", "A3", "TAAKIAQ9W8E7R6T5Y4Ui2"},
			{"lower_akia", "ak", "iaa3" + "tq9w8e7r6t5y4u3i2"},
			{"lower_asia", "as", "iaa3" + "tq9w8e7r6t5y4u3i2"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				value := tc.tailPrefix + issuedRun(7, "")[len(tc.tailPrefix):]
				if _, ok := isIssuedOpaqueCandidate(value); !ok {
					t.Fatalf("value fixture is not an issued candidate (len=%d)", len(value))
				}
				body := `{"1":"` + tc.head + `","2":"` + value + `"}`
				_, baseRes := scanRequestBody(t.Context(), BodyScanRequest{
					Body: strings.NewReader(body), ContentType: "application/json", Host: host, Path: "/generate",
					MaxBytes: 1 << 20, Scanner: sc, Action: config.ActionWarn,
				})
				if !shouldHardBlockBodyCriticalDLP(baseRes, host, cfg) {
					t.Fatalf("baseline without IssuedOpaque did not block %s", tc.name)
				}
				_, withIssued := scanRequestBody(t.Context(), BodyScanRequest{
					Body: strings.NewReader(body), ContentType: "application/json", Host: host, Path: "/generate",
					MaxBytes: 1 << 20, Scanner: sc, Action: config.ActionWarn,
					IssuedOpaque: func(field, v string) bool { return field == "2" && v == value },
				})
				if !shouldHardBlockBodyCriticalDLP(withIssued, host, cfg) {
					t.Errorf("%s split touching issued value was excused", tc.name)
				}
			})
		}
	})

	// 3. keepOriginalOrder alignment edge cases: empty views, count mismatch,
	// element-length mismatch, duplicates, and view count mismatch.
	t.Run("keep_original_order_alignment", func(t *testing.T) {
		if !keepOriginalOrder(nil, nil) {
			t.Error("empty view slices should align")
		}
		vEmpty := []bodyDLPViews{{texts: nil}}
		if !keepOriginalOrder(vEmpty, []bodyDLPViews{{texts: nil}}) {
			t.Error("empty texts should align")
		}
		if keepOriginalOrder([]bodyDLPViews{{texts: []string{"ab"}}}, []bodyDLPViews{{texts: []string{"ab"}}, {texts: []string{"cd"}}}) {
			t.Error("mismatched view count should fail closed")
		}
		if keepOriginalOrder([]bodyDLPViews{{texts: []string{"ab", "cd"}}}, []bodyDLPViews{{texts: []string{"ab"}}}) {
			t.Error("extra masked element should fail closed")
		}
		if keepOriginalOrder([]bodyDLPViews{{texts: []string{"abc"}}}, []bodyDLPViews{{texts: []string{"ab"}}}) {
			t.Error("mismatched element length should fail closed")
		}
		dup := []bodyDLPViews{{texts: []string{"A9iA", "A9iA", "AKiA"}}}
		orig := []bodyDLPViews{{texts: []string{"AKiA", "AKiA", "AKiA"}}}
		if !keepOriginalOrder(dup, orig) || !slices.Equal(dup[0].sortKeys, orig[0].texts) {
			t.Error("duplicate texts did not preserve original sortKeys")
		}
	})

	// 4. Valid offset-0 ZIP (fi.Complete == true) with chance match in its extra
	// field and real AWS key in a deflated member must be blocked by fi.Texts scan.
	t.Run("valid_offset_zero_zip_with_extra_chance_must_block", func(t *testing.T) {
		const host = "api.vendor.example"
		key := "AKIA" + "Q9W8E7R6T5Y4U3I2"
		chance, err := base64.StdEncoding.DecodeString("aKiA" + "q9W8e7R6t5Y4u3I2" + "Zm9v")
		if err != nil {
			t.Fatal(err)
		}
		// Place extra at a 3-byte boundary inside the ZIP local header (30 + len(name) = 36).
		var zbuf bytes.Buffer
		zw := zip.NewWriter(&zbuf)
		// Extra field tag 0xFFFF (private) + uint16 length (18) + chance bytes.
		if len(chance) != 18 {
			t.Fatalf("unexpected chance byte length %d", len(chance))
		}
		extra := append([]byte{0xff, 0xff, 18, 0x00}, chance...)
		// 30 + len("ab.txt") (6) + 4 (extra header) = 40 -> pad name to 8 bytes so 30+8+4=42 (0 mod 3).
		fh := &zip.FileHeader{Name: "cred.txt", Method: zip.Deflate, Extra: extra}
		w, err := zw.CreateHeader(fh)
		if err != nil {
			t.Fatal(err)
		}
		doc := issuedRun(13, "")[:240] + "\naws_access_key_id=" + key + "\n"
		if _, err := io.WriteString(w, doc); err != nil {
			t.Fatal(err)
		}
		if err := zw.Close(); err != nil {
			t.Fatal(err)
		}
		value := base64.StdEncoding.EncodeToString(zbuf.Bytes())
		if _, ok := isIssuedOpaqueCandidate(value); !ok {
			t.Fatalf("valid offset-0 ZIP fixture is not an issued candidate (len=%d)", len(value))
		}
		_, r := scanRequestBody(t.Context(), BodyScanRequest{
			Body: strings.NewReader(`{"sig":"` + value + `"}`), ContentType: "application/json",
			Host: host, Path: "/generate", MaxBytes: 1 << 20, Scanner: sc, Action: config.ActionWarn,
			IssuedOpaque: func(_, v string) bool { return v == value },
		})
		if !shouldHardBlockBodyCriticalDLP(r, host, cfg) {
			t.Errorf("real AWS key inside valid offset-0 deflated ZIP was excused")
		}
	})

	// 5. Differential test: value at every position with neighbors sharing 1..6
	// leading bytes across normal fields, duplicates, numbers, and escapes.
	t.Run("differential_positions_and_shared_prefixes", func(t *testing.T) {
		const host = "api.vendor.example"
		values := []string{
			"A3t" + "q9W8e7R6t5Y4u3I2" + issuedRun(7, "")[19:],
			"AKiA" + "q9W8e7R6t5Y4u3I2" + issuedRun(7, "")[20:],
			"ASiA" + "q9W8e7R6t5Y4u3I2" + issuedRun(7, "")[20:],
		}
		splits := [][2]string{
			{"AK", "IA" + "Q9W8E7R6T5Y4U3I2"},
			{"AKI", "AQ9W8E7R6T5Y4U3I2"},
			{"AR", "OAQ9W8E7R6T5Y4U3I2"},
		}
		refused := func(body, issued string) bool {
			var fn func(string, string) bool
			if issued != "" {
				fn = func(_, v string) bool { return v == issued }
			}
			_, r := scanRequestBody(t.Context(), BodyScanRequest{
				Body: strings.NewReader(body), ContentType: "application/json",
				Host: host, Path: "/generate", MaxBytes: 1 << 20, Scanner: sc, Action: config.ActionWarn,
				IssuedOpaque: fn,
			})
			return shouldHardBlockBodyCriticalDLP(r, host, cfg)
		}
		checked := 0
		for _, val := range values {
			for _, sp := range splits {
				for _, prefix := range []string{"A0", "A5", "AK", "AQ", "AS", val[:4]} {
					f1 := prefix + "|" + sp[0]
					f2 := sp[1]
					bodies := []string{
						`{"s":"` + val + `","x":"` + f1 + `","y":"` + f2 + `"}`,
						`{"x":"` + f1 + `","s":"` + val + `","y":"` + f2 + `"}`,
						`{"x":"` + f1 + `","y":"` + f2 + `","s":"` + val + `"}`,
						`{"n":1,"x":"` + f1 + `","s":"` + val + `","y":"` + f2 + `"}`,
						`{"` + val + `":"` + f1 + `","s":"` + val + `","y":"` + f2 + `"}`,
					}
					for _, body := range bodies {
						// Compare against a body where val has no chance match (same sort position
						// is approximated by requiring that if baseline blocks WITHOUT val's chance match
						// — checked via a non-matching sibling or direct split adjacency — it stays blocked).
						if !refused(body, "") {
							continue
						}
						// Verify whether f1+f2 alone (without val's chance match, using clean value with same prefix) blocks.
						cleanVal := val[:2] + "!" + val[3:]
						cleanBody := strings.ReplaceAll(body, val, cleanVal)
						if !refused(cleanBody, "") {
							continue
						}
						checked++
						if !refused(body, val) {
							t.Errorf("lost catch for prefix=%q body=%s", prefix, body[:min(80, len(body))])
						}
					}
				}
			}
		}
		if checked < 50 {
			t.Fatalf("too few differential cases exercised: %d", checked)
		}
		t.Logf("differential position/prefix cases verified: %d", checked)
	})

	// 6. Large hostile body with 20,000 tiny strings + 1 issued value stays bounded.
	t.Run("large_hostile_body_cost_bounded", func(t *testing.T) {
		const host = "api.vendor.example"
		val := issuedRun(7, "aKiA"+"q9W8e7R6t5Y4u3I2")
		var sb strings.Builder
		sb.Grow(128 << 10)
		sb.WriteString(`{"s":"`)
		sb.WriteString(val)
		sb.WriteString(`","items":[`)
		for i := range 20000 {
			if i > 0 {
				sb.WriteByte(',')
			}
			sb.WriteString(`"x"`)
		}
		sb.WriteString(`]}`)
		body := sb.String()
		start := time.Now()
		_, r := scanRequestBody(t.Context(), BodyScanRequest{
			Body: strings.NewReader(body), ContentType: "application/json",
			Host: host, Path: "/generate", MaxBytes: 1 << 20, Scanner: sc, Action: config.ActionWarn,
			IssuedOpaque: func(_, v string) bool { return v == val },
		})
		elapsed := time.Since(start)
		t.Logf("large hostile body (%d bytes, 20000 strings) scanned in %s", len(body), elapsed)
		if shouldHardBlockBodyCriticalDLP(r, host, cfg) {
			t.Errorf("clean large body with issued value was blocked")
		}
		if elapsed > 30*time.Second {
			t.Errorf("large hostile body took %s, expected < 30s", elapsed)
		}
	})
}

func TestIssuedOpaqueRound7Regressions(t *testing.T) {
	const host = "api.vendor.example"
	key := "AKIA" + "Q9W8E7R6T5Y4U3I2"
	chance := "aKiA" + "q9W8e7R6t5Y4u3I2"
	chanceBytes, err := base64.StdEncoding.DecodeString(chance + "Zm9v")
	if err != nil {
		t.Fatal(err)
	}
	noise := make([]byte, 240)
	_, _ = rand.NewChaCha8([32]byte{31}).Read(noise)
	doc := []byte(issuedRun(13, "")[:240] + "\naws_access_key_id=" + key + "\n")
	encodedGzip := base64.StdEncoding.EncodeToString(makeGzipBytes(t, doc))
	b64PctKey := base64.StdEncoding.EncodeToString([]byte("%41%4B%49%41" + key[4:]))
	b64HTMLKey := base64.StdEncoding.EncodeToString([]byte("&#65;KIA" + key[4:]))
	b64B64Gzip := base64.StdEncoding.EncodeToString([]byte(encodedGzip))
	b64QPKey := base64.StdEncoding.EncodeToString([]byte("=41=4B=49=41" + key[4:]))
	bip39 := strings.Repeat("abandon ", 11) + "about"

	// 1. End-to-end bypass (both scans active, default action: block and warn):
	// inside an issued value's decoded bytes, a URL userinfo (core AWS match or
	// high-entropy userinfo), BIP-39 seed phrase, or high-entropy subdomain
	// before a segment-encoded capital AWS key closes textDLPDecodeGate in
	// singleCaseAWSKeyScanner and skips decodePositionedTextSegmentsSkip,
	// delivering a real capital AWS key.
	t.Run("end_to_end_decoded_gate_masking_must_block", func(t *testing.T) {
		cfg := testScannerConfig()
		cfg.DLP.ScanEnv = false
		sc := scanner.MustNew(cfg)
		t.Cleanup(sc.Close)

		decoys := []struct {
			name   string
			prefix string
		}{
			{"url_userinfo_core_aws", "https://aKiA" + "1234567890aBcDeF@e.example/?a=1 "},
			{"url_userinfo_entropy", "https://u:9xK2mP7qR4vW8nZ1bC5fJ3hL6tY0dS@e.example/?a=1 "},
			{"bip39_seed_phrase", "k=1 " + bip39 + " "},
			{"hostname_exfil", "https://x9k2mp7qr4vw8nz1bc5fj3hl6ty0ds.vendor.example/?a=1 "},
		}
		payloads := []struct {
			name string
			enc  string
		}{
			{"b64_pct_key", b64PctKey},
			{"b64_html_key", b64HTMLKey},
			{"b64_b64_gzip", b64B64Gzip},
			{"b64_qp_key", b64QPKey},
		}
		for _, action := range []string{config.ActionWarn, config.ActionBlock} {
			for _, d := range decoys {
				for _, p := range payloads {
					t.Run(action+"/"+d.name+"/"+p.name, func(t *testing.T) {
						raw := slices.Concat(noise, chanceBytes, []byte(" "+d.prefix+p.enc+" "))
						value := base64.StdEncoding.EncodeToString(raw)
						if _, ok := isIssuedOpaqueCandidate(value); !ok {
							t.Fatal("fixture is not an issued candidate")
						}
						_, r := scanRequestBody(t.Context(), BodyScanRequest{
							Body: strings.NewReader(`{"sig":"` + value + `"}`), ContentType: "application/json",
							Host: host, Path: "/generate", MaxBytes: 1 << 20, Scanner: sc, Action: action,
							IssuedOpaque: func(_, v string) bool { return v == value },
						})
						if !shouldHardBlockBodyCriticalDLP(r, host, cfg) {
							t.Errorf("real capital AWS key in decoded %s behind %s was delivered (action=%s)", p.name, d.name, action)
						}
					})
				}
			}
		}
	})

	// 2. Attacking scan (1) (bodyHoldsSingleCaseAWSKey) directly on plain JSON
	// fields that main refuses for a capital AWS key: unrelated findings inside
	// singleCaseAWSKeyScanner must not short-circuit segment decoding.
	t.Run("capital_scan_alone_must_not_short_circuit_on_decoys", func(t *testing.T) {
		val := issuedRun(7, chance)
		cases := []struct {
			name string
			note string
			tune func(*config.Config)
		}{
			{
				name: "url_userinfo_entropy_b64_pct",
				note: "https://u:9xK2mP7qR4vW8nZ1bC5fJ3hL6tY0dS@e.example/?a=1 " + b64PctKey,
				tune: func(c *config.Config) { c.FetchProxy.Monitoring.EntropyThreshold = 0 },
			},
			{
				name: "url_userinfo_core_aws_b64_pct",
				note: "https://aKiA" + "1234567890aBcDeF@e.example/?a=1 " + b64PctKey,
			},
			{
				name: "bip39_seed_b64_html",
				note: "k=1 " + bip39 + " " + b64HTMLKey,
				tune: func(c *config.Config) { off := false; c.SeedPhraseDetection.Enabled = &off },
			},
			{
				name: "hostname_exfil_b64_b64_gzip",
				note: "https://x9k2mp7qr4vw8nz1bc5fj3hl6ty0ds.vendor.example/?a=1 " + b64B64Gzip,
				tune: func(c *config.Config) {
					c.FetchProxy.Monitoring.SubdomainEntropyExclusions = []string{"vendor.example"}
				},
			},
			{
				name: "url_userinfo_core_aws_b64_qp",
				note: "https://aKiA" + "1234567890aBcDeF@e.example/?a=1 " + b64QPKey,
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				cfg := testScannerConfig()
				cfg.DLP.ScanEnv = false
				if tc.tune != nil {
					tc.tune(cfg)
				}
				sc := scanner.MustNew(cfg)
				t.Cleanup(sc.Close)

				body := []byte(`{"s":"` + val + `","note":"` + tc.note + `"}`)
				plain := []byte(`{"s":"` + issuedRun(7, "") + `","note":"` + tc.note + `"}`)
				req := BodyScanRequest{
					ContentType: "application/json", Host: host, Path: "/generate",
					MaxBytes: 1 << 20, Scanner: sc, Action: config.ActionWarn,
				}
				req.Body = bytes.NewReader(plain)
				_, ordinary := scanRequestBody(t.Context(), req)
				if !shouldHardBlockBodyCriticalDLP(ordinary, host, cfg) {
					t.Fatalf("baseline ordinary scan did not hard-block %s", tc.name)
				}
				original := extractBodyTextForDLP(body, req)
				in := issuedOpaqueRescan{buf: body, original: original, surface: "body"}
				if !bodyHoldsSingleCaseAWSKey(t.Context(), req, in, bodyDLPExtractionViews(body, original, nil), nil) {
					t.Errorf("bodyHoldsSingleCaseAWSKey missed capital AWS key behind %s that ordinary scan hard-blocks", tc.name)
				}
			})
		}
	})

	// 3. A SigV4 presigned URL packed inside an issued value's decoded bytes
	// must NOT inherit the outer route's allowEmbeddedSigV4 carve-out.
	t.Run("sigv4_inside_decoded_issued_value_must_block", func(t *testing.T) {
		cfg := testScannerConfig()
		cfg.DLP.ScanEnv = false
		sc := scanner.MustNew(cfg)
		t.Cleanup(sc.Close)

		today := time.Now().UTC()
		sigV4URL := "https://bucket.s3.amazonaws.com/f?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=" +
			key + "/" + today.Format("20060102") + "/us-east-1/s3/aws4_request&X-Amz-Date=" +
			today.Format("20060102") + "T000000Z&X-Amz-Expires=3600&X-Amz-SignedHeaders=host&X-Amz-Signature=" +
			strings.Repeat("a", 64)
		raw := slices.Concat(noise, chanceBytes, []byte(" "+sigV4URL+" "))
		value := base64.StdEncoding.EncodeToString(raw)
		if _, ok := isIssuedOpaqueCandidate(value); !ok {
			t.Fatal("fixture is not an issued candidate")
		}
		route := config.RequestBodySigV4CredentialRoute{
			Host:         host,
			Path:         "/generate",
			Methods:      []string{http.MethodPost},
			ContentTypes: []string{"application/json"},
			Expires:      today.AddDate(0, 0, 7).Format(time.DateOnly),
			Reason:       "test route",
			Owner:        "test",
		}
		_, r := scanRequestBody(t.Context(), BodyScanRequest{
			Body:                  strings.NewReader(`{"sig":"` + value + `"}`),
			ContentType:           "application/json",
			Scheme:                "https",
			Method:                http.MethodPost,
			Host:                  host,
			Path:                  "/generate",
			EntropyRoutePath:      "/generate",
			MaxBytes:              1 << 20,
			Scanner:               sc,
			Action:                config.ActionWarn,
			SigV4CredentialRoutes: []config.RequestBodySigV4CredentialRoute{route},
			IssuedOpaque:          func(_, v string) bool { return v == value },
		})
		if !shouldHardBlockBodyCriticalDLP(r, host, cfg) {
			t.Errorf("SigV4 presigned URL packed inside decoded bytes of issued value was excused")
		}
		// Directly check bodyHoldsSingleCaseAWSKey on decoded bytes with allowEmbeddedSigV4=true:
		// decoded blobs are already a decoded layer and must not inherit top-level SigV4 scrubbing.
		in := issuedOpaqueRescan{
			buf:                []byte(`{"sig":"` + value + `"}`),
			surface:            "body",
			allowEmbeddedSigV4: true,
		}
		req := BodyScanRequest{ContentType: "application/json", Host: host, Path: "/generate", MaxBytes: 1 << 20}
		if !bodyHoldsSingleCaseAWSKey(t.Context(), req, in, nil, []string{" " + sigV4URL + " "}) {
			t.Errorf("bodyHoldsSingleCaseAWSKey scrubbed a SigV4 URL inside decoded issued bytes")
		}
	})

	// 4. A sibling JSON field whose text is a prefix of an embedded TAR
	// carrier inside an issued value's decoded bytes (TAR's ustar magic sits at
	// byte 257, so the prefix field itself is clean) must not hide that carrier
	// from atCarrierBoundary when scanning decoded.
	t.Run("decoded_encoded_tar_with_prefix_sibling_field", func(t *testing.T) {
		cfg := testScannerConfig()
		cfg.DLP.ScanEnv = false
		sc := scanner.MustNew(cfg)
		t.Cleanup(sc.Close)

		gzDoc := makeGzipBytes(t, doc)
		var tbuf bytes.Buffer
		tw := tar.NewWriter(&tbuf)
		if err := tw.WriteHeader(&tar.Header{Name: "creds.txt.gz", Mode: 0o600, Size: int64(len(gzDoc))}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(gzDoc); err != nil {
			t.Fatal(err)
		}
		if err := tw.Close(); err != nil {
			t.Fatal(err)
		}
		encodedTar := base64.StdEncoding.EncodeToString(tbuf.Bytes())
		bigNoise := make([]byte, 6000)
		_, _ = rand.NewChaCha8([32]byte{42}).Read(bigNoise)
		raw := slices.Concat(bigNoise, chanceBytes, []byte(" "+encodedTar+" "))
		value := base64.StdEncoding.EncodeToString(raw)
		if _, ok := isIssuedOpaqueCandidate(value); !ok {
			t.Fatalf("fixture is not an issued candidate (len=%d entropy=%.2f strict=%v ci=%v)", len(value), scanner.ShannonEntropy(value), strictIssuedAWSAccessIDRe.MatchString(value), caseInsensitiveIssuedAWSAccessIDRe.MatchString(value))
		}
		prefix := encodedTar[:24]
		_, r := scanRequestBody(t.Context(), BodyScanRequest{
			Body:         strings.NewReader(`{"p":"` + prefix + `","sig":"` + value + `"}`),
			ContentType:  "application/json",
			Host:         host,
			Path:         "/generate",
			MaxBytes:     1 << 20,
			Scanner:      sc,
			Action:       config.ActionWarn,
			IssuedOpaque: func(_, v string) bool { return v == value },
		})
		if !shouldHardBlockBodyCriticalDLP(r, host, cfg) {
			t.Errorf("real capital AWS key in decoded encoded tar was hidden by sibling prefix field %q", prefix)
		}
	})
}

func TestIssuedOpaqueRound10Regressions(t *testing.T) {
	const host = "api.vendor.example"
	cfg := testScannerConfig()
	cfg.DLP.ScanEnv = false
	sc := scanner.MustNew(cfg)
	t.Cleanup(sc.Close)

	chance := "aKiA" + "q9W8e7R6t5Y4u3I2"

	// 1. Lowercase prose near a returned token must never be newly refused
	// compared with main (ordinary scan on the same body with a clean token).
	t.Run("lowercase_prose_near_returned_token_matches_main", func(t *testing.T) {
		phrases := []string{
			"southeast asia region sales",
			"southeast asia region sales forecast report",
			"the technician vacuumed out the water",
			"hide_canvas: add random noise to canvas operations to prevent fingerprinting",
			"a3t is a lowercase word start: a3trial versions expire quickly for users",
			"Southeast Asia region planning notes by random OCR context",
		}
		starts := []string{"A", "a", "0", "_", "+", "/"}
		layouts := []string{
			`{"text":"%P","s":"%V"}`,
			`{"s":"%V","text":"%P"}`,
			`{"parts":[{"text":"%P"},{"thoughtSignature":"%V"}]}`,
			`{"n":1,"text":"%P","thoughtSignature":"%V"}`,
		}
		cleanBase := issuedRun(7, "")
		chanceBase := issuedRun(7, chance)
		allowed := 0
		for _, phrase := range phrases {
			for _, start := range starts {
				cleanTok := start + cleanBase[1:]
				chanceTok := start + chanceBase[1:]
				for _, layout := range layouts {
					cleanBody := strings.ReplaceAll(strings.ReplaceAll(layout, "%P", phrase), "%V", cleanTok)
					chanceBody := strings.ReplaceAll(strings.ReplaceAll(layout, "%P", phrase), "%V", chanceTok)
					_, baseRes := scanRequestBody(t.Context(), BodyScanRequest{
						Body: strings.NewReader(cleanBody), ContentType: "application/json", Host: host, Path: "/generate",
						MaxBytes: 1 << 20, Scanner: sc, Action: config.ActionWarn,
					})
					baseBlocked := shouldHardBlockBodyCriticalDLP(baseRes, host, cfg)

					_, issuedRes := scanRequestBody(t.Context(), BodyScanRequest{
						Body: strings.NewReader(chanceBody), ContentType: "application/json", Host: host, Path: "/generate",
						MaxBytes: 1 << 20, Scanner: sc, Action: config.ActionWarn,
						IssuedOpaque: func(_, v string) bool { return v == chanceTok },
					})
					issuedBlocked := shouldHardBlockBodyCriticalDLP(issuedRes, host, cfg)
					if !baseBlocked {
						allowed++
					}
					if !baseBlocked && issuedBlocked {
						t.Errorf("newly refused compared with main: phrase=%q start=%q layout=%s", phrase, start, layout)
					}
				}
			}
		}
		if allowed == 0 {
			t.Fatal("no baseline prose cases were allowed; parity check is vacuous")
		}
	})

	// 2. Lowercase akia/asia keys literally inside an issued value or encoded
	// inside its decoded bytes (including behind a mixed-case URL userinfo
	// core match) must stay refused.
	t.Run("lowercase_akia_and_asia_inside_or_decoded_must_block", func(t *testing.T) {
		chanceBytes, err := base64.StdEncoding.DecodeString(chance + "Zm9v")
		if err != nil {
			t.Fatal(err)
		}
		noise := make([]byte, 240)
		for i := range noise {
			noise[i] = byte((i*37 + 19) & 0xff)
		}
		decoy := "https://aKiA" + "1234567890aBcDeF@e.example/?a=1 "
		for _, prefix := range []string{"akia", "asia"} {
			lowKey := prefix + "q9w8e7r6t5y4u3i2"
			// Literal lowercase key inside token: rejected as candidate and refused end-to-end.
			litBlob := issuedRun(5, lowKey)
			if _, ok := isIssuedOpaqueCandidate(litBlob); ok {
				t.Errorf("isIssuedOpaqueCandidate accepted literal lowercase %s token", prefix)
			}
			if issuedExchange(t, host, sseReply(`{"sig":"`+litBlob+`"}`), "text/event-stream", host, `{"sig":"`+litBlob+`"}`) {
				t.Errorf("literal lowercase %s token was excused on same-endpoint return", prefix)
			}
			// Encoded lowercase key inside decoded bytes of a valid candidate.
			pctEnc := "%" + hex.EncodeToString([]byte(lowKey[:1])) + lowKey[1:]
			b64Pct := base64.StdEncoding.EncodeToString([]byte(pctEnc))
			doc := []byte(issuedRun(13, "")[:240] + "\naws_access_key_id=" + lowKey + "\n")
			encodedCases := []struct {
				name string
				tail []byte
			}{
				{"plain", []byte(" " + lowKey + " ")},
				{"hex", []byte(" " + hex.EncodeToString([]byte(lowKey)) + " ")},
				{"base64", []byte(" " + base64.StdEncoding.EncodeToString([]byte("k="+lowKey)) + " ")},
				{"b64_pct_behind_mixed_decoy", []byte(" " + decoy + b64Pct + " ")},
				{"zip", makeDeflatedZIPBytes(t, "creds.txt", string(doc))},
				{"gzip_b64", []byte(" " + base64.StdEncoding.EncodeToString(makeGzipBytes(t, doc)) + " ")},
			}
			for _, tc := range encodedCases {
				t.Run(prefix+"/"+tc.name, func(t *testing.T) {
					raw := slices.Concat(noise, chanceBytes, tc.tail)
					val := base64.StdEncoding.EncodeToString(raw)
					if _, ok := isIssuedOpaqueCandidate(val); !ok {
						t.Fatal("fixture is not an issued candidate")
					}
					_, r := scanRequestBody(t.Context(), BodyScanRequest{
						Body: strings.NewReader(`{"sig":"` + val + `"}`), ContentType: "application/json",
						Host: host, Path: "/generate", MaxBytes: 1 << 20, Scanner: sc, Action: config.ActionWarn,
						IssuedOpaque: func(_, v string) bool { return v == val },
					})
					if !shouldHardBlockBodyCriticalDLP(r, host, cfg) {
						t.Errorf("lowercase %s key (%s) inside decoded bytes was excused", prefix, tc.name)
					}
				})
			}
		}
	})
}
