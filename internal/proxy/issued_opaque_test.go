// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"net/url"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/audit"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/edition"
	ev "github.com/luckyPipewrench/pipelock/internal/egressevidence"
	"github.com/luckyPipewrench/pipelock/internal/envelope"
	"github.com/luckyPipewrench/pipelock/internal/extract"
	"github.com/luckyPipewrench/pipelock/internal/fileinspect"
	"github.com/luckyPipewrench/pipelock/internal/metrics"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

func issuedRun(seed byte, middle string) string {
	raw := make([]byte, 600)
	_, _ = rand.NewChaCha8([32]byte{seed}).Read(raw)
	run := base64.StdEncoding.EncodeToString(raw)
	return run[:400] + middle + run[400:]
}

// issuedExchange sends one request whose reply is served, then a second one,
// and reports whether the second reached the origin. A place is a host, or a
// method and an address; a bare host means POST to its /generate.
func issuedExchange(t *testing.T, first, reply, contentType, second, body string) bool {
	t.Helper()
	return issuedExchangeWith(t, io.Discard, nil, first, reply, contentType, second, body)
}

func issuedConfig() *config.Config {
	cfg := testScannerConfig()
	cfg.DLP.ScanEnv = false
	cfg.DNS.HostOverrides = map[string][]string{"api.vendor.example": {"93.184.216.34"}, "api.other.example": {"93.184.216.35"}, "code.vendor.example": {"93.184.216.36"}, "other.vendor.example": {"93.184.216.37"}}
	cfg.TLSInterception.Enabled = true
	cfg.RequestBodyScanning.Enabled = true
	cfg.RequestBodyScanning.ScanHeaders = true
	cfg.RequestBodyScanning.IssuerBoundSessionCookies = true
	cfg.RequestBodyScanning.Action = config.ActionWarn
	cfg.RequestBodyScanning.ContentEntropyEnabled = false
	cfg.AdaptiveEnforcement.Enabled = false
	cfg.ResponseScanning.Enabled = true
	cfg.ResponseScanning.Action = config.ActionWarn
	cfg.ResponseScanning.SSEStreaming.Action = config.ActionWarn
	return cfg
}

func issuedExchangeWith(t *testing.T, log io.Writer, tune func(*config.Config), first, reply, contentType, second, body string) bool {
	t.Helper()
	return issuedExchangeAs(t, log, tune, [2]string{}, first, reply, contentType, second, body)
}

// issuedExchangeAs also signs each of the two requests in with its own login.
func issuedExchangeAs(t *testing.T, log io.Writer, tune func(*config.Config), logins [2]string, first, reply, contentType, second, body string) bool {
	t.Helper()
	cfg := issuedConfig()
	if tune != nil {
		tune(cfg)
	}
	logger, err := audit.NewWithStream("json", "stdout", "", true, true, log)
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
	var refusal string
	rt := forwardBoundaryRoundTripper(func(r *http.Request) (*http.Response, error) {
		got, _ = io.ReadAll(r.Body)
		return &http.Response{StatusCode: http.StatusOK, Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1, Header: http.Header{"Content-Type": {contentType}}, ContentLength: -1, Body: io.NopCloser(strings.NewReader(reply)), Request: r}, nil
	})
	send := func(login, place, body string) bool {
		got = nil
		method, address := http.MethodPost, place
		if m, rest, ok := strings.Cut(place, " "); ok {
			method, address = m, rest
		}
		if !strings.Contains(address, "/") {
			address += "/generate"
		}
		host, _, _ := strings.Cut(address, "/")
		r := httptest.NewRequestWithContext(t.Context(), method, "https://"+address, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		if login != "" {
			r.Header.Set("Authorization", "Bearer "+login)
		}
		w := httptest.NewRecorder()
		newInterceptHandler(&InterceptContext{TargetHost: host, TargetPort: "443", Config: cfg, Scanner: sc, Logger: logger, Metrics: m, ClientIP: "192.0.2.1", RequestID: "issued", Proxy: p}, rt).ServeHTTP(w, r)
		refusal = strings.TrimSpace(w.Body.String())
		return bytes.Equal(got, []byte(body))
	}
	if !send(logins[0], first, `{"text":"hello"}`) {
		t.Fatalf("first request was refused: %s", refusal)
	}
	return send(logins[1], second, body)
}

func TestIssuedOpaqueValueReturnsToItsOrigin(t *testing.T) {
	const host, other = "api.vendor.example", "api.other.example"
	chance := "aKiA" + "q9W8e7R6t5Y4u3I2"
	key := "AKIA" + "Q9W8E7R6T5Y4U3I2"
	blob := issuedRun(7, chance)
	escaped := strings.NewReplacer("=", `\u003d`, "/", `\/`, "+", `\u002b`).Replace(blob)
	urlSafe := strings.NewReplacer("+", "-", "/", "_", "=", "").Replace(blob)
	hidden := base64.StdEncoding.EncodeToString([]byte(issuedRun(9, "") + " key " + key + " "))
	event := func(v string) string {
		return "data: {\"parts\":[{\"thoughtSignature\":\"" + v + "\"}]}\n\ndata: {\"done\":true}\n\n"
	}
	sig := func(v string) string { return `{"parts":[{"thoughtSignature":"` + v + `"}]}` }
	for _, tc := range []struct {
		name, reply, contentType, second, body string
		delivered                              bool
	}{
		{"streamed value", event(blob), "text/event-stream", host, sig(blob), true},
		{"streamed with escapes", event(escaped), "text/event-stream", host, sig(blob), true},
		{"other alphabet and no padding", event(blob), "text/event-stream", host, sig(urlSafe), true},
		{"nested deeper under the same name", event(blob), "text/event-stream", host, `{"history":[{"turns":[{"thoughtSignature":"` + blob + `"}]}]}`, true},

		{"returned under another name", event(blob), "text/event-stream", host, `{"messages":[{"signature":"` + blob + `"}]}`, false},
		{"returned as text", event(blob), "text/event-stream", host, `{"parts":[{"text":"` + blob + `"}]}`, false},
		{"returned to another address", event(blob), "text/event-stream", host + "/publish", sig(blob), false},
		{"returned to another query", event(blob), "text/event-stream", host + "/generate?share=public", sig(blob), false},
		{"returned with another method", event(blob), "text/event-stream", "PUT " + host + "/generate", sig(blob), false},
		{"value from an ordinary JSON reply", sig(blob), "application/json", host, sig(blob), false},
		{"value from a page", sig(blob), "text/html", host, sig(blob), false},
		{"value from a JSON-RPC stream", "data: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"thoughtSignature\":\"" + blob + "\"}}\n\n", "text/event-stream", host, sig(blob), false},
		{"value from a JSON-RPC batch", "data: [{\"thoughtSignature\":\"" + blob + "\"},{\"jsonrpc\":\"2.0\"}]\n\n", "text/event-stream", host, sig(blob), false},
		{"event without its closing blank line", "data: " + sig(blob) + "\n", "text/event-stream", host, sig(blob), false},
		{"never issued", event(issuedRun(8, "")), "text/event-stream", host, sig(blob), false},
		{"issued by another origin", event(blob), "text/event-stream", other, sig(blob), false},
		{"one character changed", event(blob), "text/event-stream", host, sig("Z" + blob[1:]), false},
		{"value extended", event(blob), "text/event-stream", host, sig(blob[:len(blob)-1] + "QQ"), false},
		{"scrambled key in an unissued run", event(blob), "text/event-stream", host, sig(issuedRun(11, "aKiA"+"zX9w8V7u6T5s4R3q")), false},
		{"key beside the value", event(blob), "text/event-stream", host, `{"parts":[{"thoughtSignature":"` + blob + `"},{"text":"` + key + `"}]}`, false},
		{"scrambled key beside the value", event(blob), "text/event-stream", host, `{"parts":[{"thoughtSignature":"` + blob + `"},{"text":"` + chance + `"}]}`, false},
		{"key as a field name", event(blob), "text/event-stream", host, `{"` + key + `":"` + blob + `"}`, false},
		{"encoded key inside an issued value", event(hidden), "text/event-stream", host, sig(hidden), false},
		{"short key issued as text", event(key), "text/event-stream", host, sig(key), false},
		{"value inside a longer string", event(blob), "text/event-stream", host, `{"text":"see ` + blob + ` ok"}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := issuedExchange(t, host, tc.reply, tc.contentType, tc.second, tc.body); got != tc.delivered {
				t.Errorf("delivered = %v, want %v", got, tc.delivered)
			}
		})
	}
}

// issuedComparisons sizes a loop that only compares scan results. It runs on one
// goroutine, so the race detector gets a fifth and every normal build runs it all.
func issuedComparisons(n int) int {
	if raceEnabled {
		return n / 5
	}
	return n
}

// Excusing an issued value must change nothing else: a body carrying one gets
// the decision it would get if that value held no chance match.
func TestIssuedOpaqueValueHidesNothingElse(t *testing.T) {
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
	if refused(`{"s":"`+clean+`"}`) || !refused(`{"s":"`+chance+`"}`) || refused(`{"s":"`+chance+`"}`, chance) {
		t.Fatal("fixture values do not behave as intended")
	}
	key := "AKIA" + "Q9W8E7R6T5Y4U3I2"
	scrambled := "aKiA" + "Q9w8E7r6T5y4U3i2"
	r := rand.New(rand.NewPCG(1, 2)) // #nosec G404 -- repeatable test layouts
	forms := []func(string) []string{
		func(k string) []string { return []string{k} },
		func(k string) []string { return []string{"note " + k + " end"} },
		func(k string) []string { n := 1 + r.IntN(len(k)-1); return []string{k[:n], k[n:]} },
		func(k string) []string { return []string{strings.Join(strings.Split(k, ""), " ")} },
		func(k string) []string { return []string{base64.StdEncoding.EncodeToString([]byte("id " + k + " x"))} },
		func(k string) []string { return []string{hex.EncodeToString([]byte(k))} },
		func(k string) []string { return []string{url.QueryEscape("%41" + k[1:])} },
		func(k string) []string { return []string{issuedRun(9, "") + "." + k} },
		func(k string) []string { return []string{issuedRun(9, k)} },
		func(string) []string { return []string{"nothing to see here"} },
	}
	layouts := []string{
		`{"parts":[%P],"s":"%V"}`, `{"s":"%V","parts":[%P]}`, `[%P,"%V"]`, `["%V",%P]`, `{"%V":[%P]}`,
		`{"a":{"s":"%V"},"b":{"t":[%P]}}`, `{"a":["%V",%P,"%V"]}`,
	}
	caught, total := 0, 0
	for i := range issuedComparisons(700) {
		k := []string{key, scrambled, strings.ToLower(key)}[r.IntN(3)]
		pieces := forms[i%len(forms)](k)
		if r.IntN(3) == 0 && len(pieces) > 1 {
			pieces = []string{pieces[0], "%V", pieces[1]}
		}
		body := strings.ReplaceAll(layouts[r.IntN(len(layouts))], "%P", `"`+strings.Join(pieces, `","`)+`"`)
		want := refused(strings.ReplaceAll(body, "%V", clean), clean)
		got := refused(strings.ReplaceAll(body, "%V", chance), chance)
		total++
		if want {
			caught++
		}
		// Taking a value out can bring two halves together, so a body may be
		// refused that was not before. The other direction is a lost catch.
		if want && !got {
			t.Errorf("form %d, layout %s: a refused body was delivered", i%len(forms), body[:min(40, len(body))])
		}
	}
	if caught < total/4 || caught == total {
		t.Fatalf("%d of %d bodies were refused, too few or too many to compare", caught, total)
	}
	t.Logf("%d of %d bodies refused, none lost", caught, total)
}

// The login isn't part of the match: a client that refreshes its token mid
// conversation must still get its values back. So a second account at the same
// address can return a value too, and that opens nothing but the chance match.
func TestIssuedOpaqueUnderAnotherLogin(t *testing.T) {
	const host = "api.vendor.example"
	key := "AKIA" + "Q9W8E7R6T5Y4U3I2"
	blob := issuedRun(7, "aKiA"+"q9W8e7R6t5Y4u3I2")
	sig := func(v string) string { return `{"parts":[{"thoughtSignature":"` + v + `"}]}` }
	beside := func(secret string) string {
		return `{"parts":[{"thoughtSignature":"` + blob + `"}],"note":"` + secret + `"}`
	}
	for _, tc := range []struct {
		name, streamed, body string
		delivered            bool
	}{
		{"streamed value", sig(blob), sig(blob), true},
		{"value never streamed", sig(issuedRun(8, "aKiA"+"q9W8e7R6t5Y4u3I2")), sig(blob), false},
		{"streamed value holding a capital key", sig(issuedRun(7, key)), sig(issuedRun(7, key)), false},
		{"streamed value holding a lowercase key", sig(issuedRun(7, strings.ToLower(key))), sig(issuedRun(7, strings.ToLower(key))), false},
		{"key beside the value", sig(blob), beside(key), false},
		{"other secret beside the value", sig(blob), beside("ghp_" + strings.Repeat("aB3dE6gH9", 4)), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, second := range []string{"first-login", "second-login"} {
				got := issuedExchangeAs(t, io.Discard, nil, [2]string{"first-login", second}, host, sseReply(tc.streamed), "text/event-stream", host, tc.body)
				if got != tc.delivered {
					t.Errorf("returned under %s: delivered = %v, want %v", second, got, tc.delivered)
				}
			}
		})
	}
}

// A private value read at one address of a host must not become postable at
// another, whatever its letter case. This is the case host equality missed.
func TestIssuedOpaquePrivateValueStaysPut(t *testing.T) {
	const host = "code.vendor.example"
	for name, key := range map[string]string{
		"capitals": "AKIA" + "Q9W8E7R6T5Y4U3I2", "lower case": "akia" + "q9w8e7r6t5y4u3i2", "mixed case": "aKiA" + "q9W8e7R6t5Y4u3I2",
	} {
		private := `{"content":"` + issuedRun(5, key) + `"}`
		for _, second := range []string{host + "/gists", host + "/private/file", "PUT " + host + "/private/file", "other.vendor.example/private/file"} {
			for _, first := range []string{"GET " + host + "/private/file", host + "/private/file"} {
				for _, reply := range [][2]string{{private, "application/json"}, {sseReply(private), "text/event-stream"}} {
					if first == second && reply[1] == "text/event-stream" && name == "mixed case" {
						continue // the exact address that streamed it, which is the supported return
					}
					if issuedExchange(t, first, reply[0], reply[1], second, private) {
						t.Errorf("%s: %s read as %s was accepted at %s", name, first, reply[1], second)
					}
				}
			}
		}
	}
}

// An excused match is never silent, and the setting that owns issuer evidence
// turns it off.
func TestIssuedOpaqueExcuseIsRecorded(t *testing.T) {
	const host = "api.vendor.example"
	blob := issuedRun(7, "aKiA"+"q9W8e7R6t5Y4u3I2")
	body := `{"parts":[{"thoughtSignature":"` + blob + `"}]}`
	for _, on := range []bool{true, false} {
		var log bytes.Buffer
		delivered := issuedExchangeWith(t, &log, func(cfg *config.Config) { cfg.RequestBodyScanning.IssuerBoundSessionCookies = on },
			host, sseReply(body), "text/event-stream", host, body)
		if delivered != on {
			t.Errorf("setting %v: delivered = %v", on, delivered)
		}
		records := 0
		for line := range strings.Lines(log.String()) {
			var event map[string]any
			if err := json.Unmarshal([]byte(line), &event); err != nil {
				t.Fatal(err)
			}
			if event["reason"] == dropIssued {
				records++
				if event["pattern"] != awsAccessIDRule || event["transport"] != "body" {
					t.Errorf("record = %v", event)
				}
			}
		}
		if want := map[bool]int{true: 1, false: 0}[on]; records != want {
			t.Errorf("setting %v: %d records of an excused match, want %d", on, records, want)
		}
		if strings.Contains(log.String(), blob[380:440]) {
			t.Error("the log holds part of the value")
		}
	}
}

type limitedWriter struct {
	left int
	err  error
}

func (w *limitedWriter) Write(p []byte) (int, error) {
	n := min(w.left, len(p))
	w.left -= n
	if n < len(p) {
		return n, w.err
	}
	return n, nil
}

// A value counts as delivered only once the client got the end of its event.
func TestIssuedOpaqueWriterFailedDelivery(t *testing.T) {
	event := "data: {\"a\":\"" + issuedRun(3, "") + "\"}\n\n"
	sinkErr := errors.New("client went away")
	for _, tc := range []struct {
		name              string
		accepts, recorded int
	}{
		{"nothing", 0, 0},
		{"part of the value", len(event) / 2, 0},
		{"all but the closing blank line", len(event) - 1, 0},
		{"the whole event", len(event), 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			recorded := 0
			w := &issuedOpaqueWriter{w: &limitedWriter{left: tc.accepts, err: sinkErr}, record: func(string, string) { recorded++ }}
			n, err := io.WriteString(w, event)
			if n != tc.accepts || errors.Is(err, sinkErr) != (tc.accepts < len(event)) {
				t.Errorf("Write = %d, %v after the client took %d of %d bytes", n, err, tc.accepts, len(event))
			}
			if recorded != tc.recorded {
				t.Errorf("recorded %d values, want %d", recorded, tc.recorded)
			}
		})
	}
}

func TestIssuedOpaqueWriterBoundaries(t *testing.T) {
	blob := issuedRun(3, "")
	event := "event: message\r\ndata: {\"a\":\r\ndata: [\"" + blob + "\"]}\r\n\r\n"
	for _, size := range []int{1, 7, len(event)} {
		var out bytes.Buffer
		var got []string
		w := &issuedOpaqueWriter{w: &out, record: func(field, value string) { got = append(got, field+"="+value) }}
		for rest := event; len(rest) > 0; {
			n := min(size, len(rest))
			if _, err := io.WriteString(w, rest[:n]); err != nil {
				t.Fatal(err)
			}
			rest = rest[n:]
		}
		if out.String() != event || !slices.Equal(got, []string{"a=" + blob}) {
			t.Errorf("chunks of %d: passed through %v, recorded %d values", size, out.String() == event, len(got))
		}
	}
	// Part of a byte order mark is ordinary text, and a bare "data" line is an
	// empty line of the event's data.
	for _, stream := range []string{"\xef\xbbnote: x\n" + event, "data\n" + event} {
		n := 0
		w := &issuedOpaqueWriter{w: io.Discard, record: func(_, _ string) { n++ }}
		if _, _ = io.WriteString(w, stream); n != 1 {
			t.Errorf("stream starting %q recorded %d values, want 1", stream[:6], n)
		}
	}
	recorded := 0
	w := &issuedOpaqueWriter{w: io.Discard, record: func(_, _ string) { recorded++ }}
	_, _ = io.WriteString(w, "data: {\"pad\":\""+strings.Repeat("x", issuedOpaqueMaxEvent)+"\",\"a\":\""+blob+"\"}\n\n")
	if recorded != 0 || cap(w.line)+cap(w.data) > 3*issuedOpaqueMaxEvent {
		t.Errorf("oversized event recorded %d values, holding %d bytes", recorded, cap(w.line)+cap(w.data))
	}
	_, _ = io.WriteString(w, event)
	if recorded != 1 {
		t.Errorf("the event after an oversized one recorded %d values, want 1", recorded)
	}
}

func TestIssuedOpaqueEvidenceIsAccepted(t *testing.T) {
	cfg := testScannerConfig()
	cfg.TLSInterception.Enabled = true
	cfg.RequestBodyScanning.Enabled = true
	cfg.RequestBodyScanning.ScanHeaders = true
	cfg.RequestBodyScanning.IssuerBoundSessionCookies = true
	xs := droppedExemptions([]droppedBodyDLPMatch{{match: scanner.TextDLPMatch{PatternName: awsAccessIDRule}, reason: dropIssued}})
	if len(xs) != 1 {
		t.Fatalf("exemptions = %+v, want one", xs)
	}
	decision := func(site ev.Site) ev.Decision {
		d := httpTestDecision(site)
		d.PatternClass, d.RuleID, d.FindingDisposition, d.PlannedByteForm, d.Authorization = xs[0].class, egressRuleID(xs[0].rule), ev.FindingExempt, xs[0].form, xs[0].auth
		return d
	}
	body := decision(httpBodyOriginal.site(ev.TransportIntercept))
	if !egressExemptionConfigured(cfg, body) {
		t.Error("the evidence for an excused match was not accepted")
	}
	if egressExemptionConfigured(cfg, decision(httpBodyOriginal.site(ev.TransportForward))) || egressExemptionConfigured(cfg, decision(httpHeaders.site(ev.TransportIntercept))) {
		t.Error("evidence was accepted where nothing can be excused")
	}
	claimed := body
	claimed.Authorization.Origin = ev.PolicyOriginOperator
	off := *cfg
	off.RequestBodyScanning.IssuerBoundSessionCookies = false
	if egressExemptionConfigured(cfg, claimed) || egressExemptionConfigured(&off, body) {
		t.Error("evidence was accepted with the wrong origin or with the setting off")
	}
}

// A server picks the streamed value, so one that repeats a key prefix must not
// buy unbounded work. Matching greedily takes over a minute on this input.
func TestIssuedOpaqueDensePrefixesStayCheap(t *testing.T) {
	var sb strings.Builder
	for i := 0; sb.Len() < 64<<10; i++ {
		sb.WriteString("aKiA")
		sb.WriteByte("BCDEFGHJLMNOPQRSTUVWXYZbcdefghjlmnopqrstuvwxyz0123456789"[i*7%56])
	}
	value := sb.String()
	start := time.Now()
	masked, ok := maskIssuedOpaqueAWSMatches(value)
	if elapsed := time.Since(start); elapsed > 10*time.Second {
		t.Fatalf("masking %d bytes took %s", len(value), elapsed)
	}
	if !ok || len(masked) != len(value) || caseInsensitiveIssuedAWSAccessIDRe.MatchString(masked) {
		t.Fatal("masking left a match or changed the length")
	}
	// Fewer than 16 characters follow the last prefix, so it could still begin
	// a key that the next value completes.
	if tail := value[len(value)-5:]; !strings.HasSuffix(masked, tail) {
		t.Fatal("masking changed a trailing prefix that is not a match on its own")
	}
	if masked[0] != value[0] {
		t.Fatal("masking changed the first byte")
	}
}

// issuedTunnel is an open intercepted connection to one endpoint whose replies
// stream value, so a test can reload the proxy between or during requests.
type issuedTunnel struct {
	t        *testing.T
	p        *Proxy
	ic       InterceptContext
	value    string
	onStream func()
}

func newIssuedTunnel(t *testing.T, cfg *config.Config) *issuedTunnel {
	t.Helper()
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
	c := &issuedTunnel{t: t, p: p, value: issuedRun(7, "aKiA"+"q9W8e7R6t5Y4u3I2")}
	c.ic = InterceptContext{TargetHost: "api.vendor.example", TargetPort: "443", Logger: logger, Metrics: m, ClientIP: "192.0.2.1", RequestID: "issued", Proxy: p}
	c.reconnect()
	return c
}

func (c *issuedTunnel) reconnect() {
	c.ic.Config, c.ic.Scanner, c.ic.IssuerRuntime = c.p.cfgPtr.Load(), c.p.scannerPtr.Load(), c.p.issuerCookieRuntime.Load()
}

func (c *issuedTunnel) reload(change func(*config.Config)) {
	c.t.Helper()
	cfg := c.p.cfgPtr.Load().Clone()
	change(cfg)
	if !c.p.Reload(cfg, scanner.MustNew(cfg)) {
		c.t.Fatal("reload failed")
	}
}

// send posts body and returns whether it reached the endpoint, and the reply.
func (c *issuedTunnel) send(body string) (bool, string) {
	var got []byte
	half := len(c.value) / 2
	rt := forwardBoundaryRoundTripper(func(r *http.Request) (*http.Response, error) {
		got, _ = io.ReadAll(r.Body)
		reply := io.MultiReader(strings.NewReader("data: {\"done\":false}\n\ndata: {\"thoughtSignature\":\""+c.value[:half]), readerFunc(func([]byte) (int, error) {
			if c.onStream != nil {
				c.onStream()
			}
			return 0, io.EOF
		}), strings.NewReader(c.value[half:]+"\"}\n\n"))
		return &http.Response{StatusCode: http.StatusOK, Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1, Header: http.Header{"Content-Type": {"text/event-stream"}}, ContentLength: -1, Body: io.NopCloser(reply), Request: r}, nil
	})
	r := httptest.NewRequestWithContext(c.t.Context(), http.MethodPost, "https://api.vendor.example/generate", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	ic := c.ic
	newInterceptHandler(&ic, rt).ServeHTTP(w, r)
	return string(got) == body, w.Body.String()
}

// A reply can still be streaming when the operator turns the setting off, or
// changes who a session belongs to. What it delivers afterwards must not count.
func TestIssuedOpaqueStreamAcrossReload(t *testing.T) {
	off := func(c *config.Config) { c.RequestBodyScanning.IssuerBoundSessionCookies = false }
	on := func(c *config.Config) { c.RequestBodyScanning.IssuerBoundSessionCookies = true }
	unrelated := func(c *config.Config) { c.FetchProxy.UserAgent += "x" }
	identity := func(c *config.Config) {
		c.Agents = map[string]config.AgentProfile{"other": {SourceCIDRs: []string{"198.51.100.0/24"}}}
	}
	for _, tc := range []struct {
		name   string
		during []func(*config.Config)
		want   bool
	}{
		{"no reload", nil, true},
		{"unrelated reload", []func(*config.Config){unrelated}, true},
		{"turned off", []func(*config.Config){off}, false},
		{"turned off and on", []func(*config.Config){off, on}, false},
		{"identity changed", []func(*config.Config){identity}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newIssuedTunnel(t, issuedConfig())
			c.onStream = func() {
				for _, change := range tc.during {
					c.reload(change)
				}
			}
			if ok, reply := c.send(`{"text":"hello"}`); !ok {
				t.Fatalf("first request was refused: %s", reply)
			}
			c.onStream = nil
			c.reconnect()
			if ok, reply := c.send(`{"thoughtSignature":"` + c.value + `"}`); ok != tc.want {
				t.Fatalf("delivered = %v, want %v: %s", ok, tc.want, reply)
			}
		})
	}
}

// A request can start the moment new identity settings are published. It must
// find none of the values recorded under the old ones, not even briefly.
func TestIssuedOpaqueRequestDuringIdentityReload(t *testing.T) {
	c := newIssuedTunnel(t, issuedConfig())
	body := `{"thoughtSignature":"` + c.value + `"}`
	const reloads = 8
	delivered := 0
	for i := range reloads {
		if ok, reply := c.send(`{"text":"hello"}`); !ok {
			t.Fatalf("learning request was refused: %s", reply)
		}
		if ok, reply := c.send(body); !ok {
			t.Fatalf("the value did not return before the reload: %s", reply)
		}
		before := c.p.issuerCookieRuntime.Load()
		early := *c
		old := before.opaque
		sent := make(chan bool)
		go func() {
			for c.p.issuerCookieRuntime.Load() == before {
				runtime.Gosched()
			}
			early.reconnect()
			if early.ic.IssuerRuntime.opaque == old {
				t.Error("new identity settings were published with the old values")
			}
			ok, _ := early.send(body)
			sent <- ok
		}()
		c.reload(func(cfg *config.Config) {
			cfg.Agents = map[string]config.AgentProfile{"other": {SourceCIDRs: []string{"198.51.100." + strconv.Itoa(i) + "/32"}}}
		})
		if <-sent {
			delivered++
		}
		c.reconnect()
	}
	if delivered > 0 {
		t.Errorf("%d of %d requests used a value recorded under the old identity settings", delivered, reloads)
	}
}

// A connection opened before an identity change must not use what a newer one
// learned, and a match excused just before the change must not be sent.
func TestIssuedOpaqueRevokedConnection(t *testing.T) {
	const revoked = "revoked before send"
	c := newIssuedTunnel(t, issuedConfig())
	body := `{"thoughtSignature":"` + c.value + `"}`
	stale := c.ic
	c.reload(func(cfg *config.Config) {
		cfg.Agents = map[string]config.AgentProfile{"other": {SourceCIDRs: []string{"198.51.100.0/24"}}}
	})
	c.reconnect()
	for _, b := range []string{`{"text":"hello"}`, body} {
		if ok, reply := c.send(b); !ok {
			t.Fatalf("current connection was refused: %s", reply)
		}
	}
	current := c.ic
	c.ic = stale
	if ok, reply := c.send(body); ok || strings.Contains(reply, revoked) {
		t.Fatalf("stale connection: delivered = %v, reply %q, want an ordinary refusal", ok, reply)
	}
	c.ic = current
	var phases []ev.Phase
	var releases []ev.Release
	cfg := c.p.cfgPtr.Load().Clone()
	cfg.RequestBodyScanning.IssuerBoundSessionCookies = false
	attachHTTPTestRunWithAuthorize(t, c.p, c.ic.Config, c.ic.Scanner, 64, func(d ev.Decision) bool {
		if d.Authorization.Ref == issuedValueRef {
			phases = append(phases, d.Phase)
			if d.Outcome != nil {
				releases = append(releases, d.Outcome.Release)
			}
			c.p.issuerCookieRuntime.Store(&issuerCookieRuntime{cfg: cfg})
		}
		return true
	})
	if ok, reply := c.send(body); ok || !strings.Contains(reply, revoked) {
		t.Fatalf("revoked mid-request: delivered = %v, reply %q", ok, reply)
	}
	// The signed intent precedes the last check, so its outcome must say that
	// nothing was sent.
	if !slices.Equal(phases, []ev.Phase{ev.PhaseIntent, ev.PhaseOutcome}) || !slices.Equal(releases, []ev.Release{ev.ReleaseNone}) {
		t.Fatalf("signed evidence for the unsent request: phases %v, releases %v", phases, releases)
	}
}

// Each value here carries a chance match, so it is a real candidate and only
// the inspection of its content can refuse it.
func TestIssuedOpaqueValueContentIsInspected(t *testing.T) {
	const host = "api.vendor.example"
	cfg := testScannerConfig()
	cfg.DLP.ScanEnv = false
	sc := scanner.MustNew(cfg)
	t.Cleanup(sc.Close)
	key := "AKIA" + "Q9W8E7R6T5Y4U3I2"
	chance, err := base64.StdEncoding.DecodeString("aKiA" + "q9W8e7R6t5Y4u3I2" + "Zm9v")
	if err != nil {
		t.Fatal(err)
	}
	noise := make([]byte, 240)
	_, _ = rand.NewChaCha8([32]byte{31}).Read(noise)
	with := func(tail []byte) []byte { return slices.Concat(noise, chance, tail) }
	doc := []byte(issuedRun(13, "")[:240] + "\naws_access_key_id=" + key + "\n")
	archive := makeDeflatedZIPBytes(t, "creds.txt", string(doc))
	var packed bytes.Buffer
	zw := gzip.NewWriter(&packed)
	zw.Extra = chance // starts at byte 12, so its encoding keeps the match
	if _, err := zw.Write(doc); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	// "Z5P3" encodes to "aNVAz" when Z ends a three-byte group, so the key's own
	// encoding is the chance match and masking it damages the key.
	under := slices.Concat(noise, []byte(" "), []byte("AKIA"+"WWWZ5P3R7T2Y4U6I"), []byte(" "), noise[:60])
	for _, tc := range []struct {
		name string
		raw  []byte
		want bool
	}{
		{"random bytes", with(noise[:60]), true},
		{"key in the bytes", with([]byte(" " + key + " ")), false},
		{"lowercase key in the bytes", with([]byte(" " + strings.ToLower(key) + " ")), false},
		{"hex key", with([]byte(" " + hex.EncodeToString([]byte(key)) + " ")), false},
		{"encoded key", with([]byte(" " + base64.StdEncoding.EncodeToString([]byte("key="+key)) + " ")), false},
		{"key under the match", under, false},
		{"archive behind the match", with(archive), false},
		{"damaged archive behind the match", with(archive[:len(archive)-30]), false},
		{"gzip around the match", packed.Bytes(), false},
		{"encoded gzip", with([]byte(" " + base64.StdEncoding.EncodeToString(makeGzipBytes(t, doc)) + " ")), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			value := base64.StdEncoding.EncodeToString(tc.raw)
			if _, ok := isIssuedOpaqueCandidate(value); !ok {
				t.Fatal("fixture is not a candidate, so nothing would inspect it")
			}
			for _, issued := range []bool{false, true} {
				_, r := scanRequestBody(t.Context(), BodyScanRequest{
					Body: strings.NewReader(`{"sig":"` + value + `"}`), ContentType: "application/json", Host: host, Path: "/generate",
					MaxBytes: 1 << 20, Scanner: sc, Action: config.ActionWarn,
					IssuedOpaque: func(_, v string) bool { return issued && v == value },
				})
				if got := !shouldHardBlockBodyCriticalDLP(r, host, cfg); got != (issued && tc.want) {
					t.Errorf("issued = %v: delivered = %v", issued, got)
				}
			}
		})
	}
}

func TestIssuedOpaqueStoreLimits(t *testing.T) {
	const field = "thoughtSignature"
	s := newIssuedOpaqueStore()
	base := issuedRun(7, "aKiA"+"q9W8e7R6t5Y4u3I2")
	value := func(i int) string {
		n := []byte(strconv.Itoa(1000000 + i))
		return string(n) + base[len(n):]
	}
	s.remember("one", "a", field, value(0))
	s.remember("one", "a", field, value(0))
	if s.total != 1 {
		t.Fatalf("a repeated value was counted %d times", s.total)
	}
	for i := 1; i <= issuedOpaquePerBucket; i++ {
		s.remember("one", "a", field, value(i))
	}
	if s.total != issuedOpaquePerBucket || s.issued("one", "a", field, value(0)) || !s.issued("one", "a", field, value(1)) {
		t.Fatalf("one endpoint holds %d values, or did not drop its oldest first", s.total)
	}
	for b := range issuedOpaqueMaxTotal / issuedOpaquePerBucket {
		for i := range issuedOpaquePerBucket {
			s.remember("one", "b"+strconv.Itoa(b), field, value(i))
		}
	}
	if s.total != issuedOpaqueMaxTotal || s.issued("one", "a", field, value(1)) || !s.issued("one", "b0", field, value(0)) {
		t.Fatalf("the store holds %d values, or did not drop the oldest endpoint first", s.total)
	}
}

// The scan sorts fields before joining them, and masking changes how a value
// sorts. A key split between two other fields must stay visible wherever the
// value would have moved.
func TestIssuedOpaqueMaskingKeepsFieldOrder(t *testing.T) {
	cfg := testScannerConfig()
	cfg.DLP.ScanEnv = false
	sc := scanner.MustNew(cfg)
	t.Cleanup(sc.Close)
	cases := []struct {
		name, value, head, tail string
		next                    []string
	}{
		// Masking changes '3' (0x33) to '9' (0x39), moving the value forward.
		{"move_up", "A3t" + "q9W8e7R6t5Y4u3I2" + issuedRun(7, "")[19:], "AK", "IA" + "Q9W8E7R6T5Y4U3I2", []string{"!", "5", "z"}},
		// Masking changes 'S' (0x53) to '9' (0x39), moving the value backward.
		{"move_down", "ROASiA" + "q9W8e7R6t5Y4u3I2" + issuedRun(7, "")[22:], "A", "ROAQ9W8E7R6T5Y4U3I2", []string{"!", "0", "z"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, ok := isIssuedOpaqueCandidate(tc.value); !ok {
				t.Fatal("fixture is not an issued candidate")
			}
			masked, ok := maskIssuedOpaqueAWSMatches(tc.value)
			if !ok {
				t.Fatal("masking did not match fixture")
			}
			adjacent, crossed := 0, 0
			for cut := range 8 {
				for _, next := range tc.next {
					first := tc.value[:cut] + next + "|" + tc.head
					order := []string{first, tc.tail, tc.value, "s", "x", "y"}
					slices.Sort(order)
					if i := slices.Index(order, first); i+1 >= len(order) || order[i+1] != tc.tail {
						continue
					}
					adjacent++
					maskedOrder := []string{first, tc.tail, masked, "s", "x", "y"}
					slices.Sort(maskedOrder)
					if i := slices.Index(maskedOrder, first); i+1 >= len(maskedOrder) || maskedOrder[i+1] != tc.tail {
						crossed++
					}
					_, r := scanRequestBody(t.Context(), BodyScanRequest{
						Body: strings.NewReader(`{"x":"` + first + `","s":"` + tc.value + `","y":"` + tc.tail + `"}`), ContentType: "application/json",
						Host: "api.vendor.example", Path: "/generate", MaxBytes: 1 << 20, Scanner: sc, Action: config.ActionWarn,
						IssuedOpaque: func(_, v string) bool { return v == tc.value },
					})
					if !shouldHardBlockBodyCriticalDLP(r, "api.vendor.example", cfg) {
						t.Errorf("a key split after %q was delivered", first)
					}
				}
			}
			if adjacent == 0 || crossed == 0 {
				t.Fatalf("layout coverage insufficient: adjacent=%d crossed=%d", adjacent, crossed)
			}
		})
	}
}

// The scan for keys in one letter case must find every one the ordinary scan
// refuses, because it is what holds when masking hides something.
func TestSingleCaseAWSKeyScanMatchesOrdinaryScan(t *testing.T) {
	cfg := testScannerConfig()
	cfg.DLP.ScanEnv = false
	sc := scanner.MustNew(cfg)
	t.Cleanup(sc.Close)
	// Fields around the key start with "_", which no key can contain, so an
	// ordinary refusal here always means the key itself.
	value := "_" + issuedRun(7, "aKiA"+"q9W8e7R6t5Y4u3I2")[1:]
	quiet := "_" + issuedRun(7, "")[1:]
	r := rand.New(rand.NewPCG(5, 6)) // #nosec G404 -- repeatable test layouts
	forms := []func(string) []string{
		func(k string) []string { return []string{"note " + k + " end"} },
		func(k string) []string { n := 1 + r.IntN(len(k)-1); return []string{k[:n], k[n:]} },
		func(k string) []string { return []string{strings.Join(strings.Split(k, ""), " ")} },
		func(k string) []string { return []string{k[:4] + "\\u200b" + k[4:]} },
		func(k string) []string { return []string{base64.StdEncoding.EncodeToString([]byte("id " + k + " x"))} },
		func(k string) []string { return []string{hex.EncodeToString([]byte(k))} },
		func(k string) []string {
			return []string{url.QueryEscape("%" + hex.EncodeToString([]byte(k[:1])) + k[1:])}
		},
		func(k string) []string {
			return []string{base64.StdEncoding.EncodeToString(makeGzipBytes(t, []byte(issuedRun(9, "")+" "+k+" ")))}
		},
		func(k string) []string { return []string{issuedRun(9, k)} },
	}
	layouts := []string{`{"_parts":[%P],"_s":"%V"}`, `{"_n":1,"_s":"%V","_parts":[%P]}`, `[%P,"%V"]`, `{"%P":"%V"}`}
	prefixes := []string{"AKIA", "ASIA", "AROA", "AIDA", "AGPA", "AIPA", "ANPA", "ANVA", "A3T", "akia", "asia"}
	refused := 0
	for i := range 40 * len(forms) {
		k := prefixes[i%len(prefixes)] + "Q9W8E7R6T5Y4U3I2"
		if k[0] == 'a' {
			k = strings.ToLower(k)
		}
		pieces := forms[r.IntN(len(forms))](k)
		sep := `","`
		layout := layouts[r.IntN(len(layouts))]
		if strings.HasPrefix(layout, `{"%P"`) {
			sep = `":"_","`
		} else {
			pieces[0], pieces[len(pieces)-1] = `"`+pieces[0], pieces[len(pieces)-1]+`"`
		}
		body := strings.ReplaceAll(strings.ReplaceAll(layout, "%P", strings.Join(pieces, sep)), "%V", value)
		plain := strings.ReplaceAll(body, value, quiet)
		req := BodyScanRequest{ContentType: "application/json", Host: "api.vendor.example", Path: "/generate", MaxBytes: 1 << 20, Scanner: sc, Action: config.ActionWarn}
		req.Body = strings.NewReader(plain)
		_, ordinary := scanRequestBody(t.Context(), req)
		original := extractBodyTextForDLP([]byte(body), req)
		in := issuedOpaqueRescan{buf: []byte(body), original: original, surface: "body"}
		found := bodyHoldsSingleCaseAWSKey(t.Context(), req, in, bodyDLPExtractionViews(in.buf, original, nil), nil)
		if shouldHardBlockBodyCriticalDLP(ordinary, req.Host, cfg) {
			refused++
			if !found {
				t.Errorf("the single-case scan missed a key the ordinary scan refuses: %s", body[:min(90, len(body))])
			}
		}
	}
	for _, text := range []string{"hello", "Southeast Asia region sales", "cANVAs operations to prevent this"} {
		body := []byte(`{"text":"` + text + `","s":"` + value + `"}`)
		req := BodyScanRequest{ContentType: "application/json", MaxBytes: 1 << 20}
		original := extractBodyTextForDLP(body, req)
		if bodyHoldsSingleCaseAWSKey(t.Context(), req, issuedOpaqueRescan{buf: body, original: original, surface: "body"}, bodyDLPExtractionViews(body, original, nil), nil) {
			t.Errorf("ordinary text %q beside a token was read as a key", text)
		}
	}
	// Capital prose joins into a key shape once spaces go. Both scans apply the
	// same rule against starting in the middle of a word.
	single, err := singleCaseAWSKeyScanner()
	if err != nil {
		t.Fatal(err)
	}
	if prose := "THE CANVAS RENDERING CONTEXT IS READY"; len(single.ScanTextForDLP(t.Context(), prose).Findings()) != 0 {
		t.Errorf("%q was read as a key", prose)
	}
	if refused < 90 {
		t.Fatalf("only %d bodies were refused by the ordinary scan", refused)
	}
	t.Logf("%d refused bodies, all found by the single-case scan", refused)
}

// An archive inside a returned value must be refused whenever a file reader
// finds the key in it or can't finish reading it, wherever the chance match
// and the archive sit.
func TestIssuedOpaqueArchivesInsideValue(t *testing.T) {
	cfg := testScannerConfig()
	cfg.DLP.ScanEnv = false
	sc := scanner.MustNew(cfg)
	t.Cleanup(sc.Close)
	chance, err := base64.StdEncoding.DecodeString("aKiA" + "q9W8e7R6t5Y4u3I2" + "Zm9v")
	if err != nil {
		t.Fatal(err)
	}
	noise := make([]byte, 600)
	_, _ = rand.NewChaCha8([32]byte{31}).Read(noise)
	capital := "AKIA" + "Q9W8E7R6T5Y4U3I2"
	readable, unreadable := 0, 0
	for _, key := range []string{capital, strings.ToLower(capital)} {
		doc := issuedRun(13, "")[:240] + "\nid=" + key + "\n"
		plain := makeDeflatedZIPBytes(t, "a.txt", doc)
		archives := map[string][]byte{
			"zip":       plain,
			"zip(zip)":  makeDeflatedZIPBytes(t, "b.zip", string(plain)),
			"zip(gzip)": makeDeflatedZIPBytes(t, "b.gz", string(makeGzipBytes(t, []byte(doc)))),
			"cut zip":   plain[:len(plain)-30],
			"7z":        slices.Concat([]byte("7z\xbc\xaf\x27\x1c\x00\x04"), noise[:300]),
			"rar":       slices.Concat([]byte("Rar!\x1a\x07\x01\x00"), noise[:300]),
			"gzip":      makeGzipBytes(t, []byte(doc)),
			"gzip(zip)": makeGzipBytes(t, plain),
		}
		for name, archive := range archives {
			front := slices.Clone(archive)
			for len(front)%3 != 0 {
				front = append(front, 'x') // keep the chance match on a base64 group
			}
			places := map[string][]byte{
				"after":   slices.Concat(noise[:240], chance, archive),
				"between": slices.Concat(noise[:240], chance, archive, noise[:200]),
				"before":  slices.Concat(front, chance, noise[:240]),
			}
			if tail := len(archive) - 2; strings.HasPrefix(name, "zip") {
				// A ZIP file ends with its comment, after a two-byte length.
				comment := slices.Concat(noise[:(3-len(archive)%3)%3], chance, noise[:240])
				places["in its comment"] = slices.Concat(archive[:tail], []byte{byte(len(comment)), byte(len(comment) >> 8)}, comment) // #nosec G115 -- the comment is under 300 bytes
			}
			for place, raw := range places {
				value := base64.StdEncoding.EncodeToString(raw)
				if _, ok := isIssuedOpaqueCandidate(value); !ok {
					t.Fatalf("%s %s: fixture is not a candidate", name, place)
				}
				if fileinspect.Kind(raw) == "" {
					continue // no file reader claims these bytes
				}
				read := fileinspect.Inspect(t.Context(), raw, fileinspect.Limits{MaxBytes: 1 << 20, MaxDepth: extract.MaxExtractDepth})
				switch {
				case read.Recognized && (read.Limited || !read.Complete):
					unreadable++
				case strings.Contains(strings.Join(read.Texts, "\n"), key):
					readable++
				default:
					continue
				}
				_, r := scanRequestBody(t.Context(), BodyScanRequest{
					Body: strings.NewReader(`{"sig":"` + value + `"}`), ContentType: "application/json", Host: "api.vendor.example", Path: "/generate",
					MaxBytes: 1 << 20, Scanner: sc, Action: config.ActionWarn, IssuedOpaque: func(_, v string) bool { return v == value },
				})
				if !shouldHardBlockBodyCriticalDLP(r, "api.vendor.example", cfg) {
					t.Errorf("%s %s the match was excused", name, place)
				}
			}
		}
	}
	if readable == 0 || unreadable == 0 {
		t.Fatalf("%d readable and %d unreadable archives, want some of each", readable, unreadable)
	}
	t.Logf("checked %d readable and %d unreadable archives", readable, unreadable)
}

// Callers at one client address share an issued-value session under
// default_agent_identity (whether or not they declare X-Pipelock-Agent); only a
// distinct operator-bound identity separates them.
func TestIssuedOpaqueSameAddressSessionSharing(t *testing.T) {
	const host = "api.vendor.example"
	blob := issuedRun(7, "aKiA"+"q9W8e7R6t5Y4u3I2")
	body := `{"parts":[{"thoughtSignature":"` + blob + `"}]}`

	for _, bindDefault := range []bool{false, true} {
		t.Run("bind_default="+strconv.FormatBool(bindDefault), func(t *testing.T) {
			cfg := issuedConfig()
			cfg.DefaultAgentIdentity = "default-bot"
			cfg.BindDefaultAgentIdentity = bindDefault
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
					Body: io.NopCloser(strings.NewReader(sseReply(body))), Request: r,
				}, nil
			})
			send := func(agent string, auth envelope.ActorAuth, payload string) bool {
				got = nil
				r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://"+host+"/generate", strings.NewReader(payload))
				r.Header.Set("Content-Type", "application/json")
				w := httptest.NewRecorder()
				newInterceptHandler(&InterceptContext{
					TargetHost: host, TargetPort: "443", Config: cfg, Scanner: sc,
					Logger: logger, Metrics: m, ClientIP: "192.0.2.1", RequestID: "issued",
					Agent: agent, ActorAuth: auth, Proxy: p,
				}, rt).ServeHTTP(w, r)
				return bytes.Equal(got, []byte(payload))
			}

			// First caller resolves via default_agent_identity and receives the streamed value.
			baseReq := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://"+host+"/generate", nil)
			baseID := edition.ResolveAgentIdentity(baseReq, nil, cfg.DefaultAgentIdentity, cfg.BindDefaultAgentIdentity)
			if !send(baseID.Name, baseID.Auth, `{"text":"hello"}`) {
				t.Fatal("initial request failed")
			}

			// Second caller at the same IP declares X-Pipelock-Agent: it still shares the default session.
			hdrReq := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://"+host+"/generate", nil)
			hdrReq.Header.Set(edition.AgentHeader, "self-declared")
			hdrID := edition.ResolveAgentIdentity(hdrReq, nil, cfg.DefaultAgentIdentity, cfg.BindDefaultAgentIdentity)
			if !send(hdrID.Name, hdrID.Auth, body) {
				t.Errorf("self-declared caller at the same IP did not share the default_agent_identity session (auth=%q)", hdrID.Auth)
			}

			// An operator-bound listener with the same name as default_agent_identity also shares the session.
			if !send("default-bot", envelope.ActorAuthBound, body) {
				t.Error("operator-bound listener matching default_agent_identity did not share the session")
			}

			// An operator-bound listener with a different agent name is separated.
			if send("bound-other", envelope.ActorAuthBound, body) {
				t.Error("operator-bound listener with a distinct name unexpectedly shared the default session")
			}
		})
	}
}
