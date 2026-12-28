// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bytes"
	"context"
	"encoding/base64"
	"math/rand/v2"
	"mime/multipart"
	"net/http"
	"runtime"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

func TestBodyRefusalMatchViewPreservesOrdinaryMatch(t *testing.T) {
	key := "AKIA" + "Q9W8E7R6T5Y4U3I2"
	chance := randomRun("aKiA" + "q9W8e7R6t5Y4u3I2")
	formValue := strings.NewReplacer("+", "-", "/", "_").Replace(chance)
	escapedJSON := `{"opaque":"` + chance + `","\u0041` + key[1:] + `":"note"}`
	splitJSON := `{"opaque":"` + chance + `","pieces":["` + key[:4] + `","` + key[4:] + `"]}`

	var upload bytes.Buffer
	writer := multipart.NewWriter(&upload)
	if err := writer.WriteField("opaque", chance); err != nil {
		t.Fatal(err)
	}
	file, err := writer.CreateFormFile("file", "note.gz")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.Write(gzipRequestBody(t, []byte("key "+key+" here"))); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name, body string
		header     http.Header
		want       string
	}{
		{"form name", key + "=" + formValue, http.Header{"Content-Type": {"application/x-www-form-urlencoded"}}, "text"},
		{"escaped JSON name", escapedJSON, nil, "text"},
		{"split JSON", splitJSON, nil, "subdomain"},
		{"gzip JSON", string(gzipRequestBody(t, []byte(escapedJSON))), http.Header{"Content-Encoding": {"gzip"}}, "text"},
		{"multipart upload", upload.String(), http.Header{"Content-Type": {writer.FormDataContentType()}}, "text"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			events := blockedBodyEvents(t, "forward", tc.body, blockedBodyTestOptions{header: tc.header, marker: key})
			if len(events) != 1 {
				t.Fatalf("want one refusal, got %d", len(events))
			}
			if got := events[0]["match_view"]; got != tc.want {
				t.Errorf("match_view = %v, want %s", got, tc.want)
			}
		})
	}
}

func TestBodyRefusalConfiguredBlockHasMatchView(t *testing.T) {
	const marker = "reviewdiagnostic12345"
	// Forward HTTP writes no blocked record for a pattern below critical.
	for _, surface := range []string{"intercept", "websocket"} {
		t.Run(surface, func(t *testing.T) {
			events := blockedBodyEvents(t, surface, `{"note":"`+marker+`"}`, blockedBodyTestOptions{
				marker: marker,
				tune: func(cfg *config.Config) {
					cfg.RequestBodyScanning.Action = config.ActionBlock
					cfg.DLP.Patterns = append(cfg.DLP.Patterns, config.DLPPattern{
						Name: "Synthetic configured match", Regex: "reviewdiagnostic[0-9]{5}", Severity: "low",
					})
				},
			})
			if len(events) != 1 || events[0]["match_view"] != "text" {
				t.Fatal("want one configured DLP refusal with an ordinary-text match view")
			}
		})
	}
}

// A critical pattern outside the core set refuses under the default warn action.
func TestBodyRefusalCriticalPatternHasMatchView(t *testing.T) {
	const marker = "reviewdiagnostic12345"
	tune := func(cfg *config.Config) {
		cfg.DLP.Patterns = append(cfg.DLP.Patterns, config.DLPPattern{
			Name: "Synthetic critical match", Regex: "reviewdiagnostic[0-9]{5}", Severity: config.SeverityCritical,
		})
	}
	for body, want := range map[string]string{
		`{"note":"see ` + marker + `"}`:             "text",
		`{"signature":"` + randomRun(marker) + `"}`: "opaque_run",
	} {
		for _, surface := range []string{"forward", "intercept", "websocket"} {
			t.Run(want+"/"+surface, func(t *testing.T) {
				events := blockedBodyEvents(t, surface, body, blockedBodyTestOptions{marker: marker, tune: tune})
				if len(events) != 1 || events[0]["match_view"] != want {
					t.Fatalf("want one refusal labeled %s, got %d", want, len(events))
				}
			})
		}
	}
}

// matchViewCancelContext is canceled the first time the match-view diagnostic
// looks at it, which is after the scan has decided the verdict.
type matchViewCancelContext struct {
	context.Context
	cancel context.CancelFunc
}

func (c matchViewCancelContext) Err() error {
	pcs := make([]uintptr, 32)
	frames := runtime.CallersFrames(pcs[:runtime.Callers(2, pcs)])
	for {
		frame, more := frames.Next()
		if strings.HasSuffix(frame.Function, ".bodyMatchViews") {
			c.cancel()
		}
		if !more {
			return c.Context.Err()
		}
	}
}

// A connection that closes while the diagnostic runs must not lose the refusal.
func TestWebSocketRefusalSurvivesCancelDuringMatchView(t *testing.T) {
	body := `{"note":"` + "AKIA" + "Q9W8E7R6T5Y4U3I2" + `"}`
	events := blockedBodyEvents(t, "websocket", body, blockedBodyTestOptions{relayContext: func(ctx context.Context, cancel context.CancelFunc) context.Context {
		return matchViewCancelContext{ctx, cancel}
	}})
	if len(events) != 1 {
		t.Fatalf("got %d refusal records, want 1", len(events))
	}
	if view, present := events[0]["match_view"]; present {
		t.Errorf("canceled diagnostic still labeled the refusal %v", view)
	}
}

func TestBodyMatchViewSkipsCriticalPatternWithWarnOverride(t *testing.T) {
	const pattern = "Synthetic critical warning"
	cfg := testScannerConfig()
	cfg.DLP.ScanEnv = false
	cfg.DLP.Patterns = append(cfg.DLP.Patterns, config.DLPPattern{
		Name: pattern, Regex: "reviewdiagnostic[0-9]{5}", Severity: config.SeverityCritical,
	})
	sc := scanner.MustNew(cfg)
	t.Cleanup(sc.Close)
	body := `{"attachment":"` + randomRun("reviewdiagnostic12345") + `"}`
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	replay, result := scanRequestBody(matchViewCancelContext{ctx, cancel}, BodyScanRequest{
		AuditMatchViews: true,
		Body:            strings.NewReader(body),
		ContentType:     contentTypeJSON,
		MaxBytes:        len(body),
		Scanner:         sc,
		Action:          config.ActionBlock,
		PatternActions:  map[string]string{pattern: config.ActionWarn},
	})
	if result.Action != config.ActionWarn || len(result.DLPMatches) == 0 || string(replay) != body {
		t.Fatal("fixture did not produce a replayable warning")
	}
	if ctx.Err() != nil || result.canceledInMatchView || len(result.matchViews) != 0 {
		t.Fatal("warn-only critical match ran the refusal diagnostic")
	}
}

func TestBodyMatchViewDiscardsScannerWarnings(t *testing.T) {
	cfg := testScannerConfig()
	cfg.DLP.ScanEnv = false
	cfg.DLP.Patterns = append(cfg.DLP.Patterns, config.DLPPattern{
		Name: "Synthetic diagnostic warning", Regex: "reviewdiagnostic[0-9]{5}", Severity: "low", Action: config.ActionWarn,
	})
	sc := scanner.MustNew(cfg)
	t.Cleanup(sc.Close)
	warnings := 0
	sc.SetDLPWarnHook(func(context.Context, string, string) { warnings++ })
	key := randomRun("aKiA" + "q9W8e7R6t5Y4u3I2")
	body := `{"opaque":"` + key + `","note":"reviewdiagnostic12345"}`
	req := BodyScanRequest{
		Scanner: sc, ContentType: "application/json", MaxBytes: len(body), Action: config.ActionWarn,
	}
	extracted := extractBodyTextForDLP([]byte(body), req)
	input := bodyMatchViewInput{
		views: bodyDLPExtractionViews([]byte(body), extracted, nil), sources: extracted.GenericTexts,
	}
	matches := sc.ScanTextForDLP(t.Context(), key).Findings()
	if !containsCoreFloorMatch(matches) {
		t.Fatal("fixture did not produce a core match")
	}
	_ = sc.ScanTextForDLP(t.Context(), "reviewdiagnostic12345")
	if warnings == 0 {
		t.Fatal("fixture did not produce a scanner warning")
	}
	warnings = 0
	if got := bodyMatchViews(t.Context(), req, input, matches); len(got) == 0 {
		t.Fatal("fixture did not produce classification")
	}
	if warnings != 0 {
		t.Fatalf("diagnostic emitted %d warning hooks", warnings)
	}
}

// randomRun returns seeded base64 with middle placed inside it, so the run
// stays unbroken.
func randomRun(middle string) string {
	raw := make([]byte, 600)
	_, _ = rand.NewChaCha8([32]byte{3}).Read(raw)
	run := base64.RawStdEncoding.EncodeToString(raw)
	return run[:400] + middle + run[400:]
}

func TestBodyRefusalRecordsWhereThePatternMatched(t *testing.T) {
	mixed := "aKiA" + "q9W8e7R6t5Y4u3I2" // chance shape: mixed letter case
	key := "AKIA" + "Q9W8E7R6T5Y4U3I2"
	other := "sk-ant-" + "api03-" + strings.Repeat("Ab3dE6gH", 12)
	field := func(name, value string) string { return `"` + name + `":"` + value + `"` }
	auditMode := func(cfg *config.Config) { off := false; cfg.Enforce = &off }
	for _, tc := range []struct {
		name, body, want string
		tune             func(*config.Config)
	}{
		{"random data", "{" + field("signature", randomRun(mixed)) + "}", "opaque_run", nil},
		{"ordinary text", "{" + field("note", "key "+key+" here") + "}", "text", nil},
		{"random data hides a key in text", "{" + field("a", randomRun(mixed)) + "," + field("z", "key "+key) + "}", "text", nil},
		{"both in one value", "{" + field("note", randomRun(mixed)+" and "+key) + "}", "text", nil},
		{"encoded key", "{" + field("note", base64.StdEncoding.EncodeToString([]byte("the key is "+key+" ok"))) + "}", "base64", nil},
		{"warn-only pattern in text is not the cause", "{" + field("signature", randomRun(mixed)) + "," + field("note", other) + "}", "opaque_run", auditMode},
	} {
		for _, surface := range []string{"forward", "intercept", "websocket"} {
			t.Run(tc.name+"/"+surface, func(t *testing.T) {
				events := blockedBodyEvents(t, surface, tc.body, blockedBodyTestOptions{tune: tc.tune, marker: key})
				if len(events) != 1 {
					t.Fatalf("got %d block events, want 1", len(events))
				}
				if got := events[0]["match_view"]; got != tc.want {
					t.Errorf("match_view = %v, want %q (reason %v)", got, tc.want, events[0]["reason"])
				}
			})
		}
	}
}

func TestBodyRefusalWithoutAPatternHasNoMatchView(t *testing.T) {
	for _, surface := range []string{"forward", "intercept", "reverse", "websocket"} {
		t.Run(surface, func(t *testing.T) {
			events := blockedBodyEvents(t, surface, `[1e10001]`, blockedBodyTestOptions{tune: func(cfg *config.Config) { cfg.RequestBodyScanning.Action = config.ActionBlock }})
			if len(events) != 1 || events[0]["match_view"] != nil {
				t.Errorf("events = %v, want one without match_view", events)
			}
		})
	}
}

func TestBlankOpaqueRuns(t *testing.T) {
	run := randomRun("")
	for name, tc := range map[string]struct{ in, want string }{
		"whole":       {run, " "},
		"inside text": {"see " + run + " now", "see   now"},
		"two runs":    {run + "." + run, " . "},
		"short":       {run[:255], run[:255]},
		"low entropy": {strings.Repeat("ab", 400), strings.Repeat("ab", 400)},
		"prose":       {"nothing to remove here", "nothing to remove here"},
		"empty":       {"", ""},
	} {
		t.Run(name, func(t *testing.T) {
			if got := blankOpaqueRuns(tc.in); got != tc.want {
				t.Errorf("got %d bytes, want %d", len(got), len(tc.want))
			}
		})
	}
}
