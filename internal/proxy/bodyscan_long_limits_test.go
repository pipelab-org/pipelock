// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/rand"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

// longConversationMessages needs the expanded request limits. The clean and
// split-credential checks are separate top-level tests because each scan of it
// takes most of a minute under the race detector.
func longConversationMessages() []map[string]string {
	var messages []map[string]string
	rnd := rand.New(rand.NewSource(86)) // #nosec G404 -- deterministic synthetic source text.
	lines := []string{
		"func (q *queue) next(ctx context.Context) error {", "return fmt.Errorf(\"read %s: %w\", name, err)", "if n := len(items); n > 0 && x < 1<<bits {",
		"// see <a href=\"https://docs.vendor.example/q?a=1&amp;b=2\">notes</a> for the format", "}", "", "case 'a', 'b':",
	}
	escapes := []string{
		`key := "a%20b%2Fc"`, `esc := "caf\u00e9 \ud83d\ude00 end"`, `<b>bold</b> &lt;tag&gt; text`, `utf := "Hi +AGEAYgBj- there"`,
		"mask |= flags=3D7", "codes := []int{72, 101, 108, 108, 111, 32, 116, 104, 101, 114, 101}", "λ := \"y=C3=A9s\"", "😀=41 start",
	}
	for i := range 4 {
		var text strings.Builder
		fmt.Fprintf(&text, "Report %d:\n", i)
		for text.Len() < 4096 {
			line := lines[rnd.Intn(len(lines))]
			if rnd.Intn(30) == 0 {
				line = escapes[rnd.Intn(len(escapes))]
			}
			text.WriteString(line + "\n")
		}
		messages = append(messages, map[string]string{"role": "tool", "content": text.String()})
	}
	// One long tool output with nested escapes exhausts the ordinary limits. Half
	// this length does not.
	return append(messages, map[string]string{"role": "tool", "content": strings.Repeat("!", 128<<10) + `\u005cu0021!%2521!&amp;#33;!=3D21!+ACs-ACE-!`})
}

func scanLongConversation(t *testing.T, input map[string]any, expanded bool) (result BodyScanResult, stopped bool) {
	t.Helper()
	cfg := testScannerConfig()
	cfg.DLP.ScanEnv = false
	sc := scanner.MustNew(cfg)
	t.Cleanup(sc.Close)
	body, err := json.Marshal(input)
	if err != nil {
		t.Fatal(err)
	}
	_, result = scanRequestBodyAttempt(t.Context(), BodyScanRequest{
		Body: bytes.NewReader(body), ContentType: "application/json", MaxBytes: 5 << 20,
		Scanner: sc, Action: config.ActionBlock,
	}, &requestBodyInput{expanded: expanded})
	return result, scanner.HasInspectionLimit(result.DLPMatches) || result.ScanError != ""
}

func TestRequestLongConversationDecodeBudget(t *testing.T) {
	input := map[string]any{"messages": longConversationMessages()}
	if r, stopped := scanLongConversation(t, input, false); r.Clean || !stopped {
		t.Fatalf("fixture must exhaust the ordinary limits: clean=%v", r.Clean)
	}
	if r, _ := scanLongConversation(t, input, true); !r.Clean {
		t.Fatalf("ordinary conversation refused: reason=%q scan_error=%q patterns=%v", r.Reason, r.ScanError, dlpMatchNames(r.DLPMatches))
	}
}

func TestRequestLongConversationSplitCredential(t *testing.T) {
	messages := longConversationMessages()
	for _, form := range []string{"plain", "encoded"} {
		t.Run(form, func(t *testing.T) {
			value := fakeGitHubToken()
			if form == "encoded" {
				value = base64.StdEncoding.EncodeToString([]byte(value))
			}
			split := len(value) / 2
			// Keep the encoded pieces adjacent, as in the raw JSON reassembly contract.
			r, stopped := scanLongConversation(t, map[string]any{"messages": messages, "attachment": []string{value[:split], value[split:]}}, true)
			if r.Clean || !strings.Contains(strings.Join(dlpMatchNames(r.DLPMatches), ","), "GitHub") || stopped {
				t.Fatalf("split credential not fully inspected: clean=%v scan_error=%q patterns=%v", r.Clean, r.ScanError, dlpMatchNames(r.DLPMatches))
			}
		})
	}
}

func TestRequestExpandedDecodeExhaustion(t *testing.T) {
	cfg := testScannerConfig()
	cfg.DLP.ScanEnv = false
	sc := scanner.MustNew(cfg)
	t.Cleanup(sc.Close)
	content := strings.Repeat("!", 65<<10) + `\` + strings.Repeat("u005c", 200) + "u0021!=" + strings.Repeat("3D", 200) + "21!"
	_, result := scanRequestBody(t.Context(), BodyScanRequest{Body: strings.NewReader(content), ContentType: "text/plain", MaxBytes: 5 << 20, Scanner: sc, Action: config.ActionBlock})
	if result.Clean || !slices.Contains(dlpMatchNames(result.DLPMatches), scanner.UninspectableEncodedContentPattern) || result.ScanError != "injection inspection incomplete: decoding limit reached" {
		t.Fatalf("exhaustion changed its refusal: clean=%v scan_error=%q patterns=%v", result.Clean, result.ScanError, dlpMatchNames(result.DLPMatches))
	}
}

func TestRequestLongDecodeCancellation(t *testing.T) {
	cfg := testScannerConfig()
	cfg.DLP.ScanEnv = false
	sc := scanner.MustNew(cfg)
	t.Cleanup(sc.Close)
	content := strings.Repeat(`\u005cu005cu005cu0041!`, (5<<20)/22)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	timer := time.AfterFunc(100*time.Millisecond, cancel)
	defer timer.Stop()
	start := time.Now()
	body, result := scanRequestBody(ctx, BodyScanRequest{Body: strings.NewReader(content), ContentType: "text/plain", MaxBytes: 5 << 20, Scanner: sc, Action: config.ActionWarn})
	elapsed := time.Since(start)
	if ctx.Err() == nil || result.Clean || scanner.HasInspectionLimit(result.DLPMatches) || !isFailClosedBodyResult(result, body) || elapsed > 3*time.Second {
		t.Fatalf("cancelled scan: clean=%v cancelled=%v elapsed=%v", result.Clean, ctx.Err() != nil, elapsed)
	}
	t.Logf("cancelled request returned after %v", elapsed)
}
