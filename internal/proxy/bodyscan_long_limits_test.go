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

func TestRequestLongConversationDecodeBudget(t *testing.T) {
	cfg := testScannerConfig()
	cfg.DLP.ScanEnv = false
	sc := scanner.MustNew(cfg)
	t.Cleanup(sc.Close)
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
	for i := range 512 {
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
	for _, form := range []string{"clean", "plain", "encoded"} {
		t.Run(form, func(t *testing.T) {
			input := map[string]any{"messages": messages}
			if form != "clean" {
				value := fakeGitHubToken()
				if form == "encoded" {
					value = base64.StdEncoding.EncodeToString([]byte(value))
				}
				split := len(value) / 2
				// Keep the encoded pieces adjacent, as in the raw JSON reassembly contract.
				input["attachment"] = []string{value[:split], value[split:]}
			}
			body, err := json.Marshal(input)
			if err != nil {
				t.Fatal(err)
			}
			if len(body) > 5<<20 {
				t.Fatal("fixture exceeds the default request limit")
			}
			_, result := scanRequestBody(t.Context(), BodyScanRequest{
				Body: bytes.NewReader(body), ContentType: "application/json", MaxBytes: 5 << 20,
				Scanner: sc, Action: config.ActionBlock,
			})
			if form == "clean" {
				if !result.Clean {
					t.Fatalf("ordinary long conversation refused: reason=%q scan_error=%q patterns=%v", result.Reason, result.ScanError, dlpMatchNames(result.DLPMatches))
				}
			} else if result.Clean || !strings.Contains(strings.Join(dlpMatchNames(result.DLPMatches), ","), "GitHub") || scanner.HasInspectionLimit(result.DLPMatches) || result.ScanError != "" {
				t.Fatalf("split credential not fully inspected: clean=%v scan_error=%q patterns=%v", result.Clean, result.ScanError, dlpMatchNames(result.DLPMatches))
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
