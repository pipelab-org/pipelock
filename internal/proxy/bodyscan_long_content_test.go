// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bytes"
	"encoding/json"
	"math/rand/v2"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

func generateLongMarkedRequestText(targetBytes int) string {
	words := []string{
		"agent", "the", "a", "in", "file", "build", "summary", "runs",
		"of", "tests", "then", "and", "writes", "reads", "changed", "what",
	}
	markers := []string{
		"&amp;", `caf\u00e9`, "x+y", "path%2Fto", "wait…", "ＡＢＣ",
		`\101\102`, "&#65;&#66;", "a=3Db", "%252F", "&lt;tag&gt;", "01000001",
	}
	rng := rand.New(rand.NewPCG(20261205, 42)) // #nosec G404 -- deterministic synthetic test prose generator.
	var b strings.Builder
	b.Grow(targetBytes + 256)
	markerStep := max(1, targetBytes/(len(markers)+1))
	nextMarker := markerStep
	markerIdx := 0
	const hexChars = "0123456789abcdef"
	var commit [40]byte
	for b.Len() < targetBytes {
		if b.Len() > 0 {
			b.WriteByte(' ')
		}
		if markerIdx < len(markers) && b.Len() >= nextMarker {
			b.WriteString(markers[markerIdx])
			markerIdx++
			nextMarker += markerStep
			continue
		}
		if rng.IntN(34) == 0 {
			for i := range commit {
				commit[i] = hexChars[rng.IntN(16)]
			}
			b.Write(commit[:])
		} else {
			b.WriteString(words[rng.IntN(len(words))])
		}
	}
	for markerIdx < len(markers) {
		b.WriteByte(' ')
		b.WriteString(markers[markerIdx])
		markerIdx++
	}
	return b.String()
}

func TestScanRequestBody_LongMarkedContentClean(t *testing.T) {
	cfg := config.Defaults()
	cfg.Internal = nil
	cfg.DLP.ScanEnv = false
	cfg.RequestBodyScanning.Enabled = true
	cfg.RequestBodyScanning.MaxBodyBytes = 16 * 1024 * 1024
	sc := scanner.MustNew(cfg)
	t.Cleanup(sc.Close)

	payload, err := json.Marshal(map[string]any{
		"model": "m",
		"messages": []map[string]string{
			{"role": "user", "content": generateLongMarkedRequestText(300_000)},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(payload) < 300_000 {
		t.Fatalf("marshaled payload length = %d, want >= 300000", len(payload))
	}
	req := BodyScanRequest{
		AuditMode:        !cfg.EnforceEnabled(),
		Scheme:           "https",
		Method:           "POST",
		Body:             strings.NewReader(string(payload)),
		ContentType:      "application/json",
		MaxBytes:         cfg.RequestBodyScanning.MaxBodyBytes,
		Scanner:          sc,
		AgentID:          "anonymous",
		Host:             "api.vendor.example",
		Path:             "/v1/chat/completions",
		EntropyRoutePath: "/v1/chat/completions",
		Target:           "https://api.vendor.example/v1/chat/completions",
		Suppress:         cfg.Suppress,
		Action:           cfg.RequestBodyScanning.Action,
		DisablePatterns:  cfg.RequestBodyScanning.DisablePatterns,
		PatternActions:   cfg.RequestBodyScanning.PatternActions,
		AudienceSurface:  "body",
	}
	applyContentEntropyConfig(&req, cfg)
	applySigV4CredentialRouteConfig(&req, cfg)

	body, res := scanRequestBody(t.Context(), req)
	if !res.Clean || len(res.DLPMatches) != 0 || len(res.InjectionMatches) != 0 || res.ScanError != "" || res.Reason != "" {
		t.Fatalf("harmless 300 KB marked JSON request refused: clean=%v dlp=%v injection=%v reason=%q scanErr=%q",
			res.Clean, res.DLPMatches, res.InjectionMatches, res.Reason, res.ScanError)
	}
	// The forward proxy sends these bytes as the request body, so a clean
	// verdict over an empty or truncated buffer would still break delivery.
	if !bytes.Equal(body, payload) {
		t.Fatalf("accepted body differs from the payload: got %d bytes, want %d", len(body), len(payload))
	}
}
