// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package receipt

import (
	"context"
	"crypto/ed25519"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/receiptcontent"
	"github.com/luckyPipewrench/pipelock/internal/recorder"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
	"github.com/luckyPipewrench/pipelock/internal/session"
)

// The split-secret search reads what a receipt signs, once. It also reads the part
// of an address that is cut off when a pattern depends on nearby keywords. A
// secret in that part alone removes the whole source, without another search.
func TestReceiptSearchReadsWhatItSigns(t *testing.T) {
	for _, tc := range []struct {
		name     string
		keywords []string
		path     string
		searches int
		sawPath  bool
		marked   bool
	}{
		{"ordinary patterns", nil, "chair.avif", 1, false, false},
		{"keyword pattern", []string{"account"}, "chair.avif", 2, true, false},
		{"secret in the dropped path", nil, "serial123456", 1, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := config.Defaults()
			cfg.Internal = nil
			cfg.DLP.Patterns = append(cfg.DLP.Patterns, config.DLPPattern{Name: "account identifier", Regex: `serial[0-9]{6}`, Severity: config.SeverityHigh, Keywords: tc.keywords})
			sc := scanner.MustNew(cfg)
			t.Cleanup(sc.Close)
			dir := t.TempDir()
			key := ed25519.NewKeyFromSeed([]byte(strings.Repeat("k", ed25519.SeedSize)))
			rec, err := recorder.NewWithScanner(recorder.Config{Enabled: true, Dir: dir, Redact: true}, sc, key)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = rec.Close() })
			searches, sawPath := 0, false
			rec.ReceiptContentCache().SetFragmentCleanProver(func(ctx context.Context, in scanner.ReceiptFragmentProofInput) bool {
				// The emitter's own session-open receipt is searched too.
				if text := strings.Join(in.Parts, " "); strings.Contains(text, "vendor.example") {
					searches++
					sawPath = sawPath || strings.Contains(text, "/catalog/")
				}
				return sc.ProveReceiptFragmentsClean(ctx, in)
			})
			em := NewEmitter(EmitterConfig{Recorder: rec, PrivKey: key, ConfigHash: cfg.CanonicalPolicyHash(), Principal: testPrincipal, Actor: testActor})
			url := "https://cdn.vendor.example/catalog/" + tc.path
			sources := []session.TaintSourceRef{{URL: url, Kind: "http_response", Level: session.TaintExternalUntrusted}}
			opts := EmitOpts{ActionID: NewActionID(), Verdict: config.ActionAllow, Transport: "intercept", Method: http.MethodGet, Target: "https://www.vendor.example/catalog/page", RecentTaintSources: sources}
			if err := em.EmitDurable(opts); err != nil {
				t.Fatal(err)
			}
			if searches != tc.searches || sawPath != tc.sawPath {
				t.Errorf("searched %d times, read a dropped path = %v; want %d and %v", searches, sawPath, tc.searches, tc.sawPath)
			}
			if signed := signedText(t, dir); strings.Contains(signed, redactedTarget) != tc.marked || strings.Contains(signed, "https://cdn.vendor.example") == tc.marked || strings.Contains(signed, tc.path) {
				t.Errorf("source removed from the signed receipt = %v, want %v:\n%s", !tc.marked, tc.marked, signed)
			}
			if sources[0].URL != url {
				t.Errorf("the session's source list changed to %q", sources[0].URL)
			}
		})
	}
}

func signedText(t *testing.T, dir string) string {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(dir, "*.jsonl"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no receipt file: %v", err)
	}
	var all strings.Builder
	for _, name := range files {
		raw, err := os.ReadFile(filepath.Clean(name))
		if err != nil {
			t.Fatal(err)
		}
		all.Write(raw)
	}
	return all.String()
}

// Dropped address text that would join the next field is not signed, so it must
// not cost the request its receipt. The same text kept in a field still does.
func TestReceiptIsNotRefusedForDroppedText(t *testing.T) {
	for _, tc := range []struct {
		name, target string
		refused      bool
	}{
		{"address ending next to a fixed word", "https://www.vendor.example/item/serial123456", false},
		{"kept name next to the same word", "serial123456", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := config.Defaults()
			cfg.Internal = nil
			cfg.DLP.Patterns = append(cfg.DLP.Patterns, config.DLPPattern{Name: "account identifier", Regex: `serial[0-9]{6}intercept`, Severity: config.SeverityHigh})
			sc := scanner.MustNew(cfg)
			t.Cleanup(sc.Close)
			dir := t.TempDir()
			key := ed25519.NewKeyFromSeed([]byte(strings.Repeat("k", ed25519.SeedSize)))
			rec, err := recorder.NewWithScanner(recorder.Config{Enabled: true, Dir: dir, Redact: true}, sc, key)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = rec.Close() })
			em := NewEmitter(EmitterConfig{Recorder: rec, PrivKey: key, ConfigHash: cfg.CanonicalPolicyHash(), Principal: testPrincipal, Actor: testActor})
			err = em.EmitDurable(EmitOpts{ActionID: NewActionID(), Verdict: config.ActionAllow, Transport: "intercept", Method: http.MethodGet, Target: tc.target})
			var rejection *receiptcontent.RejectionError
			if errors.As(err, &rejection) != tc.refused || (err != nil) != tc.refused {
				t.Fatalf("receipt error = %v, want refused = %v", err, tc.refused)
			}
			if !tc.refused && strings.Contains(signedText(t, dir), "serial123456") {
				t.Error("the signed receipt kept the dropped path")
			}
		})
	}
}
