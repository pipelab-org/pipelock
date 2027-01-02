// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package witness

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/evidencewitness"
	"github.com/luckyPipewrench/pipelock/internal/receipt/v3"
	"github.com/luckyPipewrench/pipelock/internal/recorder"
)

func automaticKeys(t *testing.T) (string, string, ed25519.PrivateKey) {
	t.Helper()
	keyDir := t.TempDir()
	seed, pin := filepath.Join(keyDir, "witness.seed"), filepath.Join(keyDir, "witness.pub")
	public, err := GenerateKey(seed)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pin, []byte(public), 0o600); err != nil {
		t.Fatal(err)
	}
	_, signing, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return seed, pin, signing
}

func awaitWitness(t *testing.T, file string) []byte {
	t.Helper()
	ticker := time.NewTicker(time.Millisecond)
	defer ticker.Stop()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	for {
		// #nosec G304 -- the caller supplies the writer output in its test directory.
		data, err := os.ReadFile(file)
		if err == nil {
			return data
		}
		if !os.IsNotExist(err) {
			t.Fatal(err)
		}
		select {
		case <-ticker.C:
		case <-ctx.Done():
			t.Fatalf("await witness %s: %v", file, ctx.Err())
		}
	}
}

func TestAutomaticV3PrefixSurvivesGrowth(t *testing.T) {
	seed, pin, key := automaticKeys(t)
	dir := t.TempDir()
	writer, err := v3.OpenStreamWriter(t.Context(), v3.StreamWriterOptions{
		Dir: dir, SigningKey: key, WitnessKeyPath: seed,
		Identity:   v3.Writer{Instance: "example", Product: "example", Version: "1"},
		PolicyHash: v3.Digest([]byte("policy")),
		Coverage: v3.Coverage{
			Surfaces:         []string{"fetch"},
			RedactionRuleset: v3.Ruleset{ID: "example", Version: "1", Hash: v3.Digest([]byte("rules"))},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = writer.Close(context.Background(), nil) })
	public := key.Public().(ed25519.PublicKey)
	opts := v3.Options{Directory: true, Keys: []ed25519.PublicKey{public}}
	result, err := v3.VerifyPaths(t.Context(), []string{dir}, opts)
	if err != nil || len(result.Histories) != 1 {
		t.Fatalf("verify open stream: %+v, %v", result, err)
	}
	stream := result.Histories[0].Streams[0].Stream
	path := filepath.Join(dir, evidencewitness.Filename(evidencewitness.V3, stream))
	data := awaitWitness(t, path)
	saved := filepath.Join(t.TempDir(), "prefix.json")
	if err := os.WriteFile(saved, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := writer.WriteHeartbeat(t.Context()); err != nil {
		t.Fatal(err)
	}
	verify := func(file string) Report {
		return Verify(t.Context(), []string{dir}, public, []string{pin}, file)
	}
	report := verify(saved)
	if report.ExitCode != 0 || len(report.Coverage) != 1 || report.Coverage[0].Through == nil ||
		*report.Coverage[0].Through != 0 || *report.Coverage[0].PresentedThrough != 1 {
		t.Fatalf("prefix across growth: %+v", report)
	}
	if err := writer.Close(t.Context(), nil); err != nil {
		t.Fatal(err)
	}
	if report = verify(saved); report.ExitCode != 0 || *report.Coverage[0].PresentedThrough != 2 {
		t.Fatalf("prefix across close: %+v", report)
	}
	if report = VerifyDirectory(t.Context(), dir, []ed25519.PublicKey{public}, []string{pin}); report.ExitCode != 0 || *report.Coverage[0].Through != 2 {
		t.Fatalf("directory coverage: %+v", report)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if report = VerifyDirectory(t.Context(), dir, []ed25519.PublicKey{public}, []string{pin}); report.ExitCode == 0 {
		t.Fatalf("directory accepted missing witness: %+v", report)
	}
}

func TestAutomaticLegacyWitnessTwoRecorders(t *testing.T) {
	seed, pin, key := automaticKeys(t)
	dir := t.TempDir()
	cfg := recorder.Config{Enabled: true, Dir: dir, SignCheckpoints: true, WitnessKeyPath: seed}
	var recorders []*recorder.Recorder
	for _, session := range []string{"alpha", "beta"} {
		r, err := recorder.New(cfg, nil, key)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = r.Close() })
		recorders = append(recorders, r)
		if err := r.Record(recorder.Entry{SessionID: session, Type: "audit", Summary: "original"}); err != nil {
			t.Fatal(err)
		}
	}
	for _, r := range recorders {
		if err := r.Close(); err != nil {
			t.Fatal(err)
		}
	}
	report := VerifyDirectory(t.Context(), dir, []ed25519.PublicKey{key.Public().(ed25519.PublicKey)}, []string{pin})
	if report.ExitCode != 0 || len(report.Coverage) != 2 {
		t.Fatalf("independent recorder witnesses: %+v", report)
	}
}

func TestAutomaticLegacyWitnessChangedEvidence(t *testing.T) {
	seed, pin, key := automaticKeys(t)
	dir := t.TempDir()
	const session = "test-session"
	r, err := recorder.New(recorder.Config{Enabled: true, Dir: dir, SignCheckpoints: true, WitnessKeyPath: seed}, nil, key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Close() })
	if err := r.Record(recorder.Entry{SessionID: session, Type: "audit", Summary: "original"}); err != nil {
		t.Fatal(err)
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	public := key.Public().(ed25519.PublicKey)
	verify := func() Report {
		return VerifyDirectory(t.Context(), dir, []ed25519.PublicKey{public}, []string{pin})
	}
	if report := verify(); report.ExitCode != 0 || len(report.Coverage) != 1 {
		t.Fatalf("initial coverage: %+v", report)
	}
	packet := filepath.Join(dir, evidencewitness.Filename(evidencewitness.Legacy, session))
	if report := Verify(t.Context(), []string{dir}, public, []string{pin}, packet); report.ExitCode != 0 {
		t.Fatalf("verify single legacy statement: %+v", report)
	}
	if report := Verify(t.Context(), []string{dir}, public, nil, packet); report.ExitCode != inputError {
		t.Fatalf("verify single statement without independent witness pin: %+v", report)
	}
	orphan := t.TempDir()
	if err := os.WriteFile(filepath.Join(orphan, filepath.Base(packet)), read(t, packet), 0o600); err != nil {
		t.Fatal(err)
	}
	orphanReport := VerifyDirectory(t.Context(), orphan, []ed25519.PublicKey{public}, []string{pin})
	if orphanReport.ExitCode == 0 || len(orphanReport.Coverage) != 1 || orphanReport.Coverage[0].Error != "witness has no matching receipt chain" {
		t.Fatalf("directory accepted a witness without its receipts: %+v", orphanReport)
	}
	files, err := filepath.Glob(filepath.Join(dir, "evidence-*.jsonl"))
	if err != nil || len(files) != 1 {
		t.Fatalf("find legacy evidence: %v, %v", files, err)
	}
	original := read(t, files[0])
	first, _, _ := bytes.Cut(original, []byte("\n"))
	for _, tc := range []struct {
		name string
		data []byte
	}{
		{"changed earlier record", bytes.Replace(original, []byte("original"), []byte("modified"), 1)},
		{"removed checkpoint", append(first, '\n')},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := os.WriteFile(files[0], tc.data, 0o600); err != nil {
				t.Fatal(err)
			}
			if report := verify(); report.ExitCode == 0 {
				t.Fatalf("accepted modified or truncated receipt history: %+v", report)
			}
		})
	}
}

func TestAutomaticDirectoryVerificationRequiresEvidenceAndPins(t *testing.T) {
	_, pin, key := automaticKeys(t)
	dir := t.TempDir()
	public := []ed25519.PublicKey{key.Public().(ed25519.PublicKey)}
	for _, tc := range []struct {
		dir  string
		keys []ed25519.PublicKey
		pins []string
		want int
	}{
		{dir: dir, pins: []string{pin}, want: inputError},
		{dir: dir, keys: public, want: inputError},
		{dir: dir, keys: public, pins: []string{filepath.Join(dir, "missing.pub")}, want: inputError},
		{dir: filepath.Join(dir, "missing"), keys: public, pins: []string{pin}, want: inputError},
		{dir: dir, keys: public, pins: []string{pin}, want: invalid},
	} {
		if report := VerifyDirectory(t.Context(), tc.dir, tc.keys, tc.pins); report.ExitCode != tc.want {
			t.Fatalf("directory verification = %+v, want exit %d", report, tc.want)
		}
	}
}
