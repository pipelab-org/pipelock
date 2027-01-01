// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/capture"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/contract"
	"github.com/luckyPipewrench/pipelock/internal/escrow"
	"github.com/luckyPipewrench/pipelock/internal/recorder"
	"golang.org/x/crypto/nacl/box"
)

// testBuildVersion and testBuildSHA are stub build metadata for fixture writers.
const (
	testBuildVersion = "test"
	testBuildSHA     = "abc123"
)

// testCaptureSession is the session ID used across replay integration tests.
const testCaptureSession = "replay-test"

const replayFakeAWSKey = "AKIA" + "IOSFODNN7EXAMPLE"

// writeFixtureCaptures writes two URL verdicts to sessionsDir: one originally
// allowed (api.example.com) and one originally blocked with a DLP finding
// (evil.example.com). Returns after the writer is closed and entries are flushed.
func writeFixtureCaptures(t *testing.T, sessionsDir string) {
	t.Helper()

	w, err := capture.NewWriter(capture.WriterConfig{
		RecorderConfig: recorder.Config{
			Enabled:           true,
			Dir:               sessionsDir,
			MaxEntriesPerFile: 100,
		},
		QueueSize:    64,
		BuildVersion: testBuildVersion,
		BuildSHA:     testBuildSHA,
	})
	if err != nil {
		t.Fatalf("NewWriter: %v", err)
	}

	ctx := context.Background()

	// Record 1: api.example.com was allowed.
	w.ObserveURLVerdict(ctx, &capture.URLVerdictRecord{
		Subsurface:      "forward",
		Transport:       "forward",
		SessionID:       testCaptureSession,
		RequestID:       "req-1",
		ConfigHash:      "original-hash",
		EffectiveAction: config.ActionAllow,
		Outcome:         capture.OutcomeClean,
		Request: capture.CaptureRequest{
			Method: "GET",
			URL:    "https://api.example.com/safe",
		},
	})

	// Record 2: evil.example.com was blocked with a DLP finding.
	w.ObserveURLVerdict(ctx, &capture.URLVerdictRecord{
		Subsurface:      "forward",
		Transport:       "forward",
		SessionID:       testCaptureSession,
		RequestID:       "req-2",
		ConfigHash:      "original-hash",
		EffectiveAction: config.ActionBlock,
		Outcome:         capture.OutcomeBlocked,
		RawFindings: []capture.Finding{
			{Kind: capture.KindDLP, Action: config.ActionBlock, PatternName: "test_dlp"},
		},
		EffectiveFindings: []capture.Finding{
			{Kind: capture.KindDLP, Action: config.ActionBlock, PatternName: "test_dlp"},
		},
		Request: capture.CaptureRequest{
			Method: "GET",
			URL:    "https://evil.example.com/exfil",
		},
	})

	if err := w.Close(); err != nil {
		t.Fatalf("Writer.Close: %v", err)
	}
}

// writeCandidateConfig writes a minimal YAML config that blocks both test
// domains. Returns the path to the written file.
func writeCandidateConfig(t *testing.T) string {
	t.Helper()

	content := `mode: balanced
fetch_proxy:
  monitoring:
    blocklist:
      - api.example.com
      - evil.example.com
`
	path := filepath.Join(t.TempDir(), "candidate.yaml")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	return path
}

// TestReplayCmd_FullRoundTrip exercises the full replay CLI: write fixtures,
// run the replay command, and verify HTML + JSON reports are produced.
func TestReplayCmd_FullRoundTrip(t *testing.T) {
	sessionsDir := t.TempDir()
	writeFixtureCaptures(t, sessionsDir)

	configFile := writeCandidateConfig(t)

	reportDir := t.TempDir()
	htmlPath := filepath.Join(reportDir, "diff.html")
	jsonPath := filepath.Join(reportDir, "diff.json")

	cmd := Cmd()
	cmd.SetArgs([]string{
		"replay",
		"--config", configFile,
		"--sessions", sessionsDir,
		"--report", htmlPath,
		"--report-json", jsonPath,
	})
	var buf bytes.Buffer
	cmd.SetOut(&buf)
	cmd.SetErr(&buf)

	if err := cmd.Execute(); err != nil {
		t.Fatalf("Execute: %v\nOutput: %s", err, buf.String())
	}

	// Verify stdout summary contains expected labels.
	output := buf.String()
	for _, want := range []string{"Records:", "New blocks:", "Unchanged:", "Candidate hash:"} {
		if !strings.Contains(output, want) {
			t.Errorf("stdout missing %q; got:\n%s", want, output)
		}
	}

	// Verify HTML report exists and contains new_block.
	htmlData, err := os.ReadFile(filepath.Clean(htmlPath))
	if err != nil {
		t.Fatalf("ReadFile HTML: %v", err)
	}
	if !strings.Contains(string(htmlData), "new_block") {
		t.Error("HTML report missing 'new_block' change type")
	}

	// Verify JSON report exists and unmarshals to a valid DiffReport.
	jsonData, err := os.ReadFile(filepath.Clean(jsonPath))
	if err != nil {
		t.Fatalf("ReadFile JSON: %v", err)
	}
	var report capture.DiffReport
	if err := json.Unmarshal(jsonData, &report); err != nil {
		t.Fatalf("Unmarshal DiffReport: %v", err)
	}
	if report.TotalRecords != 2 {
		t.Errorf("TotalRecords: got %d, want 2", report.TotalRecords)
	}
	if report.NewBlocks != 1 {
		t.Errorf("NewBlocks: got %d, want 1", report.NewBlocks)
	}
	if report.Unchanged != 1 {
		t.Errorf("Unchanged: got %d, want 1", report.Unchanged)
	}
	if report.ReportVersion == 0 {
		t.Error("ReportVersion should be non-zero")
	}
	if report.CandidateConfigHash == "" {
		t.Error("CandidateConfigHash should be non-empty")
	}
}

func TestReplayCmd_EscrowSidecarRoundTrip(t *testing.T) {
	sessionsDir := t.TempDir()
	pub, priv, err := box.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	hybridPublic, hybridPrivate, err := escrow.Generate()
	if err != nil {
		t.Fatal(err)
	}
	legacyPrivate := hex.EncodeToString(priv[:])
	for _, tc := range []struct{ session, key string }{
		{testCaptureSession, hex.EncodeToString(pub[:])},
		{"hybrid-capture-session", hybridPublic},
	} {
		w, err := capture.NewWriter(capture.WriterConfig{
			RecorderConfig: recorder.Config{
				Enabled:           true,
				Dir:               sessionsDir,
				MaxEntriesPerFile: 100,
			},
			QueueSize:       64,
			BuildVersion:    testBuildVersion,
			BuildSHA:        testBuildSHA,
			EscrowPublicKey: tc.key,
		})
		if err != nil {
			t.Fatalf("NewWriter: %v", err)
		}
		w.ObserveDLPVerdict(context.Background(), &capture.DLPVerdictRecord{
			Subsurface:      "forward",
			Transport:       "forward",
			SessionID:       tc.session,
			RequestID:       "req-sidecar",
			ConfigHash:      "original-hash",
			TransformKind:   capture.TransformRaw,
			ScannerInput:    replayFakeAWSKey,
			EffectiveAction: config.ActionAllow,
			Outcome:         capture.OutcomeClean,
			Request: capture.CaptureRequest{
				Method: "POST",
				URL:    "https://api.example.com/upload",
			},
		})
		if err := w.Close(); err != nil {
			t.Fatalf("Writer.Close: %v", err)
		}

	}
	keysDir := t.TempDir()
	legacyPath, hybridPath := filepath.Join(keysDir, "legacy.key"), filepath.Join(keysDir, "hybrid.key")
	for path, key := range map[string]string{legacyPath: legacyPrivate, hybridPath: hybridPrivate} {
		if err := os.WriteFile(path, []byte(key+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	configFile := writeCandidateConfig(t)
	jsonPath := filepath.Join(t.TempDir(), "diff.json")
	cmd := Cmd()
	cmd.SetArgs([]string{
		"replay",
		"--config", configFile,
		"--sessions", sessionsDir,
		"--escrow-private-key-file", legacyPath,
		"--escrow-private-key-file", hybridPath,
		"--report-json", jsonPath,
	})
	var buf bytes.Buffer
	cmd.SetOut(&buf)
	cmd.SetErr(&buf)

	if err := cmd.Execute(); err != nil {
		t.Fatalf("Execute: %v\nOutput: %s", err, buf.String())
	}
	output := buf.String()
	if !strings.Contains(output, "dlp: full (sidecar)") {
		t.Fatalf("stdout missing sidecar status:\n%s", output)
	}

	jsonData, err := os.ReadFile(filepath.Clean(jsonPath))
	if err != nil {
		t.Fatalf("ReadFile JSON: %v", err)
	}
	var report capture.DiffReport
	if err := json.Unmarshal(jsonData, &report); err != nil {
		t.Fatalf("Unmarshal DiffReport: %v", err)
	}
	status := report.CaptureSurfaces[capture.SurfaceDLP]
	if status.Grade != capture.CaptureGradeFull || !status.Sidecar {
		t.Fatalf("dlp status = %#v, want full sidecar", status)
	}
	if report.NewBlocks != 2 {
		t.Fatalf("NewBlocks = %d, want 2", report.NewBlocks)
	}
}

// TestReplayCmd_InvalidConfig verifies that a nonexistent config file produces
// an error mentioning config loading.
func TestReplayCmd_InvalidConfig(t *testing.T) {
	cmd := Cmd()
	cmd.SetArgs([]string{
		"replay",
		"--config", "/tmp/nonexistent-config-12345.yaml",
		"--sessions", t.TempDir(),
	})
	var buf bytes.Buffer
	cmd.SetOut(&buf)
	cmd.SetErr(&buf)

	err := cmd.Execute()
	if err == nil {
		t.Fatal("expected error for nonexistent config")
	}
	if !strings.Contains(err.Error(), "config") {
		t.Errorf("expected error to mention config, got: %v", err)
	}
}

// TestReplayCmd_EmptySessions verifies that an empty sessions directory
// produces no error and zero records in the output.
func TestReplayCmd_EmptySessions(t *testing.T) {
	configFile := writeCandidateConfig(t)

	cmd := Cmd()
	cmd.SetArgs([]string{
		"replay",
		"--config", configFile,
		"--sessions", t.TempDir(),
	})
	var buf bytes.Buffer
	cmd.SetOut(&buf)
	cmd.SetErr(&buf)

	if err := cmd.Execute(); err != nil {
		t.Fatalf("Execute: %v\nOutput: %s", err, buf.String())
	}

	output := buf.String()
	if !strings.Contains(output, "Records:       0") {
		t.Errorf("expected 0 records in output, got:\n%s", output)
	}
}

func TestReplayCmd_ContractVerification(t *testing.T) {
	configFile := writeCandidateConfig(t)
	contractPath, publicKey := writeSignedReplayContract(t)

	cmd := Cmd()
	cmd.SetArgs([]string{
		"replay",
		"--config", configFile,
		"--sessions", t.TempDir(),
		"--contract", contractPath,
		"--contract-key", publicKey,
	})
	var stdout bytes.Buffer
	var stderr bytes.Buffer
	cmd.SetOut(&stdout)
	cmd.SetErr(&stderr)

	if err := cmd.Execute(); err != nil {
		t.Fatalf("Execute: %v\nstdout: %s\nstderr: %s", err, stdout.String(), stderr.String())
	}
	if strings.Contains(stderr.String(), "unverified contract") {
		t.Fatalf("stderr has unexpected unverified warning:\n%s", stderr.String())
	}

	cmd = Cmd()
	cmd.SetArgs([]string{
		"replay",
		"--config", configFile,
		"--sessions", t.TempDir(),
		"--contract", contractPath,
		"--contract-key", strings.Repeat("00", ed25519.PublicKeySize),
	})
	stdout.Reset()
	stderr.Reset()
	cmd.SetOut(&stdout)
	cmd.SetErr(&stderr)
	if err := cmd.Execute(); err == nil || !strings.Contains(err.Error(), "signature verification failed") {
		t.Fatalf("expected signature verification error, got %v\nstdout: %s\nstderr: %s", err, stdout.String(), stderr.String())
	}

	cmd = Cmd()
	cmd.SetArgs([]string{
		"replay",
		"--config", configFile,
		"--sessions", t.TempDir(),
		"--contract", contractPath,
	})
	stdout.Reset()
	stderr.Reset()
	cmd.SetOut(&stdout)
	cmd.SetErr(&stderr)
	if err := cmd.Execute(); err == nil || !strings.Contains(err.Error(), "--contract-key is required") {
		t.Fatalf("expected contract-key error, got %v\nstdout: %s\nstderr: %s", err, stdout.String(), stderr.String())
	}

	cmd = Cmd()
	cmd.SetArgs([]string{
		"replay",
		"--config", configFile,
		"--sessions", t.TempDir(),
		"--contract", contractPath,
		"--allow-unsigned-contract-for-diagnostics",
	})
	stdout.Reset()
	stderr.Reset()
	cmd.SetOut(&stdout)
	cmd.SetErr(&stderr)
	if err := cmd.Execute(); err != nil {
		t.Fatalf("Execute unsafe diagnostic: %v\nstdout: %s\nstderr: %s", err, stdout.String(), stderr.String())
	}
	if !strings.Contains(stderr.String(), "unverified contract accepted") {
		t.Fatalf("stderr missing unsafe contract warning:\n%s", stderr.String())
	}
}

func writeSignedReplayContract(t *testing.T) (string, string) {
	t.Helper()
	seed := sha256.Sum256([]byte("policy replay contract verification test"))
	priv := ed25519.NewKeyFromSeed(seed[:])
	body := contract.Contract{
		SchemaVersion:     contract.SchemaVersionContract,
		ContractKind:      contract.ContractKind,
		ContractHash:      "",
		SignerKeyID:       "test",
		KeyPurpose:        "contract-compile-signing",
		DataClassRoot:     "internal",
		FieldDataClasses:  map[string]string{},
		Selector:          contract.Selector{SelectorID: "sha256:test"},
		ObservationWindow: contract.ObservationWindow{Start: time.Date(2026, 4, 29, 0, 0, 0, 0, time.UTC), End: time.Date(2026, 4, 29, 1, 0, 0, 0, time.UTC), ObservationWindowRoot: "sha256:test"},
		Compile: contract.ContractCompile{
			PipelockVersion:        "test",
			PipelockBuildSHA:       "test",
			GoVersion:              "test",
			ModuleDigestRoot:       "sha256:test",
			CompileConfigHash:      "sha256:test",
			InferenceAlgorithm:     "test",
			NormalizationAlgorithm: "test",
		},
		Defaults: contract.ContractDefaults{
			Fidelity:   "medium",
			Confidence: map[string]any{},
			Privacy:    contract.ContractDefaultsPrivacy{DefaultDataClass: contract.DataClassInternal, ForbidClasses: []contract.DataClass{}},
		},
		Rules: []contract.Rule{},
	}
	preimage, err := body.SignablePreimage()
	if err != nil {
		t.Fatalf("SignablePreimage: %v", err)
	}
	env := contract.ContractEnvelope{
		Body:      body,
		Signature: "ed25519:" + hex.EncodeToString(ed25519.Sign(priv, preimage)),
	}
	data, err := json.Marshal(env)
	if err != nil {
		t.Fatalf("Marshal contract: %v", err)
	}
	path := filepath.Join(t.TempDir(), "candidate.json")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("WriteFile contract: %v", err)
	}
	return path, hex.EncodeToString(priv.Public().(ed25519.PublicKey))
}

// TestReplayCmd_HTMLOnly verifies replay works with only --report (no JSON).
func TestReplayCmd_HTMLOnly(t *testing.T) {
	sessionsDir := t.TempDir()
	writeFixtureCaptures(t, sessionsDir)

	configFile := writeCandidateConfig(t)
	htmlPath := filepath.Join(t.TempDir(), "report.html")

	cmd := Cmd()
	cmd.SetArgs([]string{
		"replay",
		"--config", configFile,
		"--sessions", sessionsDir,
		"--report", htmlPath,
	})
	var buf bytes.Buffer
	cmd.SetOut(&buf)
	cmd.SetErr(&buf)

	if err := cmd.Execute(); err != nil {
		t.Fatalf("Execute: %v", err)
	}

	if _, err := os.Stat(htmlPath); err != nil {
		t.Fatalf("HTML report not created: %v", err)
	}
}

// TestReplayCmd_JSONOnly verifies replay works with only --report-json (no HTML).
func TestReplayCmd_JSONOnly(t *testing.T) {
	sessionsDir := t.TempDir()
	writeFixtureCaptures(t, sessionsDir)

	configFile := writeCandidateConfig(t)
	jsonPath := filepath.Join(t.TempDir(), "report.json")

	cmd := Cmd()
	cmd.SetArgs([]string{
		"replay",
		"--config", configFile,
		"--sessions", sessionsDir,
		"--report-json", jsonPath,
	})
	var buf bytes.Buffer
	cmd.SetOut(&buf)
	cmd.SetErr(&buf)

	if err := cmd.Execute(); err != nil {
		t.Fatalf("Execute: %v", err)
	}

	if _, err := os.Stat(jsonPath); err != nil {
		t.Fatalf("JSON report not created: %v", err)
	}
}

// TestReplayCmd_NoReportFiles verifies replay works without any report flags
// (stdout-only summary).
func TestReplayCmd_NoReportFiles(t *testing.T) {
	sessionsDir := t.TempDir()
	writeFixtureCaptures(t, sessionsDir)

	configFile := writeCandidateConfig(t)

	cmd := Cmd()
	cmd.SetArgs([]string{
		"replay",
		"--config", configFile,
		"--sessions", sessionsDir,
	})
	var buf bytes.Buffer
	cmd.SetOut(&buf)
	cmd.SetErr(&buf)

	if err := cmd.Execute(); err != nil {
		t.Fatalf("Execute: %v", err)
	}

	output := buf.String()
	if !strings.Contains(output, "Records:") {
		t.Errorf("expected summary in stdout, got:\n%s", output)
	}
}

// TestCmdPolicy_ReplaySubcommand verifies the top-level Cmd() includes the
// replay subcommand.
func TestCmdPolicy_ReplaySubcommand(t *testing.T) {
	cmd := Cmd()
	var buf bytes.Buffer
	cmd.SetOut(&buf)
	cmd.SetErr(&buf)
	cmd.SetArgs([]string{"replay", "--help"})
	_ = cmd.Execute()

	help := buf.String()
	if !strings.Contains(help, "--config") {
		t.Error("replay help missing --config flag")
	}
	if !strings.Contains(help, "--sessions") {
		t.Error("replay help missing --sessions flag")
	}
	if !strings.Contains(help, "--report") {
		t.Error("replay help missing --report flag")
	}
	if !strings.Contains(help, "--contract") {
		t.Error("replay help missing --contract flag")
	}
}

// TestWriteReport_InvalidPath verifies that writeReport returns an error when
// the output path is in a nonexistent directory.
func TestWriteReport_InvalidPath(t *testing.T) {
	diff := &capture.DiffReport{ReportVersion: 1}
	err := writeReport("/nonexistent-dir/report.html", diff, capture.RenderDiffHTML)
	if err == nil {
		t.Fatal("expected error for invalid path")
	}
	if !strings.Contains(err.Error(), "opening report file") {
		t.Errorf("expected 'opening report file' in error, got: %v", err)
	}
}

// TestHashFile verifies hashFile returns a valid hex-encoded SHA-256 digest.
func TestHashFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "test.txt")
	if err := os.WriteFile(path, []byte("hello"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	hash, err := hashFile(path)
	if err != nil {
		t.Fatalf("hashFile: %v", err)
	}

	// SHA-256 hex digest is always 64 characters.
	const sha256HexLen = 64
	if len(hash) != sha256HexLen {
		t.Errorf("hash length: got %d, want %d", len(hash), sha256HexLen)
	}
}

// TestReplayCmd_InvalidSessionsDir verifies that a nonexistent sessions
// directory produces an error mentioning replay.
func TestReplayCmd_InvalidSessionsDir(t *testing.T) {
	configFile := writeCandidateConfig(t)

	cmd := Cmd()
	cmd.SetArgs([]string{
		"replay",
		"--config", configFile,
		"--sessions", "/tmp/nonexistent-sessions-dir-12345",
	})
	var buf bytes.Buffer
	cmd.SetOut(&buf)
	cmd.SetErr(&buf)

	err := cmd.Execute()
	if err == nil {
		t.Fatal("expected error for nonexistent sessions dir")
	}
	if !strings.Contains(err.Error(), "replaying sessions") {
		t.Errorf("expected error to mention 'replaying sessions', got: %v", err)
	}
}

// TestReplayCmd_BadReportPath verifies that an invalid report path returns
// an error mentioning writing.
func TestReplayCmd_BadReportPath(t *testing.T) {
	sessionsDir := t.TempDir()
	writeFixtureCaptures(t, sessionsDir)

	configFile := writeCandidateConfig(t)

	cmd := Cmd()
	cmd.SetArgs([]string{
		"replay",
		"--config", configFile,
		"--sessions", sessionsDir,
		"--report-json", "/nonexistent-dir/report.json",
	})
	var buf bytes.Buffer
	cmd.SetOut(&buf)
	cmd.SetErr(&buf)

	err := cmd.Execute()
	if err == nil {
		t.Fatal("expected error for invalid JSON report path")
	}
	if !strings.Contains(err.Error(), "writing JSON report") {
		t.Errorf("expected error to mention 'writing JSON report', got: %v", err)
	}
}

// TestHashFile_Nonexistent verifies hashFile returns an error for missing files.
func TestHashFile_Nonexistent(t *testing.T) {
	_, err := hashFile("/tmp/nonexistent-file-12345.txt")
	if err == nil {
		t.Fatal("expected error for nonexistent file")
	}
	if !strings.Contains(err.Error(), "reading file") {
		t.Errorf("expected 'reading file' in error, got: %v", err)
	}
}

func TestReplayCmd_VerifiedCallerScope(t *testing.T) {
	sessions := t.TempDir()
	w, err := capture.NewWriter(capture.WriterConfig{
		RecorderConfig: recorder.Config{Enabled: true, Dir: sessions, MaxEntriesPerFile: 100},
		QueueSize:      64, BuildVersion: testBuildVersion, BuildSHA: testBuildSHA,
	})
	if err != nil {
		t.Fatal(err)
	}
	w.ObserveToolPolicyVerdict(t.Context(), &capture.ToolPolicyRecord{
		Subsurface: "mcp_tool_policy", Transport: "mcp_http_listener", SessionID: testCaptureSession,
		EffectiveAction: config.ActionBlock, Outcome: capture.OutcomeBlocked,
		Request: capture.CaptureRequest{MCPMethod: "tools/call", ToolName: "publish_report"},
	})
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}

	raw := `mcp_door:
  enabled: true
  mode: jwt
  issuer: https://issuer.example
  audience: https://resource.example/mcp
  jwks_file: /keys.json
  enrollments: [{subject: enrolled, client_id: fixture-client}]
mcp_tool_policy:
  enabled: true
  action: block
  rules:
    - name: conditional
      tool_pattern: '^publish_report$'
      callers: [{subject: enrolled, client_id: fixture-client}]
`
	dir := t.TempDir()
	configPath := filepath.Join(dir, "candidate.yaml")
	if err := os.WriteFile(configPath, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	reportPath := filepath.Join(dir, "report.json")
	cmd := Cmd()
	cmd.SetArgs([]string{"replay", "--config", configPath, "--sessions", sessions, "--report-json", reportPath})
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	if err := cmd.Execute(); err != nil {
		t.Fatalf("replay: %v (%s)", err, &out)
	}
	if output := out.String(); !strings.Contains(output, "fixture-client") || !strings.Contains(output, "depends on the verified door caller") {
		t.Fatalf("missing caller scope in replay output: %s", output)
	}
	data, err := os.ReadFile(filepath.Clean(reportPath))
	if err != nil {
		t.Fatal(err)
	}
	var report capture.DiffReport
	if err := json.Unmarshal(data, &report); err != nil {
		t.Fatal(err)
	}
	if report.EvidenceOnly != 1 || report.NewAllows != 0 || len(report.AllRecords) != 1 || report.AllRecords[0].CandidateAction != "" {
		t.Fatalf("replay reported a definitive decision: %+v", report)
	}
}
