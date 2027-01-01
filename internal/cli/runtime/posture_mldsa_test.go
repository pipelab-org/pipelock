// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package runtime

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/metrics"
	"github.com/luckyPipewrench/pipelock/internal/posture"
	"github.com/luckyPipewrench/pipelock/internal/posturebinding"
	"github.com/luckyPipewrench/pipelock/internal/pqsig"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
	"github.com/luckyPipewrench/pipelock/internal/signedexport"
	"github.com/luckyPipewrench/pipelock/internal/signing"
	"github.com/luckyPipewrench/pipelock/internal/testsignedexport"
)

func writePostureProofForMLDSATest(t *testing.T, dir string, withCompanion bool) (proofPath string, edPub ed25519.PublicKey, mldsaPin string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatalf("GenerateKey posture: %v", err)
	}
	capsule, err := posture.Emit(config.Defaults(), posture.Options{
		SigningKey: priv,
		Containment: &posture.ContainmentEvidence{
			Mode:                     posture.ContainmentModeKernelNFTOwnerMatch,
			BoundaryVerified:         true,
			ProbeRefusedDirectEgress: true,
			KernelRuleHash:           strings.Repeat("a", 64),
			TargetUID:                "966",
		},
	})
	if err != nil {
		t.Fatalf("Emit posture capsule: %v", err)
	}
	data, err := json.Marshal(capsule)
	if err != nil {
		t.Fatalf("Marshal posture capsule: %v", err)
	}
	proofPath = filepath.Join(dir, "proof.json")
	_, pin, mldsaKey := testsignedexport.Key(t, signedexport.Posture)
	var signer *pqsig.PrivateKey
	if withCompanion {
		signer = mldsaKey
	}
	if err := signedexport.Posture.Write(proofPath, data, signer); err != nil {
		t.Fatalf("Write posture proof: %v", err)
	}
	return proofPath, pub, pin
}

func TestRuntimePostureMLDSAPinWiredAcrossEntryPoints(t *testing.T) {
	t.Run("server startup and legacy reload", func(t *testing.T) {
		dir := t.TempDir()
		_, receiptKey, err := signing.GenerateKeyPair()
		if err != nil {
			t.Fatal(err)
		}
		receiptKeyPath := filepath.Join(dir, "receipt.key")
		if err := signing.SavePrivateKey(receiptKey, receiptKeyPath); err != nil {
			t.Fatal(err)
		}

		// Missing companion must refuse NewServer startup.
		proofMissing, edPub, pin := writePostureProofForMLDSATest(t, filepath.Join(dir, "missing"), false)
		t.Setenv(posturebinding.RuntimeProofEnv, proofMissing)
		cfgYAML := strings.Join([]string{
			"mode: balanced",
			"flight_recorder:",
			"  enabled: true",
			"  dir: " + strconv.Quote(filepath.Join(dir, "receipts")),
			"  signing_key_path: " + strconv.Quote(receiptKeyPath),
			"  posture_signer_key: " + strconv.Quote(hex.EncodeToString(edPub)),
			"  posture_signer_mldsa_public_key: " + strconv.Quote(pin),
			"  require_containment_evidence: true",
			"",
		}, "\n")
		cfgPath := writeServerTestConfig(t, cfgYAML)
		buf := &syncBuffer{}
		if s, err := NewServer(ServerOpts{
			ConfigFile:                        cfgPath,
			Stdout:                            buf,
			Stderr:                            buf,
			allowEphemeralListenersForTesting: true,
		}); err == nil || !strings.Contains(err.Error(), "ML-DSA") {
			if s != nil {
				s.cleanup()
			}
			t.Fatalf("NewServer without .mldsa: err=%v, want ML-DSA refusal", err)
		}

		// With matching companion, NewServer starts and legacy reload keeps the startup pin.
		proofValid, edPub2, pin2 := writePostureProofForMLDSATest(t, filepath.Join(dir, "valid"), true)
		t.Setenv(posturebinding.RuntimeProofEnv, proofValid)
		cfgPath2 := writeServerTestConfig(t, strings.Join([]string{
			"mode: balanced",
			"flight_recorder:",
			"  enabled: true",
			"  dir: " + strconv.Quote(filepath.Join(dir, "receipts-valid")),
			"  signing_key_path: " + strconv.Quote(receiptKeyPath),
			"  posture_signer_key: " + strconv.Quote(hex.EncodeToString(edPub2)),
			"  posture_signer_mldsa_public_key: " + strconv.Quote(pin2),
			"  require_containment_evidence: true",
			"",
		}, "\n"))
		s, reloadBuf := newTestServer(t, func(opts *ServerOpts) { opts.ConfigFile = cfgPath2 })
		_, otherPin, _ := testsignedexport.Key(t, signedexport.Posture)
		changed := s.proxy.CurrentConfig().Clone()
		changed.FlightRecorder.PostureSignerMLDSAKey = otherPin
		if err := s.Reload(changed); err != nil {
			t.Fatalf("Reload with changed ML-DSA pin: %v", err)
		}
		if got := s.proxy.CurrentConfig().FlightRecorder.PostureSignerMLDSAKey; got != pin2 {
			t.Fatalf("legacy reload replaced startup posture ML-DSA pin: got %q, want %q", got, pin2)
		}
		if !reloadBuf.contains("restart required") {
			t.Fatalf("legacy reload did not warn that restart is required:\n%s", reloadBuf.String())
		}
	})

	t.Run("guard evidence", func(t *testing.T) {
		allowLegacyStorage(t)
		dir := t.TempDir()
		_, receiptKey, err := signing.GenerateKeyPair()
		if err != nil {
			t.Fatal(err)
		}
		receiptKeyPath := filepath.Join(dir, "receipt.key")
		if err := signing.SavePrivateKey(receiptKey, receiptKeyPath); err != nil {
			t.Fatal(err)
		}

		proofMissing, edPub, pin := writePostureProofForMLDSATest(t, filepath.Join(dir, "missing"), false)
		t.Setenv(posturebinding.RuntimeProofEnv, proofMissing)
		cfg := config.Defaults()
		cfg.FlightRecorder.Enabled = true
		cfg.FlightRecorder.Dir = filepath.Join(dir, "guard-missing")
		cfg.FlightRecorder.SigningKeyPath = receiptKeyPath
		cfg.FlightRecorder.SignCheckpoints = true
		cfg.FlightRecorder.RequireContainmentEvidence = true
		cfg.FlightRecorder.PostureSignerKey = hex.EncodeToString(edPub)
		cfg.FlightRecorder.PostureSignerPublicKey = edPub
		cfg.FlightRecorder.PostureSignerMLDSAKey = pin
		sc := scanner.MustNew(cfg)
		t.Cleanup(sc.Close)
		if ev, err := newGuardEvidence(t.Context(), cfg, sc, metrics.New(), io.Discard); err == nil || !strings.Contains(err.Error(), "ML-DSA") {
			if ev != nil {
				ev.close()
			}
			t.Fatalf("newGuardEvidence without .mldsa: err=%v, want ML-DSA refusal", err)
		}

		proofValid, edPub2, pin2 := writePostureProofForMLDSATest(t, filepath.Join(dir, "valid"), true)
		t.Setenv(posturebinding.RuntimeProofEnv, proofValid)
		cfg.FlightRecorder.Dir = filepath.Join(dir, "guard-valid")
		cfg.FlightRecorder.PostureSignerKey = hex.EncodeToString(edPub2)
		cfg.FlightRecorder.PostureSignerPublicKey = edPub2
		cfg.FlightRecorder.PostureSignerMLDSAKey = pin2
		ev, err := newGuardEvidence(t.Context(), cfg, sc, metrics.New(), io.Discard)
		if err != nil {
			t.Fatalf("newGuardEvidence with valid .mldsa: %v", err)
		}
		ev.close()
	})

	t.Run("mcp proxy refuses missing companion before child launch", func(t *testing.T) {
		dir := t.TempDir()
		_, receiptKeyPath := writeReceiptSigningKey(t)
		proofMissing, edPub, pin := writePostureProofForMLDSATest(t, filepath.Join(dir, "missing"), false)
		t.Setenv(posturebinding.RuntimeProofEnv, proofMissing)
		configPath := filepath.Join(dir, "pipelock.yaml")
		configYAML := strings.Join([]string{
			"mode: balanced",
			"flight_recorder:",
			"  enabled: true",
			"  dir: " + strconv.Quote(filepath.Join(dir, "mcp-rec")),
			"  signing_key_path: " + strconv.Quote(receiptKeyPath),
			"  posture_signer_key: " + strconv.Quote(hex.EncodeToString(edPub)),
			"  posture_signer_mldsa_public_key: " + strconv.Quote(pin),
			"  require_containment_evidence: true",
			"",
		}, "\n")
		if err := os.WriteFile(configPath, []byte(configYAML), 0o600); err != nil {
			t.Fatal(err)
		}
		cmd := McpCmd()
		var stderr bytes.Buffer
		cmd.SetIn(strings.NewReader(""))
		cmd.SetOut(&bytes.Buffer{})
		cmd.SetErr(&stderr)
		cmd.SetArgs([]string{"proxy", "--config", configPath, "--", "unreachable-child"})
		err := cmd.Execute()
		if err == nil || !strings.Contains(err.Error(), "ML-DSA") {
			t.Fatalf("mcp proxy without .mldsa: err=%v, want ML-DSA refusal", err)
		}
		if strings.Contains(stderr.String(), "proxying MCP server") {
			t.Fatalf("mcp proxy reached child launch after ML-DSA refusal:\n%s", stderr.String())
		}
	})
}
