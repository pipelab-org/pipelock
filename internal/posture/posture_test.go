// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package posture

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/cli/audit"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/receipt"
	"github.com/luckyPipewrench/pipelock/internal/recorder"
	"github.com/luckyPipewrench/pipelock/internal/signing"
)

func TestCapsuleMarshalJSONDeterministic(t *testing.T) {
	expectedCapsule := Capsule{
		SchemaVersion: "1",
		GeneratedAt:   time.Date(2026, time.April, 11, 17, 45, 0, 0, time.UTC),
		ExpiresAt:     time.Date(2026, time.May, 11, 17, 45, 0, 0, time.UTC),
		ToolVersion:   "0.0.0-dev.unknown",
		ConfigHash:    "abc123",
		Evidence:      testEvidenceBundle(),
		Signature:     "deadbeef",
		SignerKeyID:   "feedface",
	}

	expectedJSON, err := json.Marshal(expectedCapsule)
	if err != nil {
		t.Fatalf("json.Marshal(expectedCapsule): %v", err)
	}

	tests := []struct {
		name  string
		input string
	}{
		{
			name:  "top-level fields shuffled",
			input: `{"tool_version":"0.0.0-dev.unknown","signature":"deadbeef","schema_version":"1","generated_at":"2026-04-11T17:45:00Z","evidence":{"verify_install":{"proxying":true,"receipt_count":2,"flight_recorder_active":true},"discover":{"unknown":0,"total_servers":2,"protected_other":0,"parse_errors":0,"high_risk":0,"protected_pipelock":1,"total_clients":1,"unprotected":1},"simulate":{"total":2,"passed":2,"failed":0,"known_limitations":0,"percentage":100,"grade":"A","mode":"balanced","scenarios":[{"name":"scenario-a","category":"DLP Exfiltration","detected":true},{"name":"scenario-b","category":"Prompt Injection","detected":true,"detail":"matched"}]},"flight_recorder":{"scanner_verdict":{"zeta":{"warn":1,"allow":0,"block":0},"alpha":{"block":2,"allow":1,"warn":0}},"receipt_count":2,"last_receipt_at":"2026-04-11T17:40:00Z"}},"expires_at":"2026-05-11T17:45:00Z","signer_key_id":"feedface","config_hash":"abc123"}`,
		},
		{
			name:  "nested map fields shuffled",
			input: `{"schema_version":"1","generated_at":"2026-04-11T17:45:00Z","expires_at":"2026-05-11T17:45:00Z","tool_version":"0.0.0-dev.unknown","config_hash":"abc123","evidence":{"discover":{"total_clients":1,"total_servers":2,"protected_pipelock":1,"protected_other":0,"unprotected":1,"unknown":0,"high_risk":0,"parse_errors":0},"verify_install":{"receipt_count":2,"flight_recorder_active":true,"proxying":true},"simulate":{"passed":2,"total":2,"failed":0,"known_limitations":0,"percentage":100,"grade":"A","mode":"balanced","scenarios":[{"category":"DLP Exfiltration","name":"scenario-a","detected":true},{"detail":"matched","detected":true,"category":"Prompt Injection","name":"scenario-b"}]},"flight_recorder":{"last_receipt_at":"2026-04-11T17:40:00Z","receipt_count":2,"scanner_verdict":{"alpha":{"warn":0,"block":2,"allow":1},"zeta":{"allow":0,"warn":1,"block":0}}}},"signature":"deadbeef","signer_key_id":"feedface"}`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var capsule Capsule
			if err := json.Unmarshal([]byte(tt.input), &capsule); err != nil {
				t.Fatalf("json.Unmarshal(): %v", err)
			}

			got, err := json.Marshal(capsule)
			if err != nil {
				t.Fatalf("json.Marshal(): %v", err)
			}

			if string(got) != string(expectedJSON) {
				t.Fatalf("canonical JSON mismatch:\n got: %s\nwant: %s", got, expectedJSON)
			}
		})
	}
}

func TestDiscoverSignedPayloadBytesRemainVersionOne(t *testing.T) {
	capsule := Capsule{
		SchemaVersion: "1",
		GeneratedAt:   time.Date(2026, time.April, 11, 17, 45, 0, 0, time.UTC),
		ExpiresAt:     time.Date(2026, time.May, 11, 17, 45, 0, 0, time.UTC),
		ToolVersion:   "0.0.0-dev.unknown",
		ConfigHash:    "abc123",
		Evidence: EvidenceBundle{Discover: DiscoverEvidence{
			TotalClients: 1, TotalServers: 2, ProtectedPipelock: 1, Unprotected: 1,
		}},
	}
	payload, err := capsule.signableJSON()
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(payload, []byte("sops_exec_env")) {
		t.Fatalf("signed payload added discover-only SOPS count: %s", payload)
	}
	const wantBytes = `{"config_hash":"abc123","evidence":{"discover":{"high_risk":0,"parse_errors":0,"protected_other":0,"protected_pipelock":1,"total_clients":1,"total_servers":2,"unknown":0,"unprotected":1},"flight_recorder":{"receipt_count":0,"scanner_verdict":null},"simulate":{"failed":0,"grade":"","known_limitations":0,"mode":"","passed":0,"percentage":0,"scenarios":null,"total":0},"verify_install":{"flight_recorder_active":false,"proxying":false,"receipt_count":0}},"expires_at":"2026-05-11T17:45:00Z","generated_at":"2026-04-11T17:45:00Z","schema_version":"1","tool_version":"0.0.0-dev.unknown"}`
	if string(payload) != wantBytes {
		t.Fatalf("signable bytes changed:\n got: %s\nwant: %s", payload, wantBytes)
	}
	sum := sha256.Sum256(payload)
	const want = "3a7a5b12c389f6c63de2186638b6bd6955cf27d8775738db6e4181fee6fab8ca"
	if got := hex.EncodeToString(sum[:]); got != want {
		t.Fatalf("signed payload changed: SHA-256 %s, want %s", got, want)
	}
}

func TestEmitAndVerifyRoundTrip(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey(): %v", err)
	}

	cfg := config.Defaults()
	capsule, err := Emit(cfg, Options{
		SigningKey:     priv,
		EvidenceBundle: bundlePtr(testEvidenceBundle()),
	})
	if err != nil {
		t.Fatalf("Emit(): %v", err)
	}

	if err := Verify(capsule, pub); err != nil {
		t.Fatalf("Verify(): %v", err)
	}

	data, err := json.Marshal(capsule)
	if err != nil {
		t.Fatalf("json.Marshal(): %v", err)
	}

	var decoded Capsule
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatalf("json.Unmarshal(): %v", err)
	}

	if err := Verify(&decoded, pub); err != nil {
		t.Fatalf("Verify(decoded): %v", err)
	}
}

func TestContainmentEvidenceOmitEmptyOldCapsuleVerifies(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	capsule, err := Emit(config.Defaults(), Options{
		SigningKey:     priv,
		EvidenceBundle: &EvidenceBundle{},
	})
	if err != nil {
		t.Fatalf("Emit(): %v", err)
	}
	data, err := json.Marshal(capsule)
	if err != nil {
		t.Fatalf("json.Marshal(): %v", err)
	}
	if bytes.Contains(data, []byte(`"containment"`)) {
		t.Fatalf("empty containment evidence should be omitted: %s", data)
	}
	var decoded Capsule
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatalf("json.Unmarshal(): %v", err)
	}
	if err := Verify(&decoded, pub); err != nil {
		t.Fatalf("Verify(decoded): %v", err)
	}
}

func TestFilesystemEvidenceRoundTripAndOldCapsuleOmitsIt(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	old, err := Emit(config.Defaults(), Options{
		SigningKey: priv,
		Containment: &ContainmentEvidence{
			Mode:                     ContainmentModeKernelNFTOwnerMatch,
			BoundaryVerified:         true,
			ProbeRefusedDirectEgress: true,
			TargetUID:                "966",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	oldBytes, err := json.Marshal(old)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(oldBytes, []byte("filesystem_mode")) || bytes.Contains(oldBytes, []byte("filesystem_binds_sha256")) {
		t.Fatalf("old capsule included filesystem fields: %s", oldBytes)
	}
	var decodedOld Capsule
	if err := json.Unmarshal(oldBytes, &decodedOld); err != nil {
		t.Fatal(err)
	}
	if err := Verify(&decodedOld, pub); err != nil {
		t.Fatal(err)
	}
	if decodedOld.Evidence.Containment == nil || decodedOld.Evidence.Containment.FilesystemMode != "" {
		t.Fatalf("absent filesystem mode = %+v", decodedOld.Evidence.Containment)
	}

	digest := strings.Repeat("ab", 32)
	next, err := Emit(config.Defaults(), Options{
		SigningKey: priv,
		ContainLaunch: &ContainLaunchEvidence{
			Launcher:              "/usr/local/lib/pipelock/plk-launch",
			AgentUser:             "pipelock-agent",
			TargetUID:             "966",
			TargetGID:             "966",
			TargetGroups:          []string{"966"},
			Tool:                  "claude",
			Argc:                  1,
			ArgvSHA256:            digest,
			CWD:                   "/srv/agent-home",
			ProxyPort:             8080,
			EnvVars:               []string{"HOME"},
			EnvSHA256:             digest,
			FilesystemMode:        "enforce",
			FilesystemBindsSHA256: digest,
		},
		Containment: &ContainmentEvidence{
			Mode:                     ContainmentModeKernelNFTOwnerMatch,
			BoundaryVerified:         true,
			ProbeRefusedDirectEgress: true,
			TargetUID:                "966",
			FilesystemMode:           "enforce",
			FilesystemBindsSHA256:    digest,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	nextBytes, err := json.Marshal(next)
	if err != nil {
		t.Fatal(err)
	}
	var decoded Capsule
	if err := json.Unmarshal(nextBytes, &decoded); err != nil {
		t.Fatal(err)
	}
	if err := Verify(&decoded, pub); err != nil {
		t.Fatal(err)
	}
	if decoded.Evidence.ContainLaunch == nil || decoded.Evidence.ContainLaunch.FilesystemMode != "enforce" || decoded.Evidence.ContainLaunch.FilesystemBindsSHA256 != digest {
		t.Fatalf("launch filesystem evidence = %+v", decoded.Evidence.ContainLaunch)
	}
	if decoded.Evidence.Containment.FilesystemMode != "enforce" || !decoded.Evidence.Containment.BoundaryVerified {
		t.Fatalf("containment filesystem evidence = %+v", decoded.Evidence.Containment)
	}
}

func TestOffModeCapsuleFieldSetMatchesOldFormat(t *testing.T) {
	if SchemaVersion != "1" {
		t.Fatalf("SchemaVersion = %s, want 1", SchemaVersion)
	}
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	digest := strings.Repeat("ab", 32)
	off, err := Emit(config.Defaults(), Options{
		SigningKey: priv,
		ContainLaunch: &ContainLaunchEvidence{
			Launcher:     "/usr/local/lib/pipelock/plk-launch",
			AgentUser:    "pipelock-agent",
			TargetUID:    "966",
			TargetGID:    "966",
			TargetGroups: []string{"966"},
			Tool:         "claude",
			Argc:         1,
			ArgvSHA256:   digest,
			CWD:          "/srv/agent-home",
			ProxyPort:    8080,
			EnvVars:      []string{"HOME"},
			EnvSHA256:    digest,
		},
		Containment: &ContainmentEvidence{
			Mode:                     ContainmentModeKernelNFTOwnerMatch,
			BoundaryVerified:         true,
			ProbeRefusedDirectEgress: true,
			TargetUID:                "966",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	offBytes, err := json.Marshal(off)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(offBytes, []byte("filesystem_mode")) || bytes.Contains(offBytes, []byte("filesystem_binds_sha256")) {
		t.Fatalf("off-mode capsule added filesystem fields: %s", offBytes)
	}
	assertJSONKeys(t, offBytes, nil, []string{
		"config_hash", "evidence", "expires_at", "generated_at", "schema_version", "signature", "signer_key_id", "tool_version",
	})
	assertJSONKeys(t, offBytes, []string{"evidence", "contain_launch"}, []string{
		"agent_user", "argc", "argv_sha256", "cwd", "env_sha256", "env_vars", "launcher", "proxy_port", "target_gid", "target_groups", "target_uid", "tool",
	})
	assertJSONKeys(t, offBytes, []string{"evidence", "containment"}, []string{
		"boundary_verified", "mode", "probe_refused_direct_egress", "target_uid",
	})

	var decoded Capsule
	if err := json.Unmarshal(offBytes, &decoded); err != nil {
		t.Fatalf("new reader rejected an old field set: %v", err)
	}
	if err := Verify(&decoded, pub); err != nil {
		t.Fatalf("new reader rejected an old capsule: %v", err)
	}
	if decoded.SchemaVersion != "1" || decoded.Evidence.ContainLaunch.FilesystemMode != "" || decoded.Evidence.Containment.FilesystemMode != "" {
		t.Fatalf("decoded off capsule = schema %s launch %+v containment %+v", decoded.SchemaVersion, decoded.Evidence.ContainLaunch, decoded.Evidence.Containment)
	}
}

func assertJSONKeys(t *testing.T, raw []byte, path []string, want []string) {
	t.Helper()
	var doc any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	cur := doc
	for _, step := range path {
		obj, ok := cur.(map[string]any)
		if !ok {
			t.Fatalf("path %v is not an object", path)
		}
		next, ok := obj[step]
		if !ok {
			t.Fatalf("path %v missing %s", path, step)
		}
		cur = next
	}
	obj, ok := cur.(map[string]any)
	if !ok {
		t.Fatalf("path %v is not an object", path)
	}
	got := make([]string, 0, len(obj))
	for key := range obj {
		got = append(got, key)
	}
	sort.Strings(got)
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("keys at %v = %v, want %v", path, got, want)
	}
}

func TestVerifyExpiration(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey(): %v", err)
	}

	base, err := Emit(config.Defaults(), Options{
		SigningKey:     priv,
		EvidenceBundle: bundlePtr(testEvidenceBundle()),
	})
	if err != nil {
		t.Fatalf("Emit(): %v", err)
	}

	tests := []struct {
		name    string
		mutate  func(*Capsule)
		wantErr string
	}{
		{
			name: "fresh",
			mutate: func(c *Capsule) {
				c.ExpiresAt = time.Now().UTC().Add(2 * time.Hour)
			},
		},
		{
			name: "near expiration",
			mutate: func(c *Capsule) {
				c.ExpiresAt = time.Now().UTC().Add(1 * time.Minute)
			},
		},
		{
			name: "expired",
			mutate: func(c *Capsule) {
				c.ExpiresAt = time.Now().UTC().Add(-1 * time.Second)
				c.GeneratedAt = c.ExpiresAt.Add(-time.Hour)
			},
			wantErr: "expired",
		},
		{
			name: "zero generated_at",
			mutate: func(c *Capsule) {
				c.GeneratedAt = time.Time{}
				c.ExpiresAt = time.Now().UTC().Add(time.Hour)
			},
			wantErr: "invalid capsule window",
		},
		{
			name: "zero expires_at",
			mutate: func(c *Capsule) {
				c.GeneratedAt = time.Now().UTC()
				c.ExpiresAt = time.Time{}
			},
			wantErr: "invalid capsule window",
		},
		{
			name: "equal window",
			mutate: func(c *Capsule) {
				c.GeneratedAt = time.Now().UTC()
				c.ExpiresAt = c.GeneratedAt
			},
			wantErr: "invalid capsule window",
		},
		{
			name: "reversed window",
			mutate: func(c *Capsule) {
				c.GeneratedAt = time.Now().UTC().Add(time.Hour)
				c.ExpiresAt = time.Now().UTC()
			},
			wantErr: "invalid capsule window",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			capsule := *base
			tt.mutate(&capsule)
			capsule.Signature = resignCapsule(t, &capsule, priv)

			err := Verify(&capsule, pub)
			if tt.wantErr == "" && err != nil {
				t.Fatalf("Verify(): %v", err)
			}
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("Verify() error = %v, want substring %q", err, tt.wantErr)
				}
			}
		})
	}
}

func TestVerifyRejectsSchemaVersionMismatch(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey(): %v", err)
	}

	capsule, err := Emit(config.Defaults(), Options{
		SigningKey:     priv,
		EvidenceBundle: bundlePtr(testEvidenceBundle()),
	})
	if err != nil {
		t.Fatalf("Emit(): %v", err)
	}

	capsule.SchemaVersion = "2"
	capsule.Signature = resignCapsule(t, capsule, priv)

	err = Verify(capsule, pub)
	if err == nil || !strings.Contains(err.Error(), "unsupported schema_version") {
		t.Fatalf("Verify() error = %v, want schema version rejection", err)
	}
}

func TestVerifyDetectsTampering(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey(): %v", err)
	}

	capsule, err := Emit(config.Defaults(), Options{
		SigningKey:     priv,
		EvidenceBundle: bundlePtr(testEvidenceBundle()),
	})
	if err != nil {
		t.Fatalf("Emit(): %v", err)
	}

	capsule.ConfigHash = "tampered"
	err = Verify(capsule, pub)
	if err == nil || !strings.Contains(err.Error(), "signature verification failed") {
		t.Fatalf("Verify() error = %v, want signature failure", err)
	}
}

func TestEmitDefaultsExpirationDays(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey(): %v", err)
	}

	capsule, err := Emit(config.Defaults(), Options{
		SigningKey:     priv,
		EvidenceBundle: bundlePtr(testEvidenceBundle()),
	})
	if err != nil {
		t.Fatalf("Emit(): %v", err)
	}

	want := capsule.GeneratedAt.AddDate(0, 0, DefaultExpirationDays)
	if !capsule.ExpiresAt.Equal(want) {
		t.Fatalf("ExpiresAt = %s, want %s", capsule.ExpiresAt, want)
	}
}

func TestEmitReturnsHashConfigError(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey(): %v", err)
	}

	restore := patchCanonicalize(func(v any) ([]byte, error) {
		if _, ok := v.(*config.Config); ok {
			return nil, fmt.Errorf("hash boom")
		}
		return canonicalJSON(v)
	})
	defer restore()

	_, err = Emit(config.Defaults(), Options{
		SigningKey:     priv,
		EvidenceBundle: bundlePtr(testEvidenceBundle()),
	})
	if err == nil || !strings.Contains(err.Error(), "hash config: hash boom") {
		t.Fatalf("Emit() error = %v, want hash config failure", err)
	}
}

func TestEmitReturnsSignableMarshalError(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey(): %v", err)
	}

	restore := patchCanonicalize(func(v any) ([]byte, error) {
		if _, ok := v.(signableCapsule); ok {
			return nil, fmt.Errorf("signable boom")
		}
		return canonicalJSON(v)
	})
	defer restore()

	_, err = Emit(config.Defaults(), Options{
		SigningKey:     priv,
		EvidenceBundle: bundlePtr(testEvidenceBundle()),
	})
	if err == nil || !strings.Contains(err.Error(), "marshal signable capsule: signable boom") {
		t.Fatalf("Emit() error = %v, want signable marshal failure", err)
	}
}

func TestEmitRejectsNegativeExpirationDays(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey(): %v", err)
	}

	_, err = Emit(config.Defaults(), Options{
		ExpirationDays: -7,
		SigningKey:     priv,
		EvidenceBundle: bundlePtr(testEvidenceBundle()),
	})
	if err == nil || !strings.Contains(err.Error(), "expiration_days must be >= 0") {
		t.Fatalf("Emit() error = %v, want negative expiration rejection", err)
	}
}

func TestEmitCollectsEvidenceAndWritesProof(t *testing.T) {
	tempHome := t.TempDir()
	t.Setenv("HOME", tempHome)

	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey(): %v", err)
	}

	recorderDir := filepath.Join(t.TempDir(), "recorder")
	createTestReceipt(t, recorderDir, priv)

	cfg := config.Defaults()
	cfg.FlightRecorder.Enabled = true
	cfg.FlightRecorder.Dir = recorderDir

	capsule, err := Emit(cfg, Options{SigningKey: priv})
	if err != nil {
		t.Fatalf("Emit(): %v", err)
	}

	if capsule.Evidence.VerifyInstall.ReceiptCount != 1 {
		t.Fatalf("VerifyInstall.ReceiptCount = %d, want 1", capsule.Evidence.VerifyInstall.ReceiptCount)
	}
	if !capsule.Evidence.VerifyInstall.Proxying {
		t.Fatal("VerifyInstall.Proxying = false, want true")
	}
	if capsule.Evidence.FlightRecorder.ReceiptCount != 1 {
		t.Fatalf("FlightRecorder.ReceiptCount = %d, want 1", capsule.Evidence.FlightRecorder.ReceiptCount)
	}
	if capsule.Evidence.FlightRecorder.LastReceiptAt == nil {
		t.Fatal("FlightRecorder.LastReceiptAt = nil, want timestamp")
	}
	if got := capsule.Evidence.FlightRecorder.ScannerVerdict["dlp"].Block; got != 1 {
		t.Fatalf("ScannerVerdict[dlp].Block = %d, want 1", got)
	}
	if capsule.Evidence.Discover.TotalClients != 0 {
		t.Fatalf("Discover.TotalClients = %d, want 0", capsule.Evidence.Discover.TotalClients)
	}
	if capsule.Evidence.Simulate.Total == 0 {
		t.Fatal("Simulate.Total = 0, want non-zero scenarios")
	}
	if err := Verify(capsule, pub); err != nil {
		t.Fatalf("Verify(): %v", err)
	}

	outDir := filepath.Join(t.TempDir(), "posture")
	path, err := WriteProofJSON(outDir, capsule)
	if err != nil {
		t.Fatalf("WriteProofJSON(): %v", err)
	}
	if path != filepath.Join(outDir, ProofFilename) {
		t.Fatalf("WriteProofJSON path = %s, want %s", path, filepath.Join(outDir, ProofFilename))
	}

	data, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		t.Fatalf("os.ReadFile(): %v", err)
	}
	if len(data) == 0 || data[len(data)-1] != '\n' {
		t.Fatalf("proof.json should end with newline, got %q", data)
	}
}

func TestEmitLoadsSigningKeyFromConfigPath(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey(): %v", err)
	}

	keyPath := filepath.Join(t.TempDir(), "signing.key")
	if err := signing.SavePrivateKey(priv, keyPath); err != nil {
		t.Fatalf("signing.SavePrivateKey(): %v", err)
	}

	cfg := config.Defaults()
	cfg.FlightRecorder.SigningKeyPath = keyPath

	capsule, err := Emit(cfg, Options{EvidenceBundle: bundlePtr(testEvidenceBundle())})
	if err != nil {
		t.Fatalf("Emit(): %v", err)
	}
	if capsule.SignerKeyID == "" {
		t.Fatal("SignerKeyID = empty, want populated")
	}
}

func TestEmitMissingSigningKeyPath(t *testing.T) {
	_, err := Emit(config.Defaults(), Options{EvidenceBundle: bundlePtr(testEvidenceBundle())})
	if err == nil || !strings.Contains(err.Error(), "flight_recorder.signing_key_path is required") {
		t.Fatalf("Emit() error = %v, want missing signing key path", err)
	}
}

func TestEmitReturnsEvidenceCollectionError(t *testing.T) {
	t.Setenv("HOME", t.TempDir())

	_, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey(): %v", err)
	}

	badPath := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(badPath, []byte("x"), 0o600); err != nil {
		t.Fatalf("os.WriteFile(): %v", err)
	}

	cfg := config.Defaults()
	cfg.FlightRecorder.Dir = badPath

	_, err = Emit(cfg, Options{SigningKey: priv})
	if err == nil || !strings.Contains(err.Error(), "read flight recorder dir") {
		t.Fatalf("Emit() error = %v, want flight recorder collection failure", err)
	}
}

func TestEmitNilConfig(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey(): %v", err)
	}

	_, err = Emit(nil, Options{SigningKey: priv, EvidenceBundle: bundlePtr(testEvidenceBundle())})
	if err == nil || !strings.Contains(err.Error(), "config is required") {
		t.Fatalf("Emit() error = %v, want nil config rejection", err)
	}
}

func TestResolveSigningKeyLoadFailure(t *testing.T) {
	cfg := config.Defaults()
	cfg.FlightRecorder.SigningKeyPath = filepath.Join(t.TempDir(), "missing.key")

	_, err := resolveSigningKey(cfg, nil)
	if err == nil || !strings.Contains(err.Error(), "load signing key") {
		t.Fatalf("resolveSigningKey() error = %v, want load failure", err)
	}
}

func TestResolveSigningKeyRejectsMalformedProvidedKey(t *testing.T) {
	cfg := config.Defaults()
	cfg.FlightRecorder.SigningKeyPath = filepath.Join(t.TempDir(), "ignored.key")

	_, err := resolveSigningKey(cfg, ed25519.PrivateKey([]byte("short")))
	if err == nil || !strings.Contains(err.Error(), "invalid signing key length") {
		t.Fatalf("resolveSigningKey() error = %v, want malformed key rejection", err)
	}
}

func TestResolveEvidenceClonesPreload(t *testing.T) {
	preload := testEvidenceBundle()
	cloned, err := resolveEvidence(config.Defaults(), &preload)
	if err != nil {
		t.Fatalf("resolveEvidence(): %v", err)
	}

	preload.Simulate.Scenarios[0].Name = "mutated"
	*preload.FlightRecorder.LastReceiptAt = preload.FlightRecorder.LastReceiptAt.Add(24 * time.Hour)
	preload.FlightRecorder.ScannerVerdict["alpha"] = VerdictCount{Warn: 9}

	if got := cloned.Simulate.Scenarios[0].Name; got != "scenario-a" {
		t.Fatalf("cloned Simulate.Scenarios[0].Name = %q, want scenario-a", got)
	}
	if got := cloned.FlightRecorder.ScannerVerdict["alpha"]; got != (VerdictCount{Allow: 1, Block: 2}) {
		t.Fatalf("cloned ScannerVerdict[alpha] = %#v, want original counts", got)
	}
	if cloned.FlightRecorder.LastReceiptAt == preload.FlightRecorder.LastReceiptAt {
		t.Fatal("LastReceiptAt pointer was aliased")
	}
}

func TestVerifyValidationFailures(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey(): %v", err)
	}

	base, err := Emit(config.Defaults(), Options{
		SigningKey:     priv,
		EvidenceBundle: bundlePtr(testEvidenceBundle()),
	})
	if err != nil {
		t.Fatalf("Emit(): %v", err)
	}

	tests := []struct {
		name    string
		capsule *Capsule
		key     ed25519.PublicKey
		wantErr string
	}{
		{
			name:    "nil capsule",
			capsule: nil,
			key:     pub,
			wantErr: "capsule is required",
		},
		{
			name: "invalid key length",
			capsule: func() *Capsule {
				c := *base
				return &c
			}(),
			key:     ed25519.PublicKey([]byte("short")),
			wantErr: "invalid trusted key length",
		},
		{
			name: "missing signature",
			capsule: func() *Capsule {
				c := *base
				c.Signature = ""
				return &c
			}(),
			key:     pub,
			wantErr: "capsule signature is required",
		},
		{
			name: "signer mismatch",
			capsule: func() *Capsule {
				c := *base
				c.SignerKeyID = "other"
				return &c
			}(),
			key:     pub,
			wantErr: "does not match trusted key",
		},
		{
			name: "invalid signature hex",
			capsule: func() *Capsule {
				c := *base
				c.Signature = "not-hex"
				return &c
			}(),
			key:     pub,
			wantErr: "decode signature",
		},
		{
			name: "invalid signature length",
			capsule: func() *Capsule {
				c := *base
				c.Signature = "deadbeef"
				return &c
			}(),
			key:     pub,
			wantErr: "invalid signature length",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := Verify(tt.capsule, tt.key)
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("Verify() error = %v, want substring %q", err, tt.wantErr)
			}
		})
	}
}

func TestVerifyReturnsSignableMarshalError(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey(): %v", err)
	}

	capsule, err := Emit(config.Defaults(), Options{
		SigningKey:     priv,
		EvidenceBundle: bundlePtr(testEvidenceBundle()),
	})
	if err != nil {
		t.Fatalf("Emit(): %v", err)
	}

	restore := patchCanonicalize(func(v any) ([]byte, error) {
		if _, ok := v.(signableCapsule); ok {
			return nil, fmt.Errorf("verify boom")
		}
		return canonicalJSON(v)
	})
	defer restore()

	err = Verify(capsule, pub)
	if err == nil || !strings.Contains(err.Error(), "marshal signable capsule: verify boom") {
		t.Fatalf("Verify() error = %v, want signable marshal failure", err)
	}
}

func TestWriteProofJSONValidationFailures(t *testing.T) {
	_, err := WriteProofJSON(t.TempDir(), nil)
	if err == nil || !strings.Contains(err.Error(), "capsule is required") {
		t.Fatalf("WriteProofJSON(nil) error = %v, want nil capsule rejection", err)
	}

	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey(): %v", err)
	}

	capsule, err := Emit(config.Defaults(), Options{
		SigningKey:     priv,
		EvidenceBundle: bundlePtr(testEvidenceBundle()),
	})
	if err != nil {
		t.Fatalf("Emit(): %v", err)
	}
	if err := Verify(capsule, pub); err != nil {
		t.Fatalf("Verify(): %v", err)
	}

	badOutput := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(badOutput, []byte("x"), 0o600); err != nil {
		t.Fatalf("os.WriteFile(): %v", err)
	}

	_, err = WriteProofJSON(badOutput, capsule)
	if err == nil || !strings.Contains(err.Error(), "create output directory") {
		t.Fatalf("WriteProofJSON() error = %v, want output dir failure", err)
	}

	writeFailDir := filepath.Join(t.TempDir(), "write-fail")
	if err := os.Mkdir(writeFailDir, 0o750); err != nil {
		t.Fatalf("os.Mkdir(): %v", err)
	}
	if err := os.Mkdir(filepath.Join(writeFailDir, ProofFilename), 0o750); err != nil {
		t.Fatalf("os.Mkdir(proof dir): %v", err)
	}

	_, err = WriteProofJSON(writeFailDir, capsule)
	if err == nil || !strings.Contains(err.Error(), "write proof.json") {
		t.Fatalf("WriteProofJSON() error = %v, want write failure", err)
	}
}

func TestWriteProofJSONMarshalFailure(t *testing.T) {
	capsule := &Capsule{
		SchemaVersion: SchemaVersion,
	}

	restore := patchCanonicalize(func(v any) ([]byte, error) {
		return nil, fmt.Errorf("marshal boom")
	})
	defer restore()

	_, err := WriteProofJSON(t.TempDir(), capsule)
	if err == nil || !strings.Contains(err.Error(), "marshal boom") {
		t.Fatalf("WriteProofJSON() error = %v, want marshal failure", err)
	}
}

func TestUnmarshalJSONError(t *testing.T) {
	var capsule Capsule
	if err := capsule.UnmarshalJSON([]byte(`{"generated_at":"not-a-time"}`)); err == nil {
		t.Fatal("UnmarshalJSON() error = nil, want invalid JSON error")
	}
}

func TestCollectEvidenceWithoutRecorder(t *testing.T) {
	tempHome := t.TempDir()
	t.Setenv("HOME", tempHome)

	evidence, err := collectEvidence(config.Defaults())
	if err != nil {
		t.Fatalf("collectEvidence(): %v", err)
	}

	if evidence.VerifyInstall.FlightRecorderActive {
		t.Fatal("VerifyInstall.FlightRecorderActive = true, want false")
	}
	if evidence.VerifyInstall.Proxying {
		t.Fatal("VerifyInstall.Proxying = true, want false")
	}
	if evidence.FlightRecorder.ReceiptCount != 0 {
		t.Fatalf("FlightRecorder.ReceiptCount = %d, want 0", evidence.FlightRecorder.ReceiptCount)
	}
}

func TestCollectEvidenceMissingRecorderDirIsInactive(t *testing.T) {
	tempHome := t.TempDir()
	t.Setenv("HOME", tempHome)

	cfg := config.Defaults()
	cfg.FlightRecorder.Enabled = true
	cfg.FlightRecorder.Dir = filepath.Join(t.TempDir(), "missing")

	evidence, err := collectEvidence(cfg)
	if err != nil {
		t.Fatalf("collectEvidence(): %v", err)
	}

	if evidence.VerifyInstall.FlightRecorderActive {
		t.Fatal("VerifyInstall.FlightRecorderActive = true, want false")
	}
	if evidence.FlightRecorder.ScannerVerdict != nil {
		t.Fatalf("FlightRecorder.ScannerVerdict = %#v, want nil for missing recorder dir", evidence.FlightRecorder.ScannerVerdict)
	}
}

func TestCollectEvidenceDiscoverFailure(t *testing.T) {
	restoreHome := patchUserHomeDir(func() (string, error) {
		return "", fmt.Errorf("home boom")
	})
	defer restoreHome()

	_, err := collectEvidence(config.Defaults())
	if err == nil || !strings.Contains(err.Error(), "resolve home directory: home boom") {
		t.Fatalf("collectEvidence() error = %v, want discover failure", err)
	}
}

func TestCollectFlightRecorderEvidence(t *testing.T) {
	tests := []struct {
		name    string
		setup   func(t *testing.T) *config.Config
		wantErr string
	}{
		{
			name: "empty dir",
			setup: func(t *testing.T) *config.Config {
				cfg := config.Defaults()
				cfg.FlightRecorder.Dir = ""
				return cfg
			},
		},
		{
			name: "missing dir",
			setup: func(t *testing.T) *config.Config {
				cfg := config.Defaults()
				cfg.FlightRecorder.Dir = filepath.Join(t.TempDir(), "missing")
				return cfg
			},
		},
		{
			name: "malformed receipt detail",
			setup: func(t *testing.T) *config.Config {
				dir := t.TempDir()
				entry := recorder.Entry{
					Version:   recorder.EntryVersion,
					Sequence:  0,
					Timestamp: time.Now().UTC(),
					SessionID: "proxy",
					Type:      "action_receipt",
					Transport: "forward",
					Summary:   "bad",
					Detail:    "not-a-receipt",
					PrevHash:  recorder.GenesisHash,
					Hash:      "placeholder",
				}
				entry.Hash = recorder.ComputeHash(entry)

				data, err := json.Marshal(entry)
				if err != nil {
					t.Fatalf("json.Marshal(entry): %v", err)
				}
				path := filepath.Join(dir, "evidence-proxy-0.jsonl")
				if err := os.WriteFile(path, append(data, '\n'), 0o600); err != nil {
					t.Fatalf("os.WriteFile(): %v", err)
				}

				cfg := config.Defaults()
				cfg.FlightRecorder.Dir = dir
				return cfg
			},
			wantErr: "decode receipt detail",
		},
		{
			name: "read recorder file error",
			setup: func(t *testing.T) *config.Config {
				dir := t.TempDir()
				path := filepath.Join(dir, "evidence-proxy-0.jsonl")
				if err := os.WriteFile(path, []byte("{not-json}\n"), 0o600); err != nil {
					t.Fatalf("os.WriteFile(): %v", err)
				}
				cfg := config.Defaults()
				cfg.FlightRecorder.Dir = dir
				return cfg
			},
			wantErr: "read recorder file",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := tt.setup(t)
			got, err := collectFlightRecorderEvidence(cfg)
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("collectFlightRecorderEvidence() error = %v", err)
				}
				if got.ReceiptCount != 0 {
					t.Fatalf("ReceiptCount = %d, want 0", got.ReceiptCount)
				}
				if tt.name == "missing dir" && got.ScannerVerdict != nil {
					t.Fatalf("ScannerVerdict = %#v, want nil for missing recorder dir", got.ScannerVerdict)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("collectFlightRecorderEvidence() error = %v, want substring %q", err, tt.wantErr)
			}
		})
	}
}

func TestCollectFlightRecorderEvidenceAdditionalBranches(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "nested"), 0o750); err != nil {
		t.Fatalf("os.Mkdir(): %v", err)
	}
	path := filepath.Join(dir, "evidence-proxy-0.jsonl")
	if err := os.WriteFile(path, []byte("{}\n"), 0o600); err != nil {
		t.Fatalf("os.WriteFile(): %v", err)
	}

	baseTime := time.Date(2026, time.April, 11, 17, 40, 0, 0, time.UTC)
	restore := patchReadRecorderFile(func(string) ([]recorder.Entry, error) {
		return []recorder.Entry{
			{Type: "other"},
			{Type: "action_receipt", Detail: receipt.Receipt{
				Version: 1,
				ActionRecord: receipt.ActionRecord{
					Timestamp: baseTime,
					Verdict:   config.ActionAllow,
					Layer:     "",
				},
			}},
			{Type: "action_receipt", Detail: receipt.Receipt{
				Version: 1,
				ActionRecord: receipt.ActionRecord{
					Timestamp: baseTime.Add(time.Minute),
					Verdict:   config.ActionWarn,
					Layer:     "custom",
				},
			}},
		}, nil
	})
	defer restore()

	cfg := config.Defaults()
	cfg.FlightRecorder.Dir = dir

	got, err := collectFlightRecorderEvidence(cfg)
	if err != nil {
		t.Fatalf("collectFlightRecorderEvidence(): %v", err)
	}
	if got.ScannerVerdict["unknown"].Allow != 1 {
		t.Fatalf("ScannerVerdict[unknown].Allow = %d, want 1", got.ScannerVerdict["unknown"].Allow)
	}
	if got.ScannerVerdict["custom"].Warn != 1 {
		t.Fatalf("ScannerVerdict[custom].Warn = %d, want 1", got.ScannerVerdict["custom"].Warn)
	}
}

func TestCollectFlightRecorderEvidenceMarshalReceiptDetailFailure(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "evidence-proxy-0.jsonl")
	if err := os.WriteFile(path, []byte("{}\n"), 0o600); err != nil {
		t.Fatalf("os.WriteFile(): %v", err)
	}

	restore := patchReadRecorderFile(func(string) ([]recorder.Entry, error) {
		return []recorder.Entry{
			{Type: "action_receipt", Detail: func() {}},
		}, nil
	})
	defer restore()

	cfg := config.Defaults()
	cfg.FlightRecorder.Dir = dir

	_, err := collectFlightRecorderEvidence(cfg)
	if err == nil || !strings.Contains(err.Error(), "marshal receipt detail") {
		t.Fatalf("collectFlightRecorderEvidence() error = %v, want marshal receipt detail failure", err)
	}
}

func TestCanonicalHelpers(t *testing.T) {
	t.Run("canonical JSON sorts keys", func(t *testing.T) {
		got, err := canonicalJSON(map[string]any{
			"b": true,
			"a": json.Number("2"),
			"c": []any{"x", float64(1)},
		})
		if err != nil {
			t.Fatalf("canonicalJSON(): %v", err)
		}
		want := `{"a":2,"b":true,"c":["x",1]}`
		if string(got) != want {
			t.Fatalf("canonicalJSON() = %s, want %s", got, want)
		}
	})

	t.Run("appendCanonical handles direct types", func(t *testing.T) {
		cases := []struct {
			name  string
			value any
			want  string
		}{
			{name: "nil", value: nil, want: "null"},
			{name: "bool true", value: true, want: "true"},
			{name: "bool false", value: false, want: "false"},
			{name: "string", value: "hello", want: `"hello"`},
			{name: "json number", value: json.Number("3"), want: "3"},
			{name: "float64", value: float64(1.5), want: "1.5"},
			{name: "slice", value: []any{"a", json.Number("4")}, want: `["a",4]`},
			{name: "map", value: map[string]any{"b": 2, "a": 1}, want: `{"a":1,"b":2}`},
			{name: "default", value: 7, want: "7"},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				var buf bytes.Buffer
				if err := appendCanonical(&buf, tc.value); err != nil {
					t.Fatalf("appendCanonical(): %v", err)
				}
				if buf.String() != tc.want {
					t.Fatalf("appendCanonical() = %s, want %s", buf.String(), tc.want)
				}
			})
		}
	})

	t.Run("canonical JSON propagates marshal errors", func(t *testing.T) {
		_, err := canonicalJSON(failingJSONMarshaler{})
		if err == nil || !strings.Contains(err.Error(), "boom") {
			t.Fatalf("canonicalJSON() error = %v, want marshal error", err)
		}
	})

	t.Run("canonical JSON rejects invalid JSON from marshaler", func(t *testing.T) {
		_, err := canonicalJSON(invalidJSONMarshaler{})
		if err == nil {
			t.Fatal("canonicalJSON() error = nil, want decoder failure")
		}
	})

	t.Run("canonical JSON propagates append failure", func(t *testing.T) {
		restore := patchJSONMarshal(func(v any) ([]byte, error) {
			if s, ok := v.(string); ok && s == "boom-key" {
				return nil, fmt.Errorf("append boom")
			}
			return json.Marshal(v)
		})
		defer restore()

		_, err := canonicalJSON(map[string]any{"boom-key": 1})
		if err == nil || !strings.Contains(err.Error(), "append boom") {
			t.Fatalf("canonicalJSON() error = %v, want append failure", err)
		}
	})
}

func TestAppendCanonicalMarshalFailures(t *testing.T) {
	tests := []struct {
		name  string
		value any
		match func(v any) bool
	}{
		{
			name:  "string",
			value: "boom-string",
			match: func(v any) bool { s, ok := v.(string); return ok && s == "boom-string" },
		},
		{
			name:  "float64",
			value: float64(1.5),
			match: func(v any) bool { f, ok := v.(float64); return ok && f == 1.5 },
		},
		{
			name:  "default",
			value: 7,
			match: func(v any) bool { i, ok := v.(int); return ok && i == 7 },
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			restore := patchJSONMarshal(func(v any) ([]byte, error) {
				if tt.match(v) {
					return nil, fmt.Errorf("marshal boom")
				}
				return json.Marshal(v)
			})
			defer restore()

			var buf bytes.Buffer
			err := appendCanonical(&buf, tt.value)
			if err == nil || !strings.Contains(err.Error(), "marshal boom") {
				t.Fatalf("appendCanonical() error = %v, want marshal failure", err)
			}
		})
	}
}

func TestHashConfig_PublicAPI(t *testing.T) {
	t.Parallel()

	cfgA := config.Defaults()
	cfgB := config.Defaults()

	hashA, err := HashConfig(cfgA)
	if err != nil {
		t.Fatalf("HashConfig(cfgA): %v", err)
	}
	hashB, err := HashConfig(cfgB)
	if err != nil {
		t.Fatalf("HashConfig(cfgB): %v", err)
	}

	if hashA != hashB {
		t.Fatalf("identical configs produce different hashes: %s != %s", hashA, hashB)
	}

	// Different config should produce different hash.
	cfgC := config.Defaults()
	cfgC.Mode = "strict"
	hashC, err := HashConfig(cfgC)
	if err != nil {
		t.Fatalf("HashConfig(cfgC): %v", err)
	}
	if hashA == hashC {
		t.Fatal("different configs should produce different hashes")
	}

	// Hash should be a 64-char hex string (SHA-256).
	if len(hashA) != 64 {
		t.Errorf("hash length = %d, want 64", len(hashA))
	}
}

func TestHashConfigDeterministic(t *testing.T) {
	cfgA := config.Defaults()
	cfgB := config.Defaults()

	hashA, err := hashConfig(cfgA)
	if err != nil {
		t.Fatalf("hashConfig(cfgA): %v", err)
	}
	hashB, err := hashConfig(cfgB)
	if err != nil {
		t.Fatalf("hashConfig(cfgB): %v", err)
	}

	if hashA != hashB {
		t.Fatalf("hashConfig mismatch: %s != %s", hashA, hashB)
	}
}

func testEvidenceBundle() EvidenceBundle {
	lastReceipt := time.Date(2026, time.April, 11, 17, 40, 0, 0, time.UTC)

	return EvidenceBundle{
		Discover: DiscoverEvidence{
			TotalClients:      1,
			TotalServers:      2,
			ProtectedPipelock: 1,
			ProtectedOther:    0,
			Unprotected:       1,
			Unknown:           0,
			HighRisk:          0,
			ParseErrors:       0,
		},
		VerifyInstall: VerifyInstallEvidence{
			FlightRecorderActive: true,
			ReceiptCount:         2,
			Proxying:             true,
		},
		Simulate: audit.SimulateResult{
			Total:       2,
			Passed:      2,
			Failed:      0,
			KnownLimits: 0,
			Percentage:  100,
			Grade:       "A",
			Mode:        config.ModeBalanced,
			Scenarios: []audit.ScenarioResult{
				{Name: "scenario-a", Category: "DLP Exfiltration", Detected: true},
				{Name: "scenario-b", Category: "Prompt Injection", Detected: true, Detail: "matched"},
			},
		},
		FlightRecorder: FlightRecorderCounts{
			ReceiptCount:  2,
			LastReceiptAt: &lastReceipt,
			ScannerVerdict: map[string]VerdictCount{
				"zeta":  {Warn: 1},
				"alpha": {Allow: 1, Block: 2},
			},
		},
	}
}

func bundlePtr(bundle EvidenceBundle) *EvidenceBundle {
	return &bundle
}

func patchCanonicalize(fn func(any) ([]byte, error)) func() {
	original := canonicalize
	canonicalize = fn
	return func() { canonicalize = original }
}

func patchJSONMarshal(fn func(any) ([]byte, error)) func() {
	original := jsonMarshal
	jsonMarshal = fn
	return func() { jsonMarshal = original }
}

func patchUserHomeDir(fn func() (string, error)) func() {
	original := userHomeDir
	userHomeDir = fn
	return func() { userHomeDir = original }
}

func patchReadRecorderFile(fn func(string) ([]recorder.Entry, error)) func() {
	original := readRecorderFile
	readRecorderFile = fn
	return func() { readRecorderFile = original }
}

func resignCapsule(t *testing.T, capsule *Capsule, priv ed25519.PrivateKey) string {
	t.Helper()

	payload, err := capsule.signableJSON()
	if err != nil {
		t.Fatalf("signableJSON(): %v", err)
	}
	return hexEncode(ed25519.Sign(priv, payload))
}

func createTestReceipt(t *testing.T, dir string, priv ed25519.PrivateKey) {
	t.Helper()

	rec, err := recorder.New(recorder.Config{
		Enabled:         true,
		Dir:             dir,
		SignCheckpoints: true,
	}, nil, priv)
	if err != nil {
		t.Fatalf("recorder.New(): %v", err)
	}
	t.Cleanup(func() {
		if err := rec.Close(); err != nil {
			t.Fatalf("rec.Close(): %v", err)
		}
	})

	emitter := receipt.NewEmitter(receipt.EmitterConfig{
		Recorder:   rec,
		PrivKey:    priv,
		ConfigHash: "cfg-hash",
	})
	if emitter == nil {
		t.Fatal("receipt.NewEmitter() returned nil")
	}

	if err := emitter.Emit(receipt.EmitOpts{
		ActionID:  "action-1",
		Verdict:   config.ActionBlock,
		Layer:     "dlp",
		Transport: "forward",
		Method:    "GET",
		Target:    "https://example.com",
		RequestID: "req-1",
	}); err != nil {
		t.Fatalf("emitter.Emit(): %v", err)
	}

	if err := rec.Close(); err != nil {
		t.Fatalf("rec.Close(): %v", err)
	}
}

func hexEncode(b []byte) string {
	return hex.EncodeToString(b)
}

type failingJSONMarshaler struct{}

func (failingJSONMarshaler) MarshalJSON() ([]byte, error) {
	return nil, fmt.Errorf("boom")
}

type invalidJSONMarshaler struct{}

func (invalidJSONMarshaler) MarshalJSON() ([]byte, error) {
	return []byte("{"), nil
}

func TestCapsule_DisallowUnknownFields_TopLevel(t *testing.T) {
	raw := []byte(`{"schema_version":"1","INJECTED":"x","config_hash":"a","generated_at":"2026-04-16T00:00:00Z","expires_at":"2026-05-16T00:00:00Z","tool_version":"t","evidence":{"discover":{},"verify_install":{},"simulate":{},"flight_recorder":{}},"signature":"de","signer_key_id":"ca"}`)
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var c Capsule
	if err := dec.Decode(&c); err == nil {
		t.Fatal("expected error for unknown top-level field INJECTED")
	}
}

func TestCapsule_DisallowUnknownFields_Nested(t *testing.T) {
	raw := []byte(`{"schema_version":"1","config_hash":"a","generated_at":"2026-04-16T00:00:00Z","expires_at":"2026-05-16T00:00:00Z","tool_version":"t","evidence":{"discover":{},"verify_install":{},"simulate":{},"flight_recorder":{},"tampered":true},"signature":"de","signer_key_id":"ca"}`)
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var c Capsule
	if err := dec.Decode(&c); err == nil {
		t.Fatal("expected error for unknown nested field evidence.tampered")
	}
}

func TestCapsule_UnmarshalJSONRejectsTrailingPayload(t *testing.T) {
	raw := []byte(`{"schema_version":"1","config_hash":"a","generated_at":"2026-04-16T00:00:00Z","expires_at":"2026-05-16T00:00:00Z","tool_version":"t","evidence":{"discover":{},"verify_install":{},"simulate":{},"flight_recorder":{}},"signature":"de","signer_key_id":"ca"}{"tampered":true}`)
	var c Capsule
	if err := json.Unmarshal(raw, &c); err == nil {
		t.Fatal("expected error for trailing JSON payload")
	}
}

func TestCapsule_UnmarshalJSONRejectsDuplicateMembers(t *testing.T) {
	raw := []byte(`{"schema_version":"1","schema_version":"0","config_hash":"a","generated_at":"2026-04-16T00:00:00Z","expires_at":"2026-05-16T00:00:00Z","tool_version":"t","evidence":{"discover":{},"verify_install":{},"simulate":{},"flight_recorder":{}},"signature":"de","signer_key_id":"ca"}`)
	var capsule Capsule
	if err := json.Unmarshal(raw, &capsule); err == nil {
		t.Fatal("expected error for duplicate schema_version")
	}
}

func goldenCapsule() *Capsule {
	return &Capsule{
		SchemaVersion: "1",
		GeneratedAt:   time.Date(2026, time.April, 11, 17, 45, 0, 0, time.UTC),
		ExpiresAt:     time.Date(2026, time.May, 11, 17, 45, 0, 0, time.UTC),
		ToolVersion:   "0.0.0-dev.unknown",
		ConfigHash:    "abc123",
		Evidence:      testEvidenceBundle(),
		Signature:     strings.Repeat("d", 128),
		SignerKeyID:   strings.Repeat("f", 64),
	}
}

func TestRenderProofMarkdown_Golden(t *testing.T) {
	t.Parallel()

	got := RenderProofMarkdown(goldenCapsule())
	want := `# Pipelock Posture Proof

- Schema version: ` + "`1`" + `
- Tool version: ` + "`0.0.0-dev.unknown`" + `
- Generated at: 2026-04-11T17:45:00Z
- Expires at: 2026-05-11T17:45:00Z
- Config hash: ` + "`abc123`" + `
- Signer key ID: ` + "`ffffffffffffffff…`" + `
- Signature: ` + "`dddddddddddddddd…`" + `

## Discover

- Clients: 1
- Servers: 2
- Protected (pipelock): 1
- Protected (other): 0
- Unprotected: 1
- Unknown: 0
- High risk: 0
- Parse errors: 0

## Verify install

- Flight recorder active: true
- Proxying: true
- Receipt count: 2

## Simulate

- Mode: balanced
- Grade: A  (100%)
- Passed: 2 / 2
- Failed: 0
- Known limitations: 0

## Flight recorder

- Receipt count: 2
- Last receipt at: 2026-04-11T17:40:00Z

| Scanner | Allow | Block | Warn |
| --- | ---: | ---: | ---: |
| alpha | 1 | 2 | 0 |
| zeta | 0 | 0 | 1 |
`
	if got != want {
		t.Fatalf("markdown mismatch:\n--- want ---\n%s\n--- got ---\n%s", want, got)
	}
}

func TestRenderProofMarkdown_NilSafe(t *testing.T) {
	t.Parallel()
	got := RenderProofMarkdown(nil)
	if got == "" {
		t.Fatal("RenderProofMarkdown(nil) = empty string; want explicit no-evidence stub to prevent silent display-vs-reality drift")
	}
	if !strings.Contains(got, "Pipelock Posture Proof") {
		t.Fatalf("RenderProofMarkdown(nil) = %q, want stub with proof header", got)
	}
	if !strings.Contains(got, "No evidence capsule available") {
		t.Fatalf("RenderProofMarkdown(nil) = %q, want explicit no-evidence marker", got)
	}
}

func TestRenderProofMarkdown_NoLastReceiptOrScenarios(t *testing.T) {
	t.Parallel()
	c := goldenCapsule()
	c.Evidence.FlightRecorder.LastReceiptAt = nil
	c.Evidence.FlightRecorder.ScannerVerdict = nil
	c.Evidence.Simulate.Total = 0

	got := RenderProofMarkdown(c)
	if !strings.Contains(got, "Last receipt at: (none recorded)") {
		t.Errorf("expected (none recorded) marker, got:\n%s", got)
	}
	if !strings.Contains(got, "No scenarios executed.") {
		t.Errorf("expected scenarios fallback line, got:\n%s", got)
	}
	if strings.Contains(got, "| Scanner |") {
		t.Errorf("scanner verdict table should be omitted when empty, got:\n%s", got)
	}
}

func TestWriteProofMarkdown(t *testing.T) {
	t.Parallel()

	outDir := filepath.Join(t.TempDir(), "posture")
	path, err := WriteProofMarkdown(outDir, goldenCapsule())
	if err != nil {
		t.Fatalf("WriteProofMarkdown(): %v", err)
	}
	if path != filepath.Join(outDir, ProofMarkdownFilename) {
		t.Fatalf("WriteProofMarkdown path = %s, want %s", path, filepath.Join(outDir, ProofMarkdownFilename))
	}

	data, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		t.Fatalf("os.ReadFile(): %v", err)
	}
	if !bytes.Contains(data, []byte("# Pipelock Posture Proof")) {
		t.Fatalf("proof.md missing header, got: %s", data)
	}

	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("os.Stat(): %v", err)
	}
	if mode := info.Mode().Perm(); mode != 0o600 {
		t.Errorf("proof.md mode = %v, want 0o600", mode)
	}
}

func TestWriteProofMarkdown_NilCapsule(t *testing.T) {
	t.Parallel()
	_, err := WriteProofMarkdown(t.TempDir(), nil)
	if err == nil || !strings.Contains(err.Error(), "capsule is required") {
		t.Fatalf("WriteProofMarkdown(nil) error = %v, want capsule required", err)
	}
}

// TestCollectDiscoverEvidenceIncludesClaudeConfigDir proves the signed capsule
// counts servers under the current user's CLAUDE_CONFIG_DIR, matching what
// pipelock discover reports for that user.
func TestCollectDiscoverEvidenceIncludesClaudeConfigDir(t *testing.T) {
	home := t.TempDir()
	defer patchUserHomeDir(func() (string, error) { return home, nil })()
	altDir := t.TempDir()
	content := `{"mcpServers":{"alt":{"command":"node","args":["alt.js"]}}}`
	if err := os.WriteFile(filepath.Join(altDir, ".claude.json"), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CLAUDE_CONFIG_DIR", altDir)

	evidence, err := collectDiscoverEvidence()
	if err != nil {
		t.Fatal(err)
	}
	if evidence.TotalServers != 1 {
		t.Fatalf("capsule discover evidence = %+v, want the 1 server under CLAUDE_CONFIG_DIR", evidence)
	}
}

// TestCollectDiscoverEvidenceIncludesCodexHome proves the signed capsule
// counts servers under the current user's CODEX_HOME, where Codex reads and
// writes its MCP servers in place of ~/.codex.
func TestCollectDiscoverEvidenceIncludesCodexHome(t *testing.T) {
	home := t.TempDir()
	defer patchUserHomeDir(func() (string, error) { return home, nil })()
	altDir := t.TempDir()
	content := "[mcp_servers.alt]\ncommand = 'node'\nargs = ['alt.js']\n"
	if err := os.WriteFile(filepath.Join(altDir, "config.toml"), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CODEX_HOME", altDir)

	evidence, err := collectDiscoverEvidence()
	if err != nil {
		t.Fatal(err)
	}
	if evidence.TotalServers != 1 || evidence.Unprotected != 1 {
		t.Fatalf("capsule discover evidence = %+v, want the 1 unprotected server under CODEX_HOME", evidence)
	}
}

func TestCollectDiscoverEvidenceUnconfirmedIsUnknown(t *testing.T) {
	for _, scope := range []string{"user", "project"} {
		t.Run(scope, func(t *testing.T) {
			home, project := t.TempDir(), t.TempDir()
			t.Chdir(project)
			defer patchUserHomeDir(func() (string, error) { return home, nil })()
			t.Setenv("CODEX_HOME", "")
			t.Setenv("CLAUDE_CONFIG_DIR", "")
			self, err := os.Executable()
			if err != nil {
				t.Fatal(err)
			}
			content := fmt.Sprintf(`{"mcpServers":{"probe":{"command":%q,"args":["mcp","proxy","--","child"]}}}`, self)
			path := filepath.Join(home, ".claude.json")
			if scope == "project" {
				path = filepath.Join(project, ".grok", "config.toml")
				content = fmt.Sprintf("[mcp_servers.probe]\ncommand=%q\nargs=['mcp','proxy','--','child']\n", self)
				if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
			evidence, err := collectDiscoverEvidence()
			if err != nil {
				t.Fatal(err)
			}
			if evidence.TotalServers != 1 || evidence.Unknown != 1 || evidence.ProtectedPipelock != 0 {
				t.Fatalf("evidence = %+v", evidence)
			}
			if got := computeCleanlinessPct(evidence); got != 50 {
				t.Fatalf("cleanliness = %d, want 50", got)
			}
			failures, _ := evaluatePolicyAt(PolicyStrict, EvidenceBundle{Discover: evidence}, VerifyOpts{}, time.Now())
			found := false
			for _, failure := range failures {
				if failure.Rule == ruleUnknownServers {
					found = true
				}
			}
			if !found {
				t.Fatalf("strict policy accepted unconfirmed evidence: %+v", failures)
			}
		})
	}
}

// Published verifiers reject unknown fields, so the signed evidence must keep
// its shape while the rendered proof still says the wording checks didn't run.
func TestSimulateEvidenceWithWordingOff(t *testing.T) {
	off := false
	cfg := config.Defaults()
	cfg.Internal = nil
	cfg.PromptInjectionDetection = &config.PromptInjectionDetection{Enabled: &off}
	evidence, err := collectSimulateEvidence(cfg)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(evidence)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		t.Fatal(err)
	}
	got := slices.Sorted(maps.Keys(fields))
	want := []string{"failed", "grade", "known_limitations", "mode", "passed", "percentage", "scenarios", "total"}
	if !slices.Equal(got, want) {
		t.Errorf("signed simulate fields = %v, want %v", got, want)
	}
	if proof := RenderProofMarkdown(&Capsule{Evidence: EvidenceBundle{Simulate: evidence}}); !strings.Contains(proof, "No Prompt Injection or Tool Poisoning scenarios in the recorded results") {
		t.Errorf("the proof doesn't disclose the skipped checks:\n%s", proof)
	}
}
