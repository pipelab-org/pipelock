// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/receipt"

	"github.com/luckyPipewrench/pipelock/internal/testexec"
)

func TestReleaseVerifierFixtureMain(t *testing.T) {
	var stderr bytes.Buffer
	outDir := filepath.Join(t.TempDir(), "fixture")
	if code := releaseVerifierFixtureMain([]string{"--out-dir", outDir}, &stderr); code != 0 {
		t.Fatalf("successful CLI exit = %d, stderr = %q", code, stderr.String())
	}
	for _, name := range []string{receiptFileName, tamperedFileName, signatureTamperedFileName, keyFileName} {
		if _, err := os.Stat(filepath.Join(outDir, name)); err != nil {
			t.Fatalf("stat %s: %v", name, err)
		}
	}

	stderr.Reset()
	if code := releaseVerifierFixtureMain(nil, &stderr); code != 2 {
		t.Fatalf("missing argument exit = %d, want 2", code)
	}
	if !strings.Contains(stderr.String(), "--out-dir is required") {
		t.Fatalf("missing argument stderr = %q", stderr.String())
	}
}

func TestRunReleaseVerifierFixtureRejectsInvalidArgumentsAndPaths(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want string
	}{
		{name: "unknown flag", args: []string{"--unknown"}, want: "parse arguments"},
		{name: "blank output", args: []string{"--out-dir", "  "}, want: "--out-dir is required"},
		{name: "positional", args: []string{"--out-dir", t.TempDir(), "extra"}, want: "unexpected positional arguments"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := runReleaseVerifierFixture(test.args)
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("runReleaseVerifierFixture() error = %v, want %q", err, test.want)
			}
		})
	}

	parent := t.TempDir()
	blocker := filepath.Join(parent, "blocker")
	if err := os.WriteFile(blocker, []byte("not a directory"), 0o600); err != nil {
		t.Fatalf("write blocker: %v", err)
	}
	err := runReleaseVerifierFixture([]string{"--out-dir", filepath.Join(blocker, "child")})
	if err == nil || !strings.Contains(err.Error(), "create output directory") {
		t.Fatalf("blocked output error = %v", err)
	}

	outDir := t.TempDir()
	if err := os.Mkdir(filepath.Join(outDir, receiptFileName), 0o750); err != nil {
		t.Fatalf("create receipt blocker: %v", err)
	}
	err = runReleaseVerifierFixture([]string{"--out-dir", outDir})
	if err == nil || !strings.Contains(err.Error(), "write fixture: write receipt") {
		t.Fatalf("wrapped write error = %v", err)
	}
}

func TestWriteFixtureReportsProducerFailures(t *testing.T) {
	originalGenerate := generateSigningKey
	originalSign := signReceipt
	originalMarshal := marshalReceipt
	t.Cleanup(func() {
		generateSigningKey = originalGenerate
		signReceipt = originalSign
		marshalReceipt = originalMarshal
	})

	generateSigningKey = func(io.Reader) (ed25519.PublicKey, ed25519.PrivateKey, error) {
		return nil, nil, errors.New("random source blocked")
	}
	if err := writeFixture(t.TempDir()); err == nil || !strings.Contains(err.Error(), "generate signing key") {
		t.Fatalf("generate error = %v", err)
	}
	generateSigningKey = originalGenerate

	signReceipt = func(receipt.ActionRecord, ed25519.PrivateKey) (receipt.Receipt, error) {
		return receipt.Receipt{}, errors.New("sign blocked")
	}
	if err := writeFixture(t.TempDir()); err == nil || !strings.Contains(err.Error(), "sign receipt") {
		t.Fatalf("sign error = %v", err)
	}
	signReceipt = originalSign

	marshalReceipt = func(receipt.Receipt) ([]byte, error) {
		return nil, errors.New("marshal blocked")
	}
	if err := writeFixture(t.TempDir()); err == nil || !strings.Contains(err.Error(), "marshal receipt") {
		t.Fatalf("marshal error = %v", err)
	}
	marshalReceipt = func(receipt.Receipt) ([]byte, error) { return []byte("{}"), nil }
	if err := writeFixture(t.TempDir()); err == nil || !strings.Contains(err.Error(), "replace signed target") {
		t.Fatalf("replacement error = %v", err)
	}
}

func TestWriteFixtureReportsEachOutputFailure(t *testing.T) {
	tests := []struct {
		name    string
		blocker string
		want    string
	}{
		{name: "receipt", blocker: receiptFileName, want: "write receipt"},
		{name: "tampered receipt", blocker: tamperedFileName, want: "write tampered receipt"},
		{name: "signature-tampered receipt", blocker: signatureTamperedFileName, want: "write signature-tampered receipt"},
		{name: "public key", blocker: keyFileName, want: "write public key"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			outDir := t.TempDir()
			if err := os.Mkdir(filepath.Join(outDir, test.blocker), 0o750); err != nil {
				t.Fatalf("create output blocker: %v", err)
			}
			err := writeFixture(outDir)
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("writeFixture() error = %v, want %q", err, test.want)
			}
		})
	}
}

func TestWriteFixtureProducesSignedReceiptAndTamperedRejection(t *testing.T) {
	dir := t.TempDir()
	if err := writeFixture(dir); err != nil {
		t.Fatalf("writeFixture() error = %v", err)
	}

	key, err := os.ReadFile(filepath.Join(dir, keyFileName)) // #nosec G304 -- fixed fixture name under t.TempDir.
	if err != nil {
		t.Fatalf("read public key: %v", err)
	}
	publicKey := strings.TrimSpace(string(key))
	if _, err := hex.DecodeString(publicKey); err != nil {
		t.Fatalf("fixture public key is not hex: %v", err)
	}

	validRaw, err := os.ReadFile(filepath.Join(dir, receiptFileName)) // #nosec G304 -- fixed fixture name under t.TempDir.
	if err != nil {
		t.Fatalf("read valid receipt: %v", err)
	}
	valid, err := receipt.Unmarshal(validRaw)
	if err != nil {
		t.Fatalf("unmarshal valid receipt: %v", err)
	}
	if err := receipt.VerifyWithKey(valid, publicKey); err != nil {
		t.Fatalf("valid fixture receipt did not verify: %v", err)
	}

	tamperedRaw, err := os.ReadFile(filepath.Join(dir, tamperedFileName)) // #nosec G304 -- fixed fixture name under t.TempDir.
	if err != nil {
		t.Fatalf("read tampered receipt: %v", err)
	}
	tampered, err := receipt.Unmarshal(tamperedRaw)
	if err != nil {
		t.Fatalf("unmarshal tampered receipt: %v", err)
	}
	if err := receipt.VerifyWithKey(tampered, publicKey); err == nil {
		t.Fatal("tampered fixture receipt verified")
	}

	signatureTamperedRaw, err := os.ReadFile(filepath.Join(dir, signatureTamperedFileName)) // #nosec G304 -- fixed fixture name under t.TempDir.
	if err != nil {
		t.Fatalf("read signature-tampered receipt: %v", err)
	}
	signatureTampered, err := receipt.Unmarshal(signatureTamperedRaw)
	if err != nil {
		t.Fatalf("unmarshal signature-tampered receipt: %v", err)
	}
	if !reflect.DeepEqual(signatureTampered.ActionRecord, valid.ActionRecord) {
		t.Fatal("signature tamper changed the signed payload")
	}
	if err := receipt.VerifyWithKey(signatureTampered, publicKey); err == nil {
		t.Fatal("signature-tampered fixture receipt verified")
	}
}

func TestReleaseVerifierInventoryRejectsTrailingDuplicate(t *testing.T) {
	root := stageReleaseVerifierInventoryTest(t)
	inventoryPath := filepath.Join(root, "release", "verifier-installers.json")
	raw, err := os.ReadFile(inventoryPath) // #nosec G304 -- fixed inventory path under t.TempDir.
	if err != nil {
		t.Fatalf("read staged inventory: %v", err)
	}
	var inventory struct {
		SchemaVersion  int                      `json:"schema_version"`
		ReleaseBlocked bool                     `json:"release_blocked"`
		Verifiers      []map[string]interface{} `json:"verifiers"`
	}
	if err := json.Unmarshal(raw, &inventory); err != nil {
		t.Fatalf("decode staged inventory: %v", err)
	}
	inventory.Verifiers = append(inventory.Verifiers, inventory.Verifiers[0])
	raw, err = json.Marshal(inventory)
	if err != nil {
		t.Fatalf("encode duplicate inventory: %v", err)
	}
	if err := os.WriteFile(inventoryPath, raw, 0o600); err != nil {
		t.Fatalf("write duplicate inventory: %v", err)
	}

	output, err := runReleaseVerifierInventory(t, root)
	if err == nil {
		t.Fatalf("duplicate inventory passed:\n%s", output)
	}
	if !strings.Contains(output, "incomplete or duplicate verifier inventory entry") ||
		!strings.Contains(output, "verifier inventory validation failed") {
		t.Fatalf("duplicate inventory error = %q", output)
	}
}

func TestReleaseVerifierInventoryAcceptsCompleteInventory(t *testing.T) {
	root := stageReleaseVerifierInventoryTest(t)
	output, err := runReleaseVerifierInventory(t, root)
	if err != nil {
		t.Fatalf("complete inventory failed: %v\n%s", err, output)
	}
	for _, language := range []string{"Go", "TypeScript", "Rust", "Python"} {
		if !strings.Contains(output, language) {
			t.Errorf("inventory output missing %s: %q", language, output)
		}
	}
}

func TestReleaseVerifierInventoryRejectsPackageSubstitution(t *testing.T) {
	root := stageReleaseVerifierInventoryTest(t)
	inventoryPath := filepath.Join(root, "release", "verifier-installers.json")
	raw, err := os.ReadFile(inventoryPath) // #nosec G304 -- fixed inventory path under t.TempDir.
	if err != nil {
		t.Fatalf("read staged inventory: %v", err)
	}
	var inventory struct {
		SchemaVersion  int                      `json:"schema_version"`
		ReleaseBlocked bool                     `json:"release_blocked"`
		Verifiers      []map[string]interface{} `json:"verifiers"`
	}
	if err := json.Unmarshal(raw, &inventory); err != nil {
		t.Fatalf("decode staged inventory: %v", err)
	}
	for _, verifier := range inventory.Verifiers {
		if verifier["language"] == "TypeScript" {
			verifier["package"] = "@vendor/lookalike"
		}
	}
	raw, err = json.Marshal(inventory)
	if err != nil {
		t.Fatalf("encode substituted inventory: %v", err)
	}
	if err := os.WriteFile(inventoryPath, raw, 0o600); err != nil {
		t.Fatalf("write substituted inventory: %v", err)
	}

	output, err := runReleaseVerifierInventory(t, root)
	if err == nil {
		t.Fatalf("substituted package passed:\n%s", output)
	}
	if !strings.Contains(output, "unexpected TypeScript verifier publication contract") {
		t.Fatalf("substitution error = %q", output)
	}
}

func TestReleaseVerifierInventoryRejectsSourceVersionDrift(t *testing.T) {
	root := stageReleaseVerifierInventoryTest(t)
	manifestPath := filepath.Join(root, "sdk", "verifiers", "ts", "package.json")
	raw, err := os.ReadFile(manifestPath) // #nosec G304 -- fixed manifest path under t.TempDir.
	if err != nil {
		t.Fatalf("read staged manifest: %v", err)
	}
	var manifest map[string]interface{}
	if err := json.Unmarshal(raw, &manifest); err != nil {
		t.Fatalf("decode staged manifest: %v", err)
	}
	manifest["version"] = "9.9.9"
	raw, err = json.Marshal(manifest)
	if err != nil {
		t.Fatalf("encode drifted manifest: %v", err)
	}
	if err := os.WriteFile(manifestPath, raw, 0o600); err != nil {
		t.Fatalf("write drifted manifest: %v", err)
	}

	output, err := runReleaseVerifierInventory(t, root)
	if err == nil {
		t.Fatalf("source version drift passed:\n%s", output)
	}
	if !strings.Contains(output, "source manifests declare") {
		t.Fatalf("source drift error = %q", output)
	}
}

func TestReleaseVerifierInventoryRejectsLockRootDriftWithPythonOptimize(t *testing.T) {
	root := stageReleaseVerifierInventoryTest(t)
	lockPath := filepath.Join(root, "sdk", "verifiers", "ts", "package-lock.json")
	raw, err := os.ReadFile(lockPath) // #nosec G304 -- fixed lockfile path under t.TempDir.
	if err != nil {
		t.Fatalf("read staged lockfile: %v", err)
	}
	var lock map[string]interface{}
	if err := json.Unmarshal(raw, &lock); err != nil {
		t.Fatalf("decode staged lockfile: %v", err)
	}
	packages, ok := lock["packages"].(map[string]interface{})
	if !ok {
		t.Fatal("staged lockfile packages is not an object")
	}
	rootPackage, ok := packages[""].(map[string]interface{})
	if !ok {
		t.Fatal("staged lockfile root package is not an object")
	}
	rootPackage["version"] = "9.9.9"
	raw, err = json.Marshal(lock)
	if err != nil {
		t.Fatalf("encode drifted lockfile: %v", err)
	}
	if err := os.WriteFile(lockPath, raw, 0o600); err != nil {
		t.Fatalf("write drifted lockfile: %v", err)
	}

	command := exec.CommandContext(t.Context(), "bash", filepath.Join(root, "scripts", "release-verifier-install-gate.sh"), // #nosec G204 -- executes the checked-in script copied under t.TempDir.
		"--tag", "v3.4.0", "--inventory-only")
	command.Env = append(os.Environ(), "PYTHONOPTIMIZE=1")
	output, err := command.CombinedOutput()
	if err == nil {
		t.Fatalf("lockfile root drift passed with Python optimization enabled:\n%s", output)
	}
	if !strings.Contains(string(output), "package-lock root version mismatch") {
		t.Fatalf("lockfile drift error = %q", output)
	}
}

// rewriteStagedVerifierInventory rewrites the staged inventory through its JSON
// structure. A fixture must set the state it asserts on rather than inheriting
// whatever the real release currently holds, because the real file legitimately
// changes across a release cycle.
func rewriteStagedVerifierInventory(t *testing.T, root string, apply func(inventory map[string]interface{})) {
	t.Helper()
	inventoryPath := filepath.Join(root, "release", "verifier-installers.json")
	raw, err := os.ReadFile(inventoryPath) // #nosec G304 -- fixed inventory path under t.TempDir.
	if err != nil {
		t.Fatalf("read staged inventory: %v", err)
	}
	var inventory map[string]interface{}
	if err := json.Unmarshal(raw, &inventory); err != nil {
		t.Fatalf("decode staged inventory: %v", err)
	}
	apply(inventory)
	raw, err = json.Marshal(inventory)
	if err != nil {
		t.Fatalf("encode staged inventory: %v", err)
	}
	if err := os.WriteFile(inventoryPath, raw, 0o600); err != nil {
		t.Fatalf("write staged inventory: %v", err)
	}
}

// setStagedVerifierSourceCommits pins the named languages' publisher source
// commit. It fails when a named language is absent so a renamed or removed entry
// surfaces as a test failure instead of leaving the fixture asserting nothing.
func setStagedVerifierSourceCommits(t *testing.T, inventory map[string]interface{}, commit string, languages ...string) {
	t.Helper()
	entries, ok := inventory["verifiers"].([]interface{})
	if !ok {
		t.Fatal("staged inventory has no verifiers array")
	}
	for _, language := range languages {
		found := false
		for _, entry := range entries {
			record, ok := entry.(map[string]interface{})
			if !ok || record["language"] != language {
				continue
			}
			publisher, ok := record["publisher"].(map[string]interface{})
			if !ok {
				t.Fatalf("%s entry has no publisher object", language)
			}
			publisher["source_commit"] = commit
			found = true
		}
		if !found {
			t.Fatalf("staged inventory has no %s verifier entry", language)
		}
	}
}

func stagedVerifierSourceRef(t *testing.T, root, language string) string {
	t.Helper()
	inventoryPath := filepath.Join(root, "release", "verifier-installers.json")
	raw, err := os.ReadFile(inventoryPath) // #nosec G304 -- fixed inventory path under t.TempDir.
	if err != nil {
		t.Fatalf("read staged inventory: %v", err)
	}
	var inventory struct {
		Verifiers []struct {
			Language  string `json:"language"`
			Publisher struct {
				SourceRef string `json:"source_ref"`
			} `json:"publisher"`
		} `json:"verifiers"`
	}
	if err := json.Unmarshal(raw, &inventory); err != nil {
		t.Fatalf("decode staged inventory: %v", err)
	}
	for _, verifier := range inventory.Verifiers {
		if verifier.Language == language {
			if verifier.Publisher.SourceRef == "" {
				t.Fatalf("staged %s verifier has no publisher source_ref", language)
			}
			return verifier.Publisher.SourceRef
		}
	}
	t.Fatalf("staged inventory has no %s verifier entry", language)
	return ""
}

func TestReleaseVerifierInstallGateRejectsMissingVerifierTag(t *testing.T) {
	root := stageReleaseVerifierInventoryTest(t)
	inventoryPath := filepath.Join(root, "release", "verifier-installers.json")
	raw, err := os.ReadFile(inventoryPath) // #nosec G304 -- fixed inventory path under t.TempDir.
	if err != nil {
		t.Fatalf("read staged inventory: %v", err)
	}
	var inventory map[string]interface{}
	if err := json.Unmarshal(raw, &inventory); err != nil {
		t.Fatalf("decode staged inventory: %v", err)
	}
	inventory["release_blocked"] = false
	raw, err = json.Marshal(inventory)
	if err != nil {
		t.Fatalf("encode staged inventory: %v", err)
	}
	if err := os.WriteFile(inventoryPath, raw, 0o600); err != nil {
		t.Fatalf("write staged inventory: %v", err)
	}
	command := exec.CommandContext(t.Context(), "bash", filepath.Join(root, "scripts", "release-verifier-install-gate.sh"), // #nosec G204 -- executes the checked-in script copied under t.TempDir.
		"--tag", "v3.4.0")
	output, err := command.CombinedOutput()
	if err == nil {
		t.Fatalf("missing verifier tag passed:\n%s", output)
	}
	if !strings.Contains(string(output), "required verifier release tag is missing") {
		t.Fatalf("missing tag error = %q", output)
	}
}

func TestReleaseVerifierInstallGateHonorsExplicitReleaseBlock(t *testing.T) {
	root := stageReleaseVerifierInventoryTest(t)
	// Set the flag this test is named for instead of depending on the real
	// inventory still carrying it. Once a release records its published digests
	// and unblocks, an inventory staged verbatim reaches a different refusal and
	// this test stops exercising the release block at all.
	rewriteStagedVerifierInventory(t, root, func(inventory map[string]interface{}) {
		inventory["release_blocked"] = true
	})
	command := exec.CommandContext(t.Context(), "bash", filepath.Join(root, "scripts", "release-verifier-install-gate.sh"), // #nosec G204 -- executes the checked-in script copied under t.TempDir.
		"--tag", "v3.4.0")
	output, err := command.CombinedOutput()
	if err == nil {
		t.Fatalf("explicitly blocked release passed:\n%s", output)
	}
	if !strings.Contains(string(output), "release is explicitly blocked") {
		t.Fatalf("release block error = %q", output)
	}
}

func TestReleaseVerifierInstallGateRejectsPostTagSourceDrift(t *testing.T) {
	root := stageReleaseVerifierInventoryTest(t)
	gitHome := t.TempDir()
	hooksDir := filepath.Join(gitHome, "empty-hooks")
	if err := os.MkdirAll(hooksDir, 0o750); err != nil {
		t.Fatalf("create empty hooks directory: %v", err)
	}
	runGit := func(args ...string) string {
		t.Helper()
		gitArgs := append([]string{"-c", "core.hooksPath=" + hooksDir}, args...)
		command := exec.CommandContext(t.Context(), "git", gitArgs...) // #nosec G204 -- arguments are fixed by this test.
		command.Dir = root
		command.Env = append(os.Environ(),
			"HOME="+gitHome,
			"GIT_CONFIG_GLOBAL="+os.DevNull,
			"GIT_CONFIG_SYSTEM="+os.DevNull,
		)
		output, err := command.CombinedOutput()
		if err != nil {
			t.Fatalf("git %s: %v\n%s", strings.Join(args, " "), err, output)
		}
		return strings.TrimSpace(string(output))
	}

	tagCommit := runGit("rev-parse", "HEAD")
	runGit("tag", stagedVerifierSourceRef(t, root, "TypeScript"))
	// Point the inventory at this fixture's own tag commit and unblock it, so the
	// gate reaches the source-drift check. These were find-and-replace edits
	// against REPLACE_WITH_* and `"release_blocked": true`; both silently became
	// no-ops once the real release recorded its published digests, and the gate
	// then failed earlier on a commit mismatch instead.
	rewriteStagedVerifierInventory(t, root, func(inventory map[string]interface{}) {
		inventory["release_blocked"] = false
		setStagedVerifierSourceCommits(t, inventory, tagCommit, "TypeScript", "Rust")
	})
	sourcePath := filepath.Join(root, "sdk", "verifiers", "ts", "src", "types.ts")
	source, err := os.ReadFile(sourcePath) // #nosec G304 -- fixed source path under t.TempDir.
	if err != nil {
		t.Fatalf("read staged source: %v", err)
	}
	if err := os.WriteFile(sourcePath, append(source, []byte("\n// post-tag drift\n")...), 0o600); err != nil {
		t.Fatalf("write staged source drift: %v", err)
	}
	runGit("add", "release/verifier-installers.json", "sdk/verifiers/ts/src/types.ts")
	runGit("-c", "user.name=Pipelock Test", "-c", "user.email=test@pipelock.invalid", "commit", "--no-gpg-sign", "-m", "post-tag drift")

	command := exec.CommandContext(t.Context(), "bash", filepath.Join(root, "scripts", "release-verifier-install-gate.sh"), // #nosec G204 -- executes the checked-in script copied under t.TempDir.
		"--tag", "v3.4.0")
	output, err := command.CombinedOutput()
	if err == nil {
		t.Fatalf("post-tag source drift passed:\n%s", output)
	}
	if !strings.Contains(string(output), "verifier package source differs from immutable tag") {
		t.Fatalf("source drift error = %q", output)
	}
}

func TestReleaseVerifierInstallGateRejectsVerifierThatAcceptsTampering(t *testing.T) {
	root := stageReleaseVerifierInventoryTest(t)
	verifier := filepath.Join(root, "accept-all")
	if err := os.WriteFile(verifier, []byte("#!/usr/bin/env bash\nexit 0\n"), 0o700); err != nil { // #nosec G306 -- executable permission is required for this test fixture.
		t.Fatalf("write verifier: %v", err)
	}
	valid := filepath.Join(root, "valid.json")
	payloadTampered := filepath.Join(root, "payload-tampered.json")
	signatureTampered := filepath.Join(root, "signature-tampered.json")
	for _, path := range []string{valid, payloadTampered, signatureTampered} {
		if err := os.WriteFile(path, []byte("{}\n"), 0o600); err != nil {
			t.Fatalf("write receipt: %v", err)
		}
	}

	command := exec.CommandContext(t.Context(), "bash", "-c", // #nosec G204 -- command text is constant and arguments are test-owned temp paths.
		`source "$1"; verify_accepts_and_rejects Test "$2" "$3" "$4" "00" "$5"`,
		"bash", filepath.Join(root, "scripts", "release-verifier-install-gate-lib.sh"), valid, payloadTampered, signatureTampered, verifier)
	output, err := command.CombinedOutput()
	if err == nil {
		t.Fatalf("verifier that accepts tampering passed:\n%s", output)
	}
	if !strings.Contains(string(output), "ACCEPTED the payload-tampered candidate receipt") {
		t.Fatalf("tamper error = %q", output)
	}
}

func TestReleaseVerifierInstallGateRejectsTargetAllowlistingFake(t *testing.T) {
	root := stageReleaseVerifierInventoryTest(t)
	verifier := filepath.Join(root, "target-allowlist-only")
	if err := os.WriteFile(verifier, []byte("#!/usr/bin/env bash\ngrep -q api.vendor.example \"$1\"\n"), 0o700); err != nil { // #nosec G306 -- executable permission is required for this test fixture.
		t.Fatalf("write verifier: %v", err)
	}
	valid := filepath.Join(root, "valid.json")
	payloadTampered := filepath.Join(root, "payload-tampered.json")
	signatureTampered := filepath.Join(root, "signature-tampered.json")
	for path, body := range map[string]string{
		valid:             `{"target":"https://api.vendor.example","signature":"good"}`,
		payloadTampered:   `{"target":"https://tampered.vendor.example","signature":"good"}`,
		signatureTampered: `{"target":"https://api.vendor.example","signature":"bad"}`,
	} {
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatalf("write receipt: %v", err)
		}
	}

	command := exec.CommandContext(t.Context(), "bash", "-c", // #nosec G204 -- command text is constant and arguments are test-owned temp paths.
		`source "$1"; verify_accepts_and_rejects Test "$2" "$3" "$4" "00" "$5"`,
		"bash", filepath.Join(root, "scripts", "release-verifier-install-gate-lib.sh"), valid, payloadTampered, signatureTampered, verifier)
	output, err := command.CombinedOutput()
	if err == nil {
		t.Fatalf("target-allowlisting fake passed:\n%s", output)
	}
	if !strings.Contains(string(output), "ACCEPTED the signature-tampered candidate receipt") {
		t.Fatalf("signature tamper error = %q", output)
	}
}

func TestReleaseVerifierSourceDriftRequiresBase(t *testing.T) {
	root := stageReleaseVerifierInventoryTest(t)
	command := exec.CommandContext(t.Context(), "bash", filepath.Join(root, "scripts", "release-verifier-install-gate.sh"), // #nosec G204 -- executes the checked-in script copied under t.TempDir.
		"--source-drift-only")
	output, err := command.CombinedOutput()
	if err == nil || !strings.Contains(string(output), "--source-drift-only requires --base") {
		t.Fatalf("missing base error = %v, output = %q", err, output)
	}
}

func TestReleaseVerifierSourceDriftAllowsAnUnchangedTree(t *testing.T) {
	root := stageReleaseVerifierInventoryTest(t)
	base := releaseVerifierFixtureHEAD(t, root)
	output, err := runReleaseVerifierSourceDrift(t, root, base)
	if err != nil {
		t.Fatalf("unchanged tree failed: %v\n%s", err, output)
	}
}

func TestReleaseVerifierSourceDriftRejectsARustOnlyEditWithoutAVersionBump(t *testing.T) {
	root := stageReleaseVerifierInventoryTest(t)
	base := releaseVerifierFixtureHEAD(t, root)
	appendStagedFile(t, root, filepath.Join("sdk", "verifiers", "rust", "src", "main.rs"), "\n// rust-only edit\n")
	commitReleaseVerifierFixture(t, root, "sdk/verifiers/rust/src/main.rs")
	output, err := runReleaseVerifierSourceDrift(t, root, base)
	if err == nil || !strings.Contains(output, "without one new shared package version") {
		t.Fatalf("unbumped rust source edit error = %v, output = %q", err, output)
	}
}

func TestReleaseVerifierSourceDriftRejectsASourceEditWithoutAVersionBump(t *testing.T) {
	root := stageReleaseVerifierInventoryTest(t)
	base := releaseVerifierFixtureHEAD(t, root)
	appendStagedVerifierSource(t, root, "\n// sibling edit\n")
	commitReleaseVerifierFixture(t, root, "sdk/verifiers/ts/src/types.ts")
	output, err := runReleaseVerifierSourceDrift(t, root, base)
	if err == nil || !strings.Contains(output, "without one new shared package version") {
		t.Fatalf("unbumped source edit error = %v, output = %q", err, output)
	}
}

func TestReleaseVerifierSourceDriftRejectsAPendingInventoryThatDoesNotBump(t *testing.T) {
	root := stageReleaseVerifierInventoryTest(t)
	base := releaseVerifierFixtureHEAD(t, root)
	rewriteStagedVerifierInventory(t, root, func(inventory map[string]interface{}) {
		inventory["release_blocked"] = true
	})
	appendStagedVerifierSource(t, root, "\n// pending but unbumped\n")
	commitReleaseVerifierFixture(t, root, "sdk/verifiers/ts/src/types.ts", "release/verifier-installers.json")
	output, err := runReleaseVerifierSourceDrift(t, root, base)
	if err == nil || !strings.Contains(output, "without one new shared package version") {
		t.Fatalf("pending unbumped edit error = %v, output = %q", err, output)
	}
}

func TestReleaseVerifierSourceDriftRejectsABumpThatIsNotPendingPublication(t *testing.T) {
	root := stageReleaseVerifierInventoryTest(t)
	base := releaseVerifierFixtureHEAD(t, root)
	bumpStagedVerifierPackages(t, root, adjacentVerifierVersion(t, root, 1), false)
	appendStagedVerifierSource(t, root, "\n// versioned edit\n")
	commitReleaseVerifierFixture(t, root,
		"sdk/verifiers/ts/src/types.ts",
		"sdk/verifiers/ts/package.json",
		"sdk/verifiers/ts/package-lock.json",
		"sdk/verifiers/rust/Cargo.toml",
		"sdk/verifiers/rust/Cargo.lock",
		"release/verifier-installers.json",
	)
	output, err := runReleaseVerifierSourceDrift(t, root, base)
	if err == nil || !strings.Contains(output, "not marked pending publication") {
		t.Fatalf("unblocked bump error = %v, output = %q", err, output)
	}
}

func TestReleaseVerifierSourceDriftRejectsASharedDowngrade(t *testing.T) {
	root := stageReleaseVerifierInventoryTest(t)
	base := releaseVerifierFixtureHEAD(t, root)
	bumpStagedVerifierPackages(t, root, adjacentVerifierVersion(t, root, -1), true)
	appendStagedVerifierSource(t, root, "\n// downgraded edit\n")
	commitReleaseVerifierFixture(t, root,
		"sdk/verifiers/ts/src/types.ts",
		"sdk/verifiers/ts/package.json",
		"sdk/verifiers/ts/package-lock.json",
		"sdk/verifiers/rust/Cargo.toml",
		"sdk/verifiers/rust/Cargo.lock",
		"release/verifier-installers.json",
	)
	output, err := runReleaseVerifierSourceDrift(t, root, base)
	if err == nil || !strings.Contains(output, "without one new shared package version") {
		t.Fatalf("shared downgrade error = %v, output = %q", err, output)
	}
}

func TestReleaseVerifierSourceDriftAcceptsAPendingSharedBump(t *testing.T) {
	root := stageReleaseVerifierInventoryTest(t)
	base := releaseVerifierFixtureHEAD(t, root)
	bumpStagedVerifierPackages(t, root, adjacentVerifierVersion(t, root, 1), true)
	appendStagedVerifierSource(t, root, "\n// versioned edit\n")
	commitReleaseVerifierFixture(t, root,
		"sdk/verifiers/ts/src/types.ts",
		"sdk/verifiers/ts/package.json",
		"sdk/verifiers/ts/package-lock.json",
		"sdk/verifiers/rust/Cargo.toml",
		"sdk/verifiers/rust/Cargo.lock",
		"release/verifier-installers.json",
	)
	output, err := runReleaseVerifierSourceDrift(t, root, base)
	if err != nil {
		t.Fatalf("pending shared bump failed: %v\n%s", err, output)
	}
}

func appendStagedVerifierSource(t *testing.T, root, suffix string) {
	t.Helper()
	appendStagedFile(t, root, filepath.Join("sdk", "verifiers", "ts", "src", "types.ts"), suffix)
}

func appendStagedFile(t *testing.T, root, relativePath, suffix string) {
	t.Helper()
	sourcePath := filepath.Join(root, relativePath)
	source, err := os.ReadFile(sourcePath) // #nosec G304 -- fixed source path under t.TempDir.
	if err != nil {
		t.Fatalf("read staged source: %v", err)
	}
	if err := os.WriteFile(sourcePath, append(source, []byte(suffix)...), 0o600); err != nil {
		t.Fatalf("write staged source: %v", err)
	}
}

func stagedVerifierVersion(t *testing.T, root string) string {
	t.Helper()
	manifest, err := os.ReadFile(filepath.Join(root, "sdk", "verifiers", "rust", "Cargo.toml")) // #nosec G304 -- path is the staged fixture under t.TempDir.
	if err != nil {
		t.Fatalf("read staged rust manifest: %v", err)
	}
	for _, line := range strings.Split(string(manifest), "\n") {
		if strings.HasPrefix(line, "version = \"") && strings.HasSuffix(line, "\"") {
			return strings.TrimSuffix(strings.TrimPrefix(line, "version = \""), "\"")
		}
	}
	t.Fatal("staged rust manifest has no version")
	return ""
}

func adjacentVerifierVersion(t *testing.T, root string, delta int) string {
	t.Helper()
	parts := strings.Split(stagedVerifierVersion(t, root), ".")
	if len(parts) != 3 {
		t.Fatalf("staged version %q is not major.minor.patch", stagedVerifierVersion(t, root))
	}
	numbers := make([]int, 3)
	for i, part := range parts {
		number, err := strconv.Atoi(part)
		if err != nil {
			t.Fatalf("staged version component %q: %v", part, err)
		}
		numbers[i] = number
	}
	if delta >= 0 {
		numbers[2] += delta
		return formatVerifierVersion(numbers)
	}
	for i := 2; i >= 0; i-- {
		if numbers[i] > 0 {
			numbers[i]--
			return formatVerifierVersion(numbers)
		}
	}
	t.Fatal("staged version cannot move backward")
	return ""
}

func formatVerifierVersion(numbers []int) string {
	return strconv.Itoa(numbers[0]) + "." + strconv.Itoa(numbers[1]) + "." + strconv.Itoa(numbers[2])
}

func TestAdjacentVerifierVersionBorrowsFromAZeroPatch(t *testing.T) {
	root := t.TempDir()
	manifest := filepath.Join(root, "sdk", "verifiers", "rust", "Cargo.toml")
	if err := os.MkdirAll(filepath.Dir(manifest), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(manifest, []byte("version = \"1.2.0\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := adjacentVerifierVersion(t, root, -1); got != "1.1.0" {
		t.Fatalf("downgrade from a zero patch = %s", got)
	}
	if got := adjacentVerifierVersion(t, root, 1); got != "1.2.1" {
		t.Fatalf("forward from a zero patch = %s", got)
	}
}

func bumpStagedVerifierPackages(t *testing.T, root, version string, releaseBlocked bool) {
	t.Helper()
	rewriteJSONFile(t, filepath.Join(root, "sdk", "verifiers", "ts", "package.json"), func(document map[string]interface{}) {
		document["version"] = version
	})
	rewriteJSONFile(t, filepath.Join(root, "sdk", "verifiers", "ts", "package-lock.json"), func(document map[string]interface{}) {
		document["version"] = version
		packages, ok := document["packages"].(map[string]interface{})
		if !ok {
			t.Fatal("staged lockfile packages is not an object")
		}
		rootPackage, ok := packages[""].(map[string]interface{})
		if !ok {
			t.Fatal("staged lockfile root package is not an object")
		}
		rootPackage["version"] = version
	})
	current := stagedVerifierVersion(t, root)
	if current != version {
		replaceOnce(t, filepath.Join(root, "sdk", "verifiers", "rust", "Cargo.toml"), "version = \""+current+"\"", "version = \""+version+"\"")
		replaceOnce(t, filepath.Join(root, "sdk", "verifiers", "rust", "Cargo.lock"), "name = \"pipelock-verifier-rs\"\nversion = \""+current+"\"", "name = \"pipelock-verifier-rs\"\nversion = \""+version+"\"")
	}
	rewriteStagedVerifierInventory(t, root, func(inventory map[string]interface{}) {
		inventory["release_blocked"] = releaseBlocked
		entries, ok := inventory["verifiers"].([]interface{})
		if !ok {
			t.Fatal("staged inventory has no verifiers array")
		}
		for _, language := range []string{"TypeScript", "Rust"} {
			found := false
			for _, entry := range entries {
				record, ok := entry.(map[string]interface{})
				if !ok || record["language"] != language {
					continue
				}
				record["version"] = version
				publisher := record["publisher"].(map[string]interface{})
				publisher["source_ref"] = "verifier-v" + version
				publisher["repository"] = "pipelab-org/pipelock"
				if version == "0.6.5" {
					publisher["repository"] = "luckyPipewrench/pipelock"
					publisher["source_commit"] = "05179c855c4be2e9f06c305041a2be6b79626afa"
				}
				found = true
			}
			if !found {
				t.Fatalf("staged inventory has no %s verifier entry", language)
			}
		}
	})
}

func rewriteJSONFile(t *testing.T, path string, apply func(map[string]interface{})) {
	t.Helper()
	raw, err := os.ReadFile(path) // #nosec G304 -- path is a fixture file under t.TempDir.
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	var document map[string]interface{}
	if err := json.Unmarshal(raw, &document); err != nil {
		t.Fatalf("decode %s: %v", path, err)
	}
	apply(document)
	raw, err = json.Marshal(document)
	if err != nil {
		t.Fatalf("encode %s: %v", path, err)
	}
	if err := os.WriteFile(path, append(raw, '\n'), 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func replaceOnce(t *testing.T, path, old, replacement string) {
	t.Helper()
	raw, err := os.ReadFile(path) // #nosec G304 -- path is a fixture file under t.TempDir.
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	updated := strings.Replace(string(raw), old, replacement, 1)
	if updated == string(raw) {
		t.Fatalf("%s did not contain %q", path, old)
	}
	if err := os.WriteFile(path, []byte(updated), 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func releaseVerifierFixtureHEAD(t *testing.T, root string) string {
	t.Helper()
	return strings.TrimSpace(runReleaseVerifierGit(t, root, "rev-parse", "HEAD"))
}

func commitReleaseVerifierFixture(t *testing.T, root string, paths ...string) {
	t.Helper()
	runReleaseVerifierGit(t, root, append([]string{"add"}, paths...)...)
	runReleaseVerifierGit(t, root, "-c", "user.name=Pipelock Test", "-c", "user.email=test@pipelock.invalid", "commit", "--no-gpg-sign", "-m", "fixture edit")
}

func runReleaseVerifierGit(t *testing.T, root string, args ...string) string {
	t.Helper()
	gitHome := t.TempDir()
	hooksDir := filepath.Join(gitHome, "empty-hooks")
	if err := os.MkdirAll(hooksDir, 0o750); err != nil {
		t.Fatalf("create empty hooks directory: %v", err)
	}
	gitArgs := append([]string{"-c", "core.hooksPath=" + hooksDir}, args...)
	command := exec.CommandContext(t.Context(), "git", gitArgs...) // #nosec G204 -- arguments are fixed by this test.
	command.Dir = root
	command.Env = append(os.Environ(),
		"HOME="+gitHome,
		"GIT_CONFIG_GLOBAL="+os.DevNull,
		"GIT_CONFIG_SYSTEM="+os.DevNull,
	)
	output, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("git %s: %v\n%s", strings.Join(args, " "), err, output)
	}
	return string(output)
}

func runReleaseVerifierSourceDrift(t *testing.T, root, base string) (string, error) {
	t.Helper()
	command := exec.CommandContext(t.Context(), "bash", filepath.Join(root, "scripts", "release-verifier-install-gate.sh"), // #nosec G204 -- executes the checked-in script copied under t.TempDir.
		"--source-drift-only", "--base", base)
	output, err := command.CombinedOutput()
	return string(output), err
}

func stageReleaseVerifierInventoryTest(t *testing.T) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("release verifier gate tests require bash")
	}
	_, sourceFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("locate test source")
	}
	repoRoot := filepath.Dir(filepath.Dir(sourceFile))
	root := t.TempDir()
	stagedPaths := []string{
		"scripts/release-verifier-install-gate.sh",
		"scripts/release-verifier-install-gate-lib.sh",
		"scripts/ci-retry.sh",
		"release/verifier-installers.json",
		"sdk/verifiers/ts/package.json",
		"sdk/verifiers/ts/package-lock.json",
		"sdk/verifiers/ts/src/types.ts",
		"sdk/verifiers/rust/Cargo.toml",
		"sdk/verifiers/rust/Cargo.lock",
		"sdk/verifiers/rust/src/main.rs",
	}
	for _, relativePath := range stagedPaths {
		raw, err := os.ReadFile(filepath.Join(repoRoot, relativePath)) // #nosec G304 -- relativePath comes from the fixed list above.
		if err != nil {
			t.Fatalf("read %s: %v", relativePath, err)
		}
		target := filepath.Join(root, relativePath)
		if err := os.MkdirAll(filepath.Dir(target), 0o750); err != nil {
			t.Fatalf("create staged directory: %v", err)
		}
		if err := os.WriteFile(target, raw, 0o600); err != nil {
			t.Fatalf("stage %s: %v", relativePath, err)
		}
	}
	gitHome := t.TempDir()
	hooksDir := filepath.Join(gitHome, "empty-hooks")
	templateDir := filepath.Join(gitHome, "empty-template")
	if err := os.MkdirAll(hooksDir, 0o750); err != nil {
		t.Fatalf("create empty hooks directory: %v", err)
	}
	if err := os.MkdirAll(templateDir, 0o750); err != nil {
		t.Fatalf("create empty template directory: %v", err)
	}
	for _, args := range [][]string{
		{"init", "-q"},
		{"config", "user.name", "Pipelock Test"},
		{"config", "user.email", "test@pipelock.invalid"},
		append([]string{"add"}, stagedPaths...),
		{"commit", "-q", "--no-gpg-sign", "-m", "test fixture"},
	} {
		gitArgs := append([]string{"-c", "core.hooksPath=" + hooksDir, "-c", "init.templateDir=" + templateDir}, args...)
		command := exec.CommandContext(t.Context(), "git", gitArgs...) // #nosec G204 -- args come from the fixed fixture command list above.
		command.Dir = root
		command.Env = append(os.Environ(),
			"HOME="+gitHome,
			"GIT_CONFIG_GLOBAL="+os.DevNull,
			"GIT_CONFIG_SYSTEM="+os.DevNull,
		)
		if output, err := command.CombinedOutput(); err != nil {
			t.Fatalf("git %s: %v\n%s", strings.Join(args, " "), err, output)
		}
	}
	return root
}

func runReleaseVerifierInventory(t *testing.T, root string) (string, error) {
	t.Helper()
	command := exec.CommandContext(t.Context(), "bash", filepath.Join(root, "scripts", "release-verifier-install-gate.sh"), // #nosec G204 -- executes the checked-in script copied under t.TempDir.
		"--tag", "v3.4.0", "--inventory-only")
	output, err := command.CombinedOutput()
	return string(output), err
}

func TestReleaseVerifierPublisherBindings(t *testing.T) {
	tests := []struct {
		name, version, repository, workflow, environment, ref, commit, want string
	}{
		{name: "historical publisher", version: "0.6.5", repository: "luckyPipewrench/pipelock", ref: "verifier-v0.6.5", commit: "05179c855c4be2e9f06c305041a2be6b79626afa"},
		{name: "new publisher", version: "0.6.6", repository: "pipelab-org/pipelock", ref: "verifier-v0.6.6", commit: "pending publication"},
		{name: "historical new owner", version: "0.6.5", repository: "pipelab-org/pipelock", ref: "verifier-v0.6.5", commit: "05179c855c4be2e9f06c305041a2be6b79626afa", want: "unexpected TypeScript verifier publication contract"},
		{name: "historical changed commit", version: "0.6.5", repository: "luckyPipewrench/pipelock", ref: "verifier-v0.6.5", commit: strings.Repeat("a", 40), want: "historical verifier source commit mismatch"},
		{name: "future old owner", version: "0.6.6", repository: "luckyPipewrench/pipelock", ref: "verifier-v0.6.6", commit: "pending publication", want: "unexpected TypeScript verifier publication contract"},
		{name: "wrong owner", version: "0.6.6", repository: "vendor/pipelock", ref: "verifier-v0.6.6", commit: "pending publication", want: "unexpected TypeScript verifier publication contract"},
		{name: "wrong workflow", version: "0.6.6", repository: "pipelab-org/pipelock", workflow: ".github/workflows/other.yaml", ref: "verifier-v0.6.6", commit: "pending publication", want: "unexpected TypeScript verifier publication contract"},
		{name: "wrong environment", version: "0.6.6", repository: "pipelab-org/pipelock", environment: "other", ref: "verifier-v0.6.6", commit: "pending publication", want: "unexpected TypeScript verifier publication contract"},
		{name: "wrong ref", version: "0.6.6", repository: "pipelab-org/pipelock", ref: "main", commit: "pending publication", want: "verifier source ref does not match inventory version"},
		{name: "unrecognized historical version", version: "0.5.0", repository: "luckyPipewrench/pipelock", ref: "verifier-v0.5.0", commit: strings.Repeat("a", 40), want: "unrecognized historical verifier publication version"},
	}
	// These are the peeled verifier-v<version> tags published before the
	// repository transfer. Each exception must bind both its owner and commit.
	for _, historical := range []struct{ version, commit string }{
		{"0.2.0", "aec4376ecef307496fafcdf2a59cd628c089d61f"},
		{"0.3.0", "a2bc6cb18d728841b0edd7f714aca67d234f2e52"},
		{"0.3.1", "d794fb901796702dea0e7a4a62b36756f52efbc0"},
		{"0.4.0", "6f3105b994249853908ec896bfb8513e9ca940c2"},
		{"0.4.1", "21643163a71c6e43d8b914528dcf45e69b1ffb9e"},
	} {
		for _, variation := range []struct{ name, repository, commit, want string }{
			{"published", "luckyPipewrench/pipelock", historical.commit, ""},
			{"changed commit", "luckyPipewrench/pipelock", strings.Repeat("a", 40), "historical verifier source commit mismatch"},
			{"changed owner", "pipelab-org/pipelock", historical.commit, "unexpected TypeScript verifier publication contract"},
		} {
			tests = append(tests, struct {
				name, version, repository, workflow, environment, ref, commit, want string
			}{
				name: historical.version + " " + variation.name, version: historical.version,
				repository: variation.repository, ref: "verifier-v" + historical.version,
				commit: variation.commit, want: variation.want,
			})
		}
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			root := stageReleaseVerifierInventoryTest(t)
			bumpStagedVerifierPackages(t, root, tt.version, true)
			rewriteStagedVerifierInventory(t, root, func(inventory map[string]interface{}) {
				for _, entry := range inventory["verifiers"].([]interface{}) {
					record := entry.(map[string]interface{})
					if record["language"] != "TypeScript" && record["language"] != "Rust" {
						continue
					}
					publisher := record["publisher"].(map[string]interface{})
					publisher["repository"] = tt.repository
					publisher["source_ref"] = tt.ref
					publisher["source_commit"] = tt.commit
					if tt.workflow != "" {
						publisher["workflow"] = tt.workflow
					}
					if tt.environment != "" {
						publisher["environment"] = tt.environment
					}
				}
			})
			output, err := runReleaseVerifierInventory(t, root)
			if tt.want == "" {
				if err != nil {
					t.Fatalf("publisher binding rejected: %v\n%s", err, output)
				}
			} else if err == nil || !strings.Contains(output, tt.want) {
				t.Fatalf("error = %v, output = %q, want %q", err, output, tt.want)
			}
		})
	}
}

func TestReleaseVerifierPythonPublisherBindings(t *testing.T) {
	const (
		historicalCommit = "9afc5fb74e46f2a4762f592614f5672bb7f3f204"
		historicalDigest = "sha256:e00bc0b74a0eb9f4edcd10846e1d56ebb9c95d7ff6218f3012afc2465dfd0707"
		oldRepo          = "luckyPipewrench/pipelock-verify-python"
		newRepo          = "pipelab-org/pipelock-verify-python"
	)
	fixtureCommit := strings.Repeat("a", 40)
	fixtureDigest := "sha256:" + strings.Repeat("b", 64)

	tests := []struct {
		name, version, repository, workflow, environment, ref, commit, digest, want string
	}{
		{
			name: "historical 0.4.1 exact tuple", version: "0.4.1", repository: oldRepo,
			ref: "v0.4.1", commit: historicalCommit, digest: historicalDigest,
		},
		{
			name: "new-org 0.5.0 pending publication", version: "0.5.0", repository: newRepo,
			ref: "v0.5.0", commit: "pending publication", digest: "pending publication",
		},
		{
			name: "new-org 0.5.0 fixture provenance", version: "0.5.0", repository: newRepo,
			ref: "v0.5.0", commit: fixtureCommit, digest: fixtureDigest,
		},
		{
			name: "old-owner 0.5.0 rejected", version: "0.5.0", repository: oldRepo,
			ref: "v0.5.0", commit: fixtureCommit, digest: fixtureDigest,
			want: "unexpected Python verifier publication contract",
		},
		{
			name: "wrong owner 0.5.0 rejected", version: "0.5.0", repository: "vendor/pipelock-verify-python",
			ref: "v0.5.0", commit: fixtureCommit, digest: fixtureDigest,
			want: "unexpected Python verifier publication contract",
		},
		{
			name: "new-org 0.5.0 wrong workflow", version: "0.5.0", repository: newRepo,
			workflow: ".github/workflows/other.yml", ref: "v0.5.0", commit: fixtureCommit, digest: fixtureDigest,
			want: "unexpected Python verifier publication contract",
		},
		{
			name: "new-org 0.5.0 wrong environment", version: "0.5.0", repository: newRepo,
			environment: "other", ref: "v0.5.0", commit: fixtureCommit, digest: fixtureDigest,
			want: "unexpected Python verifier publication contract",
		},
		{
			name: "new-org 0.5.0 wrong source ref", version: "0.5.0", repository: newRepo,
			ref: "verifier-v0.5.0", commit: fixtureCommit, digest: fixtureDigest,
			want: "Python verifier source ref does not match inventory version",
		},
		{
			name: "historical 0.4.1 new owner rejected", version: "0.4.1", repository: newRepo,
			ref: "v0.4.1", commit: historicalCommit, digest: historicalDigest,
			want: "unexpected Python verifier publication contract",
		},
		{
			name: "historical 0.4.1 altered commit rejected", version: "0.4.1", repository: oldRepo,
			ref: "v0.4.1", commit: fixtureCommit, digest: historicalDigest,
			want: "historical Python verifier source commit mismatch",
		},
		{
			name: "historical 0.4.1 altered digest rejected", version: "0.4.1", repository: oldRepo,
			ref: "v0.4.1", commit: historicalCommit, digest: fixtureDigest,
			want: "historical Python verifier artifact digest mismatch",
		},
		{
			name: "historical 0.4.1 altered workflow rejected", version: "0.4.1", repository: oldRepo,
			workflow: ".github/workflows/other.yml", ref: "v0.4.1", commit: historicalCommit, digest: historicalDigest,
			want: "unexpected Python verifier publication contract",
		},
		{
			name: "historical 0.4.1 altered environment rejected", version: "0.4.1", repository: oldRepo,
			environment: "other", ref: "v0.4.1", commit: historicalCommit, digest: historicalDigest,
			want: "unexpected Python verifier publication contract",
		},
		{
			name: "historical 0.4.1 altered ref rejected", version: "0.4.1", repository: oldRepo,
			ref: "main", commit: historicalCommit, digest: historicalDigest,
			want: "Python verifier source ref does not match inventory version",
		},
		{
			name: "unrecognized historical version 0.4.0 rejected", version: "0.4.0", repository: oldRepo,
			ref: "v0.4.0", commit: fixtureCommit, digest: fixtureDigest,
			want: "unrecognized historical Python verifier publication version",
		},
		{
			name: "prerelease version rejected", version: "0.5.0-rc1", repository: newRepo,
			ref: "v0.5.0-rc1", commit: fixtureCommit, digest: fixtureDigest,
			want: "unsupported Python verifier publication version",
		},
		{
			name: "leading zero version rejected", version: "0.05.0", repository: newRepo,
			ref: "v0.05.0", commit: fixtureCommit, digest: fixtureDigest,
			want: "unsupported Python verifier publication version",
		},
		{
			name: "two part version rejected", version: "0.5", repository: newRepo,
			ref: "v0.5", commit: fixtureCommit, digest: fixtureDigest,
			want: "unsupported Python verifier publication version",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			root := stageReleaseVerifierInventoryTest(t)
			rewriteStagedVerifierInventory(t, root, func(inventory map[string]interface{}) {
				for _, entry := range inventory["verifiers"].([]interface{}) {
					record := entry.(map[string]interface{})
					if record["language"] != "Python" {
						continue
					}
					record["version"] = tt.version
					record["artifact_digest"] = tt.digest
					publisher := record["publisher"].(map[string]interface{})
					publisher["repository"] = tt.repository
					publisher["source_ref"] = tt.ref
					publisher["source_commit"] = tt.commit
					if tt.workflow != "" {
						publisher["workflow"] = tt.workflow
					}
					if tt.environment != "" {
						publisher["environment"] = tt.environment
					}
				}
			})
			output, err := runReleaseVerifierInventory(t, root)
			if tt.want == "" {
				if err != nil {
					t.Fatalf("Python publisher binding rejected: %v\n%s", err, output)
				}
				if !strings.Contains(output, tt.repository) {
					t.Fatalf("inventory output missing expected repository %q:\n%s", tt.repository, output)
				}
			} else if err == nil || !strings.Contains(output, tt.want) {
				t.Fatalf("error = %v, output = %q, want %q", err, output, tt.want)
			}
		})
	}

	t.Run("new-org 0.5.0 still honors release_blocked before install", func(t *testing.T) {
		root := stageReleaseVerifierInventoryTest(t)
		rewriteStagedVerifierInventory(t, root, func(inventory map[string]interface{}) {
			inventory["release_blocked"] = true
			for _, entry := range inventory["verifiers"].([]interface{}) {
				record := entry.(map[string]interface{})
				if record["language"] != "Python" {
					continue
				}
				record["version"] = "0.5.0"
				record["artifact_digest"] = "pending publication"
				publisher := record["publisher"].(map[string]interface{})
				publisher["repository"] = newRepo
				publisher["source_ref"] = "v0.5.0"
				publisher["source_commit"] = "pending publication"
			}
		})
		cmd := exec.CommandContext(t.Context(), "bash", filepath.Join(root, "scripts", "release-verifier-install-gate.sh"), // #nosec G204 -- checked-in script copied under t.TempDir.
			"--tag", "v3.9.0")
		output, err := cmd.CombinedOutput()
		if err == nil || !strings.Contains(string(output), "release is explicitly blocked") {
			t.Fatalf("expected explicit release block, err=%v output=%q", err, output)
		}
	})
}

func TestReleaseVerifierNPMAttestationToolchain(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("requires bash")
	}
	for _, tt := range []struct {
		version string
		exit    int
		want    string
	}{
		{version: "10.99.0", want: "need npm >= 11.12.0"},
		{version: "11.11.99", want: "need npm >= 11.12.0"},
		{version: "11.12.0"},
		{version: "11.12.1"},
		{version: "11.19.1"},
		{version: "12.0.0"},
		{version: "", want: "cannot parse npm version"},
		{version: "11.12", want: "cannot parse npm version"},
		{version: "11.12.0-beta.1", want: "cannot parse npm version"},
		{version: "11.12.0\n12.0.0", want: "cannot parse npm version"},
		{version: "11.12.0", exit: 1, want: "could not read npm version"},
	} {
		t.Run(tt.version+"/"+strconv.Itoa(tt.exit), func(t *testing.T) {
			cmd := exec.CommandContext(t.Context(), "bash", "-c", `
set -euo pipefail
source ./release-verifier-install-gate-lib.sh
npm() { printf '%s' "$TEST_NPM_VERSION"; return "$TEST_NPM_EXIT"; }
require_npm_attestations
`)
			cmd.Env = append(os.Environ(), "TEST_NPM_VERSION="+tt.version, "TEST_NPM_EXIT="+strconv.Itoa(tt.exit))
			output, err := cmd.CombinedOutput()
			if tt.want == "" {
				if err != nil {
					t.Fatalf("supported npm rejected: %v\n%s", err, output)
				}
			} else if err == nil || !strings.Contains(string(output), tt.want) {
				t.Fatalf("error = %v, output = %q, want %q", err, output, tt.want)
			}
		})
	}
}

func TestReleaseVerifierNPMProvenanceBindings(t *testing.T) {
	for _, repository := range []string{"luckyPipewrench/pipelock", "pipelab-org/pipelock"} {
		t.Run(repository, func(t *testing.T) {
			version := "0.6.6"
			commit := strings.Repeat("a", 40)
			if repository == "luckyPipewrench/pipelock" {
				version = "0.6.5"
				commit = "05179c855c4be2e9f06c305041a2be6b79626afa"
			}
			ref := "verifier-v" + version
			digest := bytes.Repeat([]byte{0x42}, 64)
			integrity := "sha512-" + base64.StdEncoding.EncodeToString(digest)
			tests := []struct {
				name, field, value, want string
			}{
				{name: "matching provenance"},
				{name: "unverified endpoint response", field: "report", value: "raw", want: "expected one verified npm package"},
				{name: "missing verified package", field: "report", value: "missing", want: "expected one verified npm package"},
				{name: "duplicate verified package", field: "report", value: "duplicate", want: "expected one verified npm package"},
				{name: "wrong verified name", field: "verified-name", value: "@vendor/verifier-ts", want: "expected one verified npm package"},
				{name: "wrong verified version", field: "verified-version", value: "0.1.0", want: "expected one verified npm package"},
				{name: "missing verified bundles", field: "report", value: "no-bundles", want: "expected one npm SLSA provenance statement"},
				{name: "invalid audit", field: "report", value: "invalid", want: "npm signature audit has invalid or missing signatures"},
				{name: "missing audit signatures", field: "report", value: "missing-signatures", want: "npm signature audit has invalid or missing signatures"},
				{name: "wrong owner", field: "repository", value: "https://github.com/vendor/pipelock", want: "npm provenance workflow mismatch"},
				{name: "other official owner", field: "repository", value: "https://github.com/luckyPipewrench/pipelock", want: "npm provenance workflow mismatch"},
				{name: "wrong workflow", field: "path", value: ".github/workflows/other.yaml", want: "npm provenance workflow mismatch"},
				{name: "wrong ref", field: "ref", value: "refs/heads/main", want: "npm provenance workflow mismatch"},
				{name: "wrong commit", field: "commit", value: strings.Repeat("b", 40), want: "npm provenance does not bind the pinned source commit"},
				{name: "wrong source repository", field: "uri", value: "git+https://github.com/vendor/pipelock@refs/tags/" + ref, want: "npm provenance does not bind the pinned source commit"},
				{name: "wrong source ref", field: "uri", value: "git+https://github.com/" + repository + "@refs/heads/main", want: "npm provenance does not bind the pinned source commit"},
				{name: "wrong package digest", field: "digest", value: strings.Repeat("0", 128), want: "npm provenance subject does not bind the pinned package digest"},
				{name: "wrong package version", field: "name", value: "pkg:npm/%40pipelock/verifier-ts@0.1.0", want: "npm provenance subject does not bind the pinned package digest"},
			}
			for _, tt := range tests {
				t.Run(tt.name, func(t *testing.T) {
					root := stageReleaseVerifierInventoryTest(t)
					workflow := map[string]interface{}{"repository": "https://github.com/" + repository, "ref": "refs/tags/" + ref, "path": ".github/workflows/publish-verifiers.yaml"}
					dependency := map[string]interface{}{"uri": "git+https://github.com/" + repository + "@refs/tags/" + ref, "digest": map[string]string{"gitCommit": commit}}
					subject := map[string]interface{}{"name": "pkg:npm/%40pipelock/verifier-ts@" + version, "digest": map[string]string{"sha512": hex.EncodeToString(digest)}}
					switch tt.field {
					case "repository", "path", "ref":
						value := tt.value
						if tt.name == "other official owner" && repository == "luckyPipewrench/pipelock" {
							value = "https://github.com/pipelab-org/pipelock"
						}
						workflow[tt.field] = value
					case "commit":
						dependency["digest"] = map[string]string{"gitCommit": tt.value}
					case "uri":
						dependency["uri"] = tt.value
					case "digest":
						subject["digest"] = map[string]string{"sha512": tt.value}
					case "name":
						subject["name"] = tt.value
					}
					statement := map[string]interface{}{
						"predicateType": "https://slsa.dev/provenance/v1", "subject": []interface{}{subject},
						"predicate": map[string]interface{}{"buildDefinition": map[string]interface{}{
							"externalParameters": map[string]interface{}{"workflow": workflow}, "resolvedDependencies": []interface{}{dependency},
						}},
					}
					payload, err := json.Marshal(statement)
					if err != nil {
						t.Fatal(err)
					}
					bundles := []interface{}{map[string]interface{}{
						"bundle": map[string]interface{}{"dsseEnvelope": map[string]string{"payload": base64.StdEncoding.EncodeToString(payload)}},
					}}
					verified := map[string]interface{}{"name": "@pipelock/verifier-ts", "version": version, "attestationBundles": bundles}
					report := map[string]interface{}{"invalid": []interface{}{}, "missing": []interface{}{}, "verified": []interface{}{verified}}
					switch tt.field {
					case "verified-name":
						verified["name"] = tt.value
					case "verified-version":
						verified["version"] = tt.value
					case "report":
						switch tt.value {
						case "raw":
							report = map[string]interface{}{"attestations": bundles}
						case "missing":
							delete(report, "verified")
						case "duplicate":
							report["verified"] = []interface{}{verified, verified}
						case "no-bundles":
							delete(verified, "attestationBundles")
						case "invalid":
							report["invalid"] = []interface{}{map[string]string{"name": "@pipelock/verifier-ts"}}
						case "missing-signatures":
							report["missing"] = []interface{}{map[string]string{"name": "@pipelock/verifier-ts"}}
						}
					}
					raw, err := json.Marshal(report)
					if err != nil {
						t.Fatal(err)
					}
					path := filepath.Join(root, "attestations.json")
					if err := os.WriteFile(path, raw, 0o600); err != nil {
						t.Fatal(err)
					}
					command := exec.CommandContext(t.Context(), "bash", "-c", `source "$1"; shift; verify_npm_provenance "$@"`, "test", // #nosec G204 -- fixed shell program; fixture values are separate positional arguments.
						filepath.Join(root, "scripts", "release-verifier-install-gate-lib.sh"), version, integrity, ref, commit, repository, path)
					output, err := command.CombinedOutput()
					if tt.want == "" {
						if err != nil {
							t.Fatalf("provenance rejected: %v\n%s", err, output)
						}
					} else if err == nil || !strings.Contains(string(output), tt.want) {
						t.Fatalf("error = %v, output = %q, want %q", err, output, tt.want)
					}
				})
			}
		})
	}
}

func TestReleaseVerifierTaggedRepositoryBinding(t *testing.T) {
	for _, repository := range []string{"luckyPipewrench/pipelock", "pipelab-org/pipelock"} {
		t.Run(repository, func(t *testing.T) {
			root := stageReleaseVerifierInventoryTest(t)
			if repository != "pipelab-org/pipelock" {
				replaceOnce(t, filepath.Join(root, "sdk", "verifiers", "ts", "package.json"), "git+https://github.com/pipelab-org/pipelock.git", "git+https://github.com/"+repository+".git")
				replaceOnce(t, filepath.Join(root, "sdk", "verifiers", "rust", "Cargo.toml"), "https://github.com/pipelab-org/pipelock", "https://github.com/"+repository)
				commitReleaseVerifierFixture(t, root, "sdk/verifiers/ts/package.json", "sdk/verifiers/rust/Cargo.toml")
			}
			commit := releaseVerifierFixtureHEAD(t, root)
			for _, expected := range []string{repository, "vendor/pipelock"} {
				command := exec.CommandContext(t.Context(), "bash", "-c", `source "$1"; shift; verify_tagged_verifier_repository "$@"`, "test", // #nosec G204 -- fixed shell program; paths and identities come from the test fixture.
					filepath.Join(root, "scripts", "release-verifier-install-gate-lib.sh"), root, commit, expected)
				output, err := command.CombinedOutput()
				if expected == repository {
					if err != nil {
						t.Fatalf("tagged repository rejected: %v\n%s", err, output)
					}
				} else if err == nil || !strings.Contains(string(output), "tagged verifier package repository does not match publisher") {
					t.Fatalf("mismatched repository error = %v, output = %q", err, output)
				}
			}
		})
	}
}

func TestReleaseVerifierTaggedRepositoryChecksEachManifest(t *testing.T) {
	for _, manifest := range []string{"sdk/verifiers/ts/package.json", "sdk/verifiers/rust/Cargo.toml"} {
		t.Run(manifest, func(t *testing.T) {
			root := stageReleaseVerifierInventoryTest(t)
			replaceOnce(t, filepath.Join(root, filepath.FromSlash(manifest)), "github.com/pipelab-org/pipelock", "github.com/vendor/pipelock")
			commitReleaseVerifierFixture(t, root, manifest)
			command := exec.CommandContext(t.Context(), "bash", "-c", `source "$1"; shift; verify_tagged_verifier_repository "$@"`, "test", // #nosec G204 -- fixed shell program; paths and identities come from the test fixture.
				filepath.Join(root, "scripts", "release-verifier-install-gate-lib.sh"), root, releaseVerifierFixtureHEAD(t, root), "pipelab-org/pipelock")
			output, err := command.CombinedOutput()
			if err == nil || !strings.Contains(string(output), "tagged verifier package repository does not match publisher") {
				t.Fatalf("manifest repository mismatch error = %v, output = %q", err, output)
			}
		})
	}
}

func TestReleaseVerifierRegistryExitCodes(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("requires bash")
	}
	for _, tc := range []struct {
		name, target, failure, wantText string
		code                            int
	}{
		{"npm-refused", "npm", "refused", "could not reach npm", 3},
		{"npm-server", "npm", "server", "could not reach npm", 3},
		{"npm-timeout", "npm", "timeout", "could not reach npm", 3},
		{"npm-fetch-not-timeout", "npm", "fetch-not-timeout", "could not reach npm", 2},
		{"npm-bare-fetch-error", "npm", "bare-fetch-error", "could not reach npm", 2},
		{"npm-socket-timeout", "npm", "socket-timeout", "could not reach npm", 3},
		{"npm-idle-timeout", "npm", "idle-timeout", "could not reach npm", 3},
		{"npm-fetch-errno-timeout", "npm", "fetch-errno-timeout", "could not reach npm", 3},
		{"npm-fetch-errno-socket-timeout", "npm", "fetch-errno-socket-timeout", "could not reach npm", 3},
		{"npm-fetch-errno-idle-timeout", "npm", "fetch-errno-idle-timeout", "could not reach npm", 3},
		{"npm-fetch-body-timeout", "npm", "fetch-body-timeout", "could not reach npm", 3},
		{"npm-fetch-request-timeout", "npm", "fetch-request-timeout", "could not reach npm", 3},
		{"crates-refused", "crates", "refused", "could not reach crates.io", 3},
		{"crates-server", "crates", "server", "could not reach crates.io", 3},
		{"crates-timeout", "crates", "timeout", "could not reach crates.io", 3},
		{"pypi-refused", "pypi", "refused", "could not reach PyPI", 3},
		{"pypi-server", "pypi", "server", "could not reach PyPI", 3},
		{"pypi-timeout", "pypi", "timeout", "could not reach PyPI", 3},
		{"npm-digest", "npm", "mismatch", "npm integrity", 2},
		{"crates-checksum", "crates", "mismatch", "crates.io checksum", 2},
		{"pypi-digest", "pypi", "mismatch", "does not bind the pinned wheel digest", 2},
		{"python-tag", "git", "mismatch", "inventory requires", 2},
		{"npm-unknown", "npm", "unknown", "could not reach npm", 2},
		{"npm-classifier", "npm", "classifier", "could not reach npm", 2},
		{"crates-unknown", "crates", "unknown", "could not reach crates.io", 2},
		{"pypi-malformed", "pypi", "malformed", "JSONDecodeError", 2},
		{"npm-provenance-after-scratch", "install", "provenance", "expected one verified npm package", 2},
		{"npm-audit-timeout-after-scratch", "install", "audit-timeout", "could not verify npm signatures", 3},
		{"npm-signature-details", "install", "audit-signature", "fixture-package missing signature", 2},
		{"pypi-unclassified", "pypi", "parser", "unclassified parser failure", 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := stageReleaseVerifierInventoryTest(t)
			if err := os.Chmod(filepath.Join(root, "scripts", "ci-retry.sh"), 0o700); err != nil { // #nosec G302 -- executable checked-in script fixture.
				t.Fatal(err)
			}
			workflow := filepath.Join(root, ".github", "workflows", "publish-verifiers.yaml")
			if err := os.MkdirAll(filepath.Dir(workflow), 0o750); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(workflow, []byte("environment: verifier-release\nid-token: write\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			commitReleaseVerifierFixture(t, root, ".github/workflows/publish-verifiers.yaml")
			commit := releaseVerifierFixtureHEAD(t, root)
			runReleaseVerifierGit(t, root, "tag", stagedVerifierSourceRef(t, root, "TypeScript"))
			rewriteStagedVerifierInventory(t, root, func(inventory map[string]interface{}) {
				inventory["release_blocked"] = false
				setStagedVerifierSourceCommits(t, inventory, commit, "TypeScript", "Rust")
				for _, entry := range inventory["verifiers"].([]interface{}) {
					v := entry.(map[string]interface{})
					switch v["language"] {
					case "TypeScript":
						v["artifact_digest"] = "sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="
					case "Rust":
						v["artifact_digest"] = strings.Repeat("a", 64)
					case "Python":
						v["version"] = "0.4.1"
						v["artifact_digest"] = "sha256:e00bc0b74a0eb9f4edcd10846e1d56ebb9c95d7ff6218f3012afc2465dfd0707"
						pub := v["publisher"].(map[string]interface{})
						pub["repository"] = "luckyPipewrench/pipelock-verify-python"
						pub["source_ref"] = "v0.4.1"
						pub["source_commit"] = "9afc5fb74e46f2a4762f592614f5672bb7f3f204"
					}
				}
			})
			bin := t.TempDir()
			git, err := exec.LookPath("git")
			if err != nil {
				t.Fatal(err)
			}
			python, err := exec.LookPath("python3")
			if err != nil {
				t.Fatal(err)
			}
			stubs := map[string]string{
				"python3": "if [[ $FAILURE == classifier && $1 == -c && $2 == *'outage ='* ]]; then exit 3; fi\nif [[ $FAILURE == parser && $# == 4 && $1 == - && $2 == 0.4.1 ]]; then echo 'unclassified parser failure' >&2; exit 64; fi\nexec " + strconv.Quote(python) + " \"$@\"\n",
				"git":     "if [[ $1 == ls-remote ]]; then\nif [[ $TARGET == git ]]; then printf '%040d\\trefs/tags/v0.4.1\\n' 0; else printf '%s\\trefs/tags/v0.4.1\\n' 9afc5fb74e46f2a4762f592614f5672bb7f3f204; fi\nelse exec " + strconv.Quote(git) + " \"$@\"; fi\n",
				"npm": `if [[ $1 == --version ]]; then echo 11.12.0; exit 0; fi
if [[ $TARGET == install ]]; then
  if [[ $1 == install ]]; then
    while (($#)); do
      if [[ $1 == --prefix ]]; then printf '{}' >"$2/package-lock.json"; break; fi
      shift
    done
    echo '{}'; exit 0
  fi
  if [[ $1 == audit ]]; then
    printf 'audit\n' >>"$INVOCATIONS"
    if [[ $FAILURE == audit-timeout ]]; then echo '{"error":{"code":"ERR_SOCKET_TIMEOUT"}}'; exit 1; fi
    if [[ $FAILURE == audit-signature ]]; then echo '{"error":{"code":"EINTEGRITY","message":"fixture-package missing signature"}}'; exit 1; fi
    echo '{}'; exit 0
  fi
fi
if [[ $TARGET == npm ]]; then
  printf 'view\n' >>"$INVOCATIONS"
  case $FAILURE in
    refused|classifier) echo '{"error":{"code":"ECONNREFUSED"}}'; exit 1 ;;
    fetch-request-timeout) echo '{"error":{"code":"FETCH_ERROR","type":"request-timeout"}}'; exit 1 ;;
    fetch-body-timeout) echo '{"error":{"code":"FETCH_ERROR","type":"body-timeout"}}'; exit 1 ;;
    fetch-errno-timeout) echo '{"error":{"code":"FETCH_ERROR","errno":"ETIMEDOUT"}}'; exit 1 ;;
    idle-timeout) echo '{"error":{"code":"EIDLETIMEOUT"}}'; exit 1 ;;
    socket-timeout) echo '{"error":{"code":"ERR_SOCKET_TIMEOUT"}}'; exit 1 ;;
    bare-fetch-error) echo '{"error":{"code":"FETCH_ERROR"}}'; exit 1 ;;
    fetch-not-timeout) echo '{"error":{"code":"FETCH_ERROR","type":"invalid-json","errno":"FETCH_ERROR"}}'; exit 1 ;;
    fetch-errno-idle-timeout) echo '{"error":{"code":"FETCH_ERROR","errno":"EIDLETIMEOUT"}}'; exit 1 ;;
    fetch-errno-socket-timeout) echo '{"error":{"code":"FETCH_ERROR","errno":"ERR_SOCKET_TIMEOUT"}}'; exit 1 ;;
    timeout) echo '{"error":{"code":"ETIMEDOUT"}}'; exit 1 ;;
    server) echo '{"error":{"code":"E503"}}'; exit 1 ;;
    unknown) echo '{"error":{"code":"E401"}}'; exit 1 ;;
    mismatch) if [[ "$*" == *--json* ]]; then echo '"sha512-/////////////////////////////////////////////////////////////////////////////////////w=="'; else echo sha512-/////////////////////////////////////////////////////////////////////////////////////w==; fi; exit 0 ;;
  esac
fi
if [[ "$*" == *--json* ]]; then echo '"sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="'; else echo sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==; fi
`,
				"curl": `http_code() { [[ "$*" == *--write-out* ]] && printf '\n%s' "$HTTP_CODE"; return 0; }
args="$*"
target=crates
[[ "$*" == *pypi.org* ]] && target=pypi
if [[ $TARGET == "$target" ]]; then
  printf '%s\n' "$target" >>"$INVOCATIONS"
  case $FAILURE in
    refused) HTTP_CODE=000; http_code "$args"; exit 7 ;;
    timeout) HTTP_CODE=000; http_code "$args"; exit 28 ;;
    server) HTTP_CODE=503; http_code "$args"; exit 22 ;;
    unknown) HTTP_CODE=000; http_code "$args"; exit 35 ;;
    malformed) printf invalid-json; HTTP_CODE=200; http_code "$args"; exit 0 ;;
  esac
fi
if [[ $target == crates ]]; then
  digest=` + strings.Repeat("a", 64) + `
  [[ $TARGET == crates && $FAILURE == mismatch ]] && digest=` + strings.Repeat("d", 64) + `
  printf '{"vers":"%s","cksum":"%s"}' "$RUST_VERSION" "$digest"
else
  digest=e00bc0b74a0eb9f4edcd10846e1d56ebb9c95d7ff6218f3012afc2465dfd0707
  [[ $TARGET == pypi && $FAILURE == mismatch ]] && digest=` + strings.Repeat("d", 64) + `
  printf '{"urls":[{"packagetype":"bdist_wheel","filename":"pipelock_verify-0.4.1-py3-none-any.whl","digests":{"sha256":"%s"}}]}' "$digest"
fi
HTTP_CODE=200; http_code "$args"
`,
				"sleep": "exit 0\n",
				"node":  "exit 0\n",
				"cargo": "exit 99\n",
				"go": `if [[ $1 == env ]]; then echo go1.26.10; fi
if [[ $1 == run ]]; then
  while (($#)); do
    if [[ $1 == --out-dir ]]; then printf '%064d' 0 >"$2/candidate-receipt-public-key.txt"; break; fi
    shift
  done
fi
exit 0
`,
			}
			for name, body := range stubs {
				testexec.WriteExecutable(t, filepath.Join(bin, name), []byte("#!/usr/bin/env bash\n"+body), 0o700)
			}
			cmd := exec.CommandContext(t.Context(), "bash", filepath.Join(root, "scripts/release-verifier-install-gate.sh"), "--tag", "v3.4.0") // #nosec G204 -- checked-in script in an isolated fixture.
			scratchParent := t.TempDir()
			invocations := filepath.Join(t.TempDir(), "invocations")
			cmd.Env = append(os.Environ(), "INVOCATIONS="+invocations, "TMPDIR="+scratchParent, "PATH="+bin+":"+os.Getenv("PATH"), "TARGET="+tc.target, "FAILURE="+tc.failure, "RUST_VERSION="+strings.TrimPrefix(stagedVerifierSourceRef(t, root, "Rust"), "verifier-v"))
			out, err := cmd.CombinedOutput()
			left, readErr := os.ReadDir(scratchParent)
			if readErr != nil || len(left) != 0 {
				t.Fatalf("scratch cleanup: entries=%v error=%v", left, readErr)
			}
			if tc.target != "git" {
				calls, readErr := os.ReadFile(filepath.Clean(invocations))
				wantAttempts := 1
				if tc.code == 3 {
					wantAttempts = 3
				}
				if readErr != nil || len(strings.Fields(string(calls))) != wantAttempts {
					t.Fatalf("registry attempts=%q, error=%v; want %d", calls, readErr, wantAttempts)
				}
			}
			var exit *exec.ExitError
			if !errors.As(err, &exit) || exit.ExitCode() != tc.code || !strings.Contains(string(out), tc.wantText) {
				t.Fatalf("exit=%v, want %d and %q; output:\n%s", err, tc.code, tc.wantText, out)
			}
		})
	}
}

func TestReleaseVerifierRegistryReadReportsAndRetries(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("requires bash")
	}
	for _, tool := range []string{"npm", "curl"} {
		for _, scenario := range []string{"signature", "outage", "transient"} {
			t.Run(tool+"/"+scenario, func(t *testing.T) {
				root := t.TempDir()
				calls := filepath.Join(root, "calls")
				report := filepath.Join(root, "report.json")
				for name, body := range map[string]string{
					"sleep": "exit 0\n",
					tool: `printf 'attempt\n' >>"$INVOCATIONS"
attempt=$(wc -l <"$INVOCATIONS")
if [[ $SCENARIO == signature ]]; then
  printf '{"error":{"code":"EINTEGRITY","package":"fixture-package","message":"missing signature"}}'
  [[ $TOOL == curl ]] && printf '\n400'
  exit 22
fi
if [[ $SCENARIO == outage || $attempt == 1 ]]; then
  printf '{"error":{"code":"ETIMEDOUT","message":"fixture registry unavailable attempt %s"}}' "$attempt"
  if [[ $TOOL == curl ]]; then printf '\n000'; exit 28; fi
  exit 1
fi
printf '{"verified":true}'
[[ $TOOL == curl ]] && printf '\n200'
exit 0
`,
				} {
					testexec.WriteExecutable(t, filepath.Join(root, name), []byte("#!/usr/bin/env bash\n"+body), 0o700)
				}
				lib, err := filepath.Abs("release-verifier-install-gate-lib.sh")
				if err != nil {
					t.Fatal(err)
				}
				// Keep the function's stdout redirected exactly as the signature audit caller does.
				cmd := exec.CommandContext(t.Context(), "bash", "-c", `source "$1"; registry_read "$TOOL" audit signatures --json >"$REPORT"`, "registry-test", lib) // #nosec G204 -- fixed shell program and checked-in library with isolated fixture paths.
				cmd.Env = append(os.Environ(), "PATH="+root+":"+os.Getenv("PATH"), "INVOCATIONS="+calls, "REPORT="+report, "SCENARIO="+scenario, "TOOL="+tool)
				var stdout, stderr bytes.Buffer
				cmd.Stdout, cmd.Stderr = &stdout, &stderr
				err = cmd.Run()
				wantCode, wantAttempts := 2, 1
				switch scenario {
				case "outage":
					wantCode, wantAttempts = 3, 3
				case "transient":
					wantCode, wantAttempts = 0, 2
				}
				if wantCode == 0 {
					if err != nil {
						t.Fatalf("recovered outage: %v; %s", err, stderr.String())
					}
				} else {
					var exit *exec.ExitError
					if !errors.As(err, &exit) || exit.ExitCode() != wantCode {
						t.Fatalf("exit=%v, want %d", err, wantCode)
					}
				}
				data, readErr := os.ReadFile(filepath.Clean(calls))
				if readErr != nil || len(strings.Fields(string(data))) != wantAttempts {
					t.Fatalf("attempts=%q, error=%v; want %d", data, readErr, wantAttempts)
				}
				data, readErr = os.ReadFile(filepath.Clean(report))
				if readErr != nil {
					t.Fatal(readErr)
				}
				if stdout.Len() != 0 {
					t.Fatalf("captured output escaped to stdout: %q", stdout.String())
				}
				failedAttempts := wantAttempts
				if scenario == "transient" {
					failedAttempts--
				}
				for attempt := 1; attempt <= failedAttempts; attempt++ {
					detail := "fixture-package"
					if scenario != "signature" {
						detail = fmt.Sprintf("fixture registry unavailable attempt %d", attempt)
					}
					want := fmt.Sprintf("registry read attempt %d failed:\n", attempt)
					if !strings.Contains(stderr.String(), want) || !strings.Contains(stderr.String(), detail) {
						t.Fatalf("missing attempt %d diagnostic %q: stderr=%q", attempt, detail, stderr.String())
					}
				}
				if scenario == "transient" {
					if string(data) != "{\"verified\":true}\n" {
						t.Fatalf("recovered report=%q, stderr=%q", data, stderr.String())
					}
				} else {
					detail := "fixture registry unavailable"
					if scenario == "signature" {
						detail = "fixture-package"
					}
					if len(data) != 0 || !strings.Contains(stderr.String(), detail) {
						t.Fatalf("failure report=%q, stderr=%q; want stderr detail %q", data, stderr.String(), detail)
					}
				}
			})
		}
	}
}

func stageReleaseVerifierPreflightFixture(t *testing.T) string {
	t.Helper()
	root := stageReleaseVerifierInventoryTest(t)
	if err := os.Chmod(filepath.Join(root, "scripts", "ci-retry.sh"), 0o700); err != nil { // #nosec G302 -- executable checked-in script fixture.
		t.Fatal(err)
	}
	workflow := filepath.Join(root, ".github", "workflows", "publish-verifiers.yaml")
	if err := os.MkdirAll(filepath.Dir(workflow), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(workflow, []byte("environment: verifier-release\nid-token: write\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	commitReleaseVerifierFixture(t, root, ".github/workflows/publish-verifiers.yaml")
	commit := releaseVerifierFixtureHEAD(t, root)
	runReleaseVerifierGit(t, root, "tag", stagedVerifierSourceRef(t, root, "TypeScript"))
	rewriteStagedVerifierInventory(t, root, func(inventory map[string]interface{}) {
		inventory["release_blocked"] = false
		setStagedVerifierSourceCommits(t, inventory, commit, "TypeScript", "Rust")
		for _, entry := range inventory["verifiers"].([]interface{}) {
			v := entry.(map[string]interface{})
			switch v["language"] {
			case "TypeScript":
				v["artifact_digest"] = "sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="
			case "Rust":
				v["artifact_digest"] = strings.Repeat("a", 64)
			case "Python":
				v["version"] = "0.4.1"
				v["artifact_digest"] = "sha256:e00bc0b74a0eb9f4edcd10846e1d56ebb9c95d7ff6218f3012afc2465dfd0707"
				pub := v["publisher"].(map[string]interface{})
				pub["repository"] = "luckyPipewrench/pipelock-verify-python"
				pub["source_ref"] = "v0.4.1"
				pub["source_commit"] = "9afc5fb74e46f2a4762f592614f5672bb7f3f204"
			}
		}
	})
	return root
}

func TestReleaseVerifierPreflightOnlyRunsOfflineAndEnforcesReadiness(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("requires bash")
	}

	t.Run("passes-offline-without-network-or-registries", func(t *testing.T) {
		root := stageReleaseVerifierPreflightFixture(t)
		bin := t.TempDir()
		gitPath, err := exec.LookPath("git")
		if err != nil {
			t.Fatal(err)
		}
		// Refuse any network git ls-remote or npm/curl call; --preflight-only must stay offline.
		testexec.WriteExecutable(t, filepath.Join(bin, "git"), []byte("#!/usr/bin/env bash\nif [[ $1 == ls-remote ]]; then echo 'unexpected ls-remote' >&2; exit 99; fi\nexec "+strconv.Quote(gitPath)+" \"$@\"\n"), 0o700)
		testexec.WriteExecutable(t, filepath.Join(bin, "npm"), []byte("#!/usr/bin/env bash\necho 'unexpected npm' >&2; exit 99\n"), 0o700)
		testexec.WriteExecutable(t, filepath.Join(bin, "curl"), []byte("#!/usr/bin/env bash\necho 'unexpected curl' >&2; exit 99\n"), 0o700)

		cmd := exec.CommandContext(t.Context(), "bash", filepath.Join(root, "scripts", "release-verifier-install-gate.sh"), "--tag", "v3.10.0", "--preflight-only") // #nosec G204 -- checked-in script in isolated fixture.
		cmd.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"))
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("--preflight-only failed on valid fixture: %v\n%s", err, out)
		}
	})

	for _, tc := range []struct {
		name     string
		mutate   func(t *testing.T, root string)
		wantText string
	}{
		{
			name: "rejects-release-blocked",
			mutate: func(t *testing.T, root string) {
				rewriteStagedVerifierInventory(t, root, func(inventory map[string]interface{}) {
					inventory["release_blocked"] = true
				})
			},
			wantText: "release is explicitly blocked",
		},
		{
			name: "rejects-placeholder-npm-digest",
			mutate: func(t *testing.T, root string) {
				rewriteStagedVerifierInventory(t, root, func(inventory map[string]interface{}) {
					for _, entry := range inventory["verifiers"].([]interface{}) {
						v := entry.(map[string]interface{})
						if v["language"] == "TypeScript" {
							v["artifact_digest"] = "pending publication"
						}
					}
				})
			},
			wantText: "inventory must pin a 64-byte sha512 npm dist.integrity",
		},
		{
			name: "rejects-truncated-npm-digest",
			mutate: func(t *testing.T, root string) {
				rewriteStagedVerifierInventory(t, root, func(inventory map[string]interface{}) {
					for _, entry := range inventory["verifiers"].([]interface{}) {
						v := entry.(map[string]interface{})
						if v["language"] == "TypeScript" {
							v["artifact_digest"] = "sha512-YWJj"
						}
					}
				})
			},
			wantText: "inventory must pin a 64-byte sha512 npm dist.integrity",
		},
		{
			name: "rejects-noncanonical-npm-digest",
			mutate: func(t *testing.T, root string) {
				rewriteStagedVerifierInventory(t, root, func(inventory map[string]interface{}) {
					for _, entry := range inventory["verifiers"].([]interface{}) {
						v := entry.(map[string]interface{})
						if v["language"] == "TypeScript" {
							v["artifact_digest"] = "sha512-" + strings.Repeat("A", 85) + "B=="
						}
					}
				})
			},
			wantText: "inventory must pin a 64-byte sha512 npm dist.integrity",
		},
		{
			name: "rejects-placeholder-crates-digest",
			mutate: func(t *testing.T, root string) {
				rewriteStagedVerifierInventory(t, root, func(inventory map[string]interface{}) {
					for _, entry := range inventory["verifiers"].([]interface{}) {
						v := entry.(map[string]interface{})
						if v["language"] == "Rust" {
							v["artifact_digest"] = "pending publication"
						}
					}
				})
			},
			wantText: "inventory must pin the crates.io checksum",
		},
		{
			name: "rejects-placeholder-pypi-digest",
			mutate: func(t *testing.T, root string) {
				rewriteStagedVerifierInventory(t, root, func(inventory map[string]interface{}) {
					for _, entry := range inventory["verifiers"].([]interface{}) {
						v := entry.(map[string]interface{})
						if v["language"] == "Python" {
							v["version"] = "0.5.0"
							v["artifact_digest"] = "pending publication"
							pub := v["publisher"].(map[string]interface{})
							pub["repository"] = "pipelab-org/pipelock-verify-python"
							pub["source_ref"] = "v0.5.0"
						}
					}
				})
			},
			wantText: "inventory must pin the PyPI wheel SHA-256",
		},
		{
			name: "rejects-missing-verifier-tag",
			mutate: func(t *testing.T, root string) {
				runReleaseVerifierGit(t, root, "tag", "-d", stagedVerifierSourceRef(t, root, "TypeScript"))
			},
			wantText: "required verifier release tag is missing",
		},
		{
			name: "rejects-post-tag-source-drift",
			mutate: func(t *testing.T, root string) {
				appendStagedVerifierSource(t, root, "\n// preflight drift\n")
				commitReleaseVerifierFixture(t, root, "sdk/verifiers/ts/src/types.ts")
			},
			wantText: "verifier package source differs from immutable tag",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := stageReleaseVerifierPreflightFixture(t)
			tc.mutate(t, root)
			cmd := exec.CommandContext(t.Context(), "bash", filepath.Join(root, "scripts", "release-verifier-install-gate.sh"), "--tag", "v3.10.0", "--preflight-only") // #nosec G204 -- checked-in script in isolated fixture.
			out, err := cmd.CombinedOutput()
			var exitErr *exec.ExitError
			if !errors.As(err, &exitErr) || exitErr.ExitCode() != 2 || !strings.Contains(string(out), tc.wantText) {
				t.Fatalf("got err=%v, want exit 2 containing %q; output:\n%s", err, tc.wantText, out)
			}
		})
	}

	t.Run("rejects-mutually-exclusive-mode-flags", func(t *testing.T) {
		root := stageReleaseVerifierPreflightFixture(t)
		for _, args := range [][]string{
			{"--tag", "v3.10.0", "--preflight-only", "--inventory-only"},
			{"--tag", "v3.10.0", "--preflight-only", "--source-drift-only", "--base", "HEAD"},
		} {
			cmd := exec.CommandContext(t.Context(), "bash", append([]string{filepath.Join(root, "scripts", "release-verifier-install-gate.sh")}, args...)...) // #nosec G204 -- checked-in script in isolated fixture.
			out, err := cmd.CombinedOutput()
			var exitErr *exec.ExitError
			if !errors.As(err, &exitErr) || exitErr.ExitCode() != 64 || !strings.Contains(string(out), "mutually exclusive") {
				t.Fatalf("args=%v got err=%v, want exit 64 containing 'mutually exclusive'; output:\n%s", args, err, out)
			}
		}
	})
}
