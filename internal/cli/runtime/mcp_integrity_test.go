// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package runtime

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/luckyPipewrench/pipelock/internal/cliutil"
	mcpintegrity "github.com/luckyPipewrench/pipelock/internal/mcp/integrity"
	domsigning "github.com/luckyPipewrench/pipelock/internal/signing"
)

const osWindows = "windows"

func testMCPRoot() *cobra.Command {
	cmd := &cobra.Command{
		Use:           "pipelock",
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	cmd.AddCommand(McpCmd())
	return cmd
}

func TestMCPIntegrityManifestGenerateAndVerifyScript(t *testing.T) {
	if runtime.GOOS == osWindows {
		t.Skip("test uses POSIX shebang script")
	}
	dir := t.TempDir()
	script := filepath.Join(dir, "server.sh")
	if err := os.WriteFile(script, []byte("#!/bin/sh\necho mcp\n"), 0o600); err != nil {
		t.Fatalf("write script: %v", err)
	}
	manifestPath := filepath.Join(dir, "manifest.json")

	cmd := testMCPRoot()
	var genOut bytes.Buffer
	cmd.SetOut(&genOut)
	cmd.SetArgs([]string{"mcp", "integrity", "manifest", "generate", "--output", manifestPath, "--", script})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("generate: %v", err)
	}
	if !strings.Contains(genOut.String(), "Manifest written") {
		t.Fatalf("generate output = %q", genOut.String())
	}

	manifest, err := mcpintegrity.LoadManifest(manifestPath)
	if err != nil {
		t.Fatalf("load manifest: %v", err)
	}
	resolvedScript, err := filepath.EvalSymlinks(script)
	if err != nil {
		t.Fatalf("resolve script: %v", err)
	}
	if _, ok := manifest.Entries[resolvedScript]; !ok {
		t.Fatalf("manifest missing script entry %q: %+v", resolvedScript, manifest.Entries)
	}
	if len(manifest.Entries) != 2 {
		t.Fatalf("manifest entries = %d, want interpreter + script: %+v", len(manifest.Entries), manifest.Entries)
	}

	verifyCmd := testMCPRoot()
	var verifyOut bytes.Buffer
	verifyCmd.SetOut(&verifyOut)
	verifyCmd.SetArgs([]string{"mcp", "integrity", "manifest", "verify", "--manifest", manifestPath, "--", script})
	if err := verifyCmd.Execute(); err != nil {
		t.Fatalf("verify: %v\noutput: %s", err, verifyOut.String())
	}
	if !strings.Contains(verifyOut.String(), "verified") {
		t.Fatalf("verify output = %q", verifyOut.String())
	}
}

func TestMCPIntegrityManifestGenerateRefusesOverwriteUnlessMerge(t *testing.T) {
	if runtime.GOOS == osWindows {
		t.Skip("test uses POSIX shell command")
	}
	dir := t.TempDir()
	manifestPath := filepath.Join(dir, "manifest.json")

	cmd := testMCPRoot()
	cmd.SetOut(&bytes.Buffer{})
	cmd.SetArgs([]string{"mcp", "integrity", "manifest", "generate", "--output", manifestPath, "--", "sh"})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("initial generate: %v", err)
	}

	overwriteCmd := testMCPRoot()
	overwriteCmd.SetOut(&bytes.Buffer{})
	overwriteCmd.SetArgs([]string{"mcp", "integrity", "manifest", "generate", "--output", manifestPath, "--", "sh"})
	if err := overwriteCmd.Execute(); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("overwrite err = %v, want already exists", err)
	}

	mergeCmd := testMCPRoot()
	mergeCmd.SetOut(&bytes.Buffer{})
	mergeCmd.SetArgs([]string{"mcp", "integrity", "manifest", "generate", "--output", manifestPath, "--merge", "--", "sh"})
	if err := mergeCmd.Execute(); err != nil {
		t.Fatalf("merge generate: %v", err)
	}
}

func TestMCPIntegrityManifestUsesWorkdirForRelativeScript(t *testing.T) {
	if runtime.GOOS == osWindows {
		t.Skip("test uses POSIX shell command")
	}
	dir := t.TempDir()
	script := filepath.Join(dir, "server.sh")
	if err := os.WriteFile(script, []byte("echo mcp\n"), 0o600); err != nil {
		t.Fatalf("write script: %v", err)
	}
	manifestPath := filepath.Join(dir, "manifest.json")

	cmd := testMCPRoot()
	cmd.SetOut(&bytes.Buffer{})
	cmd.SetArgs([]string{
		"mcp", "integrity", "manifest", "generate",
		"--output", manifestPath,
		"--workdir", dir,
		"--", "sh", "server.sh",
	})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("generate with workdir: %v", err)
	}

	manifest, err := mcpintegrity.LoadManifest(manifestPath)
	if err != nil {
		t.Fatalf("load manifest: %v", err)
	}
	resolvedScript, err := filepath.EvalSymlinks(script)
	if err != nil {
		t.Fatalf("resolve script: %v", err)
	}
	if _, ok := manifest.Entries[resolvedScript]; !ok {
		t.Fatalf("manifest missing workdir-resolved script %q: %+v", resolvedScript, manifest.Entries)
	}
}

func TestMCPIntegrityManifestVerifyReportsMismatch(t *testing.T) {
	if runtime.GOOS == osWindows {
		t.Skip("test uses POSIX shell command")
	}
	dir := t.TempDir()
	manifestPath := filepath.Join(dir, "manifest.json")
	resolvedShell, _, err := mcpintegrity.ResolveAndHash("sh")
	if err != nil {
		t.Fatalf("resolve sh: %v", err)
	}
	manifest := &mcpintegrity.Manifest{
		Version: mcpintegrity.ManifestVersion,
		Entries: map[string]string{
			resolvedShell: strings.Repeat("0", 64),
		},
	}
	if err := mcpintegrity.SaveManifest(manifestPath, manifest); err != nil {
		t.Fatalf("save manifest: %v", err)
	}

	cmd := testMCPRoot()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetArgs([]string{"mcp", "integrity", "manifest", "verify", "--manifest", manifestPath, "--json", "--", "sh"})
	err = cmd.Execute()
	if err == nil {
		t.Fatal("expected verify failure")
	}

	var report mcpIntegrityReport
	if jsonErr := json.Unmarshal(out.Bytes(), &report); jsonErr != nil {
		t.Fatalf("unmarshal report: %v\n%s", jsonErr, out.String())
	}
	if report.OK {
		t.Fatalf("report OK = true, want false: %+v", report)
	}
	if len(report.Reasons) == 0 || !strings.Contains(report.Reasons[0], "hash mismatch") {
		t.Fatalf("reasons = %+v, want hash mismatch", report.Reasons)
	}
}

func TestMCPIntegrityManifestVerifyReportsUnknownWorkingDirectory(t *testing.T) {
	dir := t.TempDir()
	binary := filepath.Join(dir, "server")
	if err := os.WriteFile(binary, []byte("binary"), 0o600); err != nil {
		t.Fatalf("write binary: %v", err)
	}
	resolved, err := mcpintegrity.Resolve([]string{binary}, "")
	if err != nil {
		t.Fatalf("resolve binary: %v", err)
	}
	manifestPath := filepath.Join(dir, "manifest.json")
	if err := mcpintegrity.SaveManifest(manifestPath, &mcpintegrity.Manifest{
		Version: mcpintegrity.ManifestVersion,
		Entries: map[string]string{resolved.ResolvedPath: resolved.ActualHash},
	}); err != nil {
		t.Fatalf("save manifest: %v", err)
	}
	missingWorkDir := filepath.Join(dir, "missing-workdir")

	jsonCmd := testMCPRoot()
	var jsonOut bytes.Buffer
	jsonCmd.SetOut(&jsonOut)
	jsonCmd.SetArgs([]string{
		"mcp", "integrity", "manifest", "verify",
		"--manifest", manifestPath,
		"--workdir", missingWorkDir,
		"--json",
		"--", binary,
	})
	if err := jsonCmd.Execute(); err == nil {
		t.Fatal("expected unknown working directory to fail verify")
	}
	var report mcpIntegrityReport
	if err := json.Unmarshal(jsonOut.Bytes(), &report); err != nil {
		t.Fatalf("unmarshal JSON report: %v\n%s", err, jsonOut.String())
	}
	if report.OK {
		t.Fatalf("JSON report OK = true for unknown location: %+v", report)
	}
	if report.Location != mcpintegrity.BinaryLocationUnknown {
		t.Fatalf("JSON report location = %q, want unknown", report.Location)
	}
	if !strings.Contains(report.LocationReason, "resolving working directory") {
		t.Fatalf("JSON report location reason = %q", report.LocationReason)
	}
	if !strings.Contains(strings.Join(report.Reasons, "\n"), "binary location unknown") {
		t.Fatalf("JSON report reasons = %q", report.Reasons)
	}

	textCmd := testMCPRoot()
	var textOut bytes.Buffer
	textCmd.SetOut(&textOut)
	textCmd.SetArgs([]string{
		"mcp", "integrity", "manifest", "verify",
		"--manifest", manifestPath,
		"--workdir", missingWorkDir,
		"--", binary,
	})
	if err := textCmd.Execute(); err == nil {
		t.Fatal("expected text verify to fail for unknown working directory")
	}
	if !strings.Contains(textOut.String(), "MCP binary integrity check failed:") {
		t.Fatalf("text output missing failure summary:\n%s", textOut.String())
	}
	if !strings.Contains(textOut.String(), "binary location unknown:") {
		t.Fatalf("text output missing unknown location reason:\n%s", textOut.String())
	}
	if strings.Contains(textOut.String(), "MCP binary integrity verified:") {
		t.Fatalf("text output reported healthy summary:\n%s", textOut.String())
	}
}

func TestMCPIntegrityManifestGenerateReportsUnknownWorkingDirectory(t *testing.T) {
	dir := t.TempDir()
	binary := filepath.Join(dir, "server")
	if err := os.WriteFile(binary, []byte("binary"), 0o600); err != nil {
		t.Fatalf("write binary: %v", err)
	}
	missingWorkDir := filepath.Join(dir, "missing-workdir")

	t.Run("JSON", func(t *testing.T) {
		cmd := testMCPRoot()
		var out bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetArgs([]string{
			"mcp", "integrity", "manifest", "generate",
			"--output", filepath.Join(dir, "json-manifest.json"),
			"--workdir", missingWorkDir,
			"--json",
			"--", binary,
		})
		if err := cmd.Execute(); err != nil {
			t.Fatalf("generate: %v", err)
		}
		var report mcpIntegrityReport
		if err := json.Unmarshal(out.Bytes(), &report); err != nil {
			t.Fatalf("unmarshal JSON report: %v\n%s", err, out.String())
		}
		if report.OK {
			t.Fatalf("JSON report OK = true for unknown location: %+v", report)
		}
		if report.Location != mcpintegrity.BinaryLocationUnknown {
			t.Fatalf("JSON report location = %q, want unknown", report.Location)
		}
		if !strings.Contains(report.LocationReason, "resolving working directory") {
			t.Fatalf("JSON report location reason = %q", report.LocationReason)
		}
	})

	t.Run("text", func(t *testing.T) {
		cmd := testMCPRoot()
		var out bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetArgs([]string{
			"mcp", "integrity", "manifest", "generate",
			"--output", filepath.Join(dir, "text-manifest.json"),
			"--workdir", missingWorkDir,
			"--", binary,
		})
		if err := cmd.Execute(); err != nil {
			t.Fatalf("generate: %v", err)
		}
		if !strings.Contains(out.String(), "MCP binary location unknown:") {
			t.Fatalf("text output missing unknown location diagnostic:\n%s", out.String())
		}
	})
}

func TestMCPIntegrityManifestRequiresPaths(t *testing.T) {
	genCmd := testMCPRoot()
	genCmd.SetOut(&bytes.Buffer{})
	genCmd.SetArgs([]string{"mcp", "integrity", "manifest", "generate", "--", "sh"})
	if err := genCmd.Execute(); err == nil || !strings.Contains(err.Error(), "--output is required") {
		t.Fatalf("generate err = %v, want output required", err)
	}

	verifyCmd := testMCPRoot()
	verifyCmd.SetOut(&bytes.Buffer{})
	verifyCmd.SetArgs([]string{"mcp", "integrity", "manifest", "verify", "--", "sh"})
	if err := verifyCmd.Execute(); err == nil || !strings.Contains(err.Error(), "--manifest is required") {
		t.Fatalf("verify err = %v, want manifest required", err)
	}
}

func TestMCPIntegrityManifestSignAndVerifySignature(t *testing.T) {
	dir := t.TempDir()
	ksDir := filepath.Join(dir, "keys")
	ks := domsigning.NewKeystore(ksDir)
	if _, err := ks.GenerateAgent("signer"); err != nil {
		t.Fatalf("generate signer: %v", err)
	}
	manifestPath := filepath.Join(dir, "manifest.json")
	if err := mcpintegrity.SaveManifest(manifestPath, &mcpintegrity.Manifest{
		Version: mcpintegrity.ManifestVersion,
		Entries: map[string]string{
			"/bin/example": strings.Repeat("a", 64),
		},
	}); err != nil {
		t.Fatalf("save manifest: %v", err)
	}

	signCmd := testMCPRoot()
	var signOut bytes.Buffer
	signCmd.SetOut(&signOut)
	signCmd.SetArgs([]string{
		"mcp", "integrity", "manifest", "sign",
		"--manifest", manifestPath,
		"--signer", "signer",
		"--keystore", ksDir,
	})
	if err := signCmd.Execute(); err != nil {
		t.Fatalf("sign: %v", err)
	}
	if !strings.Contains(signOut.String(), "Signature:") {
		t.Fatalf("sign output = %q", signOut.String())
	}

	verifyCmd := testMCPRoot()
	var verifyOut bytes.Buffer
	verifyCmd.SetOut(&verifyOut)
	verifyCmd.SetArgs([]string{
		"mcp", "integrity", "manifest", "verify-signature",
		"--manifest", manifestPath,
		"--signer", "signer",
		"--keystore", ksDir,
	})
	if err := verifyCmd.Execute(); err != nil {
		t.Fatalf("verify signature: %v\noutput: %s", err, verifyOut.String())
	}
	if !strings.Contains(verifyOut.String(), "signature verified") {
		t.Fatalf("verify output = %q", verifyOut.String())
	}
}

func TestSignMCPIntegrityManifestRefusesOutputAliasingSignerKey(t *testing.T) {
	dir := t.TempDir()
	ksDir := filepath.Join(dir, "keys")
	ks := domsigning.NewKeystore(ksDir)
	if _, err := ks.GenerateAgent("alice"); err != nil {
		t.Fatalf("generate signer: %v", err)
	}
	keyPath, err := ks.PrivateKeyPath("alice")
	if err != nil {
		t.Fatalf("PrivateKeyPath: %v", err)
	}
	before, err := os.ReadFile(filepath.Clean(keyPath))
	if err != nil {
		t.Fatalf("read key: %v", err)
	}
	beforeInfo, err := os.Stat(keyPath)
	if err != nil {
		t.Fatalf("stat key: %v", err)
	}
	manifestPath := filepath.Join(dir, "manifest.json")
	if err := mcpintegrity.SaveManifest(manifestPath, &mcpintegrity.Manifest{
		Version: mcpintegrity.ManifestVersion,
		Entries: map[string]string{"/bin/example": strings.Repeat("a", 64)},
	}); err != nil {
		t.Fatalf("save manifest: %v", err)
	}
	_, err = signMCPIntegrityManifest(manifestPath, keyPath, "alice", ksDir)
	after, readErr := os.ReadFile(filepath.Clean(keyPath))
	if readErr != nil {
		t.Fatalf("re-read key: %v", readErr)
	}
	afterInfo, _ := os.Stat(keyPath)
	if err == nil {
		t.Fatal("sign succeeded writing --sig over the signer private key")
	}
	if !bytes.Equal(before, after) {
		t.Fatal("signer private key was overwritten")
	}
	if afterInfo.Mode().Perm() != beforeInfo.Mode().Perm() {
		t.Fatalf("key mode changed from %v to %v", beforeInfo.Mode().Perm(), afterInfo.Mode().Perm())
	}
}

func TestSaveSignatureAfterAliasCheckDoesNotFollowSwappedDest(t *testing.T) {
	if runtime.GOOS == osWindows {
		t.Skip("symlink replacement semantics differ on Windows")
	}
	dir := t.TempDir()
	ksDir := filepath.Join(dir, "keys")
	ks := domsigning.NewKeystore(ksDir)
	if _, err := ks.GenerateAgent("alice"); err != nil {
		t.Fatalf("generate signer: %v", err)
	}
	keyPath, err := ks.PrivateKeyPath("alice")
	if err != nil {
		t.Fatalf("PrivateKeyPath: %v", err)
	}
	before, err := os.ReadFile(filepath.Clean(keyPath))
	if err != nil {
		t.Fatalf("read key: %v", err)
	}
	dest := filepath.Join(dir, "manifest.sig")
	if err := cliutil.RefuseOutputAliases(
		map[string]string{"the signer private key": keyPath},
		map[string]string{"--sig": dest},
	); err != nil {
		t.Fatalf("preflight refused a missing dest: %v", err)
	}
	if err := os.Symlink(keyPath, dest); err != nil {
		t.Fatalf("Symlink dest: %v", err)
	}
	if err := domsigning.SaveSignature([]byte("signature-bytes-here"), dest); err != nil {
		t.Fatalf("SaveSignature: %v", err)
	}
	after, err := os.ReadFile(filepath.Clean(keyPath))
	if err != nil {
		t.Fatalf("re-read key: %v", err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("signer private key was overwritten through a dest swapped in after the alias check")
	}
}

func TestSignMCPIntegrityManifestRefusesOutputAliasingManifest(t *testing.T) {
	dir := t.TempDir()
	ksDir := filepath.Join(dir, "keys")
	ks := domsigning.NewKeystore(ksDir)
	if _, err := ks.GenerateAgent("alice"); err != nil {
		t.Fatalf("generate signer: %v", err)
	}
	manifestPath := filepath.Join(dir, "manifest.json")
	if err := mcpintegrity.SaveManifest(manifestPath, &mcpintegrity.Manifest{
		Version: mcpintegrity.ManifestVersion,
		Entries: map[string]string{"/bin/example": strings.Repeat("a", 64)},
	}); err != nil {
		t.Fatalf("save manifest: %v", err)
	}
	before, err := os.ReadFile(filepath.Clean(manifestPath))
	if err != nil {
		t.Fatalf("read manifest: %v", err)
	}
	_, err = signMCPIntegrityManifest(manifestPath, manifestPath, "alice", ksDir)
	after, readErr := os.ReadFile(filepath.Clean(manifestPath))
	if readErr != nil {
		t.Fatalf("re-read manifest: %v", readErr)
	}
	if err == nil {
		t.Fatal("sign succeeded writing --sig over --manifest")
	}
	if !strings.Contains(err.Error(), "--sig must not name --manifest") {
		t.Fatalf("sign error = %v, want manifest alias refusal", err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("integrity manifest was overwritten")
	}
}

func TestSignMCPIntegrityManifestRefusesPartnerOutputAliasingManifest(t *testing.T) {
	dir := t.TempDir()
	ksDir := filepath.Join(dir, "keys")
	ks := domsigning.NewKeystore(ksDir)
	if _, err := ks.GenerateAgentWithPartner("alice"); err != nil {
		t.Fatalf("generate signer: %v", err)
	}
	sigPath := filepath.Join(dir, "manifest.sig")
	manifestPath := sigPath + domsigning.PartnerSigExtension
	if err := mcpintegrity.SaveManifest(manifestPath, &mcpintegrity.Manifest{
		Version: mcpintegrity.ManifestVersion,
		Entries: map[string]string{"/bin/example": strings.Repeat("a", 64)},
	}); err != nil {
		t.Fatalf("save manifest: %v", err)
	}
	before, err := os.ReadFile(filepath.Clean(manifestPath))
	if err != nil {
		t.Fatalf("read manifest: %v", err)
	}
	_, err = signMCPIntegrityManifest(manifestPath, sigPath, "alice", ksDir)
	after, readErr := os.ReadFile(filepath.Clean(manifestPath))
	if readErr != nil {
		t.Fatalf("re-read manifest: %v", readErr)
	}
	if err == nil {
		t.Fatal("sign succeeded writing --sig.mldsa over --manifest")
	}
	if !strings.Contains(err.Error(), "must not name --manifest") {
		t.Fatalf("sign error = %v, want manifest alias refusal", err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("integrity manifest was overwritten by partner signature")
	}
}

func TestMCPIntegrityManifestVerifySignatureReportsTamper(t *testing.T) {
	dir := t.TempDir()
	ksDir := filepath.Join(dir, "keys")
	ks := domsigning.NewKeystore(ksDir)
	if _, err := ks.GenerateAgent("signer"); err != nil {
		t.Fatalf("generate signer: %v", err)
	}
	manifestPath := filepath.Join(dir, "manifest.json")
	if err := mcpintegrity.SaveManifest(manifestPath, &mcpintegrity.Manifest{
		Version: mcpintegrity.ManifestVersion,
		Entries: map[string]string{
			"/bin/example": strings.Repeat("a", 64),
		},
	}); err != nil {
		t.Fatalf("save manifest: %v", err)
	}
	signReport, err := signMCPIntegrityManifest(manifestPath, "", "signer", ksDir)
	if err != nil {
		t.Fatalf("sign manifest: %v", err)
	}
	if err := mcpintegrity.SaveManifest(manifestPath, &mcpintegrity.Manifest{
		Version: mcpintegrity.ManifestVersion,
		Entries: map[string]string{
			"/bin/example": strings.Repeat("b", 64),
		},
	}); err != nil {
		t.Fatalf("tamper manifest: %v", err)
	}

	verifyCmd := testMCPRoot()
	var out bytes.Buffer
	verifyCmd.SetOut(&out)
	verifyCmd.SetArgs([]string{
		"mcp", "integrity", "manifest", "verify-signature",
		"--manifest", manifestPath,
		"--sig", signReport.Signature,
		"--signer", "signer",
		"--keystore", ksDir,
		"--json",
	})
	err = verifyCmd.Execute()
	if err == nil {
		t.Fatal("expected verify-signature failure for tampered manifest")
	}
	var report mcpIntegrityReport
	if jsonErr := json.Unmarshal(out.Bytes(), &report); jsonErr != nil {
		t.Fatalf("unmarshal report: %v\n%s", jsonErr, out.String())
	}
	if report.OK {
		t.Fatalf("report OK = true, want false: %+v", report)
	}
	if len(report.Reasons) == 0 || !strings.Contains(report.Reasons[0], "signature verification failed") {
		t.Fatalf("reasons = %+v, want signature verification failure", report.Reasons)
	}
}

func TestMCPIntegrityManifestVerifySignatureReportsSetupError(t *testing.T) {
	t.Setenv("PIPELOCK_AGENT", "")
	dir := t.TempDir()
	manifestPath := filepath.Join(dir, "manifest.json")
	if err := mcpintegrity.SaveManifest(manifestPath, &mcpintegrity.Manifest{
		Version: mcpintegrity.ManifestVersion,
		Entries: map[string]string{
			"/bin/example": strings.Repeat("a", 64),
		},
	}); err != nil {
		t.Fatalf("save manifest: %v", err)
	}

	verifyCmd := testMCPRoot()
	var out bytes.Buffer
	verifyCmd.SetOut(&out)
	verifyCmd.SetArgs([]string{
		"mcp", "integrity", "manifest", "verify-signature",
		"--manifest", manifestPath,
		"--json",
	})
	err := verifyCmd.Execute()
	if err == nil {
		t.Fatal("expected verify-signature failure without signer")
	}
	var report mcpIntegrityReport
	if jsonErr := json.Unmarshal(out.Bytes(), &report); jsonErr != nil {
		t.Fatalf("unmarshal report: %v\n%s", jsonErr, out.String())
	}
	if report.OK {
		t.Fatalf("report OK = true, want false: %+v", report)
	}
	if report.Manifest != manifestPath {
		t.Fatalf("Manifest = %q, want %q", report.Manifest, manifestPath)
	}
	if report.Signature != manifestPath+domsigning.SigExtension {
		t.Fatalf("Signature = %q, want default signature path", report.Signature)
	}
	if len(report.Reasons) == 0 || !strings.Contains(report.Reasons[0], "signer name required") {
		t.Fatalf("reasons = %+v, want signer setup error", report.Reasons)
	}
}

func TestMCPIntegrityManifestGenerateSuppressesSuspiciousFlag(t *testing.T) {
	if runtime.GOOS == osWindows {
		t.Skip("test uses POSIX shebang script")
	}
	// When the operator points generate at a script that lives inside the
	// --workdir they passed (the expected case for relative resolution),
	// the underlying VerifyResult.Suspicious flag goes true. That flag
	// is meaningful at runtime, not at generate time; surfacing it would
	// train operators to ignore it. Confirm the report omits it.
	dir := t.TempDir()
	script := filepath.Join(dir, "server.sh")
	if err := os.WriteFile(script, []byte("#!/bin/sh\necho mcp\n"), 0o600); err != nil {
		t.Fatalf("write script: %v", err)
	}
	manifestPath := filepath.Join(dir, "manifest.json")

	cmd := testMCPRoot()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetArgs([]string{
		"mcp", "integrity", "manifest", "generate",
		"--output", manifestPath,
		"--workdir", dir,
		"--json",
		"--", script,
	})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("generate: %v", err)
	}
	if strings.Contains(out.String(), "suspicious") {
		t.Fatalf("generate JSON should omit suspicious, got:\n%s", out.String())
	}
	var report mcpIntegrityReport
	if err := json.Unmarshal(out.Bytes(), &report); err != nil {
		t.Fatalf("unmarshal: %v\n%s", err, out.String())
	}
	if report.Suspicious {
		t.Fatalf("generate report should suppress Suspicious flag, got %+v", report)
	}
	if !report.OK {
		t.Fatalf("expected OK=true on successful generate, got %+v", report)
	}
}

func TestMCPIntegrityManifestEntriesUseResolveOnly(t *testing.T) {
	if runtime.GOOS == osWindows {
		t.Skip("test uses POSIX shell command")
	}
	dir := t.TempDir()
	script := filepath.Join(dir, "server.sh")
	if err := os.WriteFile(script, []byte("echo mcp\n"), 0o600); err != nil {
		t.Fatalf("write script: %v", err)
	}

	entries, result, err := manifestEntriesForCommand([]string{"sh", "server.sh"}, dir)
	if err != nil {
		t.Fatalf("manifestEntriesForCommand: %v", err)
	}
	resolvedScript, err := filepath.EvalSymlinks(script)
	if err != nil {
		t.Fatalf("resolve script: %v", err)
	}
	if _, ok := entries[result.ResolvedPath]; !ok {
		t.Fatalf("entries missing resolved interpreter %q: %+v", result.ResolvedPath, entries)
	}
	if _, ok := entries[resolvedScript]; !ok {
		t.Fatalf("entries missing resolved script %q: %+v", resolvedScript, entries)
	}
	if result.Verified || result.Reason != "" || len(result.Reasons) != 0 {
		t.Fatalf("manifest generation should not carry verify failure state: %+v", result)
	}
}

func TestMCPIntegrityManifestMergePreservesExistingEntries(t *testing.T) {
	if runtime.GOOS == osWindows {
		t.Skip("test uses POSIX shell command")
	}
	dir := t.TempDir()
	manifestPath := filepath.Join(dir, "manifest.json")

	// First generate pins one command.
	first := testMCPRoot()
	first.SetOut(&bytes.Buffer{})
	first.SetArgs([]string{"mcp", "integrity", "manifest", "generate", "--output", manifestPath, "--", "sh"})
	if err := first.Execute(); err != nil {
		t.Fatalf("first generate: %v", err)
	}
	before, err := mcpintegrity.LoadManifest(manifestPath)
	if err != nil {
		t.Fatalf("load before merge: %v", err)
	}
	if len(before.Entries) == 0 {
		t.Fatalf("first generate produced empty manifest")
	}

	// Second generate adds another command via --merge.
	second := testMCPRoot()
	second.SetOut(&bytes.Buffer{})
	second.SetArgs([]string{"mcp", "integrity", "manifest", "generate", "--output", manifestPath, "--merge", "--", "/bin/true"})
	if err := second.Execute(); err != nil {
		t.Fatalf("merge generate: %v", err)
	}

	after, err := mcpintegrity.LoadManifest(manifestPath)
	if err != nil {
		t.Fatalf("load after merge: %v", err)
	}
	for path, hash := range before.Entries {
		got, ok := after.Entries[path]
		if !ok {
			t.Errorf("merge dropped pre-existing entry %s", path)
			continue
		}
		if got != hash {
			t.Errorf("merge mutated pre-existing entry %s: before=%s after=%s", path, hash, got)
		}
	}
	if len(after.Entries) <= len(before.Entries) {
		t.Errorf("merge should add at least one new entry: before=%d after=%d", len(before.Entries), len(after.Entries))
	}
}

func TestMCPIntegrityManifestEnvShebangIsPinned(t *testing.T) {
	if runtime.GOOS == osWindows {
		t.Skip("test uses POSIX shebang script")
	}
	// Validates the /usr/bin/env shebang path through the CLI surface.
	// A shebang script that uses `#!/usr/bin/env sh` must result in BOTH
	// the resolved interpreter and the resolved script being pinned, so a
	// swap of either component is detected at verify time.
	dir := t.TempDir()
	script := filepath.Join(dir, "envscript.sh")
	if err := os.WriteFile(script, []byte("#!/usr/bin/env sh\necho hello\n"), 0o600); err != nil {
		t.Fatalf("write script: %v", err)
	}
	manifestPath := filepath.Join(dir, "manifest.json")

	cmd := testMCPRoot()
	cmd.SetOut(&bytes.Buffer{})
	cmd.SetArgs([]string{"mcp", "integrity", "manifest", "generate", "--output", manifestPath, "--", script})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("generate: %v", err)
	}

	manifest, err := mcpintegrity.LoadManifest(manifestPath)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	resolvedScript, err := filepath.EvalSymlinks(script)
	if err != nil {
		t.Fatalf("resolve script: %v", err)
	}
	if _, ok := manifest.Entries[resolvedScript]; !ok {
		t.Fatalf("manifest missing script entry %q: %+v", resolvedScript, manifest.Entries)
	}
	// At least 2 entries: the resolved shebang interpreter + the script.
	if len(manifest.Entries) < 2 {
		t.Fatalf("expected interpreter + script pinned, got %d entries: %+v", len(manifest.Entries), manifest.Entries)
	}

	verifyCmd := testMCPRoot()
	verifyCmd.SetOut(&bytes.Buffer{})
	verifyCmd.SetArgs([]string{"mcp", "integrity", "manifest", "verify", "--manifest", manifestPath, "--", script})
	if err := verifyCmd.Execute(); err != nil {
		t.Fatalf("verify: %v", err)
	}
}
