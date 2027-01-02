//go:build enterprise

// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Elastic-2.0
// Licensed under the Elastic License 2.0. See enterprise/LICENSE.

package entcli

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/license"
	"github.com/luckyPipewrench/pipelock/internal/pqsig"
	"github.com/luckyPipewrench/pipelock/internal/signing"
)

func TestLicenseIssueAndVerifyDual(t *testing.T) {
	t.Setenv(license.EnvLicenseKey, "")
	t.Setenv(license.EnvLicenseCRLFile, "")
	t.Setenv(license.EnvLicenseIntermediateFile, "")
	t.Setenv(license.EnvLicenseRequireIntermediate, "")
	dir := t.TempDir()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	edFile := filepath.Join(dir, "root.key")
	if err := signing.SavePrivateKey(priv, edFile); err != nil {
		t.Fatal(err)
	}
	pqFile := filepath.Join(dir, "root-mldsa.key")
	pqPublic, err := pqsig.GenerateKeyFile(pqFile, license.PurposeRootMLDSA)
	if err != nil {
		t.Fatal(err)
	}
	pqPublicFile := filepath.Join(dir, "root-mldsa.pub")
	if err := os.WriteFile(pqPublicFile, []byte(pqPublic), 0o600); err != nil {
		t.Fatal(err)
	}

	exportPath := filepath.Join(dir, "issuance.json")
	cmd := licenseIssueCmd()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetArgs([]string{
		"--key", edFile, "--mldsa-key", pqFile, "--mldsa-root",
		"--email", "subject@example.com", "--break-glass", "--export", exportPath,
	})
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	fields := strings.Fields(out.String())
	if len(fields) == 0 || !license.IsDualToken(fields[len(fields)-1]) {
		t.Fatal("issue command did not emit a v2 token")
	}
	token := fields[len(fields)-1]
	tokenPath := filepath.Join(dir, "license.token")
	install := licenseInstallCmd()
	install.SetOut(&out)
	install.SetArgs([]string{token, "--path", tokenPath})
	if err := install.Execute(); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(dir, "pipelock.yaml")
	configText := fmt.Sprintf("mode: balanced\nlicense_public_key: %s\nlicense_file: %s\nlicense_mldsa_public_key_file: %s\n",
		hex.EncodeToString(pub), filepath.Base(tokenPath), filepath.Base(pqPublicFile))
	if err := os.WriteFile(configPath, []byte(configText), 0o600); err != nil {
		t.Fatal(err)
	}
	report, err := buildLicenseStatusReport(configPath, "")
	if err != nil || report.LicenseID == "" {
		t.Fatalf("license status: %v", err)
	}
	tempRoot, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tempRoot.Close() }()
	exportData, err := tempRoot.ReadFile(filepath.Base(exportPath))
	if err != nil {
		t.Fatal(err)
	}
	keys, err := license.LoadMLDSAPublicKeys(pqPublicFile)
	if err != nil {
		t.Fatal(err)
	}
	export, err := license.ParseAndVerifyIssuanceExport(exportData, pub, keys...)
	if err != nil || export.Payload.LicenseID != report.LicenseID || export.Payload.TokenSHA256 != license.TokenSHA256Hex(token) {
		t.Fatalf("verify CLI issuance export: %v", err)
	}
	opts := license.VerifyOptions{RootPub: pub, RootMLDSA: keys, Now: time.Now()}
	if _, err := license.VerifyTokenWithOptions(token, opts); err != nil {
		t.Fatal(err)
	}
}

func TestLicenseIssueRejectsMLDSARootWithoutKey(t *testing.T) {
	dir := t.TempDir()
	_, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	edFile := filepath.Join(dir, "root.key")
	if err := signing.SavePrivateKey(priv, edFile); err != nil {
		t.Fatal(err)
	}
	cmd := licenseIssueCmd()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetArgs([]string{
		"--key", edFile, "--mldsa-root",
		"--email", "subject@example.com", "--features", "",
	})
	if err := cmd.Execute(); err == nil || !strings.Contains(err.Error(), "--mldsa-key") {
		t.Fatalf("expected --mldsa-root without --mldsa-key to fail, got err=%v out=%q", err, out.String())
	}
}
