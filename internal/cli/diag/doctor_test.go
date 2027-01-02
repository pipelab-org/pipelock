// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package diag

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/certgen"
	"github.com/luckyPipewrench/pipelock/internal/cliutil"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/contract/runtime/contractruntimetest"
	"github.com/luckyPipewrench/pipelock/internal/filesentry"
	"github.com/luckyPipewrench/pipelock/internal/license"
	"github.com/luckyPipewrench/pipelock/internal/recorder"
)

func TestDoctorJSONReportsWarningsForDefaultTopology(t *testing.T) {
	var buf bytes.Buffer
	cmd := DoctorCmd()
	cmd.SetOut(&buf)
	cmd.SetArgs([]string{"--json"})
	err := cmd.Execute()
	if err == nil {
		t.Fatal("expected warnings for default topology")
	}
	if cliutil.ExitCodeOf(err) != 1 {
		t.Fatalf("exit code = %d, want 1", cliutil.ExitCodeOf(err))
	}

	var report doctorReport
	if err := json.Unmarshal(buf.Bytes(), &report); err != nil {
		t.Fatalf("invalid JSON output: %v\n%s", err, buf.String())
	}
	if report.Summary.Warnings == 0 {
		t.Fatalf("expected warnings in report: %+v", report.Summary)
	}
	if !doctorReportHasCheck(report, "direct_egress_boundary", doctorStatusInfo) {
		t.Fatalf("missing direct egress info: %+v", report.Checks)
	}
}

func TestDoctorStartupFlagAddsHostChecksAndRetallies(t *testing.T) {
	var buf bytes.Buffer
	cmd := DoctorCmd()
	cmd.SetOut(&buf)
	cmd.SetArgs([]string{"--startup", "--check-ports", "--json"})
	_ = cmd.Execute()

	var report doctorReport
	if err := json.Unmarshal(buf.Bytes(), &report); err != nil {
		t.Fatalf("invalid JSON output: %v\n%s", err, buf.String())
	}
	if !doctorReportHasCheck(report, "startup_dlp_secrets_file", doctorStatusInfo) {
		t.Fatalf("missing startup DLP check: %+v", report.Checks)
	}
	if !doctorReportHasCheck(report, "startup_tls_ca", doctorStatusInfo) {
		t.Fatalf("missing startup TLS check: %+v", report.Checks)
	}
	want := retallyDoctorSummary(report.Checks)
	if report.Summary != want {
		t.Fatalf("summary = %+v, want %+v", report.Summary, want)
	}
}

func TestBuildDoctorReportFlagsMissingMCPManifest(t *testing.T) {
	cfg := config.Defaults()
	cfg.MCPBinaryIntegrity.Enabled = true
	cfg.MCPBinaryIntegrity.ManifestPath = filepath.Join(t.TempDir(), "missing.json")

	report := buildDoctorReport(cfg, configLabelDefaults)
	if !doctorReportHasCheck(report, "mcp_binary_integrity", doctorStatusFail) {
		t.Fatalf("expected mcp_binary_integrity failure: %+v", report.Checks)
	}
}

func TestBuildDoctorReportAcceptsReadableMCPManifestButStillWarns(t *testing.T) {
	dir := t.TempDir()
	manifestPath := filepath.Join(dir, "manifest.json")
	if err := os.WriteFile(manifestPath, []byte("{}\n"), 0o600); err != nil {
		t.Fatalf("write manifest: %v", err)
	}
	cfg := config.Defaults()
	cfg.MCPBinaryIntegrity.Enabled = true
	cfg.MCPBinaryIntegrity.ManifestPath = manifestPath

	report := buildDoctorReport(cfg, configLabelDefaults)
	var got doctorReportCheck
	for _, check := range report.Checks {
		if check.Name == "mcp_binary_integrity" {
			got = check
			break
		}
	}
	if got.Status != doctorStatusWarn {
		t.Fatalf("status = %q, want warn; check=%+v", got.Status, got)
	}
	if !strings.Contains(got.Detail, "wrapper invocation") {
		t.Fatalf("detail should mention wrapper proof, got %q", got.Detail)
	}
}

func TestBuildDoctorReportRejectsDirectoryMCPManifest(t *testing.T) {
	cfg := config.Defaults()
	cfg.MCPBinaryIntegrity.Enabled = true
	cfg.MCPBinaryIntegrity.ManifestPath = t.TempDir()

	report := buildDoctorReport(cfg, configLabelDefaults)
	if !doctorReportHasCheck(report, "mcp_binary_integrity", doctorStatusFail) {
		t.Fatalf("expected directory mcp_binary_integrity failure: %+v", report.Checks)
	}
}

func TestBuildDoctorReportRejectsStatOnlyMCPManifest(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can open mode 000 files")
	}
	dir := t.TempDir()
	manifestPath := filepath.Join(dir, "manifest.json")
	if err := os.WriteFile(manifestPath, []byte("{}\n"), 0o000); err != nil {
		t.Fatalf("write manifest: %v", err)
	}
	cfg := config.Defaults()
	cfg.MCPBinaryIntegrity.Enabled = true
	cfg.MCPBinaryIntegrity.ManifestPath = manifestPath

	report := buildDoctorReport(cfg, configLabelDefaults)
	if !doctorReportHasCheck(report, "mcp_binary_integrity", doctorStatusFail) {
		t.Fatalf("expected unreadable mcp_binary_integrity failure: %+v", report.Checks)
	}
}

func TestCheckDoctorStartupDLPSecretsFile(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		setup  func(t *testing.T, cfg *config.Config)
		status string
		detail string
	}{
		{
			name:   "not_configured",
			setup:  func(t *testing.T, cfg *config.Config) {},
			status: doctorStatusInfo,
			detail: "not configured",
		},
		{
			name: "loadable",
			setup: func(t *testing.T, cfg *config.Config) {
				path := filepath.Join(t.TempDir(), "secrets.txt")
				if err := os.WriteFile(path, []byte("secret-value-for-doctor\n"), 0o600); err != nil {
					t.Fatalf("write secrets file: %v", err)
				}
				cfg.DLP.SecretsFile = path
			},
			status: doctorStatusOK,
			detail: "loadable",
		},
		{
			name: "directory",
			setup: func(t *testing.T, cfg *config.Config) {
				cfg.DLP.SecretsFile = t.TempDir()
			},
			status: doctorStatusFail,
			detail: "cannot be loaded",
		},
		{
			name: "missing",
			setup: func(t *testing.T, cfg *config.Config) {
				cfg.DLP.SecretsFile = filepath.Join(t.TempDir(), "missing.txt")
			},
			status: doctorStatusFail,
			detail: "cannot be loaded",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			cfg := config.Defaults()
			tt.setup(t, cfg)
			check := checkDoctorStartupDLPSecretsFile(cfg)
			if check.Status != tt.status {
				t.Fatalf("status = %q, want %q; check=%+v", check.Status, tt.status, check)
			}
			if !strings.Contains(check.Detail, tt.detail) {
				t.Fatalf("detail = %q, want substring %q", check.Detail, tt.detail)
			}
		})
	}
}

func TestCheckDoctorStartupTLSCA(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	caCert := filepath.Join(dir, "ca.pem")
	caKey := filepath.Join(dir, "ca.key")
	cert, key, _, err := certgen.GenerateCA("Doctor Test", time.Hour)
	if err != nil {
		t.Fatalf("generate CA: %v", err)
	}
	if err := certgen.SaveCA(caCert, caKey, cert, key); err != nil {
		t.Fatalf("save CA: %v", err)
	}

	tests := []struct {
		name   string
		setup  func(cfg *config.Config)
		status string
		detail string
	}{
		{
			name:   "disabled",
			setup:  func(cfg *config.Config) {},
			status: doctorStatusInfo,
			detail: "disabled",
		},
		{
			name: "valid_ca",
			setup: func(cfg *config.Config) {
				cfg.TLSInterception.Enabled = true
				cfg.TLSInterception.CACertPath = caCert
				cfg.TLSInterception.CAKeyPath = caKey
			},
			status: doctorStatusOK,
			detail: "parses successfully",
		},
		{
			name: "invalid_ca",
			setup: func(cfg *config.Config) {
				cfg.TLSInterception.Enabled = true
				cfg.TLSInterception.CACertPath = filepath.Join(dir, "invalid-ca.pem")
				cfg.TLSInterception.CAKeyPath = caKey
				if err := os.WriteFile(cfg.TLSInterception.CACertPath, []byte("not pem\n"), 0o600); err != nil {
					t.Fatalf("write invalid CA: %v", err)
				}
			},
			status: doctorStatusFail,
			detail: "cannot be parsed",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := config.Defaults()
			tt.setup(cfg)
			check := checkDoctorStartupTLSCA(cfg)
			if check.Status != tt.status {
				t.Fatalf("status = %q, want %q; check=%+v", check.Status, tt.status, check)
			}
			if !strings.Contains(check.Detail, tt.detail) {
				t.Fatalf("detail = %q, want substring %q", check.Detail, tt.detail)
			}
		})
	}
}

func TestCheckDoctorFlightRecorderWarnsForUnverifiedMissingDir(t *testing.T) {
	t.Parallel()

	cfg := config.Defaults()
	cfg.FlightRecorder.Enabled = true
	cfg.FlightRecorder.Dir = filepath.Join(t.TempDir(), "runtime-created")

	check := checkDoctorFlightRecorder(cfg)
	if check.Status != doctorStatusWarn {
		t.Fatalf("status = %q, want warn; check=%+v", check.Status, check)
	}
	if check.Reachable || check.Enforcing {
		t.Fatalf("missing directory must not claim reachable/enforcing: %+v", check)
	}
	if !strings.Contains(check.Detail, "not verified") {
		t.Fatalf("detail = %q, want unverified warning", check.Detail)
	}
}

func TestCheckDoctorFlightRecorderWarnsBeforeEvidenceFileCap(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name           string
		files          int
		wantStatus     string
		wantDetail     string
		wantDetailAlso string
	}{
		{
			name:       "below_warning",
			files:      recorder.EvidenceFileWarningThreshold - 1,
			wantStatus: doctorStatusOK,
		},
		{
			name:       "at_warning",
			files:      recorder.EvidenceFileWarningThreshold,
			wantStatus: doctorStatusWarn,
			wantDetail: fmt.Sprintf("warning threshold is %d", recorder.EvidenceFileWarningThreshold),
		},
		{
			// Exactly at the cap the read paths still work, so this must warn
			// rather than fail. This is the boundary an off-by-one would flip.
			name:       "at_cap",
			files:      recorder.MaxEvidenceReadDirectoryEntries,
			wantStatus: doctorStatusWarn,
		},
		{
			// Past the cap the evidence READ paths refuse, so doctor must fail
			// rather than warn. Receipt emission is deliberately unaffected:
			// resume is no longer gated by shard count, and the detail string
			// has to say so, because an operator reading "over the cap" during
			// an incident otherwise concludes their receipts have stopped.
			name:       "over_cap",
			files:      recorder.MaxEvidenceReadDirectoryEntries + 1,
			wantStatus: doctorStatusFail,
			wantDetail: fmt.Sprintf("over the %d-file evidence read cap", recorder.MaxEvidenceReadDirectoryEntries),
			// The disclaimer is the operator-critical half: without it someone
			// reading "over the cap" mid-incident concludes receipts stopped.
			wantDetailAlso: "receipt emission is unaffected",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			writeDoctorEvidenceShards(t, dir, "proxy", tt.files)
			cfg := config.Defaults()
			cfg.FlightRecorder.Enabled = true
			cfg.FlightRecorder.Dir = dir

			check := checkDoctorFlightRecorder(cfg)
			if check.Status != tt.wantStatus {
				t.Fatalf("status = %q, want %q; check=%+v", check.Status, tt.wantStatus, check)
			}
			if tt.wantDetailAlso != "" && !strings.Contains(check.Detail, tt.wantDetailAlso) {
				t.Fatalf("detail = %q, want substring %q", check.Detail, tt.wantDetailAlso)
			}
			if tt.wantDetail != "" && !strings.Contains(check.Detail, tt.wantDetail) {
				t.Fatalf("detail = %q, want substring %q", check.Detail, tt.wantDetail)
			}
		})
	}
}

func writeDoctorEvidenceShards(t *testing.T, dir, sessionID string, count int) {
	t.Helper()
	for i := range count {
		path := filepath.Join(dir, fmt.Sprintf("evidence-%s-%d.jsonl", sessionID, i))
		if err := os.WriteFile(path, []byte("{}\n"), 0o600); err != nil {
			t.Fatalf("write evidence shard %d: %v", i, err)
		}
	}
}

func TestBuildDoctorReportWarnsWhenGlobalEnforceDisabled(t *testing.T) {
	dir := t.TempDir()
	caCert := filepath.Join(dir, "ca.pem")
	caKey := filepath.Join(dir, "ca.key")
	if err := os.WriteFile(caCert, []byte("test ca cert bytes\n"), 0o600); err != nil {
		t.Fatalf("write ca cert: %v", err)
	}
	if err := os.WriteFile(caKey, []byte("test ca key bytes\n"), 0o600); err != nil {
		t.Fatalf("write ca key: %v", err)
	}

	cfg := config.Defaults()
	enforce := false
	cfg.Enforce = &enforce
	cfg.TLSInterception.Enabled = true
	cfg.TLSInterception.CACertPath = caCert
	cfg.TLSInterception.CAKeyPath = caKey
	cfg.BrowserShield.Enabled = true

	report := buildDoctorReport(cfg, configLabelDefaults)
	for _, name := range []string{"http_proxy", "request_body_scanning", "tls_interception", "browser_shield"} {
		if !doctorReportHasCheck(report, name, doctorStatusWarn) {
			t.Errorf("expected %s warning when enforce=false: %+v", name, doctorCheckFor(report, name))
		}
		if check := doctorCheckFor(report, name); check.Enforcing {
			t.Errorf("expected %s Enforcing=false when enforce=false, got %+v", name, check)
		}
	}
}

func TestBuildDoctorReportShowsLicenseExpiryWarning(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	lic := license.License{
		ID:        "lic_doctor_warning",
		Email:     "doctor@example.com",
		IssuedAt:  now.Add(-11 * 24 * time.Hour).Unix(),
		ExpiresAt: now.Add(3 * 24 * time.Hour).Unix(),
		Features:  []string{license.FeatureAgents},
		Tier:      "trial",
	}
	token, err := license.Issue(lic, priv)
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Defaults()
	cfg.LicenseKey = token
	cfg.LicensePublicKey = hex.EncodeToString(pub)

	report := buildDoctorReport(cfg, configLabelDefaults)
	check := doctorCheckFor(report, "license_status")
	if check.Status != doctorStatusWarn {
		t.Fatalf("license status = %+v, want warning", check)
	}
	for _, want := range []string{
		"trial ends in",
		"Pro features stop at expiry.",
		"Subscribe at https://pipelab.org/pricing/",
		"4-day lifetime-aware band",
	} {
		if !strings.Contains(check.Detail, want) {
			t.Fatalf("detail = %q, want %q", check.Detail, want)
		}
	}
}

func TestDoctorLicenseStatusBranches(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	active := license.License{
		ID:        "lic_doctor_active",
		Email:     "doctor@example.com",
		IssuedAt:  now.Unix(),
		ExpiresAt: now.Add(45 * 24 * time.Hour).Unix(),
		Features:  []string{license.FeatureAgents},
	}
	activeToken, err := license.Issue(active, priv)
	if err != nil {
		t.Fatal(err)
	}

	t.Run("missing", func(t *testing.T) {
		check := checkDoctorLicense(config.Defaults())
		if check.Status != doctorStatusInfo {
			t.Fatalf("check = %+v, want info", check)
		}
	})

	t.Run("invalid configured public key fails verification", func(t *testing.T) {
		cfg := config.Defaults()
		cfg.LicenseKey = activeToken
		cfg.LicensePublicKey = "not-hex"
		check := checkDoctorLicense(cfg)
		if check.Status != doctorStatusWarn || !strings.Contains(check.Detail, "invalid license public key") {
			t.Fatalf("check = %+v, want invalid key warning", check)
		}
	})

	t.Run("decode fallback without public key", func(t *testing.T) {
		cfg := config.Defaults()
		cfg.LicenseKey = activeToken
		check := checkDoctorLicense(cfg)
		if check.Status != doctorStatusWarn || !strings.Contains(check.Detail, "signature could not be verified") {
			t.Fatalf("check = %+v, want no-key verification warning", check)
		}
	})

	t.Run("configured revoked flag fails", func(t *testing.T) {
		cfg := config.Defaults()
		cfg.LicenseKey = activeToken
		cfg.LicensePublicKey = hex.EncodeToString(pub)
		cfg.LicenseRevoked = true
		cfg.LicenseRevocationReason = "revoked by issuer; contact billing"
		check := checkDoctorLicense(cfg)
		if check.Status != doctorStatusFail || !strings.Contains(check.Detail, "revoked") {
			t.Fatalf("check = %+v, want revoked failure", check)
		}
	})

	t.Run("thirty day expiry band is info", func(t *testing.T) {
		lic := active
		lic.ID = "lic_doctor_30"
		lic.IssuedAt = now.Add(-31 * 24 * time.Hour).Unix()
		lic.ExpiresAt = now.Add(29 * 24 * time.Hour).Unix()
		token, err := license.Issue(lic, priv)
		if err != nil {
			t.Fatal(err)
		}
		cfg := config.Defaults()
		cfg.LicenseKey = token
		cfg.LicensePublicKey = hex.EncodeToString(pub)
		check := checkDoctorLicense(cfg)
		if check.Status != doctorStatusInfo || !strings.Contains(check.Detail, "30-day lifetime-aware band") {
			t.Fatalf("check = %+v, want info renewal band", check)
		}
	})

	t.Run("bad CRL path reports verification warning", func(t *testing.T) {
		cfg := config.Defaults()
		cfg.LicenseKey = activeToken
		cfg.LicensePublicKey = hex.EncodeToString(pub)
		cfg.LicenseCRLFile = filepath.Join(t.TempDir(), "missing-crl.json")
		check := checkDoctorLicense(cfg)
		if check.Status != doctorStatusWarn || !strings.Contains(check.Detail, "license verification failed") {
			t.Fatalf("check = %+v, want CRL verification warning", check)
		}
	})

	t.Run("valid signed CRL", func(t *testing.T) {
		crl, err := license.SignCRL(license.CRLPayload{
			Version:   license.CRLVersion,
			IssuedAt:  now.Add(-time.Hour).Unix(),
			ExpiresAt: now.Add(24 * time.Hour).Unix(),
			Revoked: []license.RevokedLicense{{
				ID:        "lic_other",
				RevokedAt: now.Add(-time.Hour).Unix(),
			}},
		}, priv)
		if err != nil {
			t.Fatal(err)
		}
		data, err := json.Marshal(crl)
		if err != nil {
			t.Fatal(err)
		}
		crlPath := filepath.Join(t.TempDir(), "crl.json")
		if err := os.WriteFile(crlPath, data, 0o600); err != nil {
			t.Fatal(err)
		}
		cfg := config.Defaults()
		cfg.LicenseKey = activeToken
		cfg.LicensePublicKey = hex.EncodeToString(pub)
		cfg.LicenseCRLFile = crlPath
		check := checkDoctorLicense(cfg)
		if check.Status != doctorStatusOK || !strings.Contains(check.Detail, "signed CRL configured") {
			t.Fatalf("check = %+v, want ok CRL detail", check)
		}
	})

	t.Run("valid intermediate detail", func(t *testing.T) {
		rootPub, rootPriv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		intermediatePub, intermediatePriv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		im, err := license.SignIntermediate(license.IntermediatePayload{
			Serial:    "im_doctor",
			Purpose:   license.PurposeLicenseSigning,
			Algorithm: license.AlgorithmEd25519,
			PublicKey: hex.EncodeToString(intermediatePub),
			NotBefore: now.Add(-time.Minute).Unix(),
			NotAfter:  now.Add(time.Hour).Unix(),
			IssuedAt:  now.Add(-time.Minute).Unix(),
		}, rootPriv)
		if err != nil {
			t.Fatal(err)
		}
		cert, err := json.Marshal(im)
		if err != nil {
			t.Fatal(err)
		}
		token, err := license.Issue(active, intermediatePriv)
		if err != nil {
			t.Fatal(err)
		}
		cfg := config.Defaults()
		cfg.LicenseKey = token
		cfg.LicensePublicKey = hex.EncodeToString(rootPub)
		cfg.LicenseIntermediateCert = cert

		check := checkDoctorLicense(cfg)
		if check.Status != doctorStatusOK || !strings.Contains(check.Detail, "intermediate certificate configured") {
			t.Fatalf("check = %+v, want ok intermediate detail", check)
		}
	})

	t.Run("revoked from CRL", func(t *testing.T) {
		crl, err := license.SignCRL(license.CRLPayload{
			Version:   license.CRLVersion,
			IssuedAt:  now.Add(-time.Hour).Unix(),
			ExpiresAt: now.Add(24 * time.Hour).Unix(),
			Revoked: []license.RevokedLicense{{
				ID:        active.ID,
				RevokedAt: now.Add(-time.Hour).Unix(),
			}},
		}, priv)
		if err != nil {
			t.Fatal(err)
		}
		data, err := json.Marshal(crl)
		if err != nil {
			t.Fatal(err)
		}
		crlPath := filepath.Join(t.TempDir(), "crl.json")
		if err := os.WriteFile(crlPath, data, 0o600); err != nil {
			t.Fatal(err)
		}
		cfg := config.Defaults()
		cfg.LicenseKey = activeToken
		cfg.LicensePublicKey = hex.EncodeToString(pub)
		cfg.LicenseCRLFile = crlPath
		check := checkDoctorLicense(cfg)
		if check.Status != doctorStatusFail {
			t.Fatalf("check = %+v, want fail", check)
		}
	})
}

func TestDoctorChecksCoverConfiguredBranches(t *testing.T) {
	dir := t.TempDir()
	caCert := filepath.Join(dir, "ca.pem")
	caKey := filepath.Join(dir, "ca.key")
	manifestPath := filepath.Join(dir, "manifest.json")
	watchDir := filepath.Join(dir, "watch")
	for path, data := range map[string][]byte{
		caCert:       []byte("cert\n"),
		caKey:        []byte("key\n"),
		manifestPath: []byte("{}\n"),
	} {
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatalf("write %s: %v", path, err)
		}
	}
	if err := os.Mkdir(watchDir, 0o700); err != nil {
		t.Fatalf("mkdir watch: %v", err)
	}

	t.Run("tls ok when ca files readable", func(t *testing.T) {
		cfg := config.Defaults()
		cfg.TLSInterception.Enabled = true
		cfg.TLSInterception.CACertPath = caCert
		cfg.TLSInterception.CAKeyPath = caKey
		check := checkDoctorTLSInterception(cfg)
		if check.Status != doctorStatusOK || !check.Enforcing {
			t.Fatalf("check = %+v, want enforcing ok", check)
		}
	})

	t.Run("request body scanning action gates enforcement", func(t *testing.T) {
		cfg := config.Defaults()
		cfg.RequestBodyScanning.Enabled = false
		if check := checkDoctorRequestBodyScanning(cfg); check.Status != doctorStatusWarn {
			t.Fatalf("disabled check = %+v, want warn", check)
		}
		cfg.RequestBodyScanning.Enabled = true
		cfg.RequestBodyScanning.Action = config.ActionWarn
		if check := checkDoctorRequestBodyScanning(cfg); check.Status != doctorStatusWarn || check.Enforcing {
			t.Fatalf("warn action check = %+v, want warning without enforcement", check)
		}
		cfg.RequestBodyScanning.Action = config.ActionBlock
		if check := checkDoctorRequestBodyScanning(cfg); check.Status != doctorStatusOK || !check.Enforcing {
			t.Fatalf("block action check = %+v, want enforcing ok", check)
		}
	})

	t.Run("browser shield reachability follows TLS visibility", func(t *testing.T) {
		cfg := config.Defaults()
		cfg.BrowserShield.Enabled = false
		if check := checkDoctorBrowserShield(cfg); check.Status != doctorStatusInfo {
			t.Fatalf("disabled check = %+v, want info", check)
		}
		cfg.BrowserShield.Enabled = true
		cfg.TLSInterception.Enabled = false
		if check := checkDoctorBrowserShield(cfg); check.Status != doctorStatusWarn || check.Reachable {
			t.Fatalf("no tls check = %+v, want warning without reachability", check)
		}
		cfg.TLSInterception.Enabled = true
		if check := checkDoctorBrowserShield(cfg); check.Status != doctorStatusOK || !check.Enforcing {
			t.Fatalf("tls check = %+v, want enforcing ok", check)
		}
	})

	t.Run("mcp wrapper and provenance report configured warnings", func(t *testing.T) {
		cfg := config.Defaults()
		if check := checkDoctorMCPWrapperFeatures(cfg); check.Status != doctorStatusWarn || !check.Configured {
			t.Fatalf("default wrapper check = %+v, want configured warning", check)
		}
		cfg.MCPInputScanning.Enabled = true
		cfg.MCPToolScanning.Enabled = true
		cfg.MCPToolPolicy.Enabled = true
		cfg.MCPSessionBinding.Enabled = true
		check := checkDoctorMCPWrapperFeatures(cfg)
		if check.Status != doctorStatusWarn || !strings.Contains(check.Detail, "mcp_session_binding") {
			t.Fatalf("enabled wrapper check = %+v, want warning with enabled feature list", check)
		}
		cfg.MCPToolProvenance.Enabled = true
		cfg.MCPToolProvenance.Mode = config.ProvenanceModePipelock
		check = checkDoctorMCPToolProvenance(cfg)
		if check.Status != doctorStatusWarn || !strings.Contains(check.Detail, config.ProvenanceModePipelock) {
			t.Fatalf("provenance check = %+v, want warning with mode", check)
		}
	})

	t.Run("binary integrity manifest states", func(t *testing.T) {
		cfg := config.Defaults()
		if check := checkDoctorMCPBinaryIntegrity(cfg); check.Status != doctorStatusInfo {
			t.Fatalf("disabled check = %+v, want info", check)
		}
		cfg.MCPBinaryIntegrity.Enabled = true
		cfg.MCPBinaryIntegrity.ManifestPath = ""
		if check := checkDoctorMCPBinaryIntegrity(cfg); check.Status != doctorStatusFail {
			t.Fatalf("empty manifest check = %+v, want fail", check)
		}
		cfg.MCPBinaryIntegrity.ManifestPath = manifestPath
		if check := checkDoctorMCPBinaryIntegrity(cfg); check.Status != doctorStatusWarn || !check.Reachable {
			t.Fatalf("readable manifest check = %+v, want reachable warning", check)
		}
	})

	t.Run("file sentry watch path states", func(t *testing.T) {
		cfg := config.Defaults()
		if check := checkDoctorFileSentry(cfg); check.Status != doctorStatusInfo {
			t.Fatalf("disabled check = %+v, want info", check)
		}
		cfg.FileSentry.Enabled = true
		cfg.FileSentry.WatchPaths = nil
		if check := checkDoctorFileSentry(cfg); check.Status != doctorStatusFail {
			t.Fatalf("empty paths check = %+v, want fail", check)
		}
		// Strict mode fails because a missing optional path still prevents the
		// next startup; best_effort is the explicit availability trade.
		cfg.FileSentry.WatchPaths = []config.WatchPath{{Path: filepath.Join(dir, "missing")}}
		if check := checkDoctorFileSentry(cfg); check.Status != doctorStatusFail {
			t.Fatalf("missing optional path check = %+v, want fail (strict startup would fail)", check)
		}
		cfg.FileSentry.BestEffort = true
		if check := checkDoctorFileSentry(cfg); check.Status != doctorStatusWarn {
			t.Fatalf("missing best-effort path check = %+v, want warn", check)
		}
		// required:true missing path stays hard fail under best effort.
		cfg.FileSentry.WatchPaths = []config.WatchPath{{Path: filepath.Join(dir, "missing"), Required: true}}
		if check := checkDoctorFileSentry(cfg); check.Status != doctorStatusFail {
			t.Fatalf("missing required path check = %+v, want fail", check)
		}
		cfg.FileSentry.BestEffort = false
		cfg.FileSentry.WatchPaths = []config.WatchPath{{Path: watchDir}}
		check := checkDoctorFileSentry(cfg)
		if check.Status != doctorStatusOK || !check.Reachable {
			t.Fatalf("readable path check = %+v, want reachable ok", check)
		}
		// A traversal preflight must not claim enforcement: file sentry only
		// runs under the MCP wrapper, and that is a separate proof.
		if check.Enforcing {
			t.Fatalf("readable path check = %+v, want enforcing false until the wrapper lifecycle is proven", check)
		}
		if !strings.Contains(check.Detail, "unproven") || !strings.Contains(check.Next, "wrapper") {
			t.Fatalf("readable path check = %+v, want the lifecycle caveat retained", check)
		}
	})

	t.Run("sentry states", func(t *testing.T) {
		cfg := config.Defaults()
		disabled := false
		cfg.Sentry.Enabled = &disabled
		if check := checkDoctorSentry(cfg); check.Status != doctorStatusInfo || check.Configured {
			t.Fatalf("disabled sentry check = %+v, want informational disabled-by-default", check)
		} else if !strings.Contains(check.Next, "sentry.enabled: true") || !strings.Contains(check.Next, "SENTRY_DSN") {
			t.Fatalf("disabled sentry next = %q, want enabled flag and DSN guidance", check.Next)
		}
		enabled := true
		cfg.Sentry.Enabled = &enabled
		cfg.Sentry.DSN = ""
		t.Setenv("SENTRY_DSN", "")
		if check := checkDoctorSentry(cfg); check.Status != doctorStatusWarn || !check.Configured {
			t.Fatalf("no dsn sentry check = %+v, want configured warning", check)
		}
		cfg.Sentry.DSN = "https://public@example.invalid/1"
		if check := checkDoctorSentry(cfg); check.Status != doctorStatusOK || !check.Enforcing {
			t.Fatalf("dsn sentry check = %+v, want ok", check)
		}
	})
}

func TestDoctorHelpersAndStatusTags(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "file.txt")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatalf("write file: %v", err)
	}

	if missing := missingByPredicate(pathReadable, "", file, dir); len(missing) != 1 || missing[0] != "<empty>" {
		t.Fatalf("missingByPredicate(pathReadable) = %+v, want only empty path", missing)
	}
	if missing := missingReadableFiles("", file, dir); len(missing) != 2 || missing[0] != "<empty>" || missing[1] != dir {
		t.Fatalf("missingReadableFiles = %+v, want empty and directory", missing)
	}
	if !pathReadable(file) || !pathReadable(dir) {
		t.Fatalf("pathReadable should accept readable files and directories")
	}
	if pathReadable(filepath.Join(dir, "missing")) || pathReadableFile(dir) {
		t.Fatalf("pathReadable helpers accepted missing path or directory file")
	}

	cases := []struct {
		status string
		want   string
	}{
		{doctorStatusOK, "\033[32m[OK]\033[0m"},
		{doctorStatusWarn, "\033[33m[WARN]\033[0m"},
		{doctorStatusFail, "\033[31m[FAIL]\033[0m"},
		{doctorStatusInfo, "\033[36m[INFO]\033[0m"},
		{"other", "\033[36m[INFO]\033[0m"},
	}
	for _, tt := range cases {
		if got := doctorStatusTag(tt.status, true); got != tt.want {
			t.Fatalf("doctorStatusTag(%q, true) = %q, want %q", tt.status, got, tt.want)
		}
	}
	if got := doctorStatusTag(doctorStatusWarn, false); got != "[WARN]" {
		t.Fatalf("plain status tag = %q, want [WARN]", got)
	}
}

func TestCheckDoctorFileSentryUnreadableSubtreeStates(t *testing.T) {
	// Windows os.Chmod cannot remove directory traversal, so the fixture would
	// stay readable and the test would assert the opposite of what it means.
	if runtime.GOOS == "windows" {
		t.Skip("POSIX directory permissions required to make a subtree unreadable")
	}
	if os.Geteuid() == 0 {
		t.Skip("root bypasses directory permissions")
	}
	root := t.TempDir()
	blocked := filepath.Join(root, "blocked")
	if err := os.Mkdir(blocked, 0o750); err != nil {
		t.Fatalf("Mkdir blocked subtree: %v", err)
	}
	if err := os.Chmod(blocked, 0); err != nil {
		t.Fatalf("Chmod blocked subtree: %v", err)
	}
	t.Cleanup(func() {
		_ = os.Chmod(blocked, 0o750)
	})

	for _, tt := range []struct {
		name       string
		bestEffort bool
		wantStatus string
	}{
		{name: "strict fails before restart", wantStatus: doctorStatusFail},
		{name: "best effort warns about degraded coverage", bestEffort: true, wantStatus: doctorStatusWarn},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cfg := config.Defaults()
			cfg.FileSentry.Enabled = true
			cfg.FileSentry.BestEffort = tt.bestEffort
			cfg.FileSentry.WatchPaths = []config.WatchPath{{Path: root}}
			check := checkDoctorFileSentry(cfg)
			if check.Status != tt.wantStatus {
				t.Fatalf("check status = %q, want %q: %+v", check.Status, tt.wantStatus, check)
			}
			for _, want := range []string{blocked, root, "permission denied", "checked as"} {
				if !strings.Contains(check.Detail, want) {
					t.Errorf("check detail = %q, missing %q", check.Detail, want)
				}
			}
		})
	}
}

func TestFormatFileSentryCoverageFailuresIncludesOmittedCount(t *testing.T) {
	detail := formatFileSentryCoverageFailures(filesentry.CoverageReport{
		FailureCount: 2,
		Failures:     []filesentry.CoverageFailure{{Path: "/tmp/blocked", Root: "/tmp/watch", Error: "permission denied"}},
	})
	for _, want := range []string{"/tmp/blocked", "/tmp/watch", "permission denied", "1 additional subtree failure(s) omitted"} {
		if !strings.Contains(detail, want) {
			t.Errorf("coverage failure detail = %q, missing %q", detail, want)
		}
	}
}

func TestDoctorReportJSONOmitsBannerWhenUnprivileged(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("test only meaningful when run unprivileged")
	}
	var buf bytes.Buffer
	cmd := DoctorCmd()
	cmd.SetOut(&buf)
	cmd.SetArgs([]string{"--json"})
	_ = cmd.Execute()
	var report doctorReport
	if err := json.Unmarshal(buf.Bytes(), &report); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if report.RootRunBanner != "" {
		t.Fatalf("root_run_banner should be omitted/empty when euid != 0, got %q", report.RootRunBanner)
	}
}

func TestDoctorRootBannerMessageShape(t *testing.T) {
	const wantSubstr = "running as root"
	if os.Geteuid() == 0 {
		if msg := doctorRootBannerMessage(); !strings.Contains(msg, wantSubstr) {
			t.Fatalf("banner = %q, want substring %q", msg, wantSubstr)
		}
		return
	}
	if !strings.Contains(doctorRootBannerText, wantSubstr) {
		t.Fatalf("banner constant = %q, want substring %q", doctorRootBannerText, wantSubstr)
	}
	if msg := doctorRootBannerMessage(); msg != "" {
		t.Fatalf("banner = %q, want substring %q", msg, wantSubstr)
	}
}

func doctorCheckFor(report doctorReport, name string) doctorReportCheck {
	for _, check := range report.Checks {
		if check.Name == name {
			return check
		}
	}
	return doctorReportCheck{}
}

func TestDoctorHumanOutputMentionsConfiguredVsEnforcing(t *testing.T) {
	var buf bytes.Buffer
	cmd := DoctorCmd()
	cmd.SetOut(&buf)
	cmd.SetArgs([]string{"--no-color"})
	err := cmd.Execute()
	if err == nil {
		t.Fatal("expected warning exit")
	}
	out := buf.String()
	for _, want := range []string{"Pipelock Enforcement Doctor", "direct_egress_boundary", "launch agents through plk/containment"} {
		if !strings.Contains(out, want) {
			t.Fatalf("output missing %q:\n%s", want, out)
		}
	}
}

func doctorReportHasCheck(report doctorReport, name, status string) bool {
	for _, check := range report.Checks {
		if check.Name == name && check.Status == status {
			return true
		}
	}
	return false
}

// TestCheckDoctorFileSentryIgnoredAwayRootsFail covers the fail-open this
// check exists to prevent: every configured root matched an ignore pattern, so
// traversal records no failure while arming has nothing to watch and startup
// fails closed. Reporting OK there would approve a configuration that cannot
// start.
func TestCheckDoctorFileSentryIgnoredAwayRootsFail(t *testing.T) {
	root := t.TempDir()
	cfg := config.Defaults()
	cfg.FileSentry.Enabled = true
	cfg.FileSentry.WatchPaths = []config.WatchPath{{Path: root}}
	cfg.FileSentry.IgnorePatterns = []string{filepath.Base(root)}

	check := checkDoctorFileSentry(cfg)
	if check.Status != doctorStatusFail {
		t.Fatalf("status = %q, want fail; check=%+v", check.Status, check)
	}
	if !strings.Contains(check.Detail, "nothing to watch") {
		t.Fatalf("detail = %q, want it to name the no-watchable-path cause", check.Detail)
	}
	// best_effort does not rescue this either, so the remedy must not offer it.
	if strings.Contains(check.Next, "best_effort") {
		t.Fatalf("next = %q, must not offer best_effort for a fail-closed configuration", check.Next)
	}
}

// TestCheckDoctorFileSentryRequiredFailureOmitsBestEffortRemedy proves the
// remedy text names only controls that can resolve the reported failure.
func TestCheckDoctorFileSentryRequiredFailureOmitsBestEffortRemedy(t *testing.T) {
	cfg := config.Defaults()
	cfg.FileSentry.Enabled = true
	cfg.FileSentry.BestEffort = true
	cfg.FileSentry.WatchPaths = []config.WatchPath{{Path: filepath.Join(t.TempDir(), "absent"), Required: true}}

	check := checkDoctorFileSentry(cfg)
	if check.Status != doctorStatusFail {
		t.Fatalf("status = %q, want fail for a required root even under best_effort; check=%+v", check.Status, check)
	}
	if strings.Contains(check.Next, "best_effort") {
		t.Fatalf("next = %q, must not offer best_effort for a required-root failure", check.Next)
	}
}

// TestFileSentryCoverageVerdict covers every branch of the report-to-verdict
// mapping from report values, including the states a real filesystem cannot be
// made to produce on demand.
func TestFileSentryCoverageVerdict(t *testing.T) {
	base := doctorReportCheck{Name: "file_sentry", Surface: doctorSurfaceMCP, Configured: true}
	strict := config.Defaults()
	strict.FileSentry.Enabled = true
	strict.FileSentry.WatchPaths = []config.WatchPath{{Path: "/srv/work"}}
	bestEffort := config.Defaults()
	bestEffort.FileSentry.Enabled = true
	bestEffort.FileSentry.BestEffort = true
	bestEffort.FileSentry.WatchPaths = []config.WatchPath{{Path: "/srv/work"}}

	optional := filesentry.CoverageReport{
		Failures:     []filesentry.CoverageFailure{{Path: "/srv/work/blocked", Root: "/srv/work", Error: "permission denied"}},
		FailureCount: 1, WatchablePaths: 3,
	}
	required := filesentry.CoverageReport{
		Failures:     []filesentry.CoverageFailure{{Path: "/srv/work", Root: "/srv/work", Required: true, Error: "permission denied"}},
		FailureCount: 1, WatchablePaths: 0,
	}

	tests := []struct {
		name          string
		cfg           *config.Config
		report        filesentry.CoverageReport
		wantStatus    string
		wantDetails   []string
		wantReachable bool
		denyNext      string
	}{
		{name: "strict failure", cfg: strict, report: optional, wantStatus: doctorStatusFail, wantDetails: []string{"inaccessible subtree"}},
		{name: "best effort warns", cfg: bestEffort, report: optional, wantStatus: doctorStatusWarn, wantDetails: []string{"inaccessible subtree"}},
		{name: "required fails under best effort", cfg: bestEffort, report: required, wantStatus: doctorStatusFail, wantDetails: []string{"inaccessible subtree"}, denyNext: "best_effort"},
		{name: "ignored away", cfg: strict, report: filesentry.CoverageReport{}, wantStatus: doctorStatusFail, wantDetails: []string{"nothing to watch"}, denyNext: "best_effort"},
		{name: "truncated warns", cfg: strict, report: filesentry.CoverageReport{Truncated: true, WatchablePaths: 5}, wantStatus: doctorStatusWarn, wantDetails: []string{"unvisited remainder"}},
		{name: "optional failure with truncated", cfg: bestEffort, report: filesentry.CoverageReport{
			Failures: optional.Failures, FailureCount: 1, WatchablePaths: 3, Truncated: true,
		}, wantStatus: doctorStatusWarn, wantDetails: []string{"inaccessible subtree", "unvisited remainder"}},
		{name: "strict failure with truncated", cfg: strict, report: filesentry.CoverageReport{
			Failures: optional.Failures, FailureCount: 1, WatchablePaths: 3, Truncated: true,
		}, wantStatus: doctorStatusFail, wantDetails: []string{"inaccessible subtree", "unvisited remainder"}},
		{name: "clean", cfg: strict, report: filesentry.CoverageReport{WatchablePaths: 5}, wantStatus: doctorStatusOK, wantDetails: []string{"still unproven"}, wantReachable: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := fileSentryCoverageVerdict(base, tt.cfg, tt.report, "svc")
			if got.Status != tt.wantStatus {
				t.Fatalf("status = %q, want %q; check=%+v", got.Status, tt.wantStatus, got)
			}
			for _, want := range tt.wantDetails {
				if !strings.Contains(got.Detail, want) {
					t.Fatalf("detail = %q, want substring %q", got.Detail, want)
				}
			}
			if !strings.Contains(got.Detail, "svc") {
				t.Fatalf("detail = %q, want the checked user named", got.Detail)
			}
			if got.Reachable != tt.wantReachable {
				t.Fatalf("reachable = %v, want %v; a truncated or failed walk must not read as proven coverage", got.Reachable, tt.wantReachable)
			}
			if tt.denyNext != "" && strings.Contains(got.Next, tt.denyNext) {
				t.Fatalf("next = %q, must not offer %q for this failure", got.Next, tt.denyNext)
			}
			if got.Enforcing {
				t.Fatalf("check=%+v, a traversal preflight must never claim enforcement", got)
			}
		})
	}
}

func TestDoctorLearnLockDualRoster(t *testing.T) {
	fixture := contractruntimetest.NewFixture(t).WithMLDSA(t)
	lock := config.LearnLock{
		Enabled: true, RosterPath: fixture.RosterPath(), PinnedRootFingerprint: fixture.RootFingerprint(),
	}
	if check := checkDoctorLearnLockRoster(lock); check.Status != doctorStatusFail {
		t.Fatalf("doctor without an independent ML-DSA root pin = %+v", check)
	}
	lock.PinnedRootMLDSAPublicKey = fixture.MLDSARootPin()
	if check := checkDoctorLearnLockRoster(lock); check.Status != doctorStatusOK || !strings.Contains(check.Detail, "Ed25519 and ML-DSA roots") {
		t.Fatalf("doctor with both root pins = %+v", check)
	}
}
