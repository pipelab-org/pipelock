// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package diag

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/recorder"
)

// refuseLegacyStorage makes this run behave as on a platform without disk
// reservation. Where the platform is one, the real check stays in place.
func refuseLegacyStorage(t *testing.T) {
	t.Helper()
	if recorder.RequiredStorageSupport() != nil {
		return
	}
	original := requiredStorageSupport
	t.Cleanup(func() { requiredStorageSupport = original })
	requiredStorageSupport = func() error {
		return errors.New("flight_recorder.require_receipts with legacy receipts is unsupported on testos")
	}
}

func TestPlatformLegacyRequiredReceiptDiagnostics(t *testing.T) {
	refuseLegacyStorage(t)
	cfg := config.Defaults()
	cfg.FlightRecorder.RequireReceipts = true
	cfg.FlightRecorder.Dir = t.TempDir()
	cfg.FlightRecorder.SigningKeyPath = saveDoctorTestKey(t)
	finding := checkDoctorFlightRecorder(cfg)
	if finding.Status != doctorStatusFail || !strings.Contains(finding.Detail, "flight_recorder.require_receipts") {
		t.Fatalf("doctor hid unsupported setting: %+v", finding)
	}
	path := filepath.Join(t.TempDir(), "config.yaml")
	body := fmt.Sprintf("flight_recorder:\n  dir: %q\n  signing_key_path: %q\n  receipt_format: legacy\n  require_receipts: true\n", cfg.FlightRecorder.Dir, cfg.FlightRecorder.SigningKeyPath)
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := CheckCmd()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	cmd.SetArgs([]string{"--config", path})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("portable check should warn without refusing: %v", err)
	}
	if !strings.Contains(out.String(), "[WARNING] flight_recorder.require_receipts") {
		t.Fatalf("check hid platform warning: %s", out.String())
	}

	// A folder that can't be inspected doesn't silence the warning or the failure.
	blocked := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(blocked, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	unusable := config.Defaults()
	unusable.FlightRecorder = cfg.FlightRecorder
	unusable.FlightRecorder.Enabled = true
	unusable.FlightRecorder.Dir = blocked
	if finding := checkDoctorFlightRecorder(unusable); finding.Status != doctorStatusFail {
		t.Fatalf("doctor hid an unusable folder: %+v", finding)
	}
	body = strings.Replace(body, fmt.Sprintf("%q", cfg.FlightRecorder.Dir), fmt.Sprintf("%q", blocked), 1)
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	_ = cmd.Execute() // the unusable folder may fail the check on its own
	if !strings.Contains(out.String(), "[WARNING] flight_recorder.require_receipts") {
		t.Fatalf("check hid platform warning for an unreadable folder: %s", out.String())
	}
}
