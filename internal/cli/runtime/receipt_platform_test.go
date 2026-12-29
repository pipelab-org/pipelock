// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package runtime

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/recorder"
	"github.com/luckyPipewrench/pipelock/internal/signing"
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

// allowLegacyStorage lets a test reach the checks behind the platform refusal
// on any platform. TestPlatformLegacyRequiredReceiptStartupAndReload covers it.
func allowLegacyStorage(t *testing.T) {
	t.Helper()
	original := requiredStorageSupport
	t.Cleanup(func() { requiredStorageSupport = original })
	requiredStorageSupport = func() error { return nil }
}

func TestPlatformLegacyRequiredReceiptStartupAndReload(t *testing.T) {
	refuseLegacyStorage(t)
	_, key, err := signing.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(t.TempDir(), "signer.key")
	if err := signing.SavePrivateKey(key, keyPath); err != nil {
		t.Fatal(err)
	}
	body := fmt.Sprintf("defer:\n  enabled: false\nflight_recorder:\n  enabled: true\n  dir: %q\n  signing_key_path: %q\n  receipt_format: legacy\n  require_receipts: true\n", t.TempDir(), keyPath)
	path := writeServerTestConfig(t, body)
	if cfg, err := config.Load(path); err != nil || cfg == nil {
		t.Fatalf("portable config validation refused platform-specific setting: %v", err)
	}
	for _, mode := range []string{"http", "mcp"} {
		t.Run(mode, func(t *testing.T) {
			var err error
			if mode == "http" {
				s, startErr := NewServer(ServerOpts{ConfigFile: path, Stdout: &syncBuffer{}, Stderr: &syncBuffer{}})
				if s != nil {
					s.cleanup()
				}
				err = startErr
			} else {
				_, _, err = runMCPProxyCommand(t, path)
			}
			if err == nil || !strings.Contains(err.Error(), "flight_recorder.require_receipts") || !strings.Contains(err.Error(), "legacy receipts is unsupported on") {
				t.Fatalf("missing clear startup refusal: %v", err)
			}
		})
	}
	// Guard has no v3 writer, so it can only refuse.
	guardCfg, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := refuseUnwiredReceiptV3(guardCfg); err == nil || !strings.Contains(err.Error(), "flight_recorder.require_receipts") {
		t.Fatalf("guard accepted unsupported reservation: %v", err)
	}
	optional := strings.Replace(body, "require_receipts: true", "require_receipts: false", 1)
	optionalPath := writeServerTestConfig(t, optional)
	s, err := NewServer(ServerOpts{ConfigFile: optionalPath, Stdout: &syncBuffer{}, Stderr: &syncBuffer{}})
	if err != nil {
		t.Fatal(err)
	}
	defer s.cleanup()
	defer func() { _ = s.receiptEmitter.AbortNativeAEL() }()
	candidate, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Reload(candidate); err == nil || !strings.Contains(err.Error(), "flight_recorder.require_receipts") {
		t.Fatalf("reload accepted unsupported reservation: %v", err)
	}
	if s.currentConfig().FlightRecorder.RequireReceipts {
		t.Fatal("rejected reload published required setting")
	}
	// Moving to v3 at the same time is a restart, not a platform limit.
	candidate.FlightRecorder.ReceiptFormat = config.ReceiptFormatV3
	if err := s.Reload(candidate); err == nil || !strings.Contains(err.Error(), "restart required") {
		t.Fatalf("reload to v3 = %v, want restart required", err)
	}
}
