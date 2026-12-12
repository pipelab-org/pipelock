// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package contract

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// TestGoldenVectors_PythonVerifier runs the cross-implementation Python
// verifier against the Go-emitted golden vectors. Skipped if python3 is not
// available or required deps are missing - this test is informational on
// developer machines and load-bearing in CI.
func TestGoldenVectors_PythonVerifier(t *testing.T) {
	required := os.Getenv("PIPELOCK_REQUIRE_PYTHON_VERIFIER") == "1"
	if testing.Short() && !required {
		t.Skip("python verifier requires python3 + cryptography + jcs deps")
	}
	probe := exec.CommandContext(t.Context(), "python3", "-c", "import jcs, cryptography.hazmat.primitives.asymmetric.ed25519")
	if skip, err := pythonVerifierProbe(probe.CombinedOutput, required); err != nil {
		if skip {
			t.Skip(err)
		}
		t.Fatal(err)
	}

	repoRoot, err := filepath.Abs(filepath.Join(".."))
	if err != nil {
		t.Fatalf("abs path: %v", err)
	}
	verifier := filepath.Clean(filepath.Join(repoRoot, "..", "testdata", "python_verifier_fixture", "verify.py"))
	goldenDir := filepath.Clean(filepath.Join(repoRoot, "contract", "testdata", "golden"))

	cmd := exec.CommandContext(t.Context(), "python3", verifier, goldenDir) //nolint:gosec // verifier path is constructed from filepath.Clean'd repo-relative constant
	out, err := cmd.Output()
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			t.Fatalf("python verifier failed with exit %d:\n%s%s", exitErr.ExitCode(), out, exitErr.Stderr)
		}
		t.Fatalf("python verifier exec error: %v\n%s", err, out)
	}
	if err := checkPythonTranscript(filepath.Join(filepath.Dir(verifier), "expected.txt"), out); err != nil {
		t.Fatal(err)
	}
	t.Logf("python verifier output:\n%s", out)
}

// Starting the import probe also checks whether python3 is available.
func pythonVerifierProbe(probe func() ([]byte, error), required bool) (skip bool, err error) {
	if out, err := probe(); err != nil {
		return !required, fmt.Errorf("python3 with cryptography and jcs required: %w\n%s", err, out)
	}
	return false, nil
}

func checkPythonTranscript(path string, out []byte) error {
	want, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return err
	}
	// The contract summary precedes two signing checks. Require the complete
	// ordered transcript independently of the Python verifier's registry.
	normalize := func(b []byte) []byte {
		return bytes.ReplaceAll(b, []byte("\r\n"), []byte("\n"))
	}
	if len(want) == 0 || !bytes.Equal(normalize(out), normalize(want)) {
		return fmt.Errorf("python verifier output mismatch\nwant:\n%s\ngot:\n%s", want, out)
	}
	return nil
}

func TestPythonVerifierProbe(t *testing.T) {
	for _, required := range []bool{false, true} {
		t.Run(fmt.Sprintf("required=%t", required), func(t *testing.T) {
			for name, failure := range map[string]error{
				"missing python": exec.ErrNotFound,
				"failed imports": errors.New("import failed"),
			} {
				probe := func() ([]byte, error) { return nil, failure }
				skip, err := pythonVerifierProbe(probe, required)
				if !errors.Is(err, failure) || skip == required {
					t.Errorf("%s: skip=%t err=%v", name, skip, err)
				}
			}
			ok := func() ([]byte, error) { return nil, nil }
			if skip, err := pythonVerifierProbe(ok, required); skip || err != nil {
				t.Errorf("successful probe: skip=%t err=%v", skip, err)
			}
		})
	}
}

func TestPythonVerifierTranscript(t *testing.T) {
	path := filepath.Join(t.TempDir(), "expected.txt")
	const want = "OK first\nOK second\nall golden vectors verified\n"
	if err := checkPythonTranscript(path, []byte(want)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing transcript: %v", err)
	}
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := checkPythonTranscript(path, nil); err == nil {
		t.Fatal("accepted empty transcript")
	}
	if err := os.WriteFile(path, []byte(want), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, out := range map[string]string{
		"missing":         "OK first\nall golden vectors verified\n",
		"duplicate":       "OK first\nOK first\nall golden vectors verified\n",
		"extra":           want + "OK third\n",
		"missing summary": "OK first\nOK second\n",
	} {
		if err := checkPythonTranscript(path, []byte(out)); err == nil {
			t.Errorf("accepted %s", name)
		}
	}
	if err := checkPythonTranscript(path, bytes.ReplaceAll([]byte(want), []byte("\n"), []byte("\r\n"))); err != nil {
		t.Fatal(err)
	}
}
