// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package signing

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/integrity"
	"github.com/luckyPipewrench/pipelock/internal/pqsig"
	domsigning "github.com/luckyPipewrench/pipelock/internal/signing"
)

// runIntegrity runs one integrity subcommand and returns both output streams.
func runIntegrity(t *testing.T, args ...string) (stdout, stderr string, err error) {
	t.Helper()
	cmd := testRoot()
	cmd.SetArgs(append([]string{"integrity"}, args...))
	var out, errOut bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&errOut)
	err = cmd.Execute()
	return out.String(), errOut.String(), err
}

func mustRunIntegrity(t *testing.T, args ...string) string {
	t.Helper()
	out, _, err := runIntegrity(t, args...)
	if err != nil {
		t.Fatalf("integrity %v: %v\n%s", args, err, out)
	}
	return out
}

func gitWorkspace(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for _, sub := range []string{".git/objects/pack", ".git/refs/heads", ".git/hooks"} {
		if err := os.MkdirAll(filepath.Join(dir, sub), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	writeTestFile(t, dir, "file.txt", "content")
	writeTestFile(t, dir, ".git/HEAD", "ref: refs/heads/main\n")
	writeTestFile(t, dir, ".git/config", "[core]\n")
	return dir
}

func TestIntegrityCheck_GitDirectory(t *testing.T) {
	for _, manifest := range []string{"default", "inside", "outside"} {
		t.Run(manifest, func(t *testing.T) {
			dir := gitWorkspace(t)
			var at []string
			switch manifest {
			case "inside":
				at = []string{"--manifest", filepath.Join(dir, "custom.json")}
			case "outside":
				at = []string{"--manifest", filepath.Join(t.TempDir(), "custom.json")}
			}
			run := func(op string, more ...string) (string, error) {
				out, _, err := runIntegrity(t, slices.Concat([]string{op, dir}, at, more)...)
				return out, err
			}
			if out, err := run("init"); err != nil || !strings.Contains(out, "  .git\n") {
				t.Fatalf("init: %v\n%s", err, out)
			}
			out, err := run("check")
			if err != nil || !strings.Contains(out, "All checked files match manifest.") || !strings.Contains(out, "  .git (data Git rewrites") {
				t.Fatalf("clean check must say what it left out: %v\n%s", err, out)
			}

			writeTestFile(t, dir, ".git/hooks/pre-commit", "x")
			if out, err = run("check"); !errors.Is(err, ErrIntegrityViolation) || !strings.Contains(out, "ADDED     .git/hooks/pre-commit") {
				t.Fatalf("hook not reported: %v\n%s", err, out)
			}
			if out, err = run("check", "--json"); !errors.Is(err, ErrIntegrityViolation) {
				t.Fatalf("json check: %v\n%s", err, out)
			}
			var got checkResult
			if err := json.Unmarshal([]byte(out), &got); err != nil {
				t.Fatal(err)
			}
			want := []integrity.Unchecked{{Path: ".git", Reason: integrity.UncheckedGitData}}
			if got.OK || got.PredatesCoverage || len(got.Violations) != 1 || !slices.Equal(got.NotChecked, want) {
				t.Fatalf("json result: %+v", got)
			}

			if out, err = run("update"); err != nil || strings.Contains(out, "newly recorded") {
				t.Fatalf("update: %v\n%s", err, out)
			}
			if out, err = run("check"); err != nil {
				t.Fatalf("check after update: %v\n%s", err, out)
			}
		})
	}
}

func TestIntegrityCheck_ManifestFromOlderRelease(t *testing.T) {
	dir := gitWorkspace(t)
	entry, err := integrity.HashFile(filepath.Join(dir, "file.txt"))
	if err != nil {
		t.Fatal(err)
	}
	old := integrity.Manifest{Version: 1, Files: map[string]integrity.FileEntry{"file.txt": entry}}
	if err := old.Save(filepath.Join(dir, integrity.DefaultManifestFile)); err != nil {
		t.Fatal(err)
	}
	out, _, err := runIntegrity(t, "check", dir)
	if !errors.Is(err, ErrIntegrityViolation) || !strings.Contains(out, "made by an older release") || !strings.Contains(out, "Git directory not in manifest") {
		t.Fatalf("old manifest: %v\n%s", err, out)
	}
	if out, _, _ = runIntegrity(t, "check", dir, "--json"); !strings.Contains(out, `"manifest_predates_coverage": true`) {
		t.Fatalf("json: %s", out)
	}
	if out = mustRunIntegrity(t, "update", dir); !strings.Contains(out, "newly recorded") {
		t.Fatalf("update must name the Git directory it accepted: %s", out)
	}
	mustRunIntegrity(t, "check", dir)
}

func TestIntegrityCheck_OnlyARealSignatureIsLeftOut(t *testing.T) {
	dir := t.TempDir()
	writeTestFile(t, dir, "file.txt", "content")
	realSig := base64.StdEncoding.EncodeToString(make([]byte, ed25519.SignatureSize))
	writeTestFile(t, dir, "real.sig", realSig)
	mustRunIntegrity(t, "init", dir)
	sigName := integrity.DefaultManifestFile + domsigning.SigExtension

	writeTestFile(t, dir, sigName, "not a signature")
	out, _, err := runIntegrity(t, "check", dir)
	if !errors.Is(err, ErrIntegrityViolation) || !strings.Contains(out, sigName) {
		t.Fatalf("a file that is not a signature was left out: %v\n%s", err, out)
	}
	// Pad a real signature past the read limit so MaxBytes, not decoding, rejects it.
	writeTestFile(t, dir, sigName, strings.Repeat(" ", domsigning.MaxSignatureFileBytes)+realSig)
	if _, _, err := runIntegrity(t, "check", dir); !errors.Is(err, ErrIntegrityViolation) {
		t.Fatalf("an oversized file was left out: %v", err)
	}

	// A link at the signature's path is reported even if it leads to a signature.
	sigPath := filepath.Join(dir, sigName)
	if err := os.Remove(sigPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("real.sig", sigPath); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	if _, _, err := runIntegrity(t, "check", dir); !errors.Is(err, ErrIntegrityViolation) {
		t.Fatalf("a linked signature was left out: %v", err)
	}
}

func TestIntegrity_SignedWorkflow(t *testing.T) {
	keystore, dir := t.TempDir(), gitWorkspace(t)
	if _, err := domsigning.NewKeystore(keystore).GenerateAgent("tester"); err != nil {
		t.Fatal(err)
	}
	signer := []string{"--agent", "tester", "--keystore", keystore}
	// Signing replaces a stale file, so the baseline must not record it.
	writeTestFile(t, dir, integrity.DefaultManifestFile+domsigning.SigExtension, "stale")
	mustRunIntegrity(t, slices.Concat([]string{"init", dir, "--sign"}, signer)...)

	out, status, err := runIntegrity(t, slices.Concat([]string{"check", dir, "--verify", "--json"}, signer)...)
	if err != nil {
		t.Fatalf("signed check: %v\n%s", err, out)
	}
	if !json.Valid([]byte(out)) || !strings.Contains(status, "signature verified") {
		t.Fatalf("stdout must hold only JSON: %q, stderr %q", out, status)
	}
	writeTestFile(t, dir, ".git/config", "[alias]\n")
	if out, _, err = runIntegrity(t, slices.Concat([]string{"check", dir, "--verify"}, signer)...); !errors.Is(err, ErrIntegrityViolation) {
		t.Fatalf("changed config under a signed manifest: %v\n%s", err, out)
	}
	mustRunIntegrity(t, slices.Concat([]string{"update", dir, "--sign"}, signer)...)
	mustRunIntegrity(t, slices.Concat([]string{"check", dir, "--verify"}, signer)...)
}

func TestIntegrity_RefusesExcludeThatMatchesNothing(t *testing.T) {
	dir := t.TempDir()
	if _, _, err := runIntegrity(t, "init", dir, "--exclude", "**/.git/**"); err == nil {
		t.Fatal("init accepted it")
	}
	mustRunIntegrity(t, "init", dir)
	if _, _, err := runIntegrity(t, "update", dir, "--exclude", "**/.git/**"); err == nil {
		t.Fatal("update accepted it")
	}
}

func TestDisplayPath(t *testing.T) {
	for in, want := range map[string]string{"a b/é": "a b/é", "a\nb": `"a\nb"`} {
		if got := displayPath(in); got != want {
			t.Errorf("displayPath(%q) = %s", in, got)
		}
	}
}

func TestIntegrity_SignedGitMigration(t *testing.T) {
	for _, paired := range []bool{false, true} {
		for _, location := range []string{"default", "inside", "outside"} {
			t.Run(fmt.Sprintf("paired=%v/%s", paired, location), func(t *testing.T) {
				keystore, dir := t.TempDir(), gitWorkspace(t)
				ks := domsigning.NewKeystore(keystore)
				if _, err := ks.GenerateAgent("tester"); err != nil {
					t.Fatal(err)
				}
				if paired {
					if _, err := ks.AddPartner("tester"); err != nil {
						t.Fatal(err)
					}
				}
				manifest := filepath.Join(dir, integrity.DefaultManifestFile)
				switch location {
				case "inside":
					manifest = filepath.Join(dir, "custom.json")
				case "outside":
					manifest = filepath.Join(t.TempDir(), "custom.json")
				}
				run := func(op string, flags ...string) (string, error) {
					out, _, err := runIntegrity(t, slices.Concat([]string{op, dir, "--manifest", manifest, "--agent", "tester", "--keystore", keystore}, flags)...)
					return out, err
				}
				must := func(op string, flags ...string) string {
					t.Helper()
					out, err := run(op, flags...)
					if err != nil {
						t.Fatalf("%s: %v\n%s", op, err, out)
					}
					return out
				}
				partner := manifest + domsigning.SigExtension + domsigning.PartnerSigExtension
				// Signing replaces or removes stale sidecars instead of baselining them.
				if err := os.WriteFile(partner, []byte("stale"), 0o600); err != nil {
					t.Fatal(err)
				}
				must("init", "--sign")
				must("check", "--verify")
				m, err := integrity.Load(manifest)
				if err != nil {
					t.Fatal(err)
				}
				if m.Version != integrity.ManifestVersion || !slices.Contains(m.GitDirs, ".git") {
					t.Fatalf("lost Git coverage: %+v", m)
				}
				for name := range m.Files {
					if name == filepath.Base(manifest)+domsigning.SigExtension+domsigning.PartnerSigExtension {
						t.Fatalf("sidecar baselined: %s", name)
					}
				}
				// Same-named files at other depths remain part of the workspace.
				writeTestFile(t, dir, "nested/"+filepath.Base(partner), "content")
				if out, err := run("check", "--verify"); !errors.Is(err, ErrIntegrityViolation) || !strings.Contains(out, "nested/") {
					t.Fatalf("nested sidecar name omitted: %v\n%s", err, out)
				}
				must("update", "--sign")
				must("check", "--verify")
				writeTestFile(t, dir, ".git/config", "[alias]\n")
				if out, err := run("check", "--verify"); !errors.Is(err, ErrIntegrityViolation) || !strings.Contains(out, ".git/config") {
					t.Fatalf("Git config change omitted: %v\n%s", err, out)
				}
				must("update", "--sign")
				must("check", "--verify")
				if paired {
					good, err := os.ReadFile(filepath.Clean(partner))
					if err != nil {
						t.Fatal(err)
					}
					if err := os.Remove(partner); err != nil {
						t.Fatal(err)
					}
					if _, err := run("check", "--verify"); err == nil || errors.Is(err, ErrIntegrityViolation) {
						t.Fatalf("missing partner did not fail authentication: %v", err)
					}
					if err := os.WriteFile(partner, []byte("malformed"), 0o600); err != nil {
						t.Fatal(err)
					}
					if _, err := run("check", "--verify"); err == nil {
						t.Fatal("malformed partner accepted")
					}
					if location != "outside" {
						if out, err := run("check"); !errors.Is(err, ErrIntegrityViolation) || !strings.Contains(out, filepath.Base(partner)) {
							t.Fatalf("malformed sidecar omitted: %v\n%s", err, out)
						}
					}
					if err := os.WriteFile(partner, good, 0o600); err != nil {
						t.Fatal(err)
					}
					classical := manifest + domsigning.SigExtension
					if err := os.Remove(classical); err != nil {
						t.Fatal(err)
					}
					if _, err := run("check", "--verify"); err == nil {
						t.Fatal("partner alone accepted")
					}
					must("update", "--sign")
					must("check", "--verify")
				} else if _, err := os.Lstat(partner); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("legacy signing retained partner: %v", err)
				}
			})
		}
	}
}

func TestIntegrity_PartnerSidecarBoundaries(t *testing.T) {
	ks := domsigning.NewKeystore(t.TempDir())
	if _, err := ks.GenerateAgent("tester"); err != nil {
		t.Fatal(err)
	}
	if _, err := ks.AddPartner("tester"); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	manifest := filepath.Join(dir, integrity.DefaultManifestFile)
	writeTestFile(t, dir, integrity.DefaultManifestFile, "content")
	if _, err := ks.SignFile("tester", manifest, ""); err != nil {
		t.Fatal(err)
	}
	partner := manifest + domsigning.SigExtension + domsigning.PartnerSigExtension
	good, err := os.ReadFile(filepath.Clean(partner))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		data []byte
		want bool
	}{
		{"valid", good, true},
		{"empty", nil, false},
		{"malformed", []byte("not a signature"), false},
		{"foreign algorithm", []byte("x:" + strings.Repeat("0", 64) + ":" + base64.StdEncoding.EncodeToString([]byte("unmonitored content")) + "\n"), false},
		{"leading padding", append([]byte("\v"), good...), false},
		{"trailing padding", append(slices.Clone(good), '\f'), false},
		{"oversize", append(bytes.Repeat([]byte(" "), pqsig.MaxFileBytes), good...), false},
		{"duplicate", append(slices.Clone(good), good...), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := os.WriteFile(partner, tc.data, 0o600); err != nil {
				t.Fatal(err)
			}
			files, err := manifestFiles(manifest, dir, false)
			if err != nil {
				t.Fatal(err)
			}
			if got := slices.Contains(files, filepath.Base(partner)); got != tc.want {
				t.Fatalf("omitted=%v, want %v: %v", got, tc.want, files)
			}
		})
	}
	target := filepath.Join(dir, "real.mldsa")
	if err := os.WriteFile(target, good, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(partner); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, partner); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	files, err := manifestFiles(manifest, dir, false)
	if err != nil {
		t.Fatal(err)
	}
	if slices.Contains(files, filepath.Base(partner)) {
		t.Fatal("linked partner omitted")
	}
}
