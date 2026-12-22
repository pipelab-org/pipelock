// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package selfupdate

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	releasetrust "github.com/luckyPipewrench/pipelock/internal/release"
)

func TestRunCommand_ReleaseKeyringRefusal(t *testing.T) {
	originalKeyring := releasetrust.PublicKeyringHex
	releasetrust.PublicKeyringHex = ""
	t.Cleanup(func() { releasetrust.PublicKeyringHex = originalKeyring })
	for _, tc := range []struct {
		name, keyring string
		wantErr       error
		missing       bool
		json          bool
	}{
		{"missing human", "", releasetrust.ErrNoReleaseKey, true, false},
		{"missing JSON", "", releasetrust.ErrNoReleaseKey, true, true},
		{"whitespace", " \t\n", releasetrust.ErrNoReleaseKey, true, true},
		{"malformed", "not-hex", releasetrust.ErrReleaseTrustInput, false, true},
		{"malformed after valid", testReleasePubHex + ",not-hex", releasetrust.ErrReleaseTrustInput, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assets, _ := standardAssets(t, testLatest, testGOOS)
			rs := newReleaseServer(t, testLatest, assets)
			target := writeTargetBinary(t, "ORIGINAL")
			const backup = "PREVIOUS"
			if err := os.WriteFile(target+backupSuffix, []byte(backup), 0o600); err != nil {
				t.Fatal(err)
			}
			opts := baseOptions(rs, target)
			opts.ReleaseKeyringHex = tc.keyring
			opts.AssumeYes = true
			opts.JSON = tc.json
			opts.AllowUnsignedChecksums = true
			opts.CosignAvailable = func() bool {
				t.Fatal("cosign must not run after native verification fails")
				return false
			}
			cmd := Cmd()
			var out bytes.Buffer
			cmd.SetOut(&out)
			err := runCommand(context.Background(), cmd, opts, false)
			if !errors.Is(err, ErrSignatureVerify) || !errors.Is(err, tc.wantErr) {
				t.Fatalf("expected signature and keyring sentinels, got %v", err)
			}
			var result struct {
				Status
				Error string `json:"error"`
			}
			if tc.json {
				if decodeErr := json.Unmarshal(out.Bytes(), &result); decodeErr != nil {
					t.Fatal(decodeErr)
				}
				if result.Error != err.Error() || result.Applied || result.SignatureVerified || result.SignatureSkipped {
					t.Fatalf("incorrect JSON refusal: %s", &out)
				}
			} else if out.Len() != 0 {
				t.Fatalf("human refusal wrote success output: %s", &out)
			}
			diagnostic := err.Error()
			const cause = "this binary has no embedded release verification keys"
			if tc.missing {
				for _, text := range []string{cause, "install an official release", "update manually after verifying the release archive", "https://github.com/pipelab-org/pipelock#quick-start"} {
					if !strings.Contains(diagnostic, text) {
						t.Errorf("missing diagnostic %q in %q", text, diagnostic)
					}
				}
			} else if strings.Contains(diagnostic, cause) {
				t.Fatalf("malformed keyring reported as missing: %s", diagnostic)
			}
			if string(readT(target)) != "ORIGINAL" || string(readT(target+backupSuffix)) != backup {
				t.Fatal("refusal changed the installed binary or backup")
			}
		})
	}
}

func TestRun_CosignAbsentStillVerifiesNativeManifest(t *testing.T) {
	assets, _ := standardAssets(t, testLatest, testGOOS)
	rs := newReleaseServer(t, testLatest, assets)
	target := writeTargetBinary(t, "OLD")
	opts := baseOptions(rs, target)
	opts.CosignAvailable = func() bool { return false }

	st, err := opts.Run(context.Background())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if !st.Applied || st.SignatureSkipped || !st.SignatureVerified {
		t.Fatalf("expected native-signature verified update, got %+v", st)
	}
}

func TestRun_InsecureSkipSignatureDoesNotBypassNativeManifest(t *testing.T) {
	assets, _ := standardAssets(t, testLatest, testGOOS)
	delete(assets, releasetrust.ManifestFile)
	delete(assets, releasetrust.ManifestSigFile)
	rs := newReleaseServer(t, testLatest, assets)
	target := writeTargetBinary(t, "ORIGINAL")
	opts := baseOptions(rs, target)
	stderr := &bytes.Buffer{}
	opts.Stderr = stderr
	opts.CosignAvailable = func() bool { return false }
	opts.AllowUnsignedChecksums = true

	_, err := opts.Run(context.Background())
	if !errors.Is(err, ErrSignatureVerify) {
		t.Fatalf("expected ErrSignatureVerify, got %v", err)
	}
	if string(readT(target)) != "ORIGINAL" {
		t.Fatalf("target mutated without native release signature: %q", readT(target))
	}
	if stderr.String() != "" {
		t.Fatalf("unexpected insecure warning: %q", stderr.String())
	}
}

func TestRun_CosignPresentAndPasses(t *testing.T) {
	assets, _ := standardAssets(t, testLatest, testGOOS)
	rs := newReleaseServer(t, testLatest, assets)
	target := writeTargetBinary(t, "OLD")
	opts := baseOptions(rs, target)
	opts.CosignAvailable = func() bool { return true }
	var cosignArgs []string
	// Runner: cosign verify-blob succeeds. The updater must not execute the
	// downloaded candidate for a version probe.
	opts.RunCommand = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		if name == cosignBinary {
			cosignArgs = append([]string(nil), args...)
			return []byte("Verified OK"), nil
		}
		return nil, fmt.Errorf("unexpected command execution: %s %v", name, args)
	}

	st, err := opts.Run(context.Background())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if !st.Applied || st.SignatureSkipped || !st.SignatureVerified {
		t.Fatalf("expected applied + verified, got %+v", st)
	}
	if !containsArgPair(cosignArgs, "--certificate-identity", fmt.Sprintf(releaseWorkflowIdentity, testLatest)) {
		t.Fatalf("cosign args did not pin release workflow identity: %v", cosignArgs)
	}
}

// After the repository moves to pipelab-org, releases are signed by the
// organization's workflow. An installed binary must accept that exact identity
// once the original one is rejected.
func TestRun_CosignAcceptsOrganizationIdentityAfterTheMove(t *testing.T) {
	assets, _ := standardAssets(t, testLatest, testGOOS)
	rs := newReleaseServer(t, testLatest, assets)
	target := writeTargetBinary(t, "OLD")
	opts := baseOptions(rs, target)
	opts.CosignAvailable = func() bool { return true }
	var identities []string
	opts.RunCommand = func(_ context.Context, name string, args ...string) ([]byte, error) {
		if name != cosignBinary {
			return nil, fmt.Errorf("unexpected command execution: %s %v", name, args)
		}
		identity := argValue(args, "--certificate-identity")
		identities = append(identities, identity)
		if identity == fmt.Sprintf(orgReleaseWorkflowIdentity, testLatest) {
			return []byte("Verified OK"), nil
		}
		return []byte("error: none of the expected identities matched"), errors.New("exit status 1")
	}

	st, err := opts.Run(context.Background())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if !st.Applied || !st.SignatureVerified {
		t.Fatalf("expected applied + verified, got %+v", st)
	}
	want := []string{
		fmt.Sprintf(releaseWorkflowIdentity, testLatest),
		fmt.Sprintf(orgReleaseWorkflowIdentity, testLatest),
	}
	if !slices.Equal(identities, want) {
		t.Fatalf("cosign identities = %q, want %q", identities, want)
	}
}

// Only the two exact identities are ever offered to cosign. A certificate
// from any other repository, such as a fork's release workflow, is rejected
// even when cosign would accept that identity.
func TestRun_CosignNeverAcceptsAnotherRepositoryIdentity(t *testing.T) {
	assets, _ := standardAssets(t, testLatest, testGOOS)
	rs := newReleaseServer(t, testLatest, assets)
	target := writeTargetBinary(t, "ORIGINAL")
	opts := baseOptions(rs, target)
	opts.CosignAvailable = func() bool { return true }
	forkIdentity := "https://github.com/someone-else/pipelock/.github/workflows/release.yaml@refs/tags/" + testLatest
	var identities []string
	opts.RunCommand = func(_ context.Context, name string, args ...string) ([]byte, error) {
		if name != cosignBinary {
			return nil, nil
		}
		identity := argValue(args, "--certificate-identity")
		identities = append(identities, identity)
		if identity == forkIdentity {
			return []byte("Verified OK"), nil
		}
		return []byte("error: identity mismatch"), errors.New("exit status 1")
	}

	_, err := opts.Run(context.Background())
	if !errors.Is(err, ErrSignatureVerify) {
		t.Fatalf("expected ErrSignatureVerify, got %v", err)
	}
	if slices.Contains(identities, forkIdentity) {
		t.Fatalf("updater offered a foreign identity to cosign: %q", identities)
	}
	if len(identities) != 2 {
		t.Fatalf("expected both exact identities to be tried, got %q", identities)
	}
	for _, identity := range identities {
		if !strings.Contains(err.Error(), identity) {
			t.Fatalf("error does not report rejection of %s: %v", identity, err)
		}
	}
	if string(readT(target)) != "ORIGINAL" {
		t.Fatalf("target mutated on signature failure: %q", readT(target))
	}
}

// A cancelled update stops after the first rejection instead of retrying.
func TestVerifyPublisherSignature_StopsOnCancelledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	calls := 0
	opts := &Options{RunCommand: func(_ context.Context, _ string, _ ...string) ([]byte, error) {
		calls++
		cancel()
		return nil, errors.New("signal: killed")
	}}
	err := opts.verifyPublisherSignature(ctx, t.TempDir(), testLatest)
	if !errors.Is(err, ErrSignatureVerify) || !errors.Is(err, context.Canceled) {
		t.Fatalf("expected cancelled signature error, got %v", err)
	}
	if calls != 1 {
		t.Fatalf("cosign ran %d times after cancellation, want 1", calls)
	}
}

func argValue(args []string, key string) string {
	for index := 0; index+1 < len(args); index++ {
		if args[index] == key {
			return args[index+1]
		}
	}
	return ""
}

func TestRun_CosignPresentAndFailsAborts(t *testing.T) {
	assets, _ := standardAssets(t, testLatest, testGOOS)
	rs := newReleaseServer(t, testLatest, assets)
	target := writeTargetBinary(t, "ORIGINAL")
	opts := baseOptions(rs, target)
	opts.CosignAvailable = func() bool { return true }
	opts.RunCommand = func(_ context.Context, name string, _ ...string) ([]byte, error) {
		if name == cosignBinary {
			return []byte("error: no matching signatures"), errors.New("exit status 1")
		}
		return nil, nil
	}

	_, err := opts.Run(context.Background())
	if !errors.Is(err, ErrSignatureVerify) {
		t.Fatalf("expected ErrSignatureVerify, got %v", err)
	}
	if string(readT(target)) != "ORIGINAL" {
		t.Fatalf("target mutated on signature failure: %q", readT(target))
	}
	if _, err := os.Stat(target + backupSuffix); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("backup should not exist after signature abort")
	}
}

func TestExtractBinary_TarTraversalRejected(t *testing.T) {
	dir := t.TempDir()
	archive := makeTarGz(t, map[string][]byte{"../../etc/evil": []byte("x")})
	_, err := extractBinary(archive, false, dir, binaryName)
	// Traversal entry is rejected; since it's the only entry, either the unsafe
	// error or "not found" is acceptable — but it must NOT write outside dir.
	if err == nil {
		t.Fatalf("expected error for traversal archive")
	}
	if !errors.Is(err, ErrUnsafeArchive) && !errors.Is(err, ErrAssetNotFound) {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestSafeEntryName(t *testing.T) {
	cases := []struct {
		name    string
		wantErr bool
		wantOut string
	}{
		{"pipelock", false, "pipelock"},
		{"dir/pipelock", false, "pipelock"},
		{`dir\pipelock`, false, "pipelock"},
		{"../pipelock", true, ""},
		{"a/../../pipelock", true, ""},
		{`..\pipelock`, true, ""},
		{"/abs/pipelock", true, ""},
		{`C:\abs\pipelock`, true, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := safeEntryName(tc.name)
			if tc.wantErr {
				if !errors.Is(err, ErrUnsafeArchive) {
					t.Fatalf("want ErrUnsafeArchive, got %v", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected err: %v", err)
			}
			if got != tc.wantOut {
				t.Fatalf("got %q want %q", got, tc.wantOut)
			}
		})
	}
}

func TestExtractZip_TraversalRejected(t *testing.T) {
	dir := t.TempDir()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, _ := zw.Create("../../evil")
	_, _ = w.Write([]byte("x"))
	_ = zw.Close()
	_, err := extractBinary(buf.Bytes(), true, dir, binaryName)
	if err == nil {
		t.Fatalf("expected error for zip-slip")
	}
}

func TestExtractZip_WindowsExeEntry(t *testing.T) {
	dir := t.TempDir()
	archive := makeZip(t, map[string][]byte{
		archiveBinaryName("windows"): fakeBinaryBytes("2.8.0"),
	})
	tmp, err := extractBinary(archive, true, dir, archiveBinaryName("windows"))
	if err != nil {
		t.Fatalf("extract windows zip: %v", err)
	}
	if !strings.HasSuffix(tmp, ".exe") {
		t.Fatalf("windows temp binary should keep .exe suffix, got %q", tmp)
	}
	got, _ := os.ReadFile(tmp) // #nosec G304 -- test temp file
	if !strings.Contains(string(got), "version 2.8.0") {
		t.Fatalf("wrong binary extracted: %q", got)
	}
}

type zeroReader struct{}

func (zeroReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = 0
	}
	return len(p), nil
}

func TestCopyBounded_RejectsOversize(t *testing.T) {
	err := copyBounded(io.Discard, io.LimitReader(zeroReader{}, maxDownloadBytes+1))
	if !errors.Is(err, ErrBinaryTooLarge) {
		t.Fatalf("expected ErrBinaryTooLarge, got %v", err)
	}
}

// TestVersionTagPreservesPrerelease guards the bareVersion-vs-versionTag split:
// asset names must keep the pre-release suffix so a pinned "v2.8.0-rc1"
// resolves the rc archive, not the stable one.
func TestVersionTagPreservesPrerelease(t *testing.T) {
	if got := versionTag("v2.8.0-rc1"); got != "2.8.0-rc1" {
		t.Fatalf("versionTag should keep pre-release: got %q", got)
	}
	if got := bareVersion("v2.8.0-rc1"); got != "2.8.0" {
		t.Fatalf("bareVersion should drop pre-release for comparison: got %q", got)
	}
	if got := assetName(versionTag("v2.8.0-rc1"), "linux", "amd64"); got != "pipelock_2.8.0-rc1_linux_amd64.tar.gz" {
		t.Fatalf("pre-release asset name wrong: got %q", got)
	}
}

func TestRun_TargetNotWritableAborts(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("directory write permissions aren't controlled by os.Chmod on Windows")
	}
	if os.Geteuid() == 0 {
		t.Skip("running as root: permission bits don't gate writes")
	}
	assets, _ := standardAssets(t, testLatest, testGOOS)
	rs := newReleaseServer(t, testLatest, assets)

	// Put the target in a directory we make read-only.
	dir := t.TempDir()
	roDir := filepath.Join(dir, "ro")
	if err := os.Mkdir(roDir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	target := filepath.Join(roDir, "pipelock")
	if err := os.WriteFile(target, []byte("ORIGINAL"), 0o755); err != nil { // #nosec G306 -- test fixture binary needs exec bit
		t.Fatalf("write target: %v", err)
	}
	// Drop write on the dir AFTER placing the file.
	if err := os.Chmod(roDir, 0o500); err != nil { // #nosec G302 -- test needs a read-only dir to exercise the not-writable abort
		t.Fatalf("chmod: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(roDir, 0o700) }) // #nosec G302 -- restore writable so TempDir cleanup can remove it

	opts := baseOptions(rs, target)
	_, err := opts.Run(context.Background())
	if !errors.Is(err, ErrNotWritable) {
		t.Fatalf("expected ErrNotWritable, got %v", err)
	}
	if string(readT(target)) != "ORIGINAL" {
		t.Fatalf("target mutated despite not-writable: %q", readT(target))
	}
}

func TestCheckWritable_AllowsReadOnlyTargetInWritableDir(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows replacement semantics depend on file locking and attributes")
	}
	if os.Geteuid() == 0 {
		t.Skip("running as root: permission bits don't gate writes")
	}
	dir := t.TempDir()
	target := filepath.Join(dir, "pipelock")
	if err := os.WriteFile(target, []byte("ORIGINAL"), 0o500); err != nil { // #nosec G306 -- test fixture binary needs exec bit
		t.Fatalf("write target: %v", err)
	}
	if err := checkWritable(target); err != nil {
		t.Fatalf("checkWritable(read-only target in writable dir) = %v, want nil", err)
	}
}

func TestRollback_RestoresBackup(t *testing.T) {
	target := writeTargetBinary(t, "NEW")
	// Place a backup.
	if err := os.WriteFile(target+backupSuffix, []byte("PREVIOUS"), 0o755); err != nil { // #nosec G306 -- test fixture binary needs exec bit
		t.Fatalf("write backup: %v", err)
	}
	opts := &Options{
		TargetPath:     target,
		CurrentVersion: testCurrent,
		Stdout:         &bytes.Buffer{},
		Stderr:         &bytes.Buffer{},
	}
	st, err := opts.Rollback(context.Background())
	if err != nil {
		t.Fatalf("Rollback: %v", err)
	}
	if !st.Applied {
		t.Fatalf("rollback not applied: %+v", st)
	}
	if string(readT(target)) != "PREVIOUS" {
		t.Fatalf("target = %q, want PREVIOUS", readT(target))
	}
}

func TestRollback_NoBackup(t *testing.T) {
	target := writeTargetBinary(t, "NEW")
	opts := &Options{
		TargetPath:     target,
		CurrentVersion: testCurrent,
		Stdout:         &bytes.Buffer{},
		Stderr:         &bytes.Buffer{},
	}
	_, err := opts.Rollback(context.Background())
	if !errors.Is(err, ErrNoBackup) {
		t.Fatalf("expected ErrNoBackup, got %v", err)
	}
}

func TestIsNewer(t *testing.T) {
	cases := []struct {
		cur, latest string
		want        bool
	}{
		{"v2.7.0", "v2.8.0", true},
		{"v2.7.0", "v2.7.1", true},
		{"v2.7.0", "v3.0.0", true},
		{"v2.7.0", "v2.7.0", false},
		{"v2.8.0", "v2.7.0", false},
		{"0.0.0-dev.unknown", "v2.8.0", true},
		{"0.0.0-dev.unknown.dirty", "v2.8.0", true},
		{"0.0.0-dev.unknown-date.g680cd0614d2e", "v2.8.0", true},
		{"0.0.0-dev.20260721.g680cd0614d2e", "v2.8.0", true},
		{"0.0.0-dev.20260721.g680cd0614d2e.dirty", "v2.8.0", true},
		{"3.9.1-preview.1", "v3.9.1", true}, // a prerelease is older than its release
		{"3.9.1-preview.202612221704.g490ee1703e", "v3.9.1", true},
		{"3.9.1-rc.2", "v3.9.1", true},
		{"3.9.1-rc.2.dirty", "v3.9.1", true},
		{"3.9.1-rc.2", "v3.9.1-rc.10", true},
		{"3.9.1-rc.10", "v3.9.1-rc.2", false},
		{"v3.9.1", "v3.9.1-rc.2", false}, // never back to a prerelease
		{"3.9.1-preview.1", "v3.9.0", false},
		{"v3.9.1+build.5", "v3.9.1", false},
		{"v3.9.0-5-gabc1234", "v3.9.0", false}, // a source build after 3.9.0
		{"v3.9.0-5-gabc1234-dirty", "v3.9.0", false},
		{"v3.9.0-dirty", "v3.9.0", false},
		{"v3.9.0-5-gabc1234", "v3.9.1", true},
		{"3.9.1-preview.1-5-gabc1234", "v3.9.1", false},
		{"3.9.1-preview.1", "v3.9.1-", false},
		{"3.9.1-alpha.1", "v3.9.1-bad space", false},
		{"unknown", "v2.8.0", true},  // unparseable current -> newer
		{"v2.7.0", "garbage", false}, // unparseable latest -> not newer
	}
	for _, tc := range cases {
		t.Run(tc.cur+"->"+tc.latest, func(t *testing.T) {
			if got := isNewer(tc.cur, tc.latest); got != tc.want {
				t.Fatalf("isNewer(%q,%q) = %v, want %v", tc.cur, tc.latest, got, tc.want)
			}
		})
	}
}

func TestParseChecksums(t *testing.T) {
	data := []byte("abc123  pipelock_2.8.0_linux_amd64.tar.gz\n" +
		"def456  pipelock_2.8.0_darwin_arm64.tar.gz\n" +
		"malformed-line-no-sep\n")
	m := parseChecksums(data)
	if m["pipelock_2.8.0_linux_amd64.tar.gz"] != "abc123" {
		t.Fatalf("linux entry wrong: %v", m)
	}
	if len(m) != 2 {
		t.Fatalf("expected 2 entries, got %d: %v", len(m), m)
	}
}

func TestAssetName(t *testing.T) {
	if got := assetName("2.8.0", "linux", "amd64"); got != "pipelock_2.8.0_linux_amd64.tar.gz" {
		t.Fatalf("linux: %q", got)
	}
	if got := assetName("2.8.0", "windows", "amd64"); got != "pipelock_2.8.0_windows_amd64.zip" {
		t.Fatalf("windows: %q", got)
	}
}

func containsArgPair(args []string, key, value string) bool {
	for i := 0; i+1 < len(args); i++ {
		if args[i] == key && args[i+1] == value {
			return true
		}
	}
	return false
}
