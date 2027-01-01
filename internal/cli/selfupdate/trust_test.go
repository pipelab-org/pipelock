// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package selfupdate

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"filippo.io/mldsa"

	"github.com/luckyPipewrench/pipelock/internal/pqsig"
	releasetrust "github.com/luckyPipewrench/pipelock/internal/release"
)

// Tests start with no ML-DSA keys, whatever mldsa_keys.txt lists. One that needs
// keys sets MLDSAKeyringHex, which still goes through the real lookup.
func init() {
	lookup := compiledMLDSAKeys
	compiledMLDSAKeys = func(version string) string {
		if releasetrust.MLDSAKeyringHex == "" {
			return ""
		}
		return lookup(version)
	}
}

func newMLDSAKey(t *testing.T) (key *mldsa.PrivateKey, public, id string) {
	t.Helper()
	key, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	public = hex.EncodeToString(key.PublicKey().Bytes())
	if id, err = releasetrust.PublicKeyID(public); err != nil {
		t.Fatal(err)
	}
	return key, public, id
}

// dualSign re-signs a test release with both algorithms and optional revocations.
func dualSign(t *testing.T, assets map[string][]byte, revoked []string, keys ...*mldsa.PrivateKey) {
	t.Helper()
	var m releasetrust.Manifest
	if err := json.Unmarshal(assets[releasetrust.ManifestFile], &m); err != nil {
		t.Fatal(err)
	}
	m.RevokedKeys = revoked
	data, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	assets[releasetrust.ManifestFile] = data
	assets[releasetrust.ManifestSigFile] = []byte(releasetrust.SignManifest(data, testReleasePriv))
	delete(assets, releasetrust.ManifestMLDSASigFile)
	for _, key := range keys {
		line, err := releasetrust.SignManifestMLDSA(data, key)
		if err != nil {
			t.Fatal(err)
		}
		if assets[releasetrust.ManifestMLDSASigFile], err = pqsig.Append(assets[releasetrust.ManifestMLDSASigFile], line); err != nil {
			t.Fatal(err)
		}
	}
}

// enrolled is an install built to require both signatures, offered one release.
func enrolled(t *testing.T, target, tag, keyring string, revoked []string, keys ...*mldsa.PrivateKey) *Options {
	t.Helper()
	opts, _ := enrolledWithServer(t, target, tag, keyring, revoked, keys...)
	return opts
}

func enrolledWithServer(t *testing.T, target, tag, keyring string, revoked []string, keys ...*mldsa.PrivateKey) (*Options, *releaseServer) {
	t.Helper()
	finishReplacement(t, target)
	assets, _ := standardAssets(t, tag, testGOOS)
	dualSign(t, assets, revoked, keys...)
	server := newReleaseServer(t, tag, assets)
	opts := baseOptions(server, target)
	opts.ReleaseMLDSAKeyringHex = keyring
	return opts, server
}

// finishReplacement is the cleanup the next start of the new binary does. On
// Windows no other install can run before it.
func finishReplacement(t *testing.T, target string) {
	t.Helper()
	if err := cleanupReplacement(target, replacementOps{}); err != nil {
		t.Fatal(err)
	}
}

func readTrust(t *testing.T, target string) trustState {
	t.Helper()
	var state trustState
	if err := json.Unmarshal(readT(target+trustSuffix), &state); err != nil {
		t.Fatalf("read trust: %v", err)
	}
	return state
}

func stderrOf(o *Options) string { return o.Stderr.(*bytes.Buffer).String() }

func TestRun_DualSignedUpdate(t *testing.T) {
	key, public, id := newMLDSAKey(t)
	target := writeTargetBinary(t, "OLD")
	withdrawn := "ed25519:" + strings.Repeat("c", 64)
	st, err := enrolled(t, target, testLatest, public, []string{withdrawn}, key).Run(context.Background())
	if err != nil || !st.Applied || !st.SignatureVerified || !st.MLDSAVerified {
		t.Fatalf("got %+v, %v", st, err)
	}
	if got := readTrust(t, target); got.HighestVersion != testLatest || !slices.Equal(got.RevokedKeys, []string{withdrawn}) {
		t.Fatalf("saved trust = %+v (signer %s)", got, id)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Lstat(target + trustSuffix)
		if err != nil {
			t.Fatal(err)
		}
		if got := info.Mode().Perm(); got != trustPerm {
			t.Fatalf("trust file perm = %#o, want %#o", got, trustPerm)
		}
	}
}

func TestRun_DualSignatureFailuresChangeNothing(t *testing.T) {
	key, public, id := newMLDSAKey(t)
	other, _, _ := newMLDSAKey(t)
	for name, tc := range map[string]struct {
		keyring string
		signers []*mldsa.PrivateKey
		edit    func(o *Options, target string)
		want    error
	}{
		"no ML-DSA signature": {public, nil, nil, ErrSignatureVerify},
		"untrusted signer":    {public, []*mldsa.PrivateKey{other}, nil, releasetrust.ErrMLDSASignature},
		"malformed keyring":   {"zz", []*mldsa.PrivateKey{key}, nil, releasetrust.ErrReleaseTrustInput},
		"blank keyring":       {" ", []*mldsa.PrivateKey{key}, nil, releasetrust.ErrNoReleaseKey},
		"no Ed25519 keyring":  {public, []*mldsa.PrivateKey{key}, func(o *Options, _ string) { o.ReleaseKeyringHex = " " }, releasetrust.ErrNoReleaseKey},
		"revoked by saved log": {public, []*mldsa.PrivateKey{key}, func(_ *Options, target string) {
			writeTrust(t, target, `{"schema":"`+trustSchema+`","revoked_keys":["`+id+`"]}`)
		}, releasetrust.ErrKeyRevoked},
		"unreadable saved log": {public, []*mldsa.PrivateKey{key}, func(_ *Options, target string) { writeTrust(t, target, `{`) }, ErrTrustState},
	} {
		t.Run(name, func(t *testing.T) {
			target := writeTargetBinary(t, "OLD")
			opts := enrolled(t, target, testLatest, tc.keyring, nil, tc.signers...)
			if tc.edit != nil {
				tc.edit(opts, target)
			}
			before := readT(target + trustSuffix)
			if _, err := opts.Run(context.Background()); !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
			if string(readT(target)) != "OLD" || !bytes.Equal(before, readT(target+trustSuffix)) {
				t.Fatal("a refused update changed the install")
			}
			assertNoTempLeftovers(t, filepath.Dir(target))
		})
	}
}

// A verified withdrawal counts even when the update that brought it fails.
func TestRun_WithdrawalOutlivesAFailedDownload(t *testing.T) {
	key, public, _ := newMLDSAKey(t)
	withdrawn := "ed25519:" + strings.Repeat("c", 64)
	target := writeTargetBinary(t, "OLD")
	opts, server := enrolledWithServer(t, target, testLatest, public, []string{withdrawn}, key)
	server.assets[checksumsFile] = []byte("damaged")
	if _, err := opts.Run(context.Background()); err == nil {
		t.Fatal("installed a release with damaged checksums")
	}
	if got := readTrust(t, target); !slices.Equal(got.RevokedKeys, []string{withdrawn}) || got.HighestVersion != "" {
		t.Fatalf("saved trust = %+v", got)
	}
	if string(readT(target)) != "OLD" {
		t.Fatal("a failed update changed the binary")
	}
	assertNoTempLeftovers(t, filepath.Dir(target))
}

func TestRun_FullRevocationRecordStopsTheUpdate(t *testing.T) {
	key, public, _ := newMLDSAKey(t)
	target := writeTargetBinary(t, "OLD")
	opts := enrolled(t, target, testLatest, public, []string{"ed25519:" + strings.Repeat("c", 64)}, key)
	full := trustState{Schema: trustSchema}
	for i := range maxSavedRevokedKeys {
		full.RevokedKeys = append(full.RevokedKeys, "x:"+strings.Repeat("0", 60)+hex.EncodeToString([]byte{byte(i >> 8), byte(i)}))
	}
	body, err := json.Marshal(full)
	if err != nil {
		t.Fatal(err)
	}
	writeTrust(t, target, string(body))
	if _, err := opts.Run(context.Background()); !errors.Is(err, ErrTrustState) {
		t.Fatalf("err = %v, want %v", err, ErrTrustState)
	}
	if string(readT(target)) != "OLD" || !bytes.Equal(readT(target+trustSuffix), body) {
		t.Fatal("a refused update changed the install")
	}
	if _, err := os.Lstat(target + backupSuffix); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a refused update left a backup: %v", err)
	}
	assertNoTempLeftovers(t, filepath.Dir(target))
}

// Another update can finish while this one is downloading.
func TestRun_ChecksTheSavedTrustAgainBeforeReplacing(t *testing.T) {
	key, public, id := newMLDSAKey(t)
	for name, tc := range map[string]struct {
		saved, pinned string
		want          error
	}{
		"key withdrawn":                {`"revoked_keys":["` + id + `"]`, "", releasetrust.ErrKeyRevoked},
		"key withdrawn, named version": {`"revoked_keys":["` + id + `"]`, testLatest, releasetrust.ErrKeyRevoked},
		"newer version accepted":       {`"highest_version":"v99.0.0"`, "", ErrOlderThanAccepted},
		"newer, but this one is named": {`"highest_version":"v99.0.0"`, testLatest, nil},
		"record damaged":               {`x`, "", ErrTrustState},
	} {
		t.Run(name, func(t *testing.T) {
			target := writeTargetBinary(t, "OLD")
			opts, server := enrolledWithServer(t, target, testLatest, public, nil, key)
			opts.TargetVersion = tc.pinned
			server.onDownload = func(asset string) {
				if asset == checksumsFile {
					_ = os.WriteFile(target+trustSuffix, []byte(`{"schema":"`+trustSchema+`",`+tc.saved+`}`), 0o600)
				}
			}
			st, err := opts.Run(context.Background())
			if !errors.Is(err, tc.want) || st.Applied != (tc.want == nil) {
				t.Fatalf("got %+v, %v, want %v", st, err, tc.want)
			}
			if tc.want != nil {
				if string(readT(target)) != "OLD" {
					t.Fatal("a refused update changed the binary")
				}
				if _, err := os.Lstat(target + backupSuffix); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("a refused update left a backup: %v", err)
				}
				assertNoTempLeftovers(t, filepath.Dir(target))
			}
		})
	}
}

// A release signed by a key withdrawn while its manifest was in flight must not
// write its own revocations (for example revoking the recovery key) into saved trust.
func TestRun_WithdrawnKeyCannotSaveRevocations(t *testing.T) {
	routine, routinePub, routineID := newMLDSAKey(t)
	recovery, recoveryPub, recoveryID := newMLDSAKey(t)
	keyring := routinePub + "," + recoveryPub
	for name, tc := range map[string]struct {
		saved, pinned string
		want          error
		wantSaved     []string
	}{
		"key withdrawn mid-fetch":                {`"revoked_keys":["` + routineID + `"]`, "", releasetrust.ErrKeyRevoked, []string{routineID}},
		"key withdrawn mid-fetch, named version": {`"revoked_keys":["` + routineID + `"]`, testLatest, releasetrust.ErrKeyRevoked, []string{routineID}},
		"newer version accepted mid-fetch":       {`"highest_version":"v99.0.0"`, "", ErrOlderThanAccepted, nil},
	} {
		t.Run(name, func(t *testing.T) {
			target := writeTargetBinary(t, "OLD")
			opts, server := enrolledWithServer(t, target, testLatest, keyring, []string{recoveryID}, routine)
			opts.TargetVersion = tc.pinned
			server.onDownload = func(asset string) {
				if asset == releasetrust.ManifestMLDSASigFile {
					writeTrust(t, target, `{"schema":"`+trustSchema+`",`+tc.saved+`}`)
				}
			}
			st, err := opts.Run(context.Background())
			if !errors.Is(err, tc.want) || st.Applied {
				t.Fatalf("got %+v, %v, want %v", st, err, tc.want)
			}
			if got := readTrust(t, target); !slices.Equal(got.RevokedKeys, tc.wantSaved) {
				t.Fatalf("saved revocations = %v, want %v (recovery key must not be poisoned)", got.RevokedKeys, tc.wantSaved)
			}
			if string(readT(target)) != "OLD" {
				t.Fatal("a refused update changed the binary")
			}
			if _, err := os.Lstat(target + backupSuffix); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("a refused update left a backup: %v", err)
			}
			if errors.Is(tc.want, releasetrust.ErrKeyRevoked) {
				// The recovery key must still be usable for the next update.
				recOpts := enrolled(t, target, testLatest, keyring, []string{routineID}, recovery)
				if recSt, recErr := recOpts.Run(context.Background()); recErr != nil || !recSt.Applied {
					t.Fatalf("recovery update after refused poisoned release: %+v, %v", recSt, recErr)
				}
			}
		})
	}
}

func TestReplacementLockAdmitsOneUpdate(t *testing.T) {
	key, public, _ := newMLDSAKey(t)
	target := writeTargetBinary(t, "OLD")
	opts := enrolled(t, target, testLatest, public, nil, key)
	unlock, err := acquireReplacementLock(target)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := opts.Run(context.Background()); !errors.Is(err, errReplacementBusy) {
		t.Fatalf("second update: err = %v", err)
	}
	if string(readT(target)) != "OLD" {
		t.Fatal("a refused update changed the binary")
	}
	unlock()
	if st, err := opts.Run(context.Background()); err != nil || !st.Applied {
		t.Fatalf("after the lock is free: %+v, %v", st, err)
	}
}

func writeTrust(t *testing.T, target, body string) {
	t.Helper()
	if err := os.WriteFile(target+trustSuffix, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

// A binary built without an ML-DSA keyring keeps today's behavior exactly.
func TestRun_WithoutAnMLDSAKeyringNothingChanges(t *testing.T) {
	key, _, _ := newMLDSAKey(t)
	target := writeTargetBinary(t, "OLD")
	opts := enrolled(t, target, testLatest, "", nil, key)
	st, err := opts.Run(context.Background())
	if err != nil || !st.Applied || st.MLDSAVerified {
		t.Fatalf("got %+v, %v", st, err)
	}
	finishReplacement(t, target)
	if _, err := opts.Rollback(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(target + trustSuffix); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a trust file was written: %v", err)
	}
	if got := stderrOf(opts); strings.Contains(got, "warning") {
		t.Fatalf("unexpected warning: %s", got)
	}
}

// The case the saved record exists for: update, find it bad, roll back.
func TestRollback_KeepsRevocationsAndTheVersionFloor(t *testing.T) {
	const middle = "v2.7.5"
	routine, routinePub, routineID := newMLDSAKey(t)
	recovery, recoveryPub, _ := newMLDSAKey(t)
	keyring := routinePub + "," + recoveryPub
	old := "OLD " + keyring // a build that requires both signatures holds its keys
	target := writeTargetBinary(t, old)
	ctx := context.Background()

	// The recovery key signs the release that withdraws the routine key.
	if _, err := enrolled(t, target, testLatest, keyring, []string{routineID}, recovery).Run(ctx); err != nil {
		t.Fatal(err)
	}
	newer := enrolled(t, target, testLatest, recoveryPub, nil, recovery)
	newer.CurrentVersion = testLatest
	if _, err := newer.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if string(readT(target)) != old || stderrOf(newer) != "" {
		t.Fatalf("rollback: %q, stderr %q", readT(target), stderrOf(newer))
	}

	// The restored binary still embeds the withdrawn key.
	if _, err := enrolled(t, target, testLatest, keyring, nil, routine).Run(ctx); !errors.Is(err, releasetrust.ErrKeyRevoked) {
		t.Fatalf("withdrawn key: err = %v", err)
	}
	older := enrolled(t, target, middle, keyring, nil, recovery)
	st, err := older.Check(ctx)
	if !errors.Is(err, ErrOlderThanAccepted) || st.UpdateAvailable {
		t.Fatalf("check older: %+v, %v", st, err)
	}
	if st, err := older.Run(ctx); !errors.Is(err, ErrOlderThanAccepted) || st.UpdateAvailable || !strings.Contains(err.Error(), "--version "+middle) {
		t.Fatalf("run older: %+v, err = %v", st, err)
	}
	// The remedy the error names works, and doesn't lower the floor.
	older.TargetVersion = middle
	if st, err := older.Run(ctx); err != nil || !st.Applied {
		t.Fatalf("pinned: %+v, %v", st, err)
	}
	if got := readTrust(t, target).HighestVersion; got != testLatest {
		t.Fatalf("floor = %s", got)
	}
	// The release it was rolled back from can be installed again.
	if st, err := enrolled(t, target, testLatest, keyring, nil, recovery).Run(ctx); err != nil || !st.Applied {
		t.Fatalf("retry: %+v, %v", st, err)
	}
}

func TestRollback_IsNeverBlockedByTheRecord(t *testing.T) {
	_, public, _ := newMLDSAKey(t)
	for name, tc := range map[string]struct{ body, want string }{
		"damaged":            {`{`, "without a saved record"},
		"installed by older": {"", "checks only the Ed25519 signature"},
	} {
		target := writeTargetBinary(t, "NEW")
		if err := os.WriteFile(target+backupSuffix, []byte("OLD"), 0o600); err != nil {
			t.Fatal(err)
		}
		if tc.body != "" {
			writeTrust(t, target, tc.body)
		}
		opts := enrolled(t, target, testLatest, public, nil)
		if _, err := opts.Rollback(context.Background()); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if string(readT(target)) != "OLD" || !strings.Contains(stderrOf(opts), tc.want) {
			t.Fatalf("%s: %q, stderr %q", name, readT(target), stderrOf(opts))
		}
	}
}

func TestLoadTrustRefusesWhatItCannotRead(t *testing.T) {
	_, public, _ := newMLDSAKey(t)
	for name, body := range map[string]string{
		"empty":          "",
		"unknown schema": `{"schema":"pipelock-update-trust-v2"}`,
		"no schema":      `{}`,
		"bad version":    `{"schema":"` + trustSchema + `","highest_version":"latest"}`,
		"dev version":    `{"schema":"` + trustSchema + `","highest_version":"v0.1.0-dev"}`,
		"unknown dev":    `{"schema":"` + trustSchema + `","highest_version":"v0.0.0-dev.unknown"}`,
		"git describe":   `{"schema":"` + trustSchema + `","highest_version":"v3.9.0-5-gabc1234"}`,
		"bad key":        `{"schema":"` + trustSchema + `","revoked_keys":["x"]}`,
		"duplicate name": `{"schema":"` + trustSchema + `","schema":"` + trustSchema + `"}`,
		"alias":          `{"Schema":"` + trustSchema + `"}`,
		"wrong type":     `{"schema":7}`,
		"too large":      strings.Repeat(" ", maxTrustBytes+1),
	} {
		target := writeTargetBinary(t, "OLD")
		writeTrust(t, target, body)
		opts := &Options{TargetPath: target, ReleaseMLDSAKeyringHex: public}
		if _, err := opts.loadTrust(); !errors.Is(err, ErrTrustState) || !strings.Contains(err.Error(), target+trustSuffix) {
			t.Fatalf("%s: err = %v", name, err)
		}
	}
	target := writeTargetBinary(t, "OLD")
	if err := os.Mkdir(target+trustSuffix, 0o750); err != nil {
		t.Fatal(err)
	}
	opts := &Options{TargetPath: target, ReleaseMLDSAKeyringHex: public}
	if _, err := opts.loadTrust(); !errors.Is(err, ErrTrustState) {
		t.Fatalf("directory: err = %v", err)
	}
	if err := opts.learnTrust(testLatest, nil); !errors.Is(err, ErrTrustState) {
		t.Fatalf("learn over a directory: err = %v", err)
	}
	if runtime.GOOS != "windows" {
		symTarget := writeTargetBinary(t, "OLD")
		realFile := filepath.Join(filepath.Dir(symTarget), "other.json")
		if err := os.WriteFile(realFile, []byte(`{"schema":"`+trustSchema+`"}`), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(realFile, symTarget+trustSuffix); err != nil {
			t.Fatal(err)
		}
		symOpts := &Options{TargetPath: symTarget, ReleaseMLDSAKeyringHex: public}
		if _, err := symOpts.loadTrust(); !errors.Is(err, ErrTrustState) {
			t.Fatalf("symlink: err = %v", err)
		}
	}
}

func TestRepeatedPreviewKeyIsNotAStableKey(t *testing.T) {
	opts := &Options{CurrentVersion: "3.9.1-preview.202612220100"}
	preview := testReleasePubHex
	for _, ring := range []string{preview + "," + preview, preview + ", " + strings.ToUpper(preview)} {
		if got := opts.channelKeys(ring, ed25519.PublicKeySize, "v3.9.1"); got != "" {
			t.Fatalf("Stable keys = %q", got)
		}
	}
}

func TestLearnTrustOnlyAdds(t *testing.T) {
	_, public, _ := newMLDSAKey(t)
	target := writeTargetBinary(t, "OLD")
	opts := &Options{TargetPath: target, ReleaseMLDSAKeyringHex: public}
	// Dev and source versions must never become the floor, even when no version
	// has been recorded yet.
	for _, dev := range []string{"0.0.0-dev.unknown", "0.1.0-dev", "v3.9.0-5-gabc1234", "unknown"} {
		if err := opts.learnTrust(dev, nil); err != nil {
			t.Fatalf("dev %q: %v", dev, err)
		}
		if _, err := os.Lstat(target + trustSuffix); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("dev %q unexpectedly wrote trust state: %v", dev, err)
		}
	}
	ids := make([]string, maxSavedRevokedKeys+1)
	for i := range ids {
		ids[i] = "x:" + strings.Repeat("0", 60) + hex.EncodeToString([]byte{byte(i >> 8), byte(i)})
	}
	for _, step := range []struct {
		version string
		revoked []string
	}{
		{"3.9.1-preview.202612230100", ids[:1]}, {"v3.9.0", nil}, {"0.1.0-dev", nil}, {"unknown", ids[:2]}, {"", ids[1:2]},
	} {
		if err := opts.learnTrust(step.version, step.revoked); err != nil {
			t.Fatal(err)
		}
	}
	got := readTrust(t, target)
	if got.HighestVersion != "v3.9.1-preview.202612230100" || !slices.Equal(got.RevokedKeys, ids[:2]) {
		t.Fatalf("saved %+v", got)
	}
	// Filling up to a full manifest's revocations (e.g. 256) still leaves room
	// in saved state for a subsequent recovery release to add more revocations.
	if err := opts.learnTrust("", ids[:256]); err != nil {
		t.Fatalf("256 revocations failed: %v", err)
	}
	if err := opts.learnTrust("", ids[256:260]); err != nil {
		t.Fatalf("adding recovery revocations after 256 failed: %v", err)
	}
	if err := opts.learnTrust("", ids); !errors.Is(err, ErrTrustState) || !strings.Contains(err.Error(), target+trustSuffix) {
		t.Fatalf("over the limit: err = %v", err)
	}
	opts.TargetPath = filepath.Join(t.TempDir(), "missing", "pipelock")
	if err := opts.learnTrust("v3.9.0", nil); err == nil {
		t.Fatal("reported a save that didn't happen")
	}
}

func TestRollback_FailedAttemptLeavesTrustUntouchedAndPreservesBridgeWarning(t *testing.T) {
	_, public, _ := newMLDSAKey(t)
	target := writeTargetBinary(t, "NEW")
	opts := enrolled(t, target, testLatest, public, nil)
	opts.CurrentVersion = "9.0.0"

	// Rollback with no .bak fails and must not create trust.json.
	if _, err := opts.Rollback(context.Background()); !errors.Is(err, ErrNoBackup) {
		t.Fatalf("expected ErrNoBackup, got %v", err)
	}
	if _, err := os.Lstat(target + trustSuffix); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("failed rollback created trust file: %v", err)
	}

	// Once a backup exists, the retry still warns that the restored binary may
	// predate the dual-signature requirement.
	if err := os.WriteFile(target+backupSuffix, []byte("OLD"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := opts.Rollback(context.Background()); err != nil {
		t.Fatalf("retry rollback: %v", err)
	}
	if !strings.Contains(stderrOf(opts), "checks only the Ed25519 signature") {
		t.Fatalf("missing bridge warning after retry: %q", stderrOf(opts))
	}

	// A saved version says nothing about the backup. It can be there because a
	// later update failed, or because of an earlier rollback to the same build.
	writeTrust(t, target, `{"schema":"`+trustSchema+`","highest_version":"v9.0.0"}`)
	if err := os.WriteFile(target+backupSuffix, []byte("OLD"), 0o600); err != nil {
		t.Fatal(err)
	}
	again := enrolled(t, target, testLatest, public, nil)
	again.CurrentVersion = "9.0.0"
	if _, err := again.Rollback(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stderrOf(again), "checks only the Ed25519 signature") {
		t.Fatalf("no warning when a version was saved: %q", stderrOf(again))
	}
}

func TestRollback_ShortKeyringTextDoesNotHideTheBridgeWarning(t *testing.T) {
	_, public, _ := newMLDSAKey(t)
	prev := releasetrust.MLDSAKeyringHex
	releasetrust.MLDSAKeyringHex = " "
	t.Cleanup(func() { releasetrust.MLDSAKeyringHex = prev })
	sentinel := releasetrust.MLDSAKeyringFor("9.0.0")
	releasetrust.MLDSAKeyringHex = prev
	if sentinel == "" || len(sentinel) > 32 || bytes.Contains([]byte(public), []byte(sentinel)) {
		t.Fatalf("damaged keyring = %q", sentinel)
	}
	// The sentinel is not a public key, and neither is a short fragment beside one.
	// Both strings occur in a binary that does not carry this build's key.
	for _, keyring := range []string{sentinel, "ab," + public} {
		target := writeTargetBinary(t, "NEW")
		body := []byte("runtime: invalid argument\nab\n")
		if bytes.Contains(body, []byte(public)) {
			t.Fatal("fixture contains the public key")
		}
		if err := os.WriteFile(target+backupSuffix, body, 0o600); err != nil {
			t.Fatal(err)
		}
		opts := enrolled(t, target, testLatest, keyring, nil)
		opts.CurrentVersion = "9.0.0"
		if _, err := opts.Rollback(context.Background()); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(stderrOf(opts), "checks only the Ed25519 signature") {
			t.Fatalf("keyring text hid the warning: stderr %q", stderrOf(opts))
		}
	}
}

func TestRollback_DevBuildDoesNotBrickFutureUpdates(t *testing.T) {
	key, public, _ := newMLDSAKey(t)
	target := writeTargetBinary(t, "DEV")
	if err := os.WriteFile(target+backupSuffix, []byte("OLD"), 0o600); err != nil {
		t.Fatal(err)
	}
	devOpts := enrolled(t, target, testLatest, public, nil, key)
	devOpts.CurrentVersion = "0.0.0-dev.unknown"
	if _, err := devOpts.Rollback(context.Background()); err != nil {
		t.Fatalf("dev rollback: %v", err)
	}
	next := enrolled(t, target, testLatest, public, nil, key)
	next.CurrentVersion = "2.7.0"
	if st, err := next.Run(context.Background()); err != nil || !st.Applied {
		t.Fatalf("update after dev rollback failed: %+v, %v", st, err)
	}
}

func TestRun_PinnedDowngradeFromFreshInstallPreservesCurrentFloor(t *testing.T) {
	key, public, _ := newMLDSAKey(t)
	target := writeTargetBinary(t, "NEW")
	opts := enrolled(t, target, "v2.7.0", public, nil, key)
	opts.CurrentVersion = "2.8.0"
	opts.TargetVersion = "v2.7.0"
	if st, err := opts.Run(context.Background()); err != nil || !st.Applied {
		t.Fatalf("pinned downgrade: %+v, %v", st, err)
	}
	if got := readTrust(t, target).HighestVersion; got != "v2.8.0" {
		t.Fatalf("floor after pinned downgrade = %q, want v2.8.0", got)
	}
}

// The older binary must not start without the floor, even if the process stops
// right after the swap. So the running version is on disk before anything is
// replaced, and the version being installed isn't.
func TestRun_SavesTheRunningVersionBeforeReplacing(t *testing.T) {
	key, public, _ := newMLDSAKey(t)
	for _, release := range []string{"v2.7.0", "v2.9.0"} {
		target := writeTargetBinary(t, "RUNNING")
		if err := os.MkdirAll(filepath.Join(target+backupSuffix, "in-the-way"), 0o700); err != nil {
			t.Fatal(err)
		}
		opts := enrolled(t, target, release, public, nil, key)
		opts.CurrentVersion = "2.8.0"
		opts.TargetVersion = release
		if st, err := opts.Run(context.Background()); err == nil || st.Applied {
			t.Fatalf("%s replaced the binary without a backup: %+v, %v", release, st, err)
		}
		if got := readTrust(t, target).HighestVersion; got != "v2.8.0" {
			t.Fatalf("floor after a failed %s = %q, want v2.8.0", release, got)
		}
		if string(readT(target)) != "RUNNING" {
			t.Fatal("a failed update changed the binary")
		}
	}
}

func TestRun_StopsWhenTheRunningVersionCannotBeSaved(t *testing.T) {
	key, public, _ := newMLDSAKey(t)
	target := writeTargetBinary(t, "RUNNING")
	backup := target + backupSuffix
	if err := os.WriteFile(backup, []byte("EARLIER"), 0o600); err != nil {
		t.Fatal(err)
	}
	opts := enrolled(t, target, testLatest, public, nil, key)
	// The reload of saved trust has to succeed. A directory in place of the
	// trust file fails that reload, so the test would pass even if the save
	// error were ignored.
	opts.trustWrite = func(string, []byte, os.FileMode) error {
		return errors.New("no space")
	}
	st, err := opts.Run(context.Background())
	if err == nil || st.Applied {
		t.Fatalf("updated without saving the running version: %+v, %v", st, err)
	}
	if !strings.Contains(err.Error(), "saving update trust") {
		t.Fatalf("err = %v, want the trust save to stop the update", err)
	}
	if string(readT(target)) != "RUNNING" || string(readT(backup)) != "EARLIER" {
		t.Fatal("a refused update changed the binary or its backup")
	}
}

func TestTrustForPreviewBuilds(t *testing.T) {
	preview, previewPub, _ := newMLDSAKey(t)
	stable, stablePub, stableID := newMLDSAKey(t)
	const current, next = "3.9.1-preview.202612220100", "v3.9.1-preview.202612230100"
	for name, tc := range map[string]struct {
		tag, keyring string
		signer       *mldsa.PrivateKey
		want         error
	}{
		"Preview key signs a Preview":       {next, previewPub + "," + stablePub, preview, nil},
		"Preview key can't sign Stable":     {"v3.9.1", previewPub + "," + stablePub, preview, releasetrust.ErrMLDSASignature},
		"Stable key signs Stable":           {"v3.9.1", previewPub + "," + stablePub, stable, nil},
		"no Stable key is still a refusal":  {"v3.9.1", previewPub, preview, releasetrust.ErrNoReleaseKey},
		"malformed first key is still read": {"v3.9.1", "zz," + stablePub, stable, releasetrust.ErrReleaseTrustInput},
		"duplicate key in keyring refused":  {"v3.9.1", previewPub + "," + previewPub, preview, releasetrust.ErrReleaseTrustInput},
	} {
		t.Run(name, func(t *testing.T) {
			target := writeTargetBinary(t, "OLD")
			opts := enrolled(t, target, tc.tag, tc.keyring, []string{stableID}, tc.signer)
			if tc.want == nil && tc.signer == stable {
				opts = enrolled(t, target, tc.tag, tc.keyring, nil, tc.signer)
			}
			opts.CurrentVersion, opts.TargetVersion = current, tc.tag
			// The Ed25519 test key stands for both channels here.
			opts.ReleaseKeyringHex = strings.Repeat("ab", 32) + "," + testReleasePubHex
			_, err := opts.Run(context.Background())
			if !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
			if err != nil && strings.Contains(err.Error(), "no embedded release verification keys") {
				t.Fatalf("a build with Ed25519 keys was told it has none: %v", err)
			}
			if err == nil && len(readTrust(t, target).RevokedKeys) != 0 {
				t.Fatal("a Preview withdrew a Stable key")
			}
		})
	}
}
