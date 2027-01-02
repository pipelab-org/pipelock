// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package license

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/atomicfile"
	"github.com/luckyPipewrench/pipelock/internal/jsonscan"
	"github.com/luckyPipewrench/pipelock/internal/pqsig"
)

const (
	// CRLHighWaterSuffix is appended to the configured CRL file path to locate
	// the sidecar high-water file. The high-water lives next to the CRL it
	// guards so a restart reads back the same on-disk state instead of resetting
	// to generation 0.
	CRLHighWaterSuffix       = ".highwater"
	CRLHighWaterAnchorSuffix = ".anchor"
	crlHighWaterContextFile  = "context.json"

	// crlHighWaterMaxSize caps the high-water file read. The payload is a tiny
	// JSON object; anything larger is corrupt or hostile and is rejected.
	crlHighWaterMaxSize = 4 * 1024
)

var crlHighWaterMu sync.Mutex

type crlHighWaterState struct {
	Generation uint64 `json:"generation"`
	Version    int    `json:"version,omitempty"`
	Context    string `json:"context,omitempty"`
	Digest     string `json:"digest,omitempty"`
}

type crlHighWaterContext struct {
	Context string `json:"context"`
	Version int    `json:"version,omitempty"`
}

// CRLHighWaterPath returns the sidecar high-water path for a configured CRL
// file.
func CRLHighWaterPath(crlFile string) string {
	return filepath.Clean(crlFile) + CRLHighWaterSuffix
}

// CRLHighWaterAnchorPath returns the secondary durable anchor for the CRL
// generation high-water. It protects against accidental or hostile deletion of
// only the primary sidecar.
func CRLHighWaterAnchorPath(crlFile string) string {
	return filepath.Join(crlHighWaterProtectedDir(crlFile), "secondary.json")
}

func crlHighWaterContextPath(crlFile string) string {
	return filepath.Join(crlHighWaterProtectedDir(crlFile), crlHighWaterContextFile)
}

func crlHighWaterProtectedDir(crlFile string) string {
	clean := filepath.Clean(crlFile)
	sum := sha256.Sum256([]byte(clean))
	return filepath.Join(filepath.Dir(clean), ".pipelock-state", "license-crl-highwater", hex.EncodeToString(sum[:16]))
}

func crlHighWaterContextID(crlFile string) string {
	clean := filepath.Clean(crlFile)
	sum := sha256.Sum256([]byte("license-crl-highwater-v1\n" + clean))
	return hex.EncodeToString(sum[:])
}

func crlHighWaterDigest(crlFile string, generation uint64, version ...int) string {
	message := fmt.Sprintf("license-crl-highwater-v1\n%s\n%d", crlHighWaterContextID(crlFile), generation)
	if len(version) != 0 && version[0] == dualVersion {
		message = fmt.Sprintf("license-crl-highwater-v2\n%s\n%d", crlHighWaterContextID(crlFile), generation)
	}
	sum := sha256.Sum256([]byte(message))
	return hex.EncodeToString(sum[:])
}

// LoadAndVerifyCRLMonotonic verifies the signed CRL and advances the consumer's
// durable high-water mark. A signature-valid, unexpired CRL is necessary but not
// sufficient: any CRL below the accepted high-water is rejected fail-closed.
func LoadAndVerifyCRLMonotonic(path string, publicKey ed25519.PublicKey, now time.Time, keys ...*pqsig.PublicKey) (CRL, error) {
	if keys == nil {
		keys = matchingEnvironmentMLDSARoots(publicKey)
	}
	return loadAndVerifyCRLForToken(path, "", VerifyOptions{RootPub: publicKey, RootMLDSA: keys}, now)
}

// LoadAndVerifyCRLMonotonicFresh also enforces the existing IssuedAt-age
// freshness window. A nonpositive maxAge uses DefaultCRLMaxAge.
func LoadAndVerifyCRLMonotonicFresh(path string, publicKey ed25519.PublicKey, now time.Time, maxAge time.Duration, keys ...*pqsig.PublicKey) (CRL, error) {
	return loadAndVerifyCRLForToken(path, "", VerifyOptions{
		RootPub: publicKey, RootMLDSA: keys, RequireIntermediate: true, MaxAge: maxAge,
	}, now)
}

// LoadAndVerifyCRLForToken checks the signatures, freshness when required, and
// token format before writing rollback state. In particular a v1 CRL never
// advances the high-water of a verifier configured with a v2 token.
func LoadAndVerifyCRLForToken(path, token string, opts VerifyOptions) (CRL, error) {
	return loadAndVerifyCRLForToken(path, token, opts, opts.now())
}

func loadAndVerifyCRLForToken(path, token string, opts VerifyOptions, now time.Time) (CRL, error) {
	crl, err := LoadAndVerifyCRL(path, opts.RootPub, now, opts.RootMLDSA...)
	if err != nil {
		return CRL{}, err
	}
	if err := crl.checkTokenFormat(token); err != nil {
		return CRL{}, err
	}
	if opts.RequireIntermediate {
		if err := crl.CheckFreshness(now, opts.maxAge()); err != nil {
			return CRL{}, err
		}
	}
	if _, err := advanceCRLHighWater(path, crl.Payload.Generation, crl.Payload.Version); err != nil {
		return CRL{}, err
	}
	return crl, nil
}

// ReadCRLHighWater returns the persisted high-water generation.
//
// Fail-closed semantics:
//   - File absent -> (0, false, nil): first run, lowest generation.
//   - File present but unreadable / oversized / corrupt -> error: the caller
//     must not silently treat existing-but-untrusted state as generation 0.
//
// The primary sidecar is paired with a secondary anchor. If one is missing, the
// remaining record is still treated as the rollback floor; if both are missing,
// the verifier treats it as a genuine first run and seeds from the signed CRL.
func ReadCRLHighWater(crlFile string) (generation uint64, found bool, err error) {
	return readCRLHighWaterFileForContext(CRLHighWaterPath(crlFile), "license CRL high-water", crlFile)
}

func readCRLHighWaterFileForContext(path, label, crlFile string) (uint64, bool, error) {
	state, found, err := readCRLHighWaterState(path, label, crlFile)
	return state.Generation, found, err
}

func readCRLHighWaterState(path, label, crlFile string) (crlHighWaterState, bool, error) {
	data, found, err := readCRLHighWaterStateBytes(path, label)
	if err != nil || !found {
		return crlHighWaterState{}, false, err
	}
	var state crlHighWaterState
	if err := decodeCRLHighWaterJSON(data, label, &state); err != nil {
		return crlHighWaterState{}, false, err
	}
	if state.Version != 0 && state.Version != dualVersion {
		return crlHighWaterState{}, false, fmt.Errorf("%s unsupported version", label)
	}
	if state.Context != "" && state.Context != crlHighWaterContextID(crlFile) {
		return crlHighWaterState{}, false, fmt.Errorf("%s context mismatch", label)
	}
	if (state.Digest != "" || state.Version == dualVersion) && state.Digest != crlHighWaterDigest(crlFile, state.Generation, state.Version) {
		return crlHighWaterState{}, false, fmt.Errorf("%s digest mismatch", label)
	}
	return state, true, nil
}

// AdvanceCRLHighWater atomically persists generation if it is not below the
// accepted high-water. The read/compare/write is serialized in-process and
// guarded with a sidecar lock file across local processes so two verifiers
// cannot race and rewrite the high-water backwards.
func AdvanceCRLHighWater(crlFile string, generation uint64) (uint64, error) {
	return advanceCRLHighWater(crlFile, generation, CRLVersion)
}

func advanceCRLHighWater(crlFile string, generation uint64, version int) (uint64, error) {
	crlHighWaterMu.Lock()
	defer crlHighWaterMu.Unlock()

	unlock, err := acquireCRLHighWaterLock(crlFile)
	if err != nil {
		return 0, err
	}
	defer unlock()

	state, found, err := readDurableCRLHighWaterState(crlFile)
	highWater := state.Generation
	if err != nil {
		return 0, fmt.Errorf("license CRL high-water unreadable, cannot verify rollback: %w", err)
	}
	if found && state.Version == dualVersion && version != dualVersion {
		return highWater, errors.New("license CRL downgrade rejected: a v2 CRL was already accepted")
	}
	if found && state.Version != dualVersion && version == dualVersion && generation == highWater {
		return highWater, errors.New("first v2 license CRL must advance the accepted generation (if recovering with reset-highwater before installing the v2 CRL, seed a generation below N)")
	}
	if found && generation < highWater {
		return highWater, fmt.Errorf("license CRL rollback rejected: generation %d below accepted %d", generation, highWater)
	}
	if !found || generation > highWater {
		if err := writeCRLHighWater(crlFile, generation, version); err != nil {
			return 0, fmt.Errorf("persist license CRL high-water: %w", err)
		}
		return generation, nil
	}
	return highWater, nil
}

func readDurableCRLHighWater(crlFile string) (uint64, bool, error) {
	state, found, err := readDurableCRLHighWaterState(crlFile)
	return state.Generation, found, err
}

func crlHighWaterRecoveryError(err error, blockingPath, crlFile, target string) error {
	return fmt.Errorf("%w; %s blocked CRL verification. "+
		"Restore read access if that file is intact, or run "+
		"'pipelock license crl reset-highwater %s --generation N' after fetching the latest CRL. "+
		"Reset replaces this %s", err, blockingPath, crlFile, target)
}

func readDurableCRLHighWaterState(crlFile string) (crlHighWaterState, bool, error) {
	primary, primaryFound, err := readCRLHighWaterState(CRLHighWaterPath(crlFile), "license CRL high-water", crlFile)
	if err != nil {
		return crlHighWaterState{}, false, crlHighWaterRecoveryError(err, CRLHighWaterPath(crlFile), crlFile, "state")
	}
	anchor, anchorFound, err := readCRLHighWaterState(CRLHighWaterAnchorPath(crlFile), "license CRL high-water secondary", crlFile)
	if err != nil {
		return crlHighWaterState{}, false, crlHighWaterRecoveryError(err, CRLHighWaterAnchorPath(crlFile), crlFile, "state")
	}
	ctxChecked := false
	ctxFound := false
	if (primaryFound || anchorFound) && primary.Version != dualVersion && anchor.Version != dualVersion {
		ctx, found, err := readCRLHighWaterContextRecord(crlFile)
		ctxChecked, ctxFound = true, found
		if err != nil {
			// V1 sidecars used to ignore this read. Keep failing closed so a
			// damaged file cannot hide a v2 floor, and name a recovery that
			// ResetCRLHighWater actually performs.
			return crlHighWaterState{}, false, crlHighWaterRecoveryError(err, crlHighWaterContextPath(crlFile), crlFile, "context")
		}
		if ctx.Version == dualVersion {
			return crlHighWaterState{}, false, errors.New("license CRL high-water format is older than the persisted v2 context")
		}
	}
	switch {
	case primaryFound && anchorFound:
		if primary.Generation != anchor.Generation || primary.Version != anchor.Version {
			return crlHighWaterState{}, false, errors.New("license CRL high-water mismatch between primary and secondary")
		}
		if ctxChecked && !ctxFound {
			if err := writeCRLHighWaterContext(crlFile, primary.Version); err != nil {
				return crlHighWaterState{}, false, fmt.Errorf("backfill license CRL high-water context: %w", err)
			}
		}
		return primary, true, nil
	case primaryFound:
		return restoreCRLHighWater(crlFile, CRLHighWaterAnchorPath(crlFile), primary)
	case anchorFound:
		return restoreCRLHighWater(crlFile, CRLHighWaterPath(crlFile), anchor)
	default:
		found, err := readCRLHighWaterContext(crlFile)
		if err != nil {
			return crlHighWaterState{}, false, crlHighWaterRecoveryError(err, crlHighWaterContextPath(crlFile), crlFile, "context")
		}
		if found {
			err = fmt.Errorf("license CRL high-water missing while CRL context is present; run 'pipelock license crl reset-highwater %s --generation N' after fetching the latest CRL", crlFile)
		}
		return crlHighWaterState{}, false, err
	}
}

func restoreCRLHighWater(crlFile, missing string, state crlHighWaterState) (crlHighWaterState, bool, error) {
	if err := writeCRLHighWaterFileForCRL(missing, crlFile, state.Generation, state.Version); err != nil {
		return crlHighWaterState{}, false, fmt.Errorf("restore license CRL high-water: %w", err)
	}
	if err := writeCRLHighWaterContext(crlFile, state.Version); err != nil {
		return crlHighWaterState{}, false, fmt.Errorf("backfill license CRL high-water context: %w", err)
	}
	return state, true, nil
}

func writeCRLHighWater(crlFile string, generation uint64, version ...int) error {
	if err := writeCRLHighWaterFileForCRL(CRLHighWaterPath(crlFile), crlFile, generation, version...); err != nil {
		return err
	}
	if err := writeCRLHighWaterFileForCRL(CRLHighWaterAnchorPath(crlFile), crlFile, generation, version...); err != nil {
		return err
	}
	return writeCRLHighWaterContext(crlFile, version...)
}

func readCRLHighWaterContext(crlFile string) (bool, error) {
	_, found, err := readCRLHighWaterContextRecord(crlFile)
	return found, err
}

func readCRLHighWaterContextRecord(crlFile string) (crlHighWaterContext, bool, error) {
	path := crlHighWaterContextPath(crlFile)
	data, found, err := readCRLHighWaterStateBytes(path, "license CRL high-water context")
	if err != nil || !found {
		return crlHighWaterContext{}, false, err
	}
	var ctx crlHighWaterContext
	if err := decodeCRLHighWaterJSON(data, "license CRL high-water context", &ctx); err != nil {
		return crlHighWaterContext{}, false, err
	}
	if ctx.Context != crlHighWaterContextID(crlFile) {
		return crlHighWaterContext{}, false, errors.New("license CRL high-water context mismatch")
	}
	if ctx.Version != 0 && ctx.Version != dualVersion {
		return crlHighWaterContext{}, false, errors.New("license CRL high-water context version mismatch")
	}
	return ctx, true, nil
}

func decodeCRLHighWaterJSON(data []byte, label string, dst any) error {
	if err := jsonscan.RejectNonCanonicalFields(data, dst); err != nil {
		return fmt.Errorf("parse %s: %w", label, err)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return fmt.Errorf("parse %s: %w", label, err)
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return fmt.Errorf("parse %s: trailing JSON", label)
	}
	return nil
}

func readCRLHighWaterStateBytes(path, label string) ([]byte, bool, error) {
	clean := filepath.Clean(path)
	info, statErr := os.Lstat(clean)
	if statErr != nil {
		if errors.Is(statErr, os.ErrNotExist) {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("stat %s: %w", label, statErr)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, false, fmt.Errorf("%s must be a regular file", label)
	}
	if info.Size() > crlHighWaterMaxSize {
		return nil, false, fmt.Errorf("%s exceeds maximum size", label)
	}
	file, err := os.Open(clean) // #nosec G304 -- path derives from operator-configured CRL file; lstat/fstat fail closed on local replacement races.
	if err != nil {
		return nil, false, fmt.Errorf("read %s: %w", label, err)
	}
	defer func() {
		_ = file.Close()
	}()
	openedInfo, err := file.Stat()
	if err != nil {
		return nil, false, fmt.Errorf("stat opened %s: %w", label, err)
	}
	if !openedInfo.Mode().IsRegular() || !os.SameFile(info, openedInfo) {
		return nil, false, fmt.Errorf("%s changed during validation", label)
	}
	data, err := io.ReadAll(io.LimitReader(file, crlHighWaterMaxSize+1))
	if err != nil {
		return nil, false, fmt.Errorf("read %s: %w", label, err)
	}
	if len(data) > crlHighWaterMaxSize {
		return nil, false, fmt.Errorf("%s exceeds maximum size", label)
	}
	return data, true, nil
}

func writeCRLHighWaterContext(crlFile string, version ...int) error {
	path := crlHighWaterContextPath(crlFile)
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return fmt.Errorf("create license CRL high-water context dir: %w", err)
	}
	ctx := crlHighWaterContext{Context: crlHighWaterContextID(crlFile)}
	if len(version) != 0 && version[0] == dualVersion {
		ctx.Version = dualVersion
	}
	data, err := json.Marshal(ctx)
	if err != nil {
		return fmt.Errorf("marshal license CRL high-water context: %w", err)
	}
	if err := atomicfile.Write(path, data, 0o600); err != nil {
		return fmt.Errorf("write license CRL high-water context: %w", err)
	}
	return nil
}

func writeCRLHighWaterFileForCRL(path, crlFile string, generation uint64, version ...int) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return fmt.Errorf("create license CRL high-water dir: %w", err)
	}
	storedVersion := 0
	if len(version) != 0 && version[0] == dualVersion {
		storedVersion = dualVersion
	}
	data, err := json.Marshal(crlHighWaterState{
		Version:    storedVersion,
		Generation: generation,
		Context:    crlHighWaterContextID(crlFile),
		Digest:     crlHighWaterDigest(crlFile, generation, storedVersion),
	})
	if err != nil {
		return fmt.Errorf("marshal license CRL high-water: %w", err)
	}
	if err := atomicfile.Write(path, data, 0o600); err != nil {
		return fmt.Errorf("write license CRL high-water: %w", err)
	}
	return nil
}

// ResetCRLHighWater explicitly seeds the durable CRL rollback floor for an
// operator migration or recovery. Callers should log the operator reason before
// invoking this; there is intentionally no implicit reset path.
func ResetCRLHighWater(crlFile string, generation uint64) error {
	crlHighWaterMu.Lock()
	defer crlHighWaterMu.Unlock()

	unlock, err := acquireCRLHighWaterLock(crlFile)
	if err != nil {
		return err
	}
	defer unlock()
	version, err := inspectResetCRLHighWaterVersion(crlFile)
	if err != nil {
		return err
	}
	return writeCRLHighWater(crlFile, generation, version)
}

func inspectResetCRLHighWaterVersion(crlFile string) (int, error) {
	version := 0
	var unreadableErr error
	var unreadablePath string

	recordUnreadable := func(path string, err error) {
		if unreadableErr == nil {
			unreadableErr = err
			unreadablePath = path
		}
	}

	ctxPath := crlHighWaterContextPath(crlFile)
	if data, found, err := readCRLHighWaterStateBytes(ctxPath, "license CRL high-water context"); err != nil {
		recordUnreadable(ctxPath, err)
	} else if found {
		var ctx crlHighWaterContext
		if decodeErr := decodeCRLHighWaterJSON(data, "license CRL high-water context", &ctx); decodeErr == nil && ctx.Version == dualVersion {
			version = dualVersion
		}
	}

	for _, item := range []struct {
		path  string
		label string
	}{
		{CRLHighWaterPath(crlFile), "license CRL high-water"},
		{CRLHighWaterAnchorPath(crlFile), "license CRL high-water secondary"},
	} {
		data, found, err := readCRLHighWaterStateBytes(item.path, item.label)
		if err != nil {
			recordUnreadable(item.path, err)
			continue
		}
		if !found {
			continue
		}
		var state crlHighWaterState
		if decodeErr := decodeCRLHighWaterJSON(data, item.label, &state); decodeErr == nil && state.Version == dualVersion {
			version = dualVersion
		}
	}

	if version != dualVersion && unreadableErr != nil {
		return 0, fmt.Errorf("cannot reset license CRL high-water while %s is unreadable (%w); restore read access so an existing v2 floor is not lost", unreadablePath, unreadableErr)
	}
	// If the current CRL file on disk is already a v2 document, record a v2
	// floor so following the recovery hint after fetching the latest v2 CRL
	// does not reject that CRL at the same generation.
	if version != dualVersion {
		if data, err := loadLicenseArtifact(crlFile, MaxCRLFileBytes); err == nil {
			var crl struct {
				Version int `json:"version"`
			}
			if json.Unmarshal(data, &crl) == nil && crl.Version == dualVersion {
				version = dualVersion
			}
		}
	}
	return version, nil
}
