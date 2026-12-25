// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package contain

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
)

// Chromium documents the per-user NSS Shared DB and these certutil operations:
// https://chromium.googlesource.com/chromium/src/+/main/docs/linux/cert_management.md
// A machine policy would broaden trust beyond the contained user, so containment
// uses the browser-publisher-documented per-user control instead.
const (
	browserCANSSNickname   = "Pipelock Containment CA"
	browserCATrustArgs     = "C,,"
	browserCACertutilName  = "certutil"
	nssDatabaseFile        = "cert9.db"
	nssKeyDatabaseFile     = "key4.db"
	nssPKCS11File          = "pkcs11.txt"
	browserCAMarkerFile    = ".pipelock-ca-managed"
	probeBrowserCATrustNum = 20
	probeBrowserCATrust    = "agent_browser_ca_trust"
)

var nssDatabaseFiles = []string{nssDatabaseFile, nssKeyDatabaseFile, nssPKCS11File}

func certutilPackageForFamily(family string) string {
	switch family {
	case platformFamilyDebian:
		return "libnss3-tools"
	case platformFamilySUSE:
		return "mozilla-nss-tools"
	case platformFamilyArch:
		return "nss"
	default:
		return "nss-tools"
	}
}

var errCertutilMissing = errors.New("certutil not found")

func missingCertutilError(family string) error {
	return missingCertutilErrorForPort(family, defaultProxyPort)
}

func missingCertutilErrorForPort(family string, port int) error {
	return fmt.Errorf("%w; install %s and rerun %s so the contained agent browser trusts the Pipelock CA", errCertutilMissing, certutilPackageForFamily(family), installCommandForPort(port))
}

func nssDBRelLegacy() string { return filepath.Join(".pki", "nssdb") }
func nssDBRelXDG() string    { return filepath.Join(".local", "share", "pki", "nssdb") }

func nssDatabaseExists(stat func(string) (os.FileInfo, error), dir string) bool {
	if stat == nil {
		return false
	}
	info, err := stat(filepath.Join(dir, nssDatabaseFile))
	return err == nil && info.Mode().IsRegular()
}

func agentNSSDatabaseDir(home string, stat func(string) (os.FileInfo, error)) string {
	legacy := filepath.Join(home, nssDBRelLegacy())
	if nssDatabaseExists(stat, legacy) {
		return legacy
	}
	xdg := filepath.Join(home, nssDBRelXDG())
	if nssDatabaseExists(stat, xdg) {
		return xdg
	}
	return legacy
}

func firstCertFingerprint(data []byte) (string, error) {
	for len(data) > 0 {
		block, rest := pem.Decode(data)
		if block == nil {
			break
		}
		data = rest
		if block.Type != "CERTIFICATE" {
			continue
		}
		if _, err := x509.ParseCertificate(block.Bytes); err != nil {
			return "", fmt.Errorf("parse certificate: %w", err)
		}
		sum := sha256.Sum256(block.Bytes)
		return hex.EncodeToString(sum[:]), nil
	}
	return "", errors.New("no CERTIFICATE PEM block")
}

func resolveCertutil(lookPath func(string) (string, error)) error {
	_, err := lookPath(browserCACertutilName)
	return err
}

func runBrowserCertutil(ctx context.Context, run runCommand, family string, args ...string) (string, error) {
	out, code, err := run(ctx, browserCACertutilName, args...)
	if err != nil {
		if errors.Is(err, exec.ErrNotFound) || errors.Is(err, os.ErrNotExist) {
			return out, missingCertutilError(family)
		}
		return out, fmt.Errorf("exec certutil: %w", err)
	}
	if code != 0 {
		return out, fmt.Errorf("certutil %s exited %d: %s", strings.Join(args, " "), code, oneLine(out))
	}
	return out, nil
}

// nssNicknames returns every nickname in a `certutil -L` listing, in order.
// The listing is a two-column table whose trust column always carries exactly
// two commas, which is what separates a real row from the header and from the
// blank continuation line.
func nssNicknames(out string) []string {
	var names []string
	for _, raw := range strings.Split(out, "\n") {
		line := strings.TrimSpace(raw)
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		trust := fields[len(fields)-1]
		if strings.Count(trust, ",") != 2 {
			continue
		}
		if name := strings.TrimSpace(strings.TrimSuffix(line, trust)); name != "" {
			names = append(names, name)
		}
	}
	return names
}

// foreignNicknameForCA reports a nickname, other than the managed one, that
// already holds this exact certificate.
//
// NSS will not create a second nickname for a certificate whose DER is already
// in the database: `certutil -A` exits 0 having added nothing. Without this
// check the install adds nothing, then fails its own post-add assertion with a
// message saying the CA is not trusted, while `certutil -L` plainly shows it
// trusted under the operator's own name. That happened on a real host whose
// operator had trusted the CA by hand before this step existed.
func foreignNicknameForCA(ctx context.Context, run runCommand, family, db, wantFingerprint string) (string, error) {
	out, err := runBrowserCertutil(ctx, run, family, "-d", "sql:"+db, "-L")
	if err != nil {
		return "", err
	}
	for _, name := range nssNicknames(out) {
		if name == browserCANSSNickname {
			continue
		}
		pemOut, err := runBrowserCertutil(ctx, run, family, "-d", "sql:"+db, "-L", "-n", name, "-a")
		if err != nil {
			// A nickname we cannot export is not evidence either way; keep
			// looking rather than failing the install on an unrelated entry.
			continue
		}
		fingerprint, err := firstCertFingerprint([]byte(pemOut))
		if err != nil {
			continue
		}
		if fingerprint == wantFingerprint {
			return name, nil
		}
	}
	return "", nil
}

func managedTrustFromList(out string) (string, bool) {
	for _, raw := range strings.Split(out, "\n") {
		line := strings.TrimSpace(raw)
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		trust := fields[len(fields)-1]
		if strings.Count(trust, ",") != 2 {
			continue
		}
		if strings.TrimSpace(strings.TrimSuffix(line, trust)) == browserCANSSNickname {
			return trust, true
		}
	}
	return "", false
}

type browserCAState struct {
	present     bool
	exact       bool
	serverTrust bool
	trust       string
}

func inspectBrowserCA(ctx context.Context, run runCommand, family, db, wantFingerprint string) (browserCAState, error) {
	out, err := runBrowserCertutil(ctx, run, family, "-d", "sql:"+db, "-L")
	if err != nil {
		return browserCAState{}, err
	}
	trust, present := managedTrustFromList(out)
	if !present {
		return browserCAState{}, nil
	}
	pemOut, err := runBrowserCertutil(ctx, run, family, "-d", "sql:"+db, "-L", "-n", browserCANSSNickname, "-a")
	if err != nil {
		return browserCAState{}, err
	}
	fingerprint, err := firstCertFingerprint([]byte(pemOut))
	if err != nil {
		return browserCAState{}, fmt.Errorf("parse NSS certificate %q: %w", browserCANSSNickname, err)
	}
	return browserCAState{
		present:     true,
		exact:       fingerprint == wantFingerprint,
		serverTrust: strings.Contains(strings.SplitN(trust, ",", 2)[0], "C"),
		trust:       trust,
	}, nil
}

// browserCAMarkerPath keeps the ownership marker in the managed directory,
// never inside the agent's own NSS database. A later install gives that
// directory to the proxy account, but the proxy service sees /etc read-only
// (ProtectSystem=strict), so only root writes here. The marker decides
// whether uninstall may remove trust material, so a marker the contained agent
// can create is a marker the agent can use to steer a privileged removal: it
// could forge one for a database Pipelock never touched, or for operator-owned
// trust, and rollback would act on it.
func browserCAMarkerPath(env *installEnv) string {
	return filepath.Join(env.configDir, "contain", browserCAMarkerFile)
}

// browserCAMarkerBody binds the marker to BOTH the database it describes and
// the exact certificate installed there. Either alone is insufficient: a body
// that names only the path still authorizes removing whatever certificate now
// sits under the nickname, and a body that names only the fingerprint
// authorizes acting on a different database.
func browserCAMarkerBody(db, fingerprint string) []byte {
	return []byte("managed\n" + db + "\n" + fingerprint + "\n")
}

func markerOwnedBy(env *installEnv, db, fingerprint string) (bool, error) {
	data, err := env.readFile(browserCAMarkerPath(env))
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("read browser CA ownership marker: %w", err)
	}
	want := browserCAMarkerBody(db, fingerprint)
	if !bytes.Equal(data, want) {
		return false, fmt.Errorf("browser CA ownership marker does not describe %s with the current Pipelock CA; refusing to change trust state", db)
	}
	return true, nil
}

// recordedBrowserCA returns the database and certificate the ownership marker
// names, or "" when there is no marker. Removal and undo act on that database:
// the one Chromium would pick can change when another appears.
func recordedBrowserCA(env *installEnv) (db, fingerprint string, err error) {
	data, err := env.readFile(browserCAMarkerPath(env))
	if errors.Is(err, os.ErrNotExist) {
		return "", "", nil
	}
	if err != nil {
		return "", "", fmt.Errorf("read browser CA ownership marker: %w", err)
	}
	home := agentHomeDir(env)
	lines := strings.Split(string(data), "\n")
	if len(lines) == 4 && lines[2] != "" && bytes.Equal(data, browserCAMarkerBody(lines[1], lines[2])) {
		for _, known := range []string{nssDBRelLegacy(), nssDBRelXDG()} {
			if lines[1] == filepath.Join(home, known) {
				return lines[1], lines[2], nil
			}
		}
	}
	return "", "", errors.New("browser CA ownership marker does not describe a database of the contained agent; refusing to change trust state")
}

func writeBrowserCAMarker(env *installEnv, db, fingerprint string) error {
	path := browserCAMarkerPath(env)
	if err := env.mkdirAll(filepath.Dir(path), modeDirSystem); err != nil {
		return fmt.Errorf("create managed directory for browser CA ownership marker: %w", err)
	}
	if err := env.writeFile(path, browserCAMarkerBody(db, fingerprint), 0o600); err != nil {
		return fmt.Errorf("write browser CA ownership marker: %w", err)
	}
	return nil
}

func removeBrowserCAMarker(env *installEnv) error {
	err := env.removeFile(browserCAMarkerPath(env))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove browser CA ownership marker: %w", err)
	}
	return nil
}

func ownNSSFiles(env *installEnv, db string, uid, gid int) error {
	// Fall back to the real descriptor-based operation rather than dereferencing
	// a nil seam. An env constructed without this field is a wiring mistake, and
	// failing closed on the privileged path is better than a panic mid-install
	// that leaves earlier steps applied.
	own := env.ownLeafNoFollow
	if own == nil {
		own = applyAgentOwnershipNoFollow
	}
	for _, name := range nssDatabaseFiles {
		path := filepath.Join(db, name)
		if err := ensureAgentConfigLeaf(env, path); err != nil {
			return err
		}
		// Apply mode and ownership through a single O_NOFOLLOW descriptor. A
		// path-based chmod here would resolve the leaf again, and the directory
		// belongs to the contained agent, so a symlink swapped in after the
		// check above would redirect this privileged change onto another file.
		if err := own(path, 0o600, uid, gid); err != nil {
			return err
		}
	}
	return nil
}

func establishAgentBrowserCATrust(ctx context.Context, env *installEnv) (bool, error) {
	if err := resolveCertutil(env.lookPath); err != nil {
		return false, missingCertutilError(env.platformFamily)
	}
	caPath := filepath.Clean(env.caExportPath)
	caPEM, err := env.readFile(caPath)
	if err != nil {
		return false, fmt.Errorf("read Pipelock CA %s: %w", caPath, err)
	}
	fingerprint, err := firstCertFingerprint(caPEM)
	if err != nil {
		return false, fmt.Errorf("parse Pipelock CA %s: %w", caPath, err)
	}
	uid, gid, err := uidGidFor(env, env.agentUserName)
	if err != nil {
		return false, err
	}
	db := agentNSSDatabaseDir(agentHomeDir(env), env.stat)
	recordedDB, _, err := recordedBrowserCA(env)
	if err != nil {
		return false, err
	}
	if recordedDB != "" && recordedDB != db {
		return false, fmt.Errorf("browser trust is already managed in %s but Chromium now selects %s; run pipelock contain rollback --keep-users before reinstalling", recordedDB, db)
	}
	if err := ensureAgentConfigDir(env, db, uid, gid); err != nil {
		return false, err
	}

	createdDB := !nssDatabaseExists(env.stat, db)
	if !createdDB {
		state, err := inspectBrowserCA(ctx, env.runCmd, env.platformFamily, db, fingerprint)
		if err != nil {
			return false, err
		}
		if state.present {
			if !state.exact {
				// Undo can only put back the trust install itself sets.
				if state.trust != browserCATrustArgs {
					return false, fmt.Errorf("the previous Pipelock CA in %s has trust %q, not the %q install gave it; refusing to overwrite operator-managed trust", db, state.trust, browserCATrustArgs)
				}
				return replaceManagedBrowserCA(ctx, env, db, caPath, fingerprint)
			}
			if !state.serverTrust {
				return false, fmt.Errorf("pipelock CA is present in %s with SSL trust %q, not C; refusing to overwrite operator-managed trust", db, state.trust)
			}
			_, err = markerOwnedBy(env, db, fingerprint)
			return false, err
		}
		if err := refuseForeignNicknameForCA(ctx, env, db, fingerprint); err != nil {
			return false, err
		}
	} else if _, err := runBrowserCertutil(ctx, env.runCmd, env.platformFamily, "-d", "sql:"+db, "-N", "--empty-password"); err != nil {
		return true, fmt.Errorf("initialize NSS database %s: %w", db, err)
	}

	if err := addManagedBrowserCA(ctx, env, db, caPath, fingerprint); err != nil {
		return true, err
	}
	if createdDB {
		if err := ownNSSFiles(env, db, uid, gid); err != nil {
			return true, err
		}
	}
	return true, nil
}

func refuseForeignNicknameForCA(ctx context.Context, env *installEnv, db, fingerprint string) error {
	foreign, err := foreignNicknameForCA(ctx, env.runCmd, env.platformFamily, db, fingerprint)
	if err != nil {
		return err
	}
	if foreign != "" {
		return fmt.Errorf(
			"the Pipelock CA is already trusted in %s under nickname %q, which this install did not create; "+
				"NSS will not add the same certificate a second time, so containment cannot manage its own trust entry. "+
				"Remove the existing entry and rerun install: certutil -D -d sql:%s -n %q",
			db, foreign, db, foreign)
	}
	return nil
}

// addManagedBrowserCA records ownership, adds the certificate under the managed
// nickname, and confirms NSS lists exactly that certificate as a trusted CA.
func addManagedBrowserCA(ctx context.Context, env *installEnv, db, caPath, fingerprint string) error {
	if err := writeBrowserCAMarker(env, db, fingerprint); err != nil {
		return err
	}
	if _, err := runBrowserCertutil(ctx, env.runCmd, env.platformFamily, "-d", "sql:"+db, "-A", "-t", browserCATrustArgs, "-n", browserCANSSNickname, "-i", caPath); err != nil {
		return fmt.Errorf("add Pipelock CA to NSS database %s: %w", db, err)
	}
	state, err := inspectBrowserCA(ctx, env.runCmd, env.platformFamily, db, fingerprint)
	if err != nil {
		return err
	}
	if !state.present || !state.exact || !state.serverTrust {
		return fmt.Errorf("certutil did not list the Pipelock CA with SSL CA trust C in %s (control: certutil -L -d sql:%s)", db, db)
	}
	return nil
}

// replaceManagedBrowserCA swaps the certificate under the managed nickname when
// the Pipelock CA changed, for example because the operator turned on HTTPS
// inspection with their own CA. It acts only when the ownership marker names
// this database and the exact certificate now in it. Anything else under the
// nickname is not Pipelock's to remove.
func replaceManagedBrowserCA(ctx context.Context, env *installEnv, db, caPath, fingerprint string) (bool, error) {
	current, err := runBrowserCertutil(ctx, env.runCmd, env.platformFamily, "-d", "sql:"+db, "-L", "-n", browserCANSSNickname, "-a")
	if err != nil {
		return false, err
	}
	currentFingerprint, err := firstCertFingerprint([]byte(current))
	if err != nil {
		return false, fmt.Errorf("parse NSS certificate %q: %w", browserCANSSNickname, err)
	}
	if owned, err := markerOwnedBy(env, db, currentFingerprint); err != nil || !owned {
		return false, errors.Join(fmt.Errorf("NSS nickname %q in %s belongs to a different certificate; refusing to overwrite operator-managed trust", browserCANSSNickname, db), err)
	}
	if err := refuseForeignNicknameForCA(ctx, env, db, fingerprint); err != nil {
		return false, err
	}
	env.previousBrowserCA = []byte(current)
	env.browserCAReplaced = false
	if _, err := runBrowserCertutil(ctx, env.runCmd, env.platformFamily, "-d", "sql:"+db, "-D", "-n", browserCANSSNickname); err != nil {
		return true, fmt.Errorf("remove the previous Pipelock CA from %s: %w", db, err)
	}
	if err := addManagedBrowserCA(ctx, env, db, caPath, fingerprint); err != nil {
		return true, err
	}
	env.browserCAReplaced = true
	return true, nil
}

// undoBrowserCATrust removes what this attempt added and, when it replaced an
// earlier Pipelock CA, puts that one back so the previous install still works.
func undoBrowserCATrust(ctx context.Context, env *installEnv) error {
	previous := env.previousBrowserCA
	if previous == nil {
		return removeManagedBrowserCA(ctx, env)
	}
	if env.pendingServiceRestarted {
		if !env.browserCAReplaced {
			return errors.New("browser CA replacement did not complete after pending proxy restart; rerun install to restore browser CA trust")
		}
		// This retry restarted the proxy for a CA or config already written by
		// an earlier interrupted attempt, so undo leaves the proxy on the new
		// CA. Keep the updated NSS entry aligned with the running proxy.
		env.previousBrowserCA = nil
		env.browserCAReplaced = false
		return nil
	}
	db, recordedFingerprint, err := recordedBrowserCA(env)
	if err != nil {
		return err
	}
	if db == "" {
		return errors.New("restore previous Pipelock CA: the browser CA ownership marker is gone")
	}
	if err := ensureSafeDirectory(env, db); err != nil {
		return err
	}
	if err := ensureAgentConfigLeaf(env, filepath.Join(db, nssDatabaseFile)); err != nil {
		return err
	}
	fingerprint, err := firstCertFingerprint(previous)
	if err != nil {
		return fmt.Errorf("parse previous Pipelock CA: %w", err)
	}
	state, err := inspectBrowserCA(ctx, env.runCmd, env.platformFamily, db, fingerprint)
	if err != nil {
		return err
	}
	if state.present && state.trust != browserCATrustArgs {
		return fmt.Errorf("the CA in %s has trust %q, which install did not set; refusing to replace operator-managed trust", db, state.trust)
	}
	path := browserCAMarkerPath(env) + ".previous.pem"
	if err := env.writeFile(path, previous, 0o600); err != nil {
		return fmt.Errorf("stage previous Pipelock CA: %w", err)
	}
	var restoreErr error
	if state.present && !state.exact {
		// Keep the ownership record until the replacement takes over so a
		// failed undo can still identify its database on retry.
		restoreErr = removeManagedBrowserCAEntry(ctx, env, db, recordedFingerprint)
	}
	if restoreErr == nil {
		restoreErr = addManagedBrowserCA(ctx, env, db, path, fingerprint)
	}
	if err := env.removeFile(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		restoreErr = errors.Join(restoreErr, err)
	}
	if restoreErr != nil {
		return fmt.Errorf("restore previous Pipelock CA: %w", restoreErr)
	}
	env.previousBrowserCA = nil
	env.browserCAReplaced = false
	return nil
}

func removeManagedBrowserCA(ctx context.Context, env *installEnv) error {
	// Ask the record, not the exported CA: an install that stopped partway
	// through a CA change has already exported the next one.
	db, fingerprint, err := recordedBrowserCA(env)
	if err != nil || db == "" {
		return err
	}
	if err := ensureSafeDirectory(env, db); err != nil {
		return err
	}
	if err := ensureAgentConfigLeaf(env, filepath.Join(db, nssDatabaseFile)); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			account, lookupErr := env.lookupUser(env.agentUserName)
			switch {
			case lookupErr == nil && filepath.Clean(account.HomeDir) != agentHomeDir(env):
				return fmt.Errorf("managed NSS database %s is missing and the agent home moved to %s; inspect the moved database before clearing the browser CA ownership record", db, account.HomeDir)
			case lookupErr != nil && !errors.As(lookupErr, new(user.UnknownUserError)):
				return fmt.Errorf("check agent home before clearing the browser CA ownership record: %w", lookupErr)
			}
			return removeBrowserCAMarker(env)
		}
		return err
	}
	if err := resolveCertutil(env.lookPath); err != nil {
		return missingCertutilError(env.platformFamily)
	}
	if err := removeManagedBrowserCAEntry(ctx, env, db, fingerprint); err != nil {
		return err
	}
	return removeBrowserCAMarker(env)
}

func removeManagedBrowserCAEntry(ctx context.Context, env *installEnv, db, fingerprint string) error {
	state, err := inspectBrowserCA(ctx, env.runCmd, env.platformFamily, db, fingerprint)
	if err != nil {
		return err
	}
	if state.present && !state.exact {
		return fmt.Errorf("NSS nickname %q in %s no longer contains the Pipelock CA; refusing to remove operator-managed trust", browserCANSSNickname, db)
	}
	if state.present && state.trust != browserCATrustArgs {
		return fmt.Errorf("the CA in %s has trust %q, which install did not set; refusing to remove operator-managed trust", db, state.trust)
	}
	if state.present {
		if _, err := runBrowserCertutil(ctx, env.runCmd, env.platformFamily, "-d", "sql:"+db, "-D", "-n", browserCANSSNickname); err != nil {
			return fmt.Errorf("remove Pipelock CA from %s: %w", db, err)
		}
	}
	return nil
}

func stepEstablishBrowserCATrust() step {
	return step{
		name:  "establish-agent-browser-ca-trust",
		desc:  "establish contained-agent NSS database trust for the Pipelock CA",
		apply: establishAgentBrowserCATrust,
		undo:  undoBrowserCATrust,
	}
}

func probeBrowserCATrustState(ctx context.Context, env *probeEnv) (string, string) {
	if env.browserCATrust != nil {
		return env.browserCATrust(ctx, env)
	}
	if err := resolveCertutil(env.lookPath); err != nil {
		return statusFail, missingCertutilErrorForPort(env.platformFamily, env.port).Error()
	}
	home := env.agentHome
	if home == "" {
		u, err := env.lookupUser(env.agentUserName)
		if err != nil {
			return statusFail, fmt.Sprintf("lookup %s: %v", env.agentUserName, err)
		}
		home = filepath.Clean(u.HomeDir)
	}
	db := agentNSSDatabaseDir(home, env.stat)
	if !nssDatabaseExists(env.stat, db) {
		return statusFail, fmt.Sprintf("contained agent NSS database %s is missing (control: certutil -L -d sql:%s); rerun %s", db, db, installCommandForPort(env.port))
	}
	caPath := filepath.Clean(env.caExportPath)
	caPEM, err := env.readFile(caPath)
	if err != nil {
		return statusFail, fmt.Sprintf("read Pipelock CA %s: %v", caPath, err)
	}
	fingerprint, err := firstCertFingerprint(caPEM)
	if err != nil {
		return statusFail, fmt.Sprintf("parse Pipelock CA %s: %v", caPath, err)
	}
	state, err := inspectBrowserCA(ctx, env.runCmd, env.platformFamily, db, fingerprint)
	if err != nil {
		if errors.Is(err, errCertutilMissing) {
			return statusFail, missingCertutilErrorForPort(env.platformFamily, env.port).Error()
		}
		return statusFail, err.Error()
	}
	control := fmt.Sprintf("certutil -L -d sql:%s", db)
	if !state.present || !state.exact {
		return statusFail, fmt.Sprintf("Pipelock CA is not listed in NSS database %s (control: %s); rerun %s", db, control, installCommandForPort(env.port))
	}
	if !state.serverTrust {
		return statusFail, fmt.Sprintf("Pipelock CA has SSL trust %q, not C, in NSS database %s (control: %s); rerun %s", state.trust, db, control, installCommandForPort(env.port))
	}
	return statusPass, fmt.Sprintf("NSS database %s lists %q with SSL CA trust C (control: %s)", db, browserCANSSNickname, control)
}

func actionRemoveBrowserCATrust() step {
	return step{
		name: "remove-agent-browser-ca-trust",
		desc: "remove Pipelock-managed CA trust from the contained agent NSS database",
		undo: func(ctx context.Context, env *installEnv) error {
			err := removeManagedBrowserCA(ctx, env)
			if err != nil {
				env.preserveContainmentRecords = true
			}
			return err
		},
	}
}
