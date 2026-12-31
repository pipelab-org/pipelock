// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package contain

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
)

// Keep the recorder grant separate from access to the system activity log.
// Both are user ACLs. A shared group can include the very account whose
// actions the proxy records. Grant traversal only on the parent directory.

// evidenceReadPerms is the operator access ACL on the evidence dirs and their
// files: read + traverse (directory execute). Mirrors workspace ACL "rX".
const evidenceReadPerms = "rX"

// evidenceTraversePerms grants directory traversal only (no read/list) on the
// data-dir parent, so the operator can descend into the evidence dirs without
// gaining read/list of the whole tree (captures/, quarantine/, ...).
const evidenceTraversePerms = "--x"

// logsDir is the operator-evidence log directory (audit.log lives here).
func (e *installEnv) logsDir() string {
	return filepath.Join(e.dataDir, "logs")
}

// recorderDir is the flight-recorder directory holding the signed receipt
// chain (flight_recorder.dir default). Mirrors config_migrate.go's default.
func (e *installEnv) recorderDir() string {
	return filepath.Join(e.dataDir, "recorder")
}

// Both directories stay reserved for evidence, including on installations
// with older log grants. Being reserved does not grant read access.
func (e *installEnv) evidenceACLDirs() []string {
	return []string{e.logsDir(), e.recorderDir()}
}

// evidenceACLInventory tracks the operator evidence ACL grant so rollback can
// revoke it (mirrors workspaceInventory). It records the resolved operator user
// and the dirs that received the grant. PendingLogGrant and Replacing are
// transient markers cleared once setup finishes; they let a retry distinguish
// an incomplete undo from a completed grant or manual administrator change.
type evidenceACLInventory struct {
	Operator        string   `json:"operator"`
	Dirs            []string `json:"dirs"`
	PendingLogGrant bool     `json:"pending_log_grant,omitempty"`
	Replacing       string   `json:"replacing,omitempty"`
}

// evidenceACLCommands builds the operator-only setfacl plan:
//   - traverse-only (--x) on the data-dir parent (no read/list),
//   - recursive read+traverse (rX) access ACL on each evidence dir + its files,
//   - a default ACL (d:) on each evidence dir (and its existing subdirs) so
//     new files inherit the entry, subject to the writer's mode.
//
// Every entry is u:<operator>: scoped. No group, no other, no agent.
func evidenceACLCommands(operator, dataDir string, dirs []string) []workspaceCommand {
	var commands []workspaceCommand

	// Parent: traverse-only. The operator must be able to descend INTO the
	// evidence dirs, but must not gain read/list of the whole data tree.
	commands = append(commands, workspaceCommand{
		name: "setfacl",
		args: []string{"-m", "u:" + operator + ":" + evidenceTraversePerms, dataDir},
	})

	for _, dir := range dirs {
		// Recursive access ACL: read+traverse on the dir and every existing
		// file and subdirectory within it.
		commands = append(commands, workspaceCommand{
			name: "setfacl",
			args: []string{"-R", "-m", "u:" + operator + ":" + evidenceReadPerms, dir},
		})
		// An inherited entry can be masked when a writer creates a private file.
		commands = append(commands, workspaceCommand{
			name: "setfacl",
			args: []string{"-m", "d:u:" + operator + ":" + evidenceReadPerms, dir},
		})
		// Default ACL on existing subdirs too, so receipts written into nested
		// recorder subdirs also inherit operator-read.
		commands = append(commands, workspaceCommand{
			name: "find",
			args: []string{dir, "-mindepth", "1", "-type", "d", "-exec", "setfacl", "-m", "d:u:" + operator + ":" + evidenceReadPerms, "{}", "+"},
		})
	}
	return commands
}

// evidenceACLRevokeCommands removes the operator ACL from the evidence dirs and
// the traverse-only grant from the data-dir parent. Best-effort: dirs that no
// longer exist are simply skipped by the caller.
func (env *installEnv) evidenceACLRevokeCommands(operator string, dirs []string) []workspaceCommand {
	var commands []workspaceCommand
	for _, dir := range dirs {
		revoke := func(args ...string) []string {
			// Recomputing the shared mask on removal can give a different
			// reader access to a private log inherited with an empty mask.
			if dir == env.logsDir() {
				return append([]string{"-n"}, args...)
			}
			return args
		}
		commands = append(commands,
			workspaceCommand{name: "setfacl", args: revoke("-R", "-x", "u:"+operator, dir)},
			workspaceCommand{name: "setfacl", args: revoke("-x", "d:u:"+operator, dir)},
			workspaceCommand{name: "find", args: append([]string{dir, "-mindepth", "1", "-type", "d", "-exec", "setfacl"}, revoke("-x", "d:u:"+operator, "{}", "+")...)},
		)
	}
	commands = append(commands, workspaceCommand{
		name: "setfacl",
		args: []string{"-n", "-x", "u:" + operator, env.dataDir},
	})
	return commands
}

// Prepare both directories before starting the proxy. Only the recorder
// receives an automatic reader grant. The proxy creates its audit log with
// mode 0600, so an explicit log grant has to wait for the running service.
func stepGrantEvidenceACLs() step {
	// granted is the grant this attempt started applying, kept in memory so
	// undo can revoke it even when the on-disk inventory was never written.
	var granted *evidenceACLInventory
	inventoryWritten := false
	var priorInventory evidenceACLInventory
	var priorLogs logACLChanges
	priorInventoryExisted := false
	priorTraversal := false
	return step{
		name: "grant-evidence-acls",
		desc: "prepare evidence directories and apply operator permissions to the recorder",
		apply: func(ctx context.Context, env *installEnv) (bool, error) {
			granted = nil
			inventoryWritten = false
			priorInventory = evidenceACLInventory{}
			priorLogs = nil
			priorInventoryExisted = false
			priorTraversal = false
			env.evidenceACLPreexisting = false
			env.logRestoreFailed = false
			operator, ok := resolveEvidenceOperator(env)
			if !ok {
				// Never fall back to a group or world grant.
				if env.grantOperatorLogRead {
					return false, errors.New("--grant-operator-log-read requires a resolvable operator account")
				}
				return false, nil
			}
			if info, err := env.lstat(env.evidenceACLInvPath); err == nil {
				if info.Mode()&os.ModeSymlink != 0 {
					return false, fmt.Errorf("evidence ACL inventory %s is a symlink", env.evidenceACLInvPath)
				}
				priorInventoryExisted = true
			} else if !errors.Is(err, os.ErrNotExist) {
				return false, fmt.Errorf("stat evidence ACL inventory %s: %w", env.evidenceACLInvPath, err)
			}
			var err error
			if priorInventoryExisted {
				priorInventory, err = loadEvidenceACLInventory(env)
				if err != nil {
					return false, err
				}
			} else {
				// A crash or failed restore inside backupAndWrite can leave the
				// live inventory absent while .bak still holds the active
				// operator. Recover .bak before applying any new grant.
				bakPath := env.evidenceACLInvPath + ".bak"
				if info, bakErr := env.lstat(bakPath); bakErr == nil {
					if info.Mode()&os.ModeSymlink != 0 {
						return false, fmt.Errorf("evidence ACL inventory backup %s is a symlink", bakPath)
					}
					priorInventory, err = loadEvidenceACLInventoryPath(env, bakPath)
					if err != nil {
						return false, fmt.Errorf("read earlier evidence ACL inventory: %w", err)
					}
					if priorInventory.Operator != "" {
						if err := restoreBackup(env, env.evidenceACLInvPath); err != nil {
							return false, fmt.Errorf("restore earlier evidence ACL inventory: %w", err)
						}
						priorInventoryExisted = true
					}
				} else if !errors.Is(bakErr, os.ErrNotExist) {
					return false, fmt.Errorf("stat evidence ACL inventory backup %s: %w", bakPath, bakErr)
				}
			}
			diskInventory := priorInventory
			// Normal removal revokes traversal but keeps the inventory with
			// the data. Check before applying this attempt's first grant.
			if priorInventory.Operator != "" {
				acl, err := readAccessACL(ctx, env.runCmd, env.dataDir)
				if err != nil {
					return false, fmt.Errorf("read prior evidence ACL on %s: %w", env.dataDir, err)
				}
				priorTraversal = aclHasNamedUser(acl, priorInventory.Operator)
				// An incomplete undo or interrupted install can leave log
				// entries behind without a completed grant (either after
				// removing parent traversal, or while PendingLogGrant is still
				// set on the inventory). Finish that cleanup before a new grant
				// can make them effective or keep them across a no-flag retry.
				// A later undo must not put abandoned entries back.
				if (!priorTraversal || priorInventory.PendingLogGrant) && slices.Contains(priorInventory.Dirs, env.logsDir()) {
					var abandoned logACLChanges
					if err := abandoned.remove(ctx, env, priorInventory.Operator); err != nil {
						return false, fmt.Errorf("finish prior log permission cleanup: %w", err)
					}
					if priorInventory.PendingLogGrant {
						priorInventory.Dirs = slices.DeleteFunc(slices.Clone(priorInventory.Dirs), func(dir string) bool { return dir == env.logsDir() })
						priorInventory.PendingLogGrant = false
					}
				}
				if !priorTraversal || priorInventory.Replacing != "" {
					restored, err := finishOperatorChangeUndo(ctx, env, priorInventory, acl)
					if err != nil {
						return false, err
					}
					if restored.Operator != "" {
						priorInventory, priorTraversal, diskInventory = restored, true, restored
						if priorInventory.PendingLogGrant && slices.Contains(priorInventory.Dirs, env.logsDir()) {
							var abandoned logACLChanges
							if err := abandoned.remove(ctx, env, priorInventory.Operator); err != nil {
								return false, fmt.Errorf("finish prior log permission cleanup: %w", err)
							}
							priorInventory.Dirs = slices.DeleteFunc(slices.Clone(priorInventory.Dirs), func(dir string) bool { return dir == env.logsDir() })
							priorInventory.PendingLogGrant = false
						}
					}
				}
			}

			dirs := []string{env.recorderDir()}
			uid, gid, err := uidGidFor(env, env.proxyUserName)
			if err != nil {
				return false, err
			}
			// A configuration can already name a managed log path. Migration
			// won't create its parent in that case.
			for _, dir := range env.evidenceACLDirs() {
				if err := ensureEvidenceDir(env, dir); err != nil {
					return false, err
				}
				if err := walkAndChown(env, dir, uid, gid); err != nil {
					return false, err
				}
			}

			// Reuse an unchanged inventory even when this is the first
			// grant since removal. Only a prior grant survives an undo.
			recorded := evidenceACLInventoryValueCovers(priorInventory, operator, dirs)
			env.evidenceACLPreexisting = priorTraversal && recorded
			commands := evidenceACLCommands(operator, env.dataDir, dirs)
			// From here on some ACLs may be applied, so every error reports
			// applied and undo revokes the grant.
			granted = &evidenceACLInventory{Operator: operator, Dirs: dirs}
			if err := runWorkspaceCommands(ctx, env, commands); err != nil {
				return true, fmt.Errorf("apply operator evidence ACL: %w", err)
			}
			if priorInventory.Operator != "" && priorInventory.Operator != operator {
				// Only a change of operator retires earlier access. Remember the
				// actual log permissions, not just the cleanup directory.
				if priorTraversal && slices.Contains(priorInventory.Dirs, env.logsDir()) {
					if err := priorLogs.remove(ctx, env, priorInventory.Operator); err != nil {
						return true, fmt.Errorf("remove prior operator log access: %w", err)
					}
				}
				rest := priorInventory
				rest.Dirs = slices.DeleteFunc(slices.Clone(rest.Dirs), func(dir string) bool { return dir == env.logsDir() })
				if err := revokeEvidenceACLDirs(ctx, env, rest); err != nil {
					return true, fmt.Errorf("revoke prior operator evidence ACL: %w", err)
				}
			}
			// Dirs records cleanup roots, including any older recursive or
			// inherited permissions. It never supplies consent for a new grant.
			inventory := *granted
			if priorTraversal && priorInventory.Operator == operator {
				inventory.Dirs = append(slices.Clone(priorInventory.Dirs), dirs...)
			}
			if priorTraversal && priorInventory.Operator != "" && priorInventory.Operator != operator {
				inventory.Replacing = priorInventory.Operator
			}
			if env.grantOperatorLogRead {
				inventory.Dirs = append(slices.Clone(inventory.Dirs), env.logsDir())
				// An earlier grant doesn't cover a file created by rotation.
				inventory.PendingLogGrant = true
			}
			inventory.Dirs = slices.Compact(slices.Sorted(slices.Values(inventory.Dirs)))
			if diskInventory.Operator == inventory.Operator &&
				slices.Equal(diskInventory.Dirs, inventory.Dirs) &&
				diskInventory.PendingLogGrant == inventory.PendingLogGrant &&
				diskInventory.Replacing == inventory.Replacing {
				return true, nil
			}
			if err := writeEvidenceACLInventory(env, inventory); err != nil {
				return true, fmt.Errorf("record evidence ACL inventory: %w", err)
			}
			inventoryWritten = true
			return true, nil
		},
		undo: func(ctx context.Context, env *installEnv) error {
			if granted == nil {
				return nil
			}
			// Restore the previous operator even if removing the new grant fails.
			// Keep the current inventory on any error: a new ACL may still exist.
			rollbackErr := priorLogs.restore(ctx, env)
			if !env.evidenceACLPreexisting {
				rollbackErr = errors.Join(rollbackErr, revokeEvidenceACLDirs(ctx, env, *granted))
			}
			if !env.evidenceACLPreexisting && priorTraversal && len(priorInventory.Dirs) > 0 {
				var existingDirs []string
				for _, dir := range priorInventory.Dirs {
					// Replaying a recursive log grant would make previously
					// private files readable, including newly created logs.
					if dir == env.logsDir() {
						continue
					}
					if _, err := env.stat(dir); err == nil {
						existingDirs = append(existingDirs, dir)
					} else if !errors.Is(err, os.ErrNotExist) {
						rollbackErr = errors.Join(rollbackErr, fmt.Errorf("stat prior evidence dir %s: %w", dir, err))
					}
				}
				if err := runWorkspaceCommands(ctx, env, evidenceACLCommands(priorInventory.Operator, env.dataDir, existingDirs)); err != nil {
					rollbackErr = errors.Join(rollbackErr, fmt.Errorf("restore prior evidence ACLs: %w", err))
				}
			}
			if rollbackErr != nil || env.logRestoreFailed {
				// The readiness step reports the original log restoration error.
				// Keep the cleanup inventory if any part of that grant may remain.
				return rollbackErr
			}
			if !inventoryWritten {
				// backupAndWrite restored a failed write inline (or recorded it
				// for retry), so there is no successful inventory to undo here.
				return nil
			}
			if priorInventoryExisted {
				return restoreBackup(env, env.evidenceACLInvPath)
			}
			if err := env.removeFile(env.evidenceACLInvPath); err != nil && !errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("remove evidence ACL inventory: %w", err)
			}
			return nil
		},
	}
}

// finishOperatorChangeUndo completes the undo of an interrupted change of
// operator. That undo gives the earlier operator access again (or restores its
// log entries before failing) while keeping the inventory of the account it was
// replaced with. The earlier operator is then recorded only in the backup,
// where the next grant would overlook it and leave its access in place. Restore
// that record and treat it as the prior one. The result is empty when the
// backup names nobody who still has active traversal.
func finishOperatorChangeUndo(ctx context.Context, env *installEnv, abandoned evidenceACLInventory, acl string) (evidenceACLInventory, error) {
	earlier, err := loadEvidenceACLInventoryPath(env, env.evidenceACLInvPath+".bak")
	if err != nil {
		return evidenceACLInventory{}, fmt.Errorf("read earlier evidence ACL inventory: %w", err)
	}
	if earlier.Operator == "" || earlier.Operator == abandoned.Operator {
		return evidenceACLInventory{}, nil
	}
	if !aclHasNamedUser(acl, earlier.Operator) {
		// An interrupted change whose undo restored the earlier operator's log
		// entries before failing to restore parent traversal can leave residual
		// log ACLs without a parent entry. Clear them so a retry cannot revive
		// or orphan them.
		if abandoned.Replacing == earlier.Operator && slices.Contains(earlier.Dirs, env.logsDir()) {
			var stale logACLChanges
			if err := stale.remove(ctx, env, earlier.Operator); err != nil {
				return evidenceACLInventory{}, fmt.Errorf("finish earlier operator log permission cleanup: %w", err)
			}
		}
		return evidenceACLInventory{}, nil
	}
	// When the abandoned operator still has parent traversal, finish the
	// interrupted change only if this inventory explicitly records that it was
	// replacing the backup operator. That avoids revoking an account an
	// administrator granted by hand after a completed operator change.
	if aclHasNamedUser(acl, abandoned.Operator) && abandoned.Replacing != earlier.Operator {
		return evidenceACLInventory{}, nil
	}
	// The caller has already cleared log entries under the shared mask.
	abandoned.Dirs = slices.DeleteFunc(slices.Clone(abandoned.Dirs), func(dir string) bool { return dir == env.logsDir() })
	if err := revokeEvidenceACLDirs(ctx, env, abandoned); err != nil {
		return evidenceACLInventory{}, fmt.Errorf("finish interrupted change of operator: %w", err)
	}
	if err := restoreBackup(env, env.evidenceACLInvPath); err != nil {
		return evidenceACLInventory{}, fmt.Errorf("restore earlier evidence ACL inventory: %w", err)
	}
	return earlier, nil
}

// evidenceACLInventoryCovers reports whether the recorded inventory already
// grants operator every dir in dirs. An unreadable or malformed inventory
// counts as not covered, so rollback revokes what this install applied.
func evidenceACLInventoryCovers(env *installEnv, operator string, dirs []string) bool {
	inv, err := loadEvidenceACLInventory(env)
	if err != nil {
		return false
	}
	return evidenceACLInventoryValueCovers(inv, operator, dirs)
}

func evidenceACLInventoryValueCovers(inv evidenceACLInventory, operator string, dirs []string) bool {
	if inv.Operator != operator {
		return false
	}
	for _, dir := range dirs {
		if !slices.Contains(inv.Dirs, dir) {
			return false
		}
	}
	return true
}

// resolveEvidenceOperator returns the operator username if it is set AND
// resolvable to a real account. A clear skip reason is logged when it cannot be
// resolved; the caller treats !ok as a fail-closed skip (no group/world grant).
func resolveEvidenceOperator(env *installEnv) (string, bool) {
	if env.operatorUser == "" {
		_, _ = fmt.Fprintln(env.out, "  [SKIP] operator evidence ACL: operator user not set (no group/world fallback)")
		return "", false
	}
	if _, err := env.lookupUser(env.operatorUser); err != nil {
		_, _ = fmt.Fprintf(env.out, "  [SKIP] operator evidence ACL: cannot resolve operator %q: %v (no group/world fallback)\n", env.operatorUser, err)
		return "", false
	}
	return env.operatorUser, true
}

// ensureEvidenceDir creates dir (private mode) if it does not already exist,
// refusing to follow a symlink in its place.
func ensureEvidenceDir(env *installEnv, dir string) error {
	info, err := env.lstat(dir)
	if err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%s is a symlink; refusing to apply operator evidence ACL", dir)
		}
		if !info.IsDir() {
			return fmt.Errorf("%s exists and is not a directory", dir)
		}
		return nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("stat %s: %w", dir, err)
	}
	if err := env.mkdirAll(dir, modeDirPrivate); err != nil {
		return fmt.Errorf("mkdir %s: %w", dir, err)
	}
	if err := env.chmod(dir, modeDirPrivate); err != nil {
		return fmt.Errorf("chmod %s: %w", dir, err)
	}
	return nil
}

// revokeEvidenceACLs removes the operator evidence ACL recorded in the
// inventory. keepData preserves the inventory file (parallels the workspace ACL
// revoke). It is safe to call when nothing was granted.
func revokeEvidenceACLs(ctx context.Context, env *installEnv, keepData bool) error {
	// A failed operator rotation can restore the prior ACL while the current
	// inventory still names the new operator. The backup records that prior
	// grant, so a later full rollback must revoke both.
	paths := []string{env.evidenceACLInvPath, env.evidenceACLInvPath + ".bak"}
	var revokeErr error
	for _, path := range paths {
		inv, err := loadEvidenceACLInventoryPath(env, path)
		if err != nil {
			// The backup may be the only record of a restored prior grant.
			// Keep it and report incomplete cleanup rather than leave that
			// operator's access behind with a successful rollback.
			revokeErr = errors.Join(revokeErr, fmt.Errorf("cannot verify evidence ACL cleanup from %s; repair the inventory or revoke residual ACLs manually: %w", path, err))
			continue
		}
		if err := revokeEvidenceACLDirs(ctx, env, inv); err != nil {
			revokeErr = errors.Join(revokeErr, fmt.Errorf("revoke evidence ACLs from %s: %w", path, err))
		}
	}
	if revokeErr != nil {
		return revokeErr
	}
	if keepData {
		return nil
	}
	for _, path := range paths {
		if err := env.removeFile(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove %s: %w", path, err)
		}
	}
	return nil
}

// revokeEvidenceACLDirs removes inv's operator ACL from the dirs that still
// exist, skipping removed ones to avoid erroring on a half-removed install.
func revokeEvidenceACLDirs(ctx context.Context, env *installEnv, inv evidenceACLInventory) error {
	if inv.Operator == "" {
		return nil
	}
	var dirs []string
	for _, dir := range inv.Dirs {
		if _, statErr := env.stat(dir); statErr == nil {
			dirs = append(dirs, dir)
		} else if !errors.Is(statErr, os.ErrNotExist) {
			return fmt.Errorf("stat %s: %w", dir, statErr)
		}
	}
	// The log grant may have been the only recorded child. Even if
	// handled separately or already gone, remove its parent traversal.
	if len(dirs) == 0 {
		if _, err := env.stat(env.dataDir); errors.Is(err, os.ErrNotExist) {
			return nil
		} else if err != nil {
			return fmt.Errorf("stat %s: %w", env.dataDir, err)
		}
	}
	return runWorkspaceCommands(ctx, env, env.evidenceACLRevokeCommands(inv.Operator, dirs))
}

func loadEvidenceACLInventory(env *installEnv) (evidenceACLInventory, error) {
	return loadEvidenceACLInventoryPath(env, env.evidenceACLInvPath)
}

func loadEvidenceACLInventoryPath(env *installEnv, path string) (evidenceACLInventory, error) {
	data, err := env.readFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return evidenceACLInventory{}, nil
		}
		return evidenceACLInventory{}, err
	}
	var inv evidenceACLInventory
	if err := json.Unmarshal(data, &inv); err != nil {
		return evidenceACLInventory{}, fmt.Errorf("parse %s: %w", path, err)
	}
	return inv, nil
}

func marshalEvidenceACLInventory(inv evidenceACLInventory) ([]byte, error) {
	// De-dupe and sort dirs so a re-run produces stable, non-duplicated output.
	inv.Dirs = slices.Compact(slices.Sorted(slices.Values(inv.Dirs)))
	data, err := json.MarshalIndent(inv, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal evidence ACL inventory: %w", err)
	}
	return append(data, '\n'), nil
}

func writeEvidenceACLInventory(env *installEnv, inv evidenceACLInventory) error {
	if err := env.mkdirAll(filepath.Dir(env.evidenceACLInvPath), modeDirTraversable); err != nil {
		return fmt.Errorf("mkdir %s: %w", filepath.Dir(env.evidenceACLInvPath), err)
	}
	if err := env.chmod(filepath.Dir(env.evidenceACLInvPath), modeDirTraversable); err != nil {
		return fmt.Errorf("chmod %s: %w", filepath.Dir(env.evidenceACLInvPath), err)
	}
	data, err := marshalEvidenceACLInventory(inv)
	if err != nil {
		return err
	}
	return backupAndWrite(env, env.evidenceACLInvPath, data, modePinSecret)
}

// confirmEvidenceACLInventory clears the in-flight markers as the last act of a
// successful setup. A failure here must not undo that setup: a write can
// replace the file and still report an error, and undoing without the markers
// could leave an account with access that no record names. Markers left behind
// only make the next setup repeat its cleanup. It rewrites the live inventory
// in place, so the previous backup stays intact.
func confirmEvidenceACLInventory(env *installEnv) {
	inv, err := loadEvidenceACLInventory(env)
	if err == nil && !inv.PendingLogGrant && inv.Replacing == "" {
		return
	}
	pending := inv.PendingLogGrant || env.grantOperatorLogRead
	if err == nil {
		inv.PendingLogGrant = false
		inv.Replacing = ""
		err = replaceEvidenceACLInventory(env, inv)
	}
	if err == nil {
		return
	}
	_, _ = fmt.Fprintf(env.out, "  [WARN] setup succeeded, but its permission record could not be finished: %v\n", err)
	if pending {
		_, _ = fmt.Fprintln(env.out, "  A later repair may remove activity log access. To keep it, run contain install again with --grant-operator-log-read.")
	} else {
		_, _ = fmt.Fprintln(env.out, "  A later repair may recheck the previous operator. Run contain install again to finish updating the record.")
	}
}

func replaceEvidenceACLInventory(env *installEnv, inv evidenceACLInventory) error {
	if err := ensureSafeWriteTarget(env, env.evidenceACLInvPath); err != nil {
		return err
	}
	data, err := marshalEvidenceACLInventory(inv)
	if err != nil {
		return err
	}
	return env.writeFile(env.evidenceACLInvPath, data, modePinSecret)
}
