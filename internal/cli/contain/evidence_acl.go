// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package contain

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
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

// evidenceACLInventory records who may hold managed access to the evidence
// directories. Setup writes an account here before granting it anything, so a
// failure or crash at any later point leaves it listed for the next setup or
// removal. Operator is the selected account. PendingLogGrant is set until its
// log grant is confirmed. Cleanup lists accounts that may hold access they
// should lose.
//
// Accounts are also kept by number. A name can't be resolved once its account
// is deleted, which would leave every later setup refusing to continue. Records
// from earlier versions have no UID.
type evidenceACLInventory struct {
	Operator        string   `json:"operator"`
	UID             string   `json:"uid,omitempty"`
	Dirs            []string `json:"dirs"`
	PendingLogGrant bool     `json:"pending_log_grant,omitempty"`
	Cleanup         []string `json:"cleanup,omitempty"`
	// Replacing names the previous operator in records from earlier builds. It
	// is read on upgrade and never written.
	Replacing string `json:"replacing,omitempty"`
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
	var (
		granted  bool
		operator string                // account this attempt sets up
		selected string                // its UID
		previous string                // UID of the operator on record, if any
		prior    priorEvidenceAccess   // access held before this attempt
		logs     logACLChanges         // the prior operator's log entries
		dirs     []string              // directories granted by this attempt
		current  *evidenceACLInventory // last inventory written by this attempt
	)
	record := func(env *installEnv, inv evidenceACLInventory) error {
		if current != nil && sameEvidenceACLInventory(*current, inv) {
			return nil
		}
		// A failed write can still have replaced the file.
		current = nil
		if err := writeEvidenceACLInventory(env, inv); err != nil {
			return fmt.Errorf("record evidence ACL inventory: %w", err)
		}
		current = &inv
		return nil
	}
	return step{
		name: "grant-evidence-acls",
		desc: "prepare evidence directories and apply operator permissions to the recorder",
		apply: func(ctx context.Context, env *installEnv) (bool, error) {
			granted, current, logs, previous = false, nil, nil, ""
			env.evidenceACLPreexisting = false
			env.logRestoreFailed = false
			var ok bool
			if operator, ok = resolveEvidenceOperator(env); !ok {
				// Never fall back to a group or world grant.
				if env.grantOperatorLogRead {
					return false, errors.New("--grant-operator-log-read requires a resolvable operator account")
				}
				return false, nil
			}
			var err error
			if selected, err = evidenceAccountUID(env, operator); err != nil {
				return false, err
			}
			if prior, err = loadPriorEvidenceAccess(ctx, env); err != nil {
				return false, err
			}
			current = prior.live
			// Compare accounts by number. An account can be renamed, and a
			// deleted one can be created again under the same name.
			if prior.inventory.Operator != "" {
				if previous, err = prior.inventory.account(env); err != nil {
					return false, err
				}
			}

			// Record the account and target directory before it can gain access.
			before := prior.inventory
			if previous != selected {
				before.Cleanup = append(slices.Clone(before.Cleanup), selected)
			} else if !slices.Contains(before.Dirs, env.recorderDir()) {
				before.Dirs = append(slices.Clone(before.Dirs), env.recorderDir())
			}
			if err := record(env, before); err != nil {
				return false, err
			}
			if err := finishEvidenceCleanup(ctx, env, &prior, selected); err != nil {
				return false, err
			}

			dirs = []string{env.recorderDir()}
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

			env.evidenceACLPreexisting = prior.traversal && previous == selected && slices.Contains(prior.inventory.Dirs, env.recorderDir())
			// From here on some ACLs may be applied, so every error reports
			// applied and undo revokes the grant.
			granted = true
			if err := runWorkspaceCommands(ctx, env, evidenceACLCommands(operator, env.dataDir, dirs)); err != nil {
				return true, fmt.Errorf("apply operator evidence ACL: %w", err)
			}
			// Dirs records cleanup roots, including any older directories and
			// inherited permissions. It never supplies consent for a new grant.
			roots := prior.inventory.recorderDirs(env)
			inventory := evidenceACLInventory{Operator: operator, UID: selected, Dirs: slices.Clone(roots)}
			switch previous {
			case "":
			case selected:
				if prior.traversal {
					inventory.Dirs = append(inventory.Dirs, prior.inventory.Dirs...)
				}
			default:
				// Only a change of operator retires earlier access. Undo can
				// restore it, so keep the account listed until setup finishes.
				inventory.Cleanup = []string{previous}
				if err := logs.remove(ctx, env, previous); err != nil {
					return true, fmt.Errorf("remove prior operator log access: %w", err)
				}
				if err := revokeRecorderAccess(ctx, env, previous, roots); err != nil {
					return true, fmt.Errorf("revoke prior operator evidence ACL: %w", err)
				}
			}
			if env.grantOperatorLogRead {
				inventory.Dirs = append(inventory.Dirs, env.logsDir())
				// An earlier grant doesn't cover a file created by rotation.
				inventory.PendingLogGrant = true
			}
			return true, record(env, inventory)
		},
		undo: func(ctx context.Context, env *installEnv) error {
			if !granted {
				return nil
			}
			// Restore the previous operator even if removing the new grant
			// fails. Both accounts stay listed on disk until this succeeds.
			undoErr := logs.restore(ctx, env)
			if !env.evidenceACLPreexisting {
				undoErr = errors.Join(undoErr, revokeRecorderAccess(ctx, env, selected, dirs))
				if prior.traversal {
					undoErr = errors.Join(undoErr, restoreRecorderAccess(ctx, env, prior.inventory))
				}
			}
			if undoErr != nil || env.logRestoreFailed {
				// The readiness step reports the original log restoration error.
				if previous == selected {
					return undoErr // the inventory already lists what may remain
				}
				// The previous operator is the current one again. The account
				// from this attempt may still hold some access.
				remaining := prior.inventory
				remaining.Cleanup = []string{selected}
				return errors.Join(undoErr, record(env, remaining))
			}
			if prior.existed {
				return record(env, prior.inventory)
			}
			if err := env.removeFile(env.evidenceACLInvPath); err != nil && !errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("remove evidence ACL inventory: %w", err)
			}
			return nil
		},
	}
}

// priorEvidenceAccess is the managed access that exists before a setup.
type priorEvidenceAccess struct {
	inventory evidenceACLInventory
	live      *evidenceACLInventory // the inventory on disk, nil if missing
	existed   bool                  // live or backup inventory was present
	traversal bool                  // the operator can reach the directories
}

// loadPriorEvidenceAccess reads the live inventory. Earlier versions moved it to
// a backup on each change, so two states they can leave need that backup: a
// crash with no live inventory, and an interrupted change of operator whose
// undo restored the account named in the backup.
func loadPriorEvidenceAccess(ctx context.Context, env *installEnv) (priorEvidenceAccess, error) {
	var prior priorEvidenceAccess
	live, err := readEvidenceACLInventory(env, env.evidenceACLInvPath)
	if err != nil {
		return prior, err
	}
	prior.live = live
	var backup *evidenceACLInventory
	readBackup := func() error {
		backup, err = readEvidenceACLInventory(env, env.evidenceACLInvPath+".bak")
		return err
	}
	if live != nil {
		prior.inventory, prior.existed = *live, true
	} else if err := readBackup(); err != nil {
		return prior, err
	} else if backup != nil && backup.Operator != "" {
		prior.inventory, prior.existed = *backup, true
	}
	if prior.inventory.Operator == "" {
		return prior, nil
	}
	acl, err := readAccessACL(ctx, env.runCmd, env.dataDir, "-n")
	if err != nil {
		return prior, fmt.Errorf("read prior evidence ACL on %s: %w", env.dataDir, err)
	}
	// Query numeric UIDs so renamed accounts, deleted accounts, and reused
	// names are matched by their actual numeric entry on disk.
	reaches := func(inv evidenceACLInventory) bool {
		uid, err := inv.account(env)
		return err == nil && aclHasNamedUser(acl, uid)
	}
	prior.traversal = reaches(prior.inventory)
	addReplacing := func(source *evidenceACLInventory) error {
		if source == nil || source.Replacing == "" || source.Replacing == source.Operator {
			return nil
		}
		replaced, err := evidenceAccountUID(env, source.Replacing)
		if err != nil {
			return err
		}
		prior.inventory.Cleanup = append(slices.Clone(prior.inventory.Cleanup), replaced)
		return nil
	}
	// Modern records carry a UID and track interrupted changes in Cleanup
	// without writing a backup. Legacy records (no UID or a Replacing marker)
	// and records without live traversal still consult a backup from earlier
	// versions.
	if live == nil {
		if err := addReplacing(backup); err != nil {
			return prior, err
		}
		prior.inventory.Replacing = ""
		return prior, nil
	}
	if prior.traversal && live.UID != "" && live.Replacing == "" {
		prior.inventory.Replacing = ""
		return prior, nil
	}
	if err := readBackup(); err != nil {
		return prior, err
	}
	if backup != nil && backup.Operator != "" && reaches(*backup) {
		backupUID, err := backup.account(env)
		if err != nil {
			return prior, err
		}
		abandoned, err := live.account(env)
		if err != nil {
			return prior, err
		}
		if backupUID != abandoned {
			prior.inventory = *backup
			prior.inventory.Cleanup = append(slices.Clone(live.Cleanup), abandoned)
			prior.traversal = true
			if err := addReplacing(backup); err != nil {
				return prior, err
			}
			if live.Replacing != "" && live.Replacing != backup.Operator {
				if err := addReplacing(live); err != nil {
					return prior, err
				}
			}
			prior.inventory.Replacing = ""
			return prior, nil
		}
	}
	if err := addReplacing(live); err != nil {
		return prior, err
	}
	if live.Replacing != "" && live.Replacing != live.Operator && backup != nil && backup.Operator == live.Replacing {
		for _, dir := range backup.recorderDirs(env) {
			if !slices.Contains(prior.inventory.Dirs, dir) {
				prior.inventory.Dirs = append(prior.inventory.Dirs, dir)
			}
		}
	}
	prior.inventory.Replacing = ""
	return prior, nil
}

// finishEvidenceCleanup removes access that earlier attempts left behind. The
// selected account keeps recorder access, which this setup grants anyway, but
// not log access that was never confirmed.
func finishEvidenceCleanup(ctx context.Context, env *installEnv, prior *priorEvidenceAccess, selected string) error {
	roots := prior.inventory.recorderDirs(env)
	for _, uid := range prior.inventory.Cleanup {
		var abandoned logACLChanges
		if err := abandoned.remove(ctx, env, uid); err != nil {
			return fmt.Errorf("finish log permission cleanup for account %s: %w", uid, err)
		}
		if uid == selected {
			continue
		}
		if err := revokeRecorderAccess(ctx, env, uid, roots); err != nil {
			return fmt.Errorf("finish recorder permission cleanup for account %s: %w", uid, err)
		}
	}
	prior.inventory.Cleanup = nil
	// Removal and a failed grant can leave the operator's log entries without a
	// completed grant. Clear them before traversal makes them effective.
	if inv := &prior.inventory; inv.Operator != "" && (!prior.traversal || inv.PendingLogGrant) && slices.Contains(inv.Dirs, env.logsDir()) {
		uid, err := inv.account(env)
		if err != nil {
			return err
		}
		var abandoned logACLChanges
		if err := abandoned.remove(ctx, env, uid); err != nil {
			return fmt.Errorf("finish prior log permission cleanup: %w", err)
		}
		if inv.PendingLogGrant {
			inv.Dirs = slices.DeleteFunc(slices.Clone(inv.Dirs), func(dir string) bool { return dir == env.logsDir() })
			inv.PendingLogGrant = false
		}
	}
	return nil
}

// account returns the numeric operator.
func (inv evidenceACLInventory) account(env *installEnv) (string, error) {
	if inv.UID != "" {
		return inv.UID, nil
	}
	return evidenceAccountUID(env, inv.Operator)
}

func evidenceAccountUID(env *installEnv, name string) (string, error) {
	account, err := env.lookupUser(name)
	if err != nil {
		return "", fmt.Errorf("look up evidence reader %s: %w", name, err)
	}
	if _, err := strconv.ParseUint(account.Uid, 10, 32); err != nil {
		return "", fmt.Errorf("look up evidence reader %s: invalid user ID: %w", name, err)
	}
	return account.Uid, nil
}

// revokeRecorderAccess removes recorder and parent access. Log entries are
// removed separately, through pinned files that keep other readers' masks.
func revokeRecorderAccess(ctx context.Context, env *installEnv, account string, dirs []string) error {
	return revokeEvidenceACLDirs(ctx, env, evidenceACLInventory{Operator: account, Dirs: dirs})
}

// recorderDirs returns the recorder and any older directories in the record.
func (inv evidenceACLInventory) recorderDirs(env *installEnv) []string {
	dirs := []string{env.recorderDir()}
	for _, dir := range inv.Dirs {
		if dir != env.logsDir() && !slices.Contains(dirs, dir) {
			dirs = append(dirs, dir)
		}
	}
	return dirs
}

// restoreRecorderAccess gives a replaced operator its recorder access back.
// Replaying a recursive log grant would expose files that were never readable,
// so log entries are restored from their recorded state instead.
func restoreRecorderAccess(ctx context.Context, env *installEnv, inv evidenceACLInventory) error {
	var dirs []string
	for _, dir := range inv.Dirs {
		if dir == env.logsDir() {
			continue
		}
		if _, err := env.stat(dir); err == nil {
			dirs = append(dirs, dir)
		} else if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("stat prior evidence dir %s: %w", dir, err)
		}
	}
	account, err := inv.account(env)
	if err != nil {
		return err
	}
	if err := runWorkspaceCommands(ctx, env, evidenceACLCommands(account, env.dataDir, dirs)); err != nil {
		return fmt.Errorf("restore prior evidence ACLs: %w", err)
	}
	return nil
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
	// Earlier versions kept a replaced operator only in the backup, and undo
	// could give that account access again. Revoke everyone in both files.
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
		operator := evidenceACLInventory{Operator: cmp.Or(inv.UID, inv.Operator), Dirs: inv.Dirs}
		if err := revokeEvidenceACLDirs(ctx, env, operator); err != nil {
			revokeErr = errors.Join(revokeErr, fmt.Errorf("revoke evidence ACLs from %s: %w", path, err))
		}
		for _, uid := range inv.Cleanup {
			if err := revokeEvidenceACLDirs(ctx, env, evidenceACLInventory{Operator: uid, Dirs: append(inv.recorderDirs(env), env.logsDir())}); err != nil {
				revokeErr = errors.Join(revokeErr, fmt.Errorf("revoke evidence ACLs of account %s from %s: %w", uid, path, err))
			}
		}
		if inv.Replacing != "" {
			if err := revokeEvidenceACLDirs(ctx, env, evidenceACLInventory{Operator: inv.Replacing, Dirs: append(inv.recorderDirs(env), env.logsDir())}); err != nil {
				revokeErr = errors.Join(revokeErr, fmt.Errorf("revoke replaced evidence ACLs of account %s from %s: %w", inv.Replacing, path, err))
			}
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
	inv, err := readEvidenceACLInventory(env, path)
	if err != nil || inv == nil {
		return evidenceACLInventory{}, err
	}
	return *inv, nil
}

// readEvidenceACLInventory returns nil if path does not exist.
func readEvidenceACLInventory(env *installEnv, path string) (*evidenceACLInventory, error) {
	info, err := env.lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("stat evidence ACL inventory %s: %w", path, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("evidence ACL inventory %s is a symlink", path)
	}
	data, err := env.readFile(path)
	if err != nil {
		return nil, fmt.Errorf("read evidence ACL inventory: %w", err)
	}
	var inv evidenceACLInventory
	if err := json.Unmarshal(data, &inv); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	accounts := slices.Clone(inv.Cleanup)
	if inv.UID != "" {
		accounts = append(accounts, inv.UID)
	}
	for _, uid := range accounts {
		if _, err := strconv.ParseUint(uid, 10, 32); err != nil {
			return nil, fmt.Errorf("parse %s: account %q is not a numeric user ID", path, uid)
		}
	}
	return &inv, nil
}

func sameEvidenceACLInventory(a, b evidenceACLInventory) bool {
	x, errX := marshalEvidenceACLInventory(a)
	y, errY := marshalEvidenceACLInventory(b)
	return errX == nil && errY == nil && bytes.Equal(x, y)
}

func marshalEvidenceACLInventory(inv evidenceACLInventory) ([]byte, error) {
	// De-dupe and sort so a re-run produces stable, non-duplicated output.
	inv.Dirs = slices.Compact(slices.Sorted(slices.Values(inv.Dirs)))
	inv.Cleanup = slices.Compact(slices.Sorted(slices.Values(inv.Cleanup)))
	inv.Replacing = ""
	data, err := json.MarshalIndent(inv, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal evidence ACL inventory: %w", err)
	}
	return append(data, '\n'), nil
}

// writeEvidenceACLInventory replaces the live inventory atomically. It keeps no
// backup: moving the live file aside would leave a moment with no record of who
// holds access.
func writeEvidenceACLInventory(env *installEnv, inv evidenceACLInventory) error {
	if err := env.mkdirAll(filepath.Dir(env.evidenceACLInvPath), modeDirTraversable); err != nil {
		return fmt.Errorf("mkdir %s: %w", filepath.Dir(env.evidenceACLInvPath), err)
	}
	if err := env.chmod(filepath.Dir(env.evidenceACLInvPath), modeDirTraversable); err != nil {
		return fmt.Errorf("chmod %s: %w", filepath.Dir(env.evidenceACLInvPath), err)
	}
	if err := ensureSafeWriteTarget(env, env.evidenceACLInvPath); err != nil {
		return err
	}
	data, err := marshalEvidenceACLInventory(inv)
	if err != nil {
		return err
	}
	return env.writeFile(env.evidenceACLInvPath, data, modePinSecret)
}

// confirmEvidenceACLInventory clears the pending grant and the replaced operator
// as the last act of a successful setup. A failure here must not undo that
// setup. Entries left behind only make the next setup repeat its cleanup.
func confirmEvidenceACLInventory(ctx context.Context, env *installEnv) {
	if env.operatorUser == "" {
		return
	}
	selected, uidErr := evidenceAccountUID(env, env.operatorUser)
	if uidErr != nil {
		return
	}
	inv, err := loadEvidenceACLInventory(env)
	if err == nil && (inv.Operator == "" || inv.Operator != env.operatorUser || (inv.UID != "" && inv.UID != selected)) {
		return
	}
	pending := inv.PendingLogGrant || env.grantOperatorLogRead
	if err == nil && (inv.PendingLogGrant || len(inv.Cleanup) > 0) {
		inv.PendingLogGrant = false
		inv.Cleanup = nil
		err = writeEvidenceACLInventory(env, inv)
	}
	if err == nil {
		if inv.UID == selected {
			retireEvidenceBackup(ctx, env, inv)
		}
		return
	}
	_, _ = fmt.Fprintf(env.out, "  [WARN] setup succeeded, but its permission record could not be finished: %v\n", err)
	if pending {
		_, _ = fmt.Fprintln(env.out, "  A later repair may remove activity log access. To keep it, run contain install again with --grant-operator-log-read.")
	} else {
		_, _ = fmt.Fprintln(env.out, "  A later repair may recheck the previous operator. Run contain install again to finish updating the record.")
	}
}

// retireEvidenceBackup removes the backup an earlier version left once nobody
// but the selected account holds recorded access on the data or evidence
// directories. The backup can name an account that no longer resolves, so check
// for the access itself across both the parent and every managed evidence tree.
// Until it is gone, the backup makes removal report incomplete cleanup.
func retireEvidenceBackup(ctx context.Context, env *installEnv, inv evidenceACLInventory) {
	bak := env.evidenceACLInvPath + ".bak"
	// Removal refuses a symlink or other unexpected file by name. Leave it.
	if info, err := env.lstat(bak); err != nil || !info.Mode().IsRegular() {
		return
	}
	bakInv, err := readEvidenceACLInventory(env, bak)
	if err != nil {
		_, _ = fmt.Fprintf(env.out, "  [WARN] setup succeeded, but old permission record %s was kept because it could not be read: %v\n", bak, err)
		return
	}
	if bakInv == nil {
		return
	}
	type aclCheck struct {
		path      string
		allowed   string
		recursive bool
	}
	dataDir := filepath.Clean(env.dataDir)
	checks := []aclCheck{{path: dataDir, allowed: inv.UID}}
	seen := map[string]bool{dataDir: true}
	addDir := func(dir string) {
		if dir == "" {
			return
		}
		clean := filepath.Clean(dir)
		if seen[clean] {
			return
		}
		seen[clean] = true
		allowed := ""
		if slices.ContainsFunc(inv.Dirs, func(d string) bool { return filepath.Clean(d) == clean }) {
			allowed = inv.UID
		}
		checks = append(checks, aclCheck{path: clean, allowed: allowed, recursive: true})
	}
	for _, dir := range env.evidenceACLDirs() {
		addDir(dir)
	}
	for _, dir := range inv.Dirs {
		addDir(dir)
	}
	for _, dir := range bakInv.Dirs {
		addDir(dir)
	}
	kept := false
	for _, check := range checks {
		opts := []string{"-n"}
		if check.recursive {
			info, lerr := env.lstat(check.path)
			if errors.Is(lerr, os.ErrNotExist) {
				continue
			}
			if lerr != nil {
				_, _ = fmt.Fprintf(env.out, "  [WARN] setup succeeded, but old permission record %s was kept because access to %s could not be checked: %v\n", bak, check.path, lerr)
				kept = true
				continue
			}
			if info.Mode()&os.ModeSymlink != 0 {
				_, _ = fmt.Fprintf(env.out, "  [WARN] setup succeeded, but old permission record %s was kept because %s is a symlink\n", bak, check.path)
				kept = true
				continue
			}
			opts = []string{"-n", "-P", "-R"}
		}
		acl, err := readAccessACL(ctx, env.runCmd, check.path, opts...)
		if err != nil {
			_, _ = fmt.Fprintf(env.out, "  [WARN] setup succeeded, but old permission record %s was kept because access to %s could not be checked: %v\n", bak, check.path, err)
			kept = true
			continue
		}
		if aclHasOtherUser(acl, check.allowed) {
			review := "getfacl -n " + check.path
			if check.recursive {
				review = "getfacl -R -n " + check.path
			}
			if check.allowed == "" {
				_, _ = fmt.Fprintf(env.out, "  [WARN] setup succeeded, but unrecorded access may still remain on %s. Old permission record %s was kept. Review the access with %s.\n", check.path, bak, review)
			} else {
				_, _ = fmt.Fprintf(env.out, "  [WARN] setup succeeded, but another account may still have access to %s. Old permission record %s was kept. Review the access with %s.\n", check.path, bak, review)
			}
			kept = true
		}
	}
	if kept {
		return
	}
	if err := env.removeFile(bak); err != nil && !errors.Is(err, os.ErrNotExist) {
		_, _ = fmt.Fprintf(env.out, "  [WARN] setup succeeded, but old permission record %s could not be removed: %v\n", bak, err)
	}
}

// aclHasOtherUser reports whether a numeric ACL names any user other than uid
// (or any named user at all when uid is empty), including default entries.
func aclHasOtherUser(acl, uid string) bool {
	for line := range strings.Lines(acl) {
		line = strings.TrimSpace(line)
		line = strings.TrimPrefix(line, "default:")
		name, ok := strings.CutPrefix(line, "user:")
		if ok && !strings.HasPrefix(name, ":") && (uid == "" || !strings.HasPrefix(name, uid+":")) {
			return true
		}
	}
	return false
}
