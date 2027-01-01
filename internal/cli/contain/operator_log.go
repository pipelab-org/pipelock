// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package contain

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

// Only logs/ is reserved for logging. Outside it a perfectly valid custom
// output path may share a directory with private service state.
func checkOperatorLogPath(env *installEnv, dryRun bool) error {
	if err := checkOperatorLogReader(env); err != nil {
		return err
	}
	path := env.serviceAuditLog
	if path == "" {
		return errors.New("--grant-operator-log-read requires logging.output file or both and a logging.file path")
	}
	if filepath.Dir(path) != env.logsDir() {
		return fmt.Errorf("--grant-operator-log-read requires logging.file directly under %s. Omit the flag to keep a custom log location", env.logsDir())
	}
	for _, p := range []string{env.logsDir(), path} {
		info, err := env.lstat(p)
		if errors.Is(err, fs.ErrNotExist) {
			continue // The service creates the file on first start.
		}
		if dryRun && errors.Is(err, fs.ErrPermission) {
			_, _ = fmt.Fprintf(env.out, "  [DEFERRED] Cannot inspect %q. Setup will check the log path again with administrator access.\n", p)
			return nil
		}
		if err != nil {
			return fmt.Errorf("check activity log path %s: %w", p, err)
		}
		if (p == path && !singleLogFile(info)) || (p != path && !info.IsDir()) {
			return fmt.Errorf("--grant-operator-log-read requires a regular file in the managed logs directory, without symlinks or hard links: %s", p)
		}
	}
	return nil
}

// Reject the service accounts during preview and preflight too, rather than
// mutating the host and failing after startup.
func checkOperatorLogReader(env *installEnv) error {
	if env.operatorUser != "" && (env.operatorUser == env.agentUserName || env.operatorUser == env.proxyUserName) {
		return errors.New("choose a separate --operator-user for --grant-operator-log-read")
	}
	uid, err := operatorUIDFromEnv(env)
	if err != nil {
		return nil
	}
	for _, name := range []string{env.proxyUserName, env.agentUserName} {
		if name == "" {
			continue
		}
		if serviceUID, _, err := uidGidFor(env, name); err == nil && uid == serviceUID {
			return errors.New("choose a separate --operator-user for --grant-operator-log-read")
		}
	}
	return nil
}

// The service creates the log with mode 0600. Apply the grant to that
// file after readiness and before clearing recovery state. The event reader
// opens the final directory for reading. No default ACL goes on the directory.
func finishOperatorLogGrant(ctx context.Context, env *installEnv) error {
	if err := checkOperatorLogPath(env, false); err != nil {
		return err
	}
	uid, err := operatorUIDFromEnv(env)
	if err != nil {
		return err
	}
	proxy, agent, err := resolveUIDs(env)
	if err != nil {
		return err
	}
	if uid == agent || uid == proxy {
		return errors.New("choose a separate --operator-user for --grant-operator-log-read")
	}
	var changes logACLChanges
	undo := func(cause error) error {
		err := changes.restore(context.Background(), env)
		env.logRestoreFailed = err != nil
		return errors.Join(cause, err)
	}
	for _, path := range []string{env.logsDir(), env.serviceAuditLog} {
		if err := changes.change(ctx, env, path, strconv.Itoa(uid), true); err != nil {
			return undo(err)
		}
	}
	// Probe as the selected operator. A named entry alone doesn't prove
	// access through the directory and the effective ACL mask.
	for _, test := range []struct{ mode, path string }{
		{"-rx", env.logsDir()},
		{"-r", env.serviceAuditLog},
	} {
		out, code, err := runAgentPathTest(ctx, env.runCmd, env.operatorUser, test.mode, test.path)
		if err != nil {
			return undo(fmt.Errorf("check log access for %q on %q: %w", env.operatorUser, test.path, err))
		}
		if code != 0 {
			return undo(fmt.Errorf("check log access for %q on %q: %s", env.operatorUser, test.path, agentPathFailure(code, out)))
		}
	}
	if err := clearPendingServiceInstall(env); err != nil {
		return undo(err)
	}
	confirmEvidenceACLInventory(env)
	_, _ = fmt.Fprintf(env.out, "  %q can list %q and read all users' activity in %q.\n", env.operatorUser, env.logsDir(), env.serviceAuditLog)
	return nil
}

// Previous installations granted access recursively. On a change of
// operator, undo must restore the actual entries and masks on each affected
// inode. Repeating the old grant can expose files that were never readable.
type logACLChanges []logACLChange

type logACLChange struct {
	path   string
	info   os.FileInfo
	before string
}

func (changes *logACLChanges) remove(ctx context.Context, env *installEnv, uid string) error {
	return changes.removeDir(ctx, env, env.logsDir(), uid)
}

func (changes *logACLChanges) removeDir(ctx context.Context, env *installEnv, dir, uid string) error {
	info, err := env.lstat(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("inspect evidence directory %s: %w", dir, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%s is a symlink; refusing to modify evidence ACLs", dir)
	}
	return filepath.WalkDir(dir, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !entry.IsDir() && !entry.Type().IsRegular() {
			return nil
		}
		return changes.change(ctx, env, path, uid, false)
	})
}

func (changes *logACLChanges) snapshotPath(ctx context.Context, env *installEnv, path string) error {
	file, err := openLogACLTarget(path)
	if err != nil {
		return fmt.Errorf("open evidence path %s: %w", path, err)
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil {
		return err
	}
	if !info.IsDir() && !singleLogFile(info) {
		return fmt.Errorf("cannot snapshot permissions on a linked evidence file: %s", path)
	}
	before, err := logACLCommand(ctx, env, file, "getfacl", "-cpEn")
	if err != nil {
		return err
	}
	*changes = append(*changes, logACLChange{path: path, info: info, before: before})
	return nil
}

func (changes *logACLChanges) snapshotTree(ctx context.Context, env *installEnv, dir string) error {
	info, err := env.lstat(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("inspect evidence directory %s: %w", dir, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%s is a symlink; refusing to inspect evidence ACLs", dir)
	}
	return filepath.WalkDir(dir, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !entry.IsDir() && !entry.Type().IsRegular() {
			return nil
		}
		return changes.snapshotPath(ctx, env, path)
	})
}

func (changes logACLChanges) stripUser(uid string) error {
	for i := range changes {
		after, err := operatorLogACL(changes[i].before, uid, changes[i].info.IsDir(), false)
		if err != nil {
			return fmt.Errorf("strip abandoned ACL entry on %s: %w", changes[i].path, err)
		}
		changes[i].before = after
	}
	return nil
}

func (changes *logACLChanges) change(ctx context.Context, env *installEnv, path, uid string, grant bool) error {
	file, err := openLogACLTarget(path)
	if err != nil {
		return fmt.Errorf("open activity log path %s: %w", path, err)
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil {
		return err
	}
	if grant {
		owner, ok := fileOwnerUID(info)
		proxy, _, err := uidGidFor(env, env.proxyUserName)
		if err != nil {
			return err
		}
		if !ok || int(owner) != proxy || info.IsDir() != (path == env.logsDir()) {
			return fmt.Errorf("expected a proxy-owned activity log and directory at %s", path)
		}
	}
	before, err := logACLCommand(ctx, env, file, "getfacl", "-cpEn")
	if err != nil {
		return err
	}
	after, err := operatorLogACL(before, uid, info.IsDir(), grant)
	if err != nil {
		return fmt.Errorf("activity log ACL on %s: %w", path, err)
	}
	if !grant && after == before {
		return nil
	}
	if !info.IsDir() && !singleLogFile(info) {
		return fmt.Errorf("cannot change permissions on a linked activity log: %s", path)
	}
	if after == before {
		return nil
	}
	*changes = append(*changes, logACLChange{path, info, before})
	_, err = logACLCommand(ctx, env, file, "setfacl", "-n", "--set="+after)
	return err
}

func (changes logACLChanges) restore(ctx context.Context, env *installEnv) error {
	var result error
	for _, change := range slices.Backward(changes) {
		file, err := openLogACLTarget(change.path)
		if err == nil {
			var info os.FileInfo
			info, err = file.Stat()
			if err == nil && (!os.SameFile(info, change.info) || (!info.IsDir() && !singleLogFile(info))) {
				err = errors.New("path was replaced or linked")
			}
			if err == nil {
				args := []string{"-n", "--set=" + change.before}
				if info.IsDir() && !strings.Contains(change.before, "default:") {
					args = append([]string{"-k"}, args...)
				}
				_, err = logACLCommand(ctx, env, file, "setfacl", args...)
			}
			_ = file.Close()
		}
		if err != nil {
			result = errors.Join(result, fmt.Errorf("restore permissions on %s: %w", change.path, err))
		}
	}
	return result
}

func logACLCommand(ctx context.Context, env *installEnv, f *os.File, name string, args ...string) (string, error) {
	if env.runViewerACL == nil {
		return "", errors.New("pinned ACL operations unavailable")
	}
	out, code, err := env.runViewerACL(ctx, f, name, append(args, f.Name())...)
	if err != nil {
		return "", fmt.Errorf("%s on %s: %w", name, f.Name(), err)
	}
	if code != 0 {
		return "", fmt.Errorf("%s on %s: exit %d: %s", name, f.Name(), code, strings.TrimSpace(out))
	}
	return strings.Join(strings.Fields(out), ","), nil
}

// operatorLogACL takes the numeric, comment-free entries from getfacl.
// The mask is shared by all named users, groups and the owning group.
// Keep every other entry's effective permissions unchanged. In particular
// a default ACL inherited on a 0600 file can have a nonempty group entry
// behind an empty mask.
func operatorLogACL(before, uid string, directory, grant bool) (string, error) {
	if _, err := strconv.ParseUint(uid, 10, 32); err != nil {
		return "", fmt.Errorf("invalid reader UID: %w", err)
	}
	if before == "" {
		return "", errors.New("empty ACL")
	}
	entries := strings.Split(before, ",")
	user := "user:" + uid + ":"
	if !grant {
		entries = slices.DeleteFunc(entries, func(s string) bool {
			return strings.HasPrefix(s, user) || strings.HasPrefix(s, "default:"+user)
		})
		return strings.Join(entries, ","), nil
	}
	wanted := "r--"
	if directory {
		wanted = "r-x"
	}
	mask, group, reader := "", "", ""
	for _, s := range entries {
		if len(s) < 4 || s[len(s)-4] != ':' {
			return "", fmt.Errorf("invalid ACL entry %q", s)
		}
		switch s[:len(s)-3] {
		case user:
			reader = s[len(s)-3:]
		case "mask::":
			mask = s[len(s)-3:]
		case "group::":
			group = s[len(s)-3:]
		}
	}
	if group == "" {
		return "", errors.New("missing ACL owning group")
	}
	if reader == "" {
		reader = "---"
		entries = append(entries, user+reader)
	}
	if mask == "" {
		mask = group
		entries = append(entries, "mask::"+mask)
	}
	for i, s := range entries {
		prefix := s[:len(s)-3]
		perms := []byte(s[len(s)-3:])
		if prefix == "user::" || prefix == "other::" || strings.HasPrefix(prefix, "default:") {
			continue
		}
		for index := range wanted {
			if wanted[index] == '-' {
				continue
			}
			if prefix == user || prefix == "mask::" {
				perms[index] = wanted[index]
			} else if mask[index] == '-' {
				perms[index] = '-'
			}
		}
		entries[i] = prefix + string(perms)
	}
	return strings.Join(entries, ","), nil
}
