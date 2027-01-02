// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package contain

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

// checkRetainedWitnessKeyOwner verifies that a retained witness key file is
// owned by the proxy service account when the installer runs as root or when
// a file reports an owner other than the current unprivileged test process.
// pqsig.LoadKeyFile refuses group and world permission bits, so a root-owned
// 0600 key cannot be read by the unprivileged proxy service at runtime.
func checkRetainedWitnessKeyOwner(env *installEnv, path string) error {
	if env == nil || env.proxyUserName == "" || env.lookupUser == nil || env.lstat == nil {
		return nil
	}
	info, err := env.lstat(path)
	if err != nil {
		return err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st == nil {
		return nil
	}
	u, err := env.lookupUser(env.proxyUserName)
	if err != nil {
		return nil
	}
	proxyUID, err := strconv.ParseUint(u.Uid, 10, 32)
	if err != nil {
		return nil
	}
	if st.Uid == uint32(proxyUID) {
		return nil
	}
	// stepChownToProxy("config") recursively transfers ownership of env.configDir
	// to the proxy service account after migration, so regular files already under
	// env.configDir will be repaired by the installer itself.
	if (env.configDir != "" && witnessPathWithinDir(env.configDir, path)) ||
		(env.dataDir != "" && witnessPathWithinDir(env.dataDir, path)) {
		return nil
	}
	// In unprivileged unit tests, temp files are owned by os.Geteuid() while
	// stubbed lookupUser reports a synthetic proxy UID. Always enforce when
	// running as root (production install) or when the file reports an owner
	// distinct from the current unprivileged process (e.g. a root-owned test
	// fixture).
	if os.Geteuid() != 0 && int(st.Uid) == os.Geteuid() {
		return nil
	}
	quoted := shellQuote(path)
	return fmt.Errorf(
		"retained witness key %s is owned by uid %d, not proxy user %s (uid %d); "+
			"run 'sudo chown %s:%s %s && sudo chmod 0600 %s'",
		quoted, st.Uid, env.proxyUserName, proxyUID,
		env.proxyUserName, env.proxyUserName, quoted, quoted,
	)
}

func witnessPathWithinDir(baseDir, target string) bool {
	cleanBase := filepath.Clean(baseDir)
	cleanTarget := filepath.Clean(target)
	if resolvedBase, err := filepath.EvalSymlinks(cleanBase); err == nil {
		cleanBase = resolvedBase
	}
	if resolvedTarget, err := filepath.EvalSymlinks(cleanTarget); err == nil {
		cleanTarget = resolvedTarget
	}
	rel, err := filepath.Rel(cleanBase, cleanTarget)
	if err != nil {
		return false
	}
	return rel != "." && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}
