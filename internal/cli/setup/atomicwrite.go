// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package setup

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"time"
)

func atomicWriteFile(path string, data []byte, doBackup bool) error {
	path = filepath.Clean(path)
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("stat %s: %w", path, err)
	}

	if doBackup {
		bakData, readErr := os.ReadFile(path)
		if readErr != nil {
			return fmt.Errorf("reading original for backup: %w", readErr)
		}
		// Same helper as every other installer: private mode, never follows a
		// planted symlink at the backup path.
		if writeErr := writeInstallerBackup(path, bakData); writeErr != nil {
			return writeErr
		}
	}

	tmpFile := path + ".tmp." + strconv.FormatInt(time.Now().UnixNano(), 36)
	if err := os.WriteFile(tmpFile, data, info.Mode()); err != nil {
		return fmt.Errorf("writing temp file: %w", err)
	}
	if err := os.Rename(tmpFile, path); err != nil {
		_ = os.Remove(tmpFile)
		return fmt.Errorf("atomic rename: %w", err)
	}
	return nil
}

// writeInstallerBackup writes path+".bak" with 0o600 without ever operating on
// the final path by name in more than one step. The 0o600 mode is a Unix
// contract; on Windows the file inherits its directory's ACL and Go's Chmod
// only toggles the read-only bit, so the privacy guarantee there is the
// operator's home-directory ACL, not this call. The bytes go to a private
// temporary file in the same directory and are renamed over the backup path,
// so a symlink planted there is replaced rather than followed and its target
// is never touched; a directory there makes the rename fail and the install
// stop. Inspecting the path first and then writing it would leave a window
// where the path could change between the two operations.
func writeInstallerBackup(path string, data []byte) error {
	staged, err := stageInstallerFile(path, data)
	if err != nil {
		return fmt.Errorf("backing up %s: %w", path, err)
	}
	if err := os.Rename(staged, path+".bak"); err != nil {
		_ = os.Remove(staged)
		return fmt.Errorf("placing backup %s: %w", path+".bak", err)
	}
	return nil
}

// stageInstallerFile writes data to a private temp file beside path and returns
// its name. The caller renames it into place once it is ready to publish.
func stageInstallerFile(path string, data []byte) (string, error) {
	tmp, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".tmp-*")
	if err != nil {
		return "", fmt.Errorf("creating temp file: %w", err)
	}
	err = tmp.Chmod(0o600)
	if err == nil {
		_, err = tmp.Write(data)
	}
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		_ = os.Remove(tmp.Name())
		return "", fmt.Errorf("writing temp file: %w", err)
	}
	return tmp.Name(), nil
}
