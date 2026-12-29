// Copyright 2026 Pipelab
// SPDX-License-Identifier: Apache-2.0

package v3

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/luckyPipewrench/pipelock/internal/directorysync"
)

const (
	writerTempPrefix = ".receipt-v3-tmp-"
	writerFileBytes  = 64 << 20
)

// StreamFile is a writable temporary file that can be flushed before publication.
type StreamFile interface {
	io.WriteCloser
	Name() string
	Sync() error
}

type writerStorage struct {
	createTemp func(string, string) (StreamFile, error)
	link       func(string, string) error
	rename     func(string, string) error
	remove     func(string) error
	syncDir    func(string) error
	syncFile   func(string) error
}

func localWriterStorage() writerStorage {
	return writerStorage{
		createTemp: func(dir, pattern string) (StreamFile, error) { return createWriterTemp(dir, pattern) },
		link:       os.Link,
		rename:     os.Rename,
		remove:     os.Remove,
		syncDir:    directorysync.Sync,
		syncFile:   syncWriterFile,
	}
}

// A new directory needs the same publication barrier as a new stream file.
// A failed parent flush must prevent startup even if the name is visible.
func makeWriterDirectory(path string, syncDir func(string) error) error {
	parent := filepath.Dir(path)
	if parent != path {
		if err := makeWriterDirectory(parent, syncDir); err != nil {
			return err
		}
	}
	created := false
	info, err := os.Stat(path)
	switch {
	case err == nil:
		if !info.IsDir() {
			return errors.New("receipt evidence path is not a directory")
		}
	case !errors.Is(err, fs.ErrNotExist) || parent == path:
		return err
	default:
		if err := os.Mkdir(path, 0o750); err != nil && !errors.Is(err, fs.ErrExist) {
			return err
		}
		created = true
	}
	// An existing name can be left by a failed parent flush. Confirm it
	// again before publishing into the directory on a retry.
	if parent != path {
		if err := syncWriterDirectoryParent(parent, created, syncDir); err != nil {
			return fmt.Errorf("flush parent of receipt directory: %w", err)
		}
	}
	return nil
}

func syncWriterFile(path string) error {
	file, err := openEvidence(path)
	if err != nil {
		return err
	}
	return errors.Join(syncOpenedWriterEvidence(file), file.Close())
}

func writeWriterLine(file StreamFile, line []byte) error {
	n, err := file.Write(line)
	if err != nil {
		return fmt.Errorf("append receipt record: %w", err)
	}
	if n != len(line) {
		return fmt.Errorf("append receipt record: %w", io.ErrShortWrite)
	}
	return nil
}

// Publish never removes the final name. A failed directory sync can leave
// that name visible until a power loss, but it has not confirmed the record.
func (s writerStorage) publish(dir, name string, line []byte) (StreamFile, bool, error) {
	file, err := s.createTemp(dir, writerTempPrefix)
	if err != nil {
		return nil, false, fmt.Errorf("create receipt file: %w", err)
	}
	defer func() { _ = s.remove(file.Name()) }()
	if err := writeWriterLine(file, line); err != nil {
		return nil, false, errors.Join(err, file.Close())
	}
	if err := file.Sync(); err != nil {
		return nil, false, errors.Join(fmt.Errorf("flush new receipt file: %w", err), file.Close())
	}
	if err := s.link(file.Name(), filepath.Join(dir, name)); err != nil {
		return nil, false, errors.Join(fmt.Errorf("publish receipt file: %w", err), file.Close())
	}
	if err := s.syncDir(dir); err != nil {
		return nil, true, errors.Join(fmt.Errorf("flush receipt directory after publication: %w", err), file.Close())
	}
	return file, true, nil
}

func (s writerStorage) cleanup(dir string, entries []os.DirEntry) error {
	for _, entry := range entries {
		if !entry.Type().IsRegular() || !strings.HasPrefix(entry.Name(), writerTempPrefix) {
			continue
		}
		if err := s.remove(filepath.Join(dir, entry.Name())); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("remove temporary receipt file: %w", err)
		}
	}
	return nil
}

func writerFilename(stream string, seq int64) string {
	return fmt.Sprintf("%s-%0*d%s", stream, layoutStartDigits, seq, layoutFileSuffix)
}
