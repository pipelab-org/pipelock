// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package recorder

import (
	"bufio"
	"bytes"
	"container/heap"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"unicode/utf8"

	"github.com/luckyPipewrench/pipelock/internal/verification"

	"github.com/luckyPipewrench/pipelock/internal/evidencename"
)

// Authoritative session history.
//
// The readers in this file are the ONLY directory readers that write,
// lifecycle, verification and anchoring code may use. They differ from the
// bounded display readers in query.go (QuerySession, ListSessions and their
// variants) in one way that matters: they apply no presentation budget. There
// is no directory entry ceiling, no whole-file byte ceiling and no per-file
// entry ceiling, because a budget that refuses complete valid evidence turns a
// display limit into a lifecycle outage: a receipt group that cannot close, a
// closed group that stops verifying, a successor that cannot be created.
//
// What they keep is every check that decides whether evidence is genuine:
// shard selection by parsed session equality (never a filename prefix), a
// refusal of two shards that start the same sequence, no-follow opens through
// the pinned evidence location, refusal of non-regular files, the recorder's
// 1 MiB single-entry line limit, entry version and schema validation, session
// membership of every entry, torn-tail classification, and detection of a
// shard that changed while it was read.
//
// Memory stays bounded however long the session is. Unrelated files are
// skipped as they are listed and never retained or counted. The session's own
// shard names are ordered in windows: each directory pass keeps only the
// sessionHistoryWindow smallest shard keys after the last one already
// delivered, so a session with more shards than that is walked in several
// passes rather than by holding every name at once. Entries stream one line at
// a time.
//
// A boundary test (session_history_boundary_test.go) fails if anything this
// file reaches calls a bounded display reader or names a display budget, and
// if a write, lifecycle, verification or anchoring package calls one.

// sessionHistoryWindow is how many shard names one directory pass retains. A
// session with at most this many shards is walked in a single pass.
const sessionHistoryWindow = 1024

// ErrEvidenceChanged means a read could not establish a stable snapshot.
// It is unavailable evidence, not proof of corruption or a recoverable torn tail.
var ErrEvidenceChanged = errors.New("evidence changed during read; no verdict reached")

// IsEvidenceUnavailable reports whether err means evidence could not be read
// as it stood, for an environmental reason: it changed during the read,
// access was denied, or the read failed with a transient I/O error. Such a
// result reaches no verdict. Everything else is a finding, including a
// refused file (a symlink or non-regular file where evidence belongs, which
// no-follow opens report as ELOOP or ENOTDIR) and a missing file, so a
// tampered directory is never downgraded to "no verdict".
func IsEvidenceUnavailable(err error) bool {
	if err == nil || errors.Is(err, ErrEvidenceRefused) {
		return false
	}
	if errors.Is(err, ErrEvidenceChanged) || errors.Is(err, os.ErrPermission) {
		return true
	}
	var errno syscall.Errno
	if !errors.As(err, &errno) {
		return false
	}
	switch errno {
	case syscall.EIO, syscall.EINTR, syscall.EAGAIN, syscall.ESTALE:
		return true
	}
	return false
}

// WithSessionHistorySnapshot binds multiple authoritative reads of one session
// to the same inventory. The consumer must defer verdicts and durable side
// effects until this function returns successfully. It is a consistency check,
// not an atomic filesystem snapshot.
func WithSessionHistorySnapshot(location EvidenceLocation, session string, consume func() error) error {
	if consume == nil {
		return errors.New("evidence snapshot consumer is required")
	}
	if err := validateHistorySessionID(session); err != nil {
		return err
	}
	_, _, inventory, err := scanHistoryWindow(location, session, nil, 1)
	if err != nil {
		return err
	}
	c := historyCursor{location: location, sessionID: session, inventory: &inventory}
	err = consume()
	if changed := c.checkInventory(); changed != nil {
		return changed
	}
	return err
}

// finishHistoryRead checks the snapshot even when parsing or the consumer failed.
// A concurrent change takes precedence over a verdict derived from mixed bytes.
func finishHistoryRead(file *os.File, before os.FileInfo, identity string, readErr error) error {
	if err := ensureEvidenceFileUnchanged(file, before); err != nil {
		return fmt.Errorf("%w: %s", ErrEvidenceChanged, err.Error())
	}
	after, err := file.Stat()
	if err != nil {
		return fmt.Errorf("%w: %s", ErrEvidenceChanged, err.Error())
	}
	current, err := historyHandleIdentity(file, after)
	if err != nil {
		return fmt.Errorf("%w: %s", ErrEvidenceChanged, err.Error())
	}
	if identity != current {
		return ErrEvidenceChanged
	}
	return readErr
}

// sessionHistoryDirBatch is how many directory entries are read per call.
const sessionHistoryDirBatch = 128

// SessionHistoryShard identifies one shard of an authoritative walk.
type SessionHistoryShard struct {
	// Name is the shard's base name inside the evidence location.
	Name string
	// SeqStart is the starting sequence parsed from Name.
	SeqStart uint64
	// Final reports that no later shard of the session was listed when this
	// shard was delivered.
	Final bool
	// Info binds the reader supplied by WalkSessionHistoryFiles to the
	// identity of its securely opened file.
	Info os.FileInfo
}

// SessionHistoryPrefix bounds a live session at a writer-observed JSONL line
// boundary. Later appends and shards are outside the observation. Callers must
// authenticate the resulting head against their writer observation before
// publishing a verdict or performing a durable side effect.
type SessionHistoryPrefix struct {
	File string
	End  int64
}

// WalkSessionHistoryPrefix walks all entries through prefix, with the same
// parsing and secure-open rules as WalkSessionHistory. Closed shards must stay
// unchanged; the observed shard may grow, but may not shrink or be replaced.
// Memory remains bounded by sessionHistoryWindow, independent of shard count.
func WalkSessionHistoryPrefix(dir, sessionID string, prefix SessionHistoryPrefix, consume func(Entry) error) error {
	location, err := ResolveEvidenceLocation(dir, "")
	if err != nil {
		return fmt.Errorf("resolve evidence location: %w", err)
	}
	return WalkSessionHistoryPrefixResolved(location, sessionID, prefix, consume)
}

// WalkSessionHistoryPrefixResolved is WalkSessionHistoryPrefix at an already
// resolved evidence location. Any error invalidates all delivered entries.
func WalkSessionHistoryPrefixResolved(location EvidenceLocation, sessionID string, prefix SessionHistoryPrefix, consume func(Entry) error) error {
	if err := validateHistorySessionID(sessionID); err != nil {
		return err
	}
	parsed, seq, ok := evidencename.Parse(prefix.File)
	if !ok || parsed != sessionID || prefix.File != filepath.Base(prefix.File) || prefix.End < 0 {
		return fmt.Errorf("%w: invalid writer-observed session prefix", ErrEvidenceRefused)
	}
	if consume == nil {
		return errors.New("entry consumer is required")
	}
	bound := historyPrefixBound{historyKey: historyKey{name: prefix.File, seq: seq}, end: prefix.End}
	c := historyCursor{location: location, sessionID: sessionID, window: sessionHistoryWindow, prefix: &bound}
	for {
		shard, found, err := c.next()
		if err != nil {
			return prefixHistoryError(err)
		}
		if !found {
			return prefixHistoryError(c.checkInventory())
		}
		if shard.Name == prefix.File {
			err = walkHistoryPrefixShard(location, sessionID, prefix, consume)
		} else {
			err = walkHistoryShardEntries(location, shard.Name, sessionID, consume)
		}
		if err != nil {
			if changed := c.checkInventory(); changed != nil {
				return prefixHistoryError(changed)
			}
			return prefixHistoryError(err)
		}
	}
}

// A writer-owned prefix never legitimately shrinks or changes membership.
// Keep transient I/O failures unavailable, but classify those changes as
// refusals rather than downgrading them to environmental uncertainty.
func prefixHistoryError(err error) error {
	if errors.Is(err, ErrEvidenceChanged) || errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("%w: %w", ErrEvidenceRefused, err)
	}
	return err
}

func walkHistoryPrefixShard(location EvidenceLocation, sessionID string, prefix SessionHistoryPrefix, consume func(Entry) error) error {
	file, before, err := openEvidenceLocationFile(location, prefix.File)
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()
	if before.Size() < prefix.End {
		return fmt.Errorf("%w: observed evidence file is shorter than its prefix", ErrEvidenceRefused)
	}
	err = walkHistoryEntries(io.NewSectionReader(file, 0, prefix.End), filepath.Join(location.Dir, prefix.File), sessionID, consume)
	after, statErr := file.Stat()
	if statErr != nil {
		return statErr
	}
	// Both stats refer to the open handle; the cursor inventory checks identity.
	if after.Size() < prefix.End {
		return fmt.Errorf("%w: observed evidence file shrank", ErrEvidenceRefused)
	}
	return err
}

// WalkSessionHistory resolves dir and walks one session's complete history.
// See WalkSessionHistoryResolved.
func WalkSessionHistory(dir, sessionID string, consume func(Entry) error, modes ...EvidenceReadMode) error {
	location, err := ResolveEvidenceLocation(dir, "", modes...)
	if err != nil {
		return fmt.Errorf("resolve evidence location: %w", err)
	}
	return WalkSessionHistoryResolved(location, sessionID, consume)
}

// WalkSessionHistoryWithOptions is the cancellable startup history walk. It
// preserves the authoritative shard selection and reader checks.
func WalkSessionHistoryWithOptions(dir, sessionID string, options verification.Options, consume func(Entry) error) error {
	location, err := ResolveEvidenceLocation(dir, "")
	if err != nil {
		return fmt.Errorf("resolve evidence location: %w", err)
	}
	if err := options.Check(); err != nil {
		return err
	}
	return walkSessionHistoryShards(location, sessionID, sessionHistoryWindow, func(shard SessionHistoryShard) error {
		return walkStartupShard(location, shard, sessionID, options, consume)
	})
}

func walkStartupShard(location EvidenceLocation, shard SessionHistoryShard, sessionID string, options verification.Options, consume func(Entry) error) error {
	err := walkHistoryShardEntriesWithOptions(location, shard.Name, sessionID, options, consume)
	if !shard.Final && errors.Is(err, ErrTornTail) {
		return fmt.Errorf("receipt group session has a torn segment: %s", shard.Name)
	}
	if err != nil {
		return fmt.Errorf("reading %s: %w", shard.Name, err)
	}
	return options.Check()
}

// SessionHistoryWalk walks one session of a WithSessionHistories batch, with
// the shard selection and reader checks of WalkSessionHistoryWithOptions.
type SessionHistoryWalk func(sessionID string, consume func(Entry) error) error

// WithSessionHistories lets consume walk many stopped sessions of one
// directory from a single listing. Walking them one at a time lists the whole
// directory for each session, so the cost grows with sessions times files.
//
// The listing is repeated after consume returns, and a session that changed in
// between takes precedence over consume's own error. As with
// WithSessionHistorySnapshot, consume must defer verdicts and durable side
// effects until this function returns successfully. Every named session must
// already have no writer: one that is still growing reads as changed evidence.
//
// Shard names of the named sessions are held in memory for the whole batch.
func WithSessionHistories(dir string, sessionIDs []string, options verification.Options, consume func(SessionHistoryWalk) error) error {
	if consume == nil {
		return errors.New("session history consumer is required")
	}
	wanted := make(map[string]bool, len(sessionIDs))
	for _, id := range sessionIDs {
		if err := validateHistorySessionID(id); err != nil {
			return err
		}
		wanted[id] = true
	}
	// A process recording into this directory already checked every shard in it
	// and still holds the lock that keeps the format from changing. The reader
	// below checks the records of the sessions it opens. Native runs are opened
	// by the verifier that needs them, not by this search.
	var scope evidenceScanScope
	if evidencePathFormatHeld(dir) {
		scope = evidenceScanScope{nativeRunsOpaque: true, settled: func(name string) bool {
			_, _, ok := evidencename.Parse(name)
			return ok
		}}
	}
	location, err := resolveEvidenceLocationScoped(dir, "", scope)
	if err != nil {
		return fmt.Errorf("resolve evidence location: %w", err)
	}
	if err := options.Check(); err != nil {
		return err
	}
	before, err := listSessionHistories(location, wanted, scope.settled)
	if err != nil {
		return fmt.Errorf("reading evidence directory: %w", err)
	}
	err = consume(func(sessionID string, visit func(Entry) error) error {
		if !wanted[sessionID] {
			return fmt.Errorf("evidence session %q is not part of this batch", sessionID)
		}
		if visit == nil {
			return errors.New("session entry consumer is required")
		}
		return before.walk(location, sessionID, options, visit)
	})
	if errors.Is(err, ErrEvidenceChanged) {
		return err
	}
	after, listErr := listSessionHistories(location, wanted, scope.settled)
	if errors.Is(listErr, ErrLegacyEvidenceFormat) {
		return listErr
	}
	if listErr != nil {
		return fmt.Errorf("%w: rechecking evidence directory: %s", ErrEvidenceChanged, listErr.Error())
	}
	if changed := before.unchanged(after); changed != nil {
		return changed
	}
	return err
}

// sessionHistories is one listing of a batch: each session's ordered shards
// and the inventory that binds them to the files seen.
type sessionHistories struct {
	directory os.FileInfo
	sessions  map[string]*listedSessionHistory
}

type listedSessionHistory struct {
	shards    []historyKey
	inventory historyInventory
}

func listSessionHistories(location EvidenceLocation, wanted map[string]bool, settled func(name string) bool) (sessionHistories, error) {
	list := sessionHistories{sessions: make(map[string]*listedSessionHistory, len(wanted))}
	var err error
	list.directory, err = eachHistoryShard(location, settled, func(de os.DirEntry, sessionID string, seq uint64) error {
		if !wanted[sessionID] {
			return nil
		}
		info, err := historyShardInfo(de)
		if err != nil {
			return err
		}
		identity, err := historyFileIdentity(location, de.Name(), info)
		if err != nil {
			return err
		}
		session := list.sessions[sessionID]
		if session == nil {
			session = &listedSessionHistory{}
			list.sessions[sessionID] = session
		}
		session.shards = append(session.shards, historyKey{name: de.Name(), seq: seq})
		session.inventory.add(de.Name(), info, identity)
		return nil
	})
	if err != nil {
		return sessionHistories{}, err
	}
	for _, session := range list.sessions {
		slices.SortFunc(session.shards, compareHistoryKeys)
	}
	return list, nil
}

func (s sessionHistories) walk(location EvidenceLocation, sessionID string, options verification.Options, consume func(Entry) error) error {
	session := s.sessions[sessionID]
	if session == nil {
		return nil
	}
	names := make([]string, len(session.shards))
	for i, k := range session.shards {
		names[i] = k.name
	}
	if err := evidencename.CheckNoDuplicateSeqStart(names); err != nil {
		return err
	}
	for i, k := range session.shards {
		shard := SessionHistoryShard{Name: k.name, SeqStart: k.seq, Final: i == len(session.shards)-1}
		if err := walkStartupShard(location, shard, sessionID, options, consume); err != nil {
			return err
		}
	}
	return nil
}

func (s sessionHistories) unchanged(after sessionHistories) error {
	same := os.SameFile(s.directory, after.directory) && len(s.sessions) == len(after.sessions)
	for id, session := range s.sessions {
		now := after.sessions[id]
		same = same && now != nil && session.inventory.count == now.inventory.count && session.inventory.digest == now.inventory.digest
	}
	if !same {
		return fmt.Errorf("%w: evidence session inventory changed during read", ErrEvidenceChanged)
	}
	return nil
}

// WalkHistorySessions visits every session in an evidence directory in name
// order without a display budget or an unbounded filename slice. Errors
// invalidate the walk, including a changed evidence inventory.
func WalkHistorySessions(dir string, consume func(string) error) error {
	if consume == nil {
		return errors.New("session consumer is required")
	}
	location, err := ResolveEvidenceLocation(dir, "")
	if err != nil {
		return fmt.Errorf("resolve evidence location: %w", err)
	}
	c := historyCursor{location: location}
	for {
		keys, more, inventory, err := scanHistoryWindow(location, "", c.after, sessionHistoryWindow)
		if err != nil {
			return err
		}
		if err := c.acceptInventory(inventory); err != nil {
			return err
		}
		for _, key := range keys {
			if err := consume(key.name); err != nil {
				if changed := c.checkInventory(); changed != nil {
					return changed
				}
				return err
			}
		}
		if len(keys) > 0 {
			last := keys[len(keys)-1]
			c.after = &last
		}
		if !more {
			return c.checkInventory()
		}
	}
}

// WalkSessionHistoryResolved delivers every entry of sessionID, in chain order
// across all of its shards, to consume. It is the authoritative counterpart
// of the bounded display readers: it never truncates and never refuses
// evidence for its size, and unrelated files in the directory do not affect
// it. Any returned error invalidates the whole walk, because consume may
// already have seen entries before the failure.
//
// A torn final write in the last shard returns an error wrapping
// ErrTornTail after every complete entry before it was delivered. A torn
// shard followed by a later shard is refused outright, because the later
// shard may hold authenticated entries a caller must not treat as missing.
func WalkSessionHistoryResolved(location EvidenceLocation, sessionID string, consume func(Entry) error) error {
	if consume == nil {
		return errors.New("session entry consumer is required")
	}
	return walkSessionHistoryEntries(location, sessionID, sessionHistoryWindow, consume)
}

func walkSessionHistoryEntries(location EvidenceLocation, sessionID string, window int, consume func(Entry) error) error {
	return walkSessionHistoryShards(location, sessionID, window, func(shard SessionHistoryShard) error {
		err := walkHistoryShardEntries(location, shard.Name, sessionID, consume)
		if err == nil {
			return nil
		}
		if !shard.Final && errors.Is(err, ErrTornTail) {
			// A later segment may contain authenticated entries. Never let a
			// caller treat this stopped walk as a recoverable final write.
			return fmt.Errorf("receipt group session has a torn segment: %s", shard.Name)
		}
		return fmt.Errorf("reading %s: %w", shard.Name, err)
	})
}

// WalkSessionHistoryFiles delivers each of sessionID's shards, in chain
// order, as a reader over exactly the bytes present when the shard was
// opened. It is for verifiers that parse recorder lines themselves; they get
// the same shard selection, ordering, secure opens and change detection as
// WalkSessionHistoryResolved, and no size budget. The shard is refused after
// consume returns if it changed while it was read. Any returned error
// invalidates the whole walk.
func WalkSessionHistoryFiles(location EvidenceLocation, sessionID string, consume func(SessionHistoryShard, io.Reader) error) error {
	if consume == nil {
		return errors.New("session shard consumer is required")
	}
	return walkSessionHistoryShards(location, sessionID, sessionHistoryWindow, func(shard SessionHistoryShard) error {
		if err := readHistoryShard(location, shard, consume); err != nil {
			return fmt.Errorf("reading %s: %w", shard.Name, err)
		}
		return nil
	})
}

func readHistoryShard(location EvidenceLocation, shard SessionHistoryShard, consume func(SessionHistoryShard, io.Reader) error) error {
	file, before, err := openEvidenceLocationFile(location, shard.Name)
	if err != nil {
		return fmt.Errorf("opening evidence file: %w", err)
	}
	defer func() { _ = file.Close() }()
	identity, err := historyHandleIdentity(file, before)
	if err != nil {
		return err
	}
	shard.Info = before
	err = consume(shard, io.NewSectionReader(file, 0, before.Size()))
	return finishHistoryRead(file, before, identity, err)
}

// walkHistoryShardEntries streams one shard's entries through the pinned
// location and refuses the shard if it changed while it was read.
func walkHistoryShardEntries(location EvidenceLocation, name, sessionID string, consume func(Entry) error) error {
	return walkHistoryShardEntriesWithOptions(location, name, sessionID, verification.Options{}, consume)
}

func walkHistoryShardEntriesWithOptions(location EvidenceLocation, name, sessionID string, options verification.Options, consume func(Entry) error) error {
	file, before, err := openEvidenceLocationFile(location, name)
	if err != nil {
		return fmt.Errorf("opening evidence file: %w", err)
	}
	defer func() { _ = file.Close() }()
	identity, err := historyHandleIdentity(file, before)
	if err != nil {
		return err
	}
	err = walkHistoryEntries(&historyProgressReader{Reader: io.NewSectionReader(file, 0, before.Size()), options: options, session: sessionID}, filepath.Join(location.Dir, name), sessionID, consume)
	err = finishHistoryRead(file, before, identity, err)
	if err != nil {
		if errors.Is(err, ErrEvidenceRefused) {
			// A membership refusal names the evidence, not the read; every
			// session reader reports it in this shape.
			return err
		}
		return fmt.Errorf("reading evidence file: %w", err)
	}
	return nil
}

// walkHistoryEntries parses one shard line by line. Its only size limit is
// the recorder's per-entry line limit, which is a format rule, not a budget.
func walkHistoryEntries(input io.Reader, path, sessionID string, consume func(Entry) error) error {
	reader := bufio.NewReader(input)
	line := make([]byte, 0, 4096)
	var bytesRead int64
	lineNum := 1
	for {
		fragment, readErr := reader.ReadSlice('\n')
		bytesRead += int64(len(fragment))
		if len(line)+len(fragment) > maxEntryWireLineBytes {
			return fmt.Errorf("line %d: exceeds %d-byte recorder entry limit", lineNum, MaxEntryLineBytes)
		}
		line = append(line, fragment...)
		if errors.Is(readErr, bufio.ErrBufferFull) {
			continue
		}
		if readErr != nil && !errors.Is(readErr, io.EOF) {
			return fmt.Errorf("scanning evidence entries: %w", readErr)
		}
		complete := len(line) > 0 && line[len(line)-1] == '\n'
		if !complete && len(line) > 0 {
			// Reader verdicts never authenticate an unterminated record. Writer
			// recovery separately validates complete JSON before classifying it.
			boundary := bytesRead - int64(len(line))
			return &TornTailError{Path: path, Offset: boundary, LastGoodOffset: boundary}
		}
		if len(line) > 0 {
			payload := bytes.TrimSuffix(line, []byte{'\n'})
			payload = bytes.TrimSuffix(payload, []byte{'\r'})
			if len(payload) > MaxEntryLineBytes {
				return fmt.Errorf("line %d: exceeds %d-byte recorder entry limit", lineNum, MaxEntryLineBytes)
			}
			if TrimEntryLine(string(payload)) != "" {
				entry, err := ParseEntryLine(payload)
				if err != nil {
					return fmt.Errorf("line %d: parsing entry: %w", lineNum, err)
				}
				if !acceptedEntryVersions[entry.Version] {
					return fmt.Errorf("line %d: unsupported entry version %d (accepted: 1, 2, 3)", lineNum, entry.Version)
				}
				if err := ValidateEntrySchema(entry); err != nil {
					return fmt.Errorf("line %d: %w", lineNum, err)
				}
				if entry.SessionID != sessionID {
					return entrySessionError(entry, sessionID)
				}
				if err := consume(entry); err != nil {
					return err
				}
			}
		}
		lineNum++
		line = line[:0]
		if errors.Is(readErr, io.EOF) {
			return nil
		}
	}
}

// WalkHistoryEntriesFromReader parses every recorder entry in r and delivers
// it to consume. It applies the recorder's per-entry line limit and the same
// parsing, version and schema checks as every reader, and no aggregate byte or
// entry budget. When r is an *os.File, an unterminated final record is refused
// as ErrTornTail before any entry is delivered.
func WalkHistoryEntriesFromReader(r io.Reader, consume func(Entry) error) error {
	if consume == nil {
		return errors.New("entry consumer is required")
	}
	if file, ok := r.(*os.File); ok {
		before, err := file.Stat()
		if err != nil {
			return err
		}
		identity, err := historyHandleIdentity(file, before)
		if err != nil {
			return err
		}
		if err := inspectJSONLTail(file, before, file.Name(), evidenceTailValidator(nil)); err != nil {
			return finishHistoryRead(file, before, identity, err)
		}
		_, _, err = walkEntriesFromReader(io.NewSectionReader(file, 0, before.Size()), entryReadLimits{}, consume)
		return finishHistoryRead(file, before, identity, err)
	}
	_, _, err := walkEntriesFromReader(r, entryReadLimits{}, consume)
	return err
}

// ReadHistoryEntries reads every entry of one recorder file with no aggregate
// budget, for callers that need the whole file at once. Memory is the
// caller's to bound: prefer WalkHistoryEntriesFromReader or WalkEvidenceFile.
func ReadHistoryEntries(path string) ([]Entry, error) {
	var entries []Entry
	_, err := WalkEvidenceFile(path, nil, func(e Entry) error {
		entries = append(entries, e)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return entries, nil
}

// ReadHistoryEntriesFromReader is ReadHistoryEntries over r, for evidence a
// caller already holds. The caller bounds what r can supply.
func ReadHistoryEntriesFromReader(r io.Reader) ([]Entry, error) {
	var entries []Entry
	if err := WalkHistoryEntriesFromReader(r, func(e Entry) error {
		entries = append(entries, e)
		return nil
	}); err != nil {
		return nil, err
	}
	return entries, nil
}

// EvidenceFileReadError adds file context to an error returned by the
// evidence reader. Callers that supply their own context can unwrap it.
type EvidenceFileReadError struct {
	err error
}

func (e *EvidenceFileReadError) Error() string { return "reading evidence file: " + e.err.Error() }
func (e *EvidenceFileReadError) Unwrap() error { return e.err }

// WalkEvidenceFile walks one recorder file through the evidence readers'
// secured open: it refuses a symlinked or non-regular file, refuses a torn
// final write, reads only the bytes present when the file was opened, and
// fails if the file changed during the walk. It applies the per-entry line
// limit and no aggregate budget. When raw is non-nil, every byte the walk
// reads is written to it, so a caller can bind a later read of the same file
// to the exact bytes this one verified. It returns the file identity observed
// at open.
func WalkEvidenceFile(path string, raw io.Writer, consume func(Entry) error) (os.FileInfo, error) {
	if err := evidencename.RefuseReceiptName(path); err != nil {
		return nil, err
	}
	if info, err := os.Lstat(filepath.Clean(path)); err == nil && !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: evidence file is symlinked or non-regular", ErrEvidenceRefused)
	}
	file, info, err := OpenEvidenceFile(path)
	if err != nil {
		return nil, fmt.Errorf("opening evidence file: %w", err)
	}
	defer func() { _ = file.Close() }()
	identity, err := historyHandleIdentity(file, info)
	if err != nil {
		return nil, err
	}
	if err := inspectJSONLTail(file, info, file.Name(), evidenceTailValidator(nil)); err != nil {
		return nil, finishHistoryPathRead(file, info, identity, &EvidenceFileReadError{err: err})
	}
	var src io.Reader = io.NewSectionReader(file, 0, info.Size())
	if raw != nil {
		src = io.TeeReader(src, raw)
	}
	_, bytesRead, err := walkEntriesFromReader(src, entryReadLimits{}, consume)
	err = finishHistoryPathRead(file, info, identity, err)
	if err != nil {
		return nil, &EvidenceFileReadError{err: err}
	}
	if bytesRead != info.Size() {
		return nil, fmt.Errorf("reading evidence file: read %d of %d bytes", bytesRead, info.Size())
	}
	if err := ensureEvidenceFileUnchanged(file, info); err != nil {
		return nil, err
	}
	return info, nil
}

// validateHistorySessionID refuses a session ID that cannot name a shard.
// Selection compares the parsed name for equality, so a path separator would
// never match; refusing it names the mistake instead of returning nothing.
func validateHistorySessionID(sessionID string) error {
	switch {
	case sessionID == "", sessionID == ".", sessionID == "..":
		return fmt.Errorf("invalid evidence session id %q", sessionID)
	case strings.ContainsAny(sessionID, `/\`):
		return fmt.Errorf("evidence session id %q contains a path separator", sessionID)
	case !utf8.ValidString(sessionID):
		return errors.New("evidence session id is not valid UTF-8")
	}
	return nil
}

// walkSessionHistoryShards visits sessionID's shards in (sequence start,
// name) order. It holds at most window+1 shard names at a time.
func walkSessionHistoryShards(location EvidenceLocation, sessionID string, window int, visit func(SessionHistoryShard) error) error {
	if err := validateHistorySessionID(sessionID); err != nil {
		return err
	}
	if window <= 0 {
		return errors.New("session history window must be positive")
	}
	c := historyCursor{location: location, sessionID: sessionID, window: window}
	for {
		shard, ok, err := c.next()
		if err != nil {
			return err
		}
		if !ok {
			// The final callback may change membership after the last listing.
			// Recheck even a one-window walk before reporting completion.
			return c.checkInventory()
		}
		if err := visit(shard); err != nil {
			if errors.Is(err, ErrEvidenceChanged) {
				return err
			}
			if changed := c.checkInventory(); changed != nil {
				return changed
			}
			return err
		}
	}
}

// historyKey orders shards the way every evidence reader does: by parsed
// sequence start, then by name, so ties never fall to directory order.
type historyKey struct {
	name string
	seq  uint64
}

type historyPrefixBound struct {
	historyKey
	end int64
}

func (k historyKey) less(o historyKey) bool {
	if k.seq != o.seq {
		return k.seq < o.seq
	}
	return k.name < o.name
}

// historyCursor yields shards in order, one directory pass per window.
type historyCursor struct {
	location  EvidenceLocation
	sessionID string
	window    int

	queue     []historyKey
	more      bool
	after     *historyKey // greatest key fetched so far
	started   bool
	inventory *historyInventory
	prefix    *historyPrefixBound
}

func (c *historyCursor) next() (SessionHistoryShard, bool, error) {
	if !c.started {
		c.started = true
		if err := c.fill(); err != nil {
			return SessionHistoryShard{}, false, err
		}
	}
	if len(c.queue) == 0 {
		return SessionHistoryShard{}, false, nil
	}
	// Look ahead before delivering the last queued shard so its Final flag is
	// known: a torn shard is recoverable only when nothing follows it.
	if len(c.queue) == 1 && c.more {
		if err := c.fill(); err != nil {
			return SessionHistoryShard{}, false, err
		}
	}
	k := c.queue[0]
	c.queue = c.queue[1:]
	return SessionHistoryShard{Name: k.name, SeqStart: k.seq, Final: len(c.queue) == 0 && !c.more}, true, nil
}

// fill lists the directory once and appends the window smallest shard keys
// after c.after. Duplicate sequence starts are refused before any shard of
// the new window is delivered, including a duplicate of the previous window's
// last shard.
func (c *historyCursor) fill() error {
	keys, more, inventory, err := scanHistoryWindowBound(c.location, c.sessionID, c.after, c.window, c.prefix)
	if err != nil {
		if c.inventory != nil && c.prefix == nil {
			return fmt.Errorf("%w: reading evidence directory: %s", ErrEvidenceChanged, err.Error())
		}
		return fmt.Errorf("reading evidence directory: %w", err)
	}
	if err := c.acceptInventory(inventory); err != nil {
		return err
	}
	names := make([]string, 0, len(keys)+1)
	if c.after != nil {
		names = append(names, c.after.name)
	}
	for _, k := range keys {
		names = append(names, k.name)
	}
	if err := evidencename.CheckNoDuplicateSeqStart(names); err != nil {
		return err
	}
	c.queue = append(c.queue, keys...)
	c.more = more
	if len(keys) > 0 {
		last := keys[len(keys)-1]
		c.after = &last
	}
	return nil
}

// historyInventory binds successive ordering passes to the same directory
// and selected shard set without retaining every filename. The digest is an
// order-independent sum of SHA-256 hashes of names and file metadata. Only
// the selected session contributes; unrelated files cannot change it.
type historyInventory struct {
	directory os.FileInfo
	digest    [sha256.Size]byte
	count     uint64
}

func (s *historyInventory) add(name string, info os.FileInfo, identity string) {
	s.addMetadata(fmt.Sprintf("%s\x00%s\x00%d\x00%d\x00%s", name, identity, info.Size(), info.Mode(), info.ModTime().UTC().Format("2006-01-02T15:04:05.999999999Z")))
}

func (s *historyInventory) addMetadata(metadata string) {
	h := sha256.Sum256([]byte(metadata))
	carry := uint16(0)
	for i := len(h) - 1; i >= 0; i-- {
		n := uint16(s.digest[i]) + uint16(h[i]) + carry
		s.digest[i] = byte(n & 0xff)
		carry = n >> 8
	}
	s.count++
}

func (c *historyCursor) acceptInventory(inventory historyInventory) error {
	if c.inventory == nil {
		c.inventory = &inventory
		return nil
	}
	if !os.SameFile(c.inventory.directory, inventory.directory) || c.inventory.count != inventory.count || c.inventory.digest != inventory.digest {
		return fmt.Errorf("%w: evidence session inventory changed during read", ErrEvidenceChanged)
	}
	return nil
}

func (c *historyCursor) checkInventory() error {
	_, _, inventory, err := scanHistoryWindowBound(c.location, c.sessionID, c.after, 1, c.prefix)
	if err != nil {
		if c.prefix != nil || errors.Is(err, ErrLegacyEvidenceFormat) {
			return err
		}
		return fmt.Errorf("%w: rechecking evidence directory: %s", ErrEvidenceChanged, err.Error())
	}
	return c.acceptInventory(inventory)
}

// scanHistoryWindow returns, in order, the window smallest shard keys of
// sessionID strictly greater than after, and whether more such shards exist.
// Entries of other sessions, sidecars and unrelated files are skipped as they
// are read and never retained.
func scanHistoryWindow(location EvidenceLocation, sessionID string, after *historyKey, window int) ([]historyKey, bool, historyInventory, error) {
	return scanHistoryWindowBound(location, sessionID, after, window, nil)
}

func scanHistoryWindowBound(location EvidenceLocation, sessionID string, after *historyKey, window int, prefix *historyPrefixBound) ([]historyKey, bool, historyInventory, error) {
	var inventory historyInventory
	h := make(historyMaxHeap, 0, min(window, sessionHistoryDirBatch))
	retained := make(map[string]bool)
	more := false
	foundPrefix := false
	directory, err := eachHistoryShard(location, nil, func(de os.DirEntry, parsed string, seq uint64) error {
		if sessionID != "" && parsed != sessionID {
			return nil
		}
		name := de.Name()
		k := historyKey{name: name, seq: seq}
		if prefix != nil && k.seq > prefix.seq {
			return nil
		}
		info, err := historyShardInfo(de)
		if err != nil {
			return err
		}
		if prefix != nil && name == prefix.name {
			foundPrefix = true
			if info.Size() < prefix.end {
				return fmt.Errorf("%w: observed evidence file is shorter than its prefix", ErrEvidenceRefused)
			}
			identity, err := historyStableFileIdentity(location, name, info)
			if err != nil {
				return err
			}
			inventory.addMetadata(name + "\x00" + identity)
		} else {
			identity, err := historyFileIdentity(location, name, info)
			if err != nil {
				return err
			}
			inventory.add(name, info, identity)
		}
		if sessionID == "" {
			k = historyKey{name: parsed}
			if retained[k.name] {
				return nil
			}
		}
		if after != nil && !after.less(k) {
			return nil
		}
		switch {
		case len(h) < window:
			heap.Push(&h, k)
			retained[k.name] = true
		case k.less(h[0]):
			delete(retained, h[0].name)
			h[0] = k
			retained[k.name] = true
			heap.Fix(&h, 0)
			more = true
		default:
			more = true
		}
		return nil
	})
	inventory.directory = directory
	if err != nil {
		return nil, false, inventory, err
	}
	if prefix != nil && !foundPrefix {
		return nil, false, inventory, fmt.Errorf("%w: observed evidence file is missing", ErrEvidenceRefused)
	}
	keys := []historyKey(h)
	slices.SortFunc(keys, compareHistoryKeys)
	return keys, more, inventory, nil
}

func compareHistoryKeys(a, b historyKey) int {
	switch {
	case a.less(b):
		return -1
	case b.less(a):
		return 1
	default:
		return 0
	}
}

// eachHistoryShard makes one pass over the evidence location and delivers every
// recorder shard, in directory order, with its parsed session and sequence
// start. It refuses a directory the receipt-profile verifier claims, without
// probing the content of files settled vouches for, and
// returns the identity of the directory it read.
func eachHistoryShard(location EvidenceLocation, settled func(name string) bool, visit func(de os.DirEntry, sessionID string, seq uint64) error) (os.FileInfo, error) {
	directory, err := openEvidenceLocationDirectory(location)
	if err != nil {
		return nil, err
	}
	defer func() { _ = directory.Close() }()
	info, err := directory.Stat()
	if err != nil {
		return nil, err
	}
	for {
		batch, readErr := directory.ReadDir(sessionHistoryDirBatch)
		if err := refuseReceiptDirectoryEntriesExcept(location.Dir, batch, location.ReadMode, settled); err != nil {
			return info, err
		}
		for _, de := range batch {
			name := de.Name()
			if location.ExcludedNames[name] {
				continue
			}
			sessionID, seq, ok := evidencename.Parse(name)
			if !ok || name != filepath.Base(name) {
				continue
			}
			if err := visit(de, sessionID, seq); err != nil {
				return info, err
			}
		}
		if errors.Is(readErr, io.EOF) {
			return info, nil
		}
		if readErr != nil {
			return info, readErr
		}
	}
}

func historyShardInfo(de os.DirEntry) (os.FileInfo, error) {
	info, err := de.Info()
	if errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("%w: listed shard disappeared: %s", ErrEvidenceChanged, err.Error())
	}
	return info, err
}

// historyMaxHeap keeps the greatest retained key at the root, so a smaller
// key can replace it in O(log window).
type historyMaxHeap []historyKey

func (h historyMaxHeap) Len() int           { return len(h) }
func (h historyMaxHeap) Less(i, j int) bool { return h[j].less(h[i]) }
func (h historyMaxHeap) Swap(i, j int)      { h[i], h[j] = h[j], h[i] }
func (h *historyMaxHeap) Push(x any)        { *h = append(*h, x.(historyKey)) }
func (h *historyMaxHeap) Pop() any {
	old := *h
	k := old[len(old)-1]
	*h = old[:len(old)-1]
	return k
}

// historyProgressReader reports reads inside a large shard, rather than waiting
// for a file boundary. It owns no mutable verification state.
type historyProgressReader struct {
	io.Reader
	options   verification.Options
	session   string
	readBytes int64
}

func (r *historyProgressReader) Read(p []byte) (int, error) {
	if err := r.options.Check(); err != nil {
		return 0, err
	}
	n, err := r.Reader.Read(p)
	r.readBytes += int64(n)
	if n > 0 {
		if progressErr := r.options.Report(verification.Progress{Kind: "recorder_bytes", Session: r.session, Bytes: int64(n)}); progressErr != nil {
			return n, progressErr
		}
	}
	return n, err
}
