// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package recorder

import (
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/evidencename"
)

// QueryFilter specifies criteria for filtering evidence entries.
type QueryFilter struct {
	SessionID string
	Type      string // "request", "response", "scan", "tool_call", "hitl", "checkpoint"
	Transport string // "fetch", "forward", "connect", "websocket", "mcp-stdio", "mcp-http"
	After     time.Time
	Before    time.Time
	MinSeq    uint64
	MaxSeq    uint64
	HasMaxSeq bool // Distinguishes MaxSeq=0 from unset

	// MaxEntriesRead is a hard ceiling on parsed recorder entries for callers
	// that render evidence in an online UI. Zero uses the default per-file
	// evidence ceiling.
	MaxEntriesRead int
	// MaxDirectoryEntries is a hard ceiling on evidence directory entries read
	// before filtering to one session. Zero uses the default ceiling.
	MaxDirectoryEntries int
	// SessionFiles names the session's files when the caller has already
	// listed the directory. Empty means list it here. A caller that reads many
	// sessions would otherwise list a large directory once for each.
	SessionFiles []string
	// MaxBytesRead is a hard ceiling on recorder bytes scanned before filtering.
	// Zero uses the default per-file evidence ceiling.
	MaxBytesRead int64
}

// QueryResult holds the results of an evidence query.
type QueryResult struct {
	Entries     []Entry
	TotalFiles  int
	FilesRead   int
	EntriesRead int
	BytesRead   int64
	Truncated   bool
}

// QuerySession reads evidence files for a session and applies filters.
//
// QuerySession, QuerySessionResolved and the ListSessions family are bounded
// DISPLAY readers for the dashboard, query and list commands. They enforce a
// directory entry ceiling counted before the session is selected, a byte and
// entry budget per shard, and report truncation instead of reading on. Those
// budgets would refuse or truncate complete valid evidence, so write,
// lifecycle, verification and anchoring code must use WalkSessionHistory
// instead; a boundary test enforces that.
func QuerySession(dir, sessionID string, filter *QueryFilter) (*QueryResult, error) {
	location, err := ResolveEvidenceLocation(dir, "")
	if err != nil {
		return nil, fmt.Errorf("resolve evidence location: %w", err)
	}
	return QuerySessionResolved(location, sessionID, filter)
}

// QuerySessionResolved reads one already-resolved evidence location.
func QuerySessionResolved(location EvidenceLocation, sessionID string, filter *QueryFilter) (*QueryResult, error) {
	var entries []Entry
	result, err := walkSessionResolved(location, sessionID, filter, func(e Entry) error {
		if matchesFilter(e, filter) {
			entries = append(entries, e)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	result.Entries = entries
	return result, nil
}

func walkSessionResolved(location EvidenceLocation, sessionID string, filter *QueryFilter, consume func(Entry) error) (*QueryResult, error) {
	files, dirTruncated, err := sessionFiles(location, sessionID, filter)
	if err != nil {
		return nil, err
	}

	// Total order. sort.Slice is unstable and an unparseable trailing
	// segment yields sequence 0, so ties must not fall to directory order.
	sort.Slice(files, func(i, j int) bool {
		si, sj := extractSeqStart(files[i]), extractSeqStart(files[j])
		if si != sj {
			return si < sj
		}
		return filepath.Base(files[i]) < filepath.Base(files[j])
	})
	if err := evidencename.CheckNoDuplicateSeqStart(files); err != nil {
		return nil, err
	}

	result := &QueryResult{
		TotalFiles: len(files),
		Truncated:  dirTruncated,
	}

	for _, f := range files {
		maxEntries := MaxEvidenceReadEntries
		if filter != nil && filter.MaxEntriesRead > 0 {
			remaining := filter.MaxEntriesRead - result.EntriesRead
			if remaining <= 0 {
				result.Truncated = true
				break
			}
			maxEntries = remaining
		}
		maxBytes := MaxEvidenceReadFileBytes
		if filter != nil && filter.MaxBytesRead > 0 {
			remaining := filter.MaxBytesRead - result.BytesRead
			if remaining <= 0 {
				result.Truncated = true
				break
			}
			maxBytes = remaining
		}

		// A shard holding another session's entry is refused whole, but only
		// after the shard read itself succeeded, so a read error later in the
		// shard still wins, as it did when the shard was read before checking.
		var sessionErr error
		count, truncated, bytesRead, err := walkBoundedEntriesAtEvidenceLocation(location, f, entryReadLimits{MaxEntries: maxEntries, MaxBytes: maxBytes}, func(e Entry) error {
			if sessionErr == nil && e.SessionID != sessionID {
				sessionErr = entrySessionError(e, sessionID)
			}
			return consume(e)
		})
		if err != nil {
			return nil, fmt.Errorf("reading %s: %w", filepath.Base(f), err)
		}
		result.FilesRead++
		result.EntriesRead += count
		result.BytesRead += bytesRead
		if truncated {
			result.Truncated = true
		}

		if sessionErr != nil {
			return nil, fmt.Errorf("reading %s: %w", filepath.Base(f), sessionErr)
		}

		if result.Truncated {
			break
		}
	}

	return result, nil
}

// sessionFiles names the files of one session, and reports whether the listing
// stopped at its ceiling.
func sessionFiles(location EvidenceLocation, sessionID string, filter *QueryFilter) ([]string, bool, error) {
	var names []string
	truncated := false
	if filter != nil && len(filter.SessionFiles) > 0 {
		names = filter.SessionFiles
	} else {
		entries, limited, err := readEvidenceLocationDirectoryEntries(location, maxDirectoryEntries(filter))
		if err != nil {
			return nil, false, fmt.Errorf("reading evidence directory: %w", err)
		}
		truncated = limited
		for _, entry := range entries {
			if !entry.IsDir() {
				names = append(names, entry.Name())
			}
		}
	}
	var files []string
	for _, name := range names {
		if id, ok := evidenceFileSessionID(name); ok && id == sessionID {
			files = append(files, name)
		}
	}
	return files, truncated, nil
}

// ListSessions returns the unique session IDs found in evidence files.
func ListSessions(dir string) ([]string, error) {
	return ListSessionsBounded(dir, MaxEvidenceReadDirectoryEntries)
}

type SessionListResult struct {
	Sessions  []string
	Truncated bool
}

// ListSessionsBounded returns unique session IDs with a ceiling on selected
// directory entries. All names are screened for receipt profiles. Zero means
// an unbounded result.
func ListSessionsBounded(dir string, maxEntries int) ([]string, error) {
	result, err := ListSessionsBoundedResult(dir, maxEntries)
	if err != nil {
		return nil, err
	}
	if result.Truncated {
		return nil, fmt.Errorf("%w: evidence directory exceeds %d entries", ErrEvidenceReadLimitExceeded, maxEntries)
	}
	return result.Sessions, nil
}

// ListSessionsBoundedResult returns unique session IDs and an explicit
// truncation signal when the directory-entry ceiling is reached. Zero means
// unbounded.
func ListSessionsBoundedResult(dir string, maxEntries int) (SessionListResult, error) {
	location, err := ResolveEvidenceLocation(dir, "")
	if err != nil {
		return SessionListResult{}, fmt.Errorf("resolve evidence location: %w", err)
	}
	return ListSessionsBoundedResultResolved(location, maxEntries)
}

// ListSessionsBoundedResultResolved lists sessions in one already-resolved evidence location.
func ListSessionsBoundedResultResolved(location EvidenceLocation, maxEntries int) (SessionListResult, error) {
	dirEntries, truncated, err := readEvidenceLocationDirectoryEntries(location, maxEntries)
	if err != nil {
		return SessionListResult{}, fmt.Errorf("reading evidence directory: %w", err)
	}

	seen := make(map[string]struct{})
	for _, de := range dirEntries {
		if de.IsDir() {
			continue
		}
		name := de.Name()
		sessionID, ok := evidenceFileSessionID(name)
		if !ok {
			continue
		}
		if sessionID != "" {
			seen[sessionID] = struct{}{}
		}
	}

	sessions := make([]string, 0, len(seen))
	for s := range seen {
		sessions = append(sessions, s)
	}
	sort.Strings(sessions)
	return SessionListResult{Sessions: sessions, Truncated: truncated}, nil
}

func maxDirectoryEntries(filter *QueryFilter) int {
	if filter != nil && filter.MaxDirectoryEntries > 0 {
		return filter.MaxDirectoryEntries
	}
	return MaxEvidenceReadDirectoryEntries
}

func readDirectoryEntries(dir string, maxEntries int) ([]os.DirEntry, bool, error) {
	if maxEntries <= 0 {
		entries, err := os.ReadDir(dir)
		return entries, false, err
	}
	directory, err := os.Open(filepath.Clean(dir))
	if err != nil {
		return nil, false, err
	}
	defer func() { _ = directory.Close() }()
	// maxEntries+1 would overflow to a negative value at math.MaxInt, and a
	// non-positive count makes ReadDir read the whole directory unbounded.
	readLimit := maxEntries
	if readLimit < math.MaxInt {
		readLimit++
	}
	entries, err := directory.ReadDir(readLimit)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, false, err
	}
	if len(entries) > maxEntries {
		return entries[:maxEntries], true, nil
	}
	return entries, false, nil
}

func evidenceFileSessionID(name string) (string, bool) {
	sessionID, _, ok := ParseEvidenceFilename(name)
	return sessionID, ok
}

// ParseEvidenceFilename splits an evidence shard filename into its session ID
// and starting sequence.
//
// It delegates to evidencename.Parse, which is the single definition shared
// with the contract verifier. Callers MUST compare the returned sessionID for
// equality rather than prefix-testing the filename; see that package for why.
func ParseEvidenceFilename(name string) (sessionID string, seqStart uint64, ok bool) {
	return evidencename.Parse(name)
}

// Names of the files the recorder and the receipt chain keep inside an
// evidence directory besides the JSONL shards themselves. The chain-link and
// anchor-state names are owned by the receipt and anchor packages, which this
// package cannot import; parity tests in those packages fail if their names
// stop being recognized here.
const (
	// RunWriterLockPrefix and RunWriterLockSuffix frame a run's lifetime lock.
	RunWriterLockPrefix = "writer-"
	RunWriterLockSuffix = ".lock"

	chainLinkPrefix     = "chain-link-"
	chainLinkSuffix     = ".json"
	anchorStateMarker   = "anchor-state.json"
	rawEscrowSuffix     = ".raw.enc"
	rawEscrowNamePrefix = "evidence-"
	rawEscrowNameMarker = "-raw-"
)

// IsRecorderOwnedFile reports whether name is a file the recorder or the
// receipt chain writes into an evidence directory: a JSONL shard, a raw-escrow
// sidecar, a restart continuity link, a run's lifetime writer lock, the
// anchor-state marker, a receipt-profile stream ("*.receipt-vN.jsonl", every
// version, as the v3 claim rule does), or a v3 cutover inventory.
//
// A command that writes its own output into or beside an evidence directory
// must refuse every one of these, because an atomic replace destroys evidence
// another process wrote. It exists as ONE definition so the next file the
// recorder learns to write is protected by adding it here, rather than by
// finding every guard that listed the old names.
func IsRecorderOwnedFile(name string) bool {
	if _, _, ok := ParseEvidenceFilename(name); ok {
		return true
	}
	if evidencename.ClaimsReceiptName(name) {
		return true
	}
	if _, ok := evidencename.CutoverInventoryHash(name); ok {
		return true
	}
	switch {
	case strings.HasPrefix(name, rawEscrowNamePrefix) && strings.Contains(name, rawEscrowNameMarker) && strings.HasSuffix(name, rawEscrowSuffix):
		return true
	case strings.HasPrefix(name, chainLinkPrefix) && strings.HasSuffix(name, chainLinkSuffix):
		return true
	case strings.HasPrefix(name, RunWriterLockPrefix) && strings.HasSuffix(name, RunWriterLockSuffix):
		return true
	case name == anchorStateMarker:
		return true
	}
	return false
}

// extractSeqStart parses the numeric seqStart from an evidence filename.
// Returns 0 if the filename cannot be parsed.
func extractSeqStart(path string) uint64 {
	_, seqStart, ok := ParseEvidenceFilename(path)
	if !ok {
		return 0
	}
	return seqStart
}

// matchesFilter checks if an entry matches the given filter criteria.
func matchesFilter(e Entry, f *QueryFilter) bool {
	if f == nil {
		return true
	}
	if f.SessionID != "" && e.SessionID != f.SessionID {
		return false
	}
	if f.Type != "" && e.Type != f.Type {
		return false
	}
	if f.Transport != "" && e.Transport != f.Transport {
		return false
	}
	if !f.After.IsZero() && e.Timestamp.Before(f.After) {
		return false
	}
	if !f.Before.IsZero() && e.Timestamp.After(f.Before) {
		return false
	}
	if e.Sequence < f.MinSeq {
		return false
	}
	if f.HasMaxSeq && e.Sequence > f.MaxSeq {
		return false
	}
	return true
}

// CheckEntrySessions refuses entries that are not all of session. A file
// named for one session that holds another session's entries is not that
// session's evidence, whatever its hash chain says.
func CheckEntrySessions(entries []Entry, session string) error {
	for _, e := range entries {
		if e.SessionID != session {
			return entrySessionError(e, session)
		}
	}
	return nil
}

// EntrySessionError is the refusal CheckEntrySessions returns for the first
// entry of another session, for callers that check entries one at a time.
func EntrySessionError(e Entry, session string) error {
	return entrySessionError(e, session)
}

func entrySessionError(e Entry, session string) error {
	return fmt.Errorf("%w: entry seq %d session_id %q does not match requested session %q", ErrEvidenceRefused, e.Sequence, e.SessionID, session)
}
