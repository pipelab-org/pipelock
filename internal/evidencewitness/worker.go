// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package evidencewitness

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/atomicfile"
	"github.com/luckyPipewrench/pipelock/internal/evidencename"
	"github.com/luckyPipewrench/pipelock/internal/pqsig"
	"github.com/luckyPipewrench/pipelock/internal/securefile"
)

// Retry failures on the existing minute-scale evidence health cadence.
const retryInterval = time.Minute

// Keep failed work bounded even if a broken installation rotates indefinitely.
const maxPendingChains = 128

func Filename(format, chain string) string {
	return evidencename.ReceiptHeadWitnessFilename(format, fmt.Sprintf("%x", sha256.Sum256([]byte(chain))))
}

// ErrHistoryLost means a chain no longer reaches, or no longer matches, a
// position an existing witness already covers.
var ErrHistoryLost = errors.New("the evidence no longer matches its existing witness, which was kept")

// update holds one chain's unpublished positions. first is the earliest one seen
// since the last publication, so history that was shortened and then grew past
// the old witness is still compared at its shortest.
type update struct {
	first, latest Head
	ready         bool
}

// Worker coalesces updates by chain. It never reads evidence files and never
// signs, loads a key, logs or writes to disk in Submit.
type Worker struct {
	dir     string
	mu      sync.Mutex
	pending map[string]update
	dropped bool
	wake    chan struct{}
	stop    chan struct{}
	done    chan struct{}
	once    sync.Once
}

// Start creates the optional worker. An invalid key is a background failure
// and can be corrected in place until a valid key has been loaded.
func Start(dir, path string, report func(error)) *Worker {
	if path == "" {
		return nil
	}
	if report == nil {
		report = func(err error) { slog.Error("receipt witness unavailable", "error", err) }
	}
	w := &Worker{
		dir: dir, pending: make(map[string]update), wake: make(chan struct{}, 1),
		stop: make(chan struct{}), done: make(chan struct{}),
	}
	go w.run(dir, path, report)
	return w
}

// Submit retains the newest position. Callers serialize their observations
// with the writer's state and stop submissions before calling Close.
func (w *Worker) Submit(head Head) {
	if w == nil {
		return
	}
	name := head.Filename()
	w.mu.Lock()
	old, known := w.pending[name]
	if known || len(w.pending) < maxPendingChains {
		if !known {
			old.first = head
		}
		if !old.ready || head.Sequence > old.latest.Sequence || (head.Sequence == old.latest.Sequence && old.latest.State == Prefix) {
			old.latest, old.ready = head, true
		}
		w.pending[name] = old
	} else {
		w.dropped = true
	}
	w.mu.Unlock()
	select {
	case w.wake <- struct{}{}:
	default:
	}
}

// Observe records where a chain ends on disk when a writer resumes it. It
// publishes nothing. If an earlier witness covers more than that, the next
// submission for the chain is refused.
func (w *Worker) Observe(head Head) {
	if w == nil {
		return
	}
	name := head.Filename()
	if _, err := os.Lstat(filepath.Join(w.dir, name)); errors.Is(err, fs.ErrNotExist) {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if _, known := w.pending[name]; known {
		return
	}
	if len(w.pending) >= maxPendingChains {
		w.dropped = true
		return
	}
	w.pending[name] = update{first: head}
}

// Close drains the final positions and reports failures separately from
// receipt durability. It is safe to call more than once.
func (w *Worker) Close() {
	if w == nil {
		return
	}
	w.once.Do(func() { close(w.stop) })
	<-w.done
}

func (w *Worker) run(dir, path string, report func(error)) {
	defer close(w.done)
	ticker := time.NewTicker(retryInterval)
	defer ticker.Stop()
	var key *pqsig.PrivateKey
	failed := false
	for {
		if !failed {
			key, failed = w.publish(dir, path, key, report)
		}
		select {
		case <-w.stop:
			_, _ = w.publish(dir, path, key, report)
			return
		case <-ticker.C:
			failed = false
		case <-w.wake:
		}
	}
}

func (w *Worker) publish(dir, path string, key *pqsig.PrivateKey, report func(error)) (*pqsig.PrivateKey, bool) {
	w.mu.Lock()
	batch, dropped := maps.Clone(w.pending), w.dropped
	w.dropped = false
	w.mu.Unlock()
	if dropped {
		report(fmt.Errorf("receipt witness backlog reached %d chains", maxPendingChains))
	}
	if key == nil {
		var err error
		key, err = pqsig.LoadKeyFile(path, KeyPurpose)
		if err != nil {
			report(fmt.Errorf("load receipt witness key: %w", err))
			return nil, true
		}
	}
	failed := false
	for name, item := range batch {
		if !item.ready {
			continue
		}
		if err := publishHead(dir, name, item, key); err != nil {
			report(fmt.Errorf("publish receipt witness %q: %w", name, err))
			failed = true
			continue
		}
		w.mu.Lock()
		if current := w.pending[name]; current == item {
			delete(w.pending, name)
		} else {
			current.first = item.latest
			w.pending[name] = current
		}
		w.mu.Unlock()
	}
	return key, failed
}

func publishHead(dir, name string, item update, key *pqsig.PrivateKey) error {
	if err := checkExisting(filepath.Join(dir, name), item); err != nil {
		return err
	}
	data, err := sign(item.latest, key)
	if err != nil {
		return err
	}
	return atomicfile.Write(filepath.Join(dir, name), append(data, '\n'), 0o600)
}

// checkExisting refuses to replace a witness that proves more than the current
// history shows. The old signature isn't checked, because the witness key may
// have been rotated: a claim that disagrees is kept for the operator either way.
func checkExisting(path string, item update) error {
	data, err := securefile.Read(path, securefile.Options{MaxBytes: MaxPacketBytes, RejectSymlink: true})
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	var file packet
	if err == nil {
		file, err = decode(data)
	}
	if err != nil {
		return fmt.Errorf("read the existing witness, which was kept; move it aside to start a new one: %w", err)
	}
	for _, head := range []Head{item.first, item.latest} {
		if !extends(file.Head, head) {
			return fmt.Errorf("%w: it covers sequence %d (%s), and the chain now shows sequence %d (%s). "+
				"Find out why, then move the old witness aside to start a new one",
				ErrHistoryLost, file.Head.Sequence, file.Head.State, head.Sequence, head.State)
		}
	}
	return nil
}

// extends reports whether next can follow old in the same chain.
func extends(old, next Head) bool {
	if old.Format != next.Format || old.Chain != next.Chain || next.Sequence < old.Sequence {
		return false
	}
	if next.Sequence > old.Sequence {
		return old.State == Prefix
	}
	return next.Record == old.Record && (old.State == Prefix || next.State == old.State)
}
