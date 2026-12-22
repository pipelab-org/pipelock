// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"time"
)

// The client can receive the last byte before its handler signs the outcome.
// Read newly completed lines only. The sealed verifier later authenticates
// the history and matches each action to the exact client request.
type tailObserver struct {
	dir      string
	offsets  map[string]int64
	outcomes int
}

func (t *tailObserver) advance() error {
	root, err := os.OpenRoot(t.dir)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	files, err := fs.Glob(root.FS(), "evidence-*.jsonl")
	if err != nil {
		return err
	}
	for _, path := range files {
		if err = t.read(root, path); err != nil {
			return err
		}
	}
	return nil
}

func (t *tailObserver) read(root *os.Root, path string) error {
	f, err := root.Open(path)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	if _, err = f.Seek(t.offsets[path], io.SeekStart); err != nil {
		return err
	}
	reader := bufio.NewReader(f)
	for {
		line, e := reader.ReadBytes('\n')
		if errors.Is(e, io.EOF) {
			return nil
		}
		if e != nil {
			return e
		}
		var envelope struct {
			Type   string
			Detail struct {
				Record struct {
					Phase string `json:"decision_phase"`
				} `json:"action_record"`
			}
		}
		if e = json.Unmarshal(line, &envelope); e != nil {
			return e
		}
		if envelope.Type == "action_receipt" && envelope.Detail.Record.Phase == "outcome" {
			t.outcomes++
		}
		t.offsets[path] += int64(len(line))
	}
}

func (t *tailObserver) wait(ctx context.Context, want int) error {
	deadline, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	poll := time.NewTicker(50 * time.Millisecond)
	defer poll.Stop()
	for {
		if err := t.advance(); err != nil {
			return err
		}
		if t.outcomes >= want {
			if t.outcomes != want {
				return fmt.Errorf("observed %d outcomes, expected %d", t.outcomes, want)
			}
			return nil
		}
		select {
		case <-deadline.Done():
			return fmt.Errorf("observed %d of %d outcomes: %w", t.outcomes, want, deadline.Err())
		case <-poll.C:
		}
	}
}
