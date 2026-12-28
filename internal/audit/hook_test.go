// Copyright 2026 Pipelab
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

func TestAppendHookRefusalConcurrentProcessesKeepWholeLines(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	const writers = 40
	var wg sync.WaitGroup
	for i := range writers {
		wg.Go(func() {
			if err := AppendHookRefusal(path, HookRefusal{
				RequestID: fmt.Sprint(i), Client: "Claude Code", Tool: "Bash",
				Scanner: scanner.DecidePolicyLabel, Reason: "Credential File Access",
			}); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	data, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for line := range strings.Lines(string(data)) {
		if line == "\n" {
			continue // harmless; see AppendHookRefusal
		}
		var row map[string]any
		if err := json.Unmarshal([]byte(line), &row); err != nil {
			t.Fatalf("line %q: %v", line, err)
		}
		if row["event"] != "blocked" || row["protocol"] != ProtocolHook || row["resource"] != "Claude Code: Bash" {
			t.Fatalf("row = %v", row)
		}
		seen[row["request_id"].(string)] = true
	}
	if len(seen) != writers {
		t.Fatalf("recorded %d refusals, want %d", len(seen), writers)
	}
	if info, err := os.Stat(path); err != nil || (runtime.GOOS != "windows" && info.Mode().Perm() != 0o600) {
		t.Fatalf("log mode = %v, %v", info.Mode(), err)
	}
}

// A caller shows the ID only on success, so every way of not writing the line
// has to be reported.
func TestAppendHookRefusalReportsFailure(t *testing.T) {
	dir := t.TempDir()
	for name, path := range map[string]string{
		"directory":      dir,
		"missing parent": filepath.Join(dir, "missing", "audit.jsonl"),
	} {
		t.Run(name, func(t *testing.T) {
			if err := AppendHookRefusal(path, HookRefusal{RequestID: "id"}); err == nil {
				t.Fatal("reported a refusal that was not recorded")
			}
		})
	}
}

// A cut-off line must cost only itself, not the refusal recorded after it.
func TestAppendHookRefusalAfterACutOffLine(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	if err := os.WriteFile(path, []byte(`{"event":"allowed"}`+"\n"+`{"event":"blo`), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"one", "two"} {
		if err := AppendHookRefusal(path, HookRefusal{RequestID: id}); err != nil {
			t.Fatal(err)
		}
	}
	data, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	if len(lines) != 4 || lines[1] != `{"event":"blo` {
		t.Fatalf("lines = %q", lines)
	}
	for i, id := range map[int]string{2: "one", 3: "two"} {
		var row map[string]any
		if err := json.Unmarshal([]byte(lines[i]), &row); err != nil || row["request_id"] != id {
			t.Fatalf("line %d = %q: %v", i, lines[i], err)
		}
	}
}

// One line the reader cannot take would hide every other event in the log.
func TestAppendHookRefusalRefusesALineTooLongToRead(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	if err := AppendHookRefusal(path, HookRefusal{RequestID: "id", PolicyRules: []string{strings.Repeat("r", MaxLogLineBytes)}}); err == nil {
		t.Fatal("recorded a line that explain event cannot read")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("log file: %v", err)
	}
}
