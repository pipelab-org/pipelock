// Copyright 2026 Pipelab
// SPDX-License-Identifier: Apache-2.0

// Package hookaudit records what an agent hook refused, so the person can look
// it up after the agent has moved on. Every hook command shares it. Recording
// never changes a decision: a refusal stands whether or not it was recorded.
package hookaudit

import (
	"context"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"runtime"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/audit"
	"github.com/luckyPipewrench/pipelock/internal/cliutil"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/evidencename"
	"github.com/luckyPipewrench/pipelock/internal/receiptcontent"
)

// Deadline is well inside the shortest limit an agent gives its hooks, which is
// the 10 seconds that setup configures.
const Deadline = 2 * time.Second

var (
	errRecordingOff = errors.New("hook recording is off")
	errNoRequestID  = errors.New("no reference ID could be created")
)

// Recorder appends one hook's refusals to the audit log.
type Recorder struct {
	Stderr io.Writer
	Client string
	Tool   string // a fixed name; agent-supplied names may carry data

	Write func(path string, refusal audit.HookRefusal) error // nil outside tests
}

// Record is the outcome of one attempt. With no ID, no reference may be shown.
type Record struct {
	ID     string
	Failed bool
}

// Record writes the refusal under a new request ID when logging keeps blocked
// events in a file. loadLogging runs inside the deadline because reading a
// config can stall on the same disk. A failure is reported on Stderr only.
func (r Recorder) Record(refusal audit.HookRefusal, loadLogging func() config.LoggingConfig) Record {
	refusal.RequestID = receiptcontent.NewRequestID()
	refusal.Client = r.Client
	refusal.Tool = r.Tool
	write := r.Write
	if write == nil {
		write = appendRefusal
	}
	err := withinDeadline(func(ctx context.Context) error {
		logging := loadLogging()
		if err := ctx.Err(); err != nil {
			return err
		}
		if !logging.RecordsBlockedToFile() {
			return errRecordingOff
		}
		if refusal.RequestID == "" {
			return errNoRequestID
		}
		return write(logging.File, refusal)
	})
	if errors.Is(err, errRecordingOff) {
		return Record{}
	}
	if err != nil {
		_, _ = fmt.Fprintf(r.Stderr, "pipelock: the tool call was refused, but the refusal could not be recorded: %v\n", err)
		return Record{Failed: true}
	}
	return Record{ID: refusal.RequestID}
}

// withinDeadline stops waiting for a stuck disk, so the client always gets
// the refusal. A client that hears nothing in time may run the tool call.
func withinDeadline(write func(context.Context) error) error {
	ctx, cancel := context.WithTimeout(context.Background(), Deadline)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		defer func() {
			if recover() != nil { // a crash here would also lose the refusal
				done <- errors.New("writing to the audit log failed")
			}
		}()
		done <- write(ctx)
	}()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		return errors.New("writing to the audit log took too long")
	}
}

// appendRefusal refuses a log that "pipelock explain event" will not read,
// because its name is reserved for signed receipts.
func appendRefusal(path string, refusal audit.HookRefusal) error {
	if err := evidencename.RefuseReceiptName(path); err != nil {
		return err
	}
	return audit.AppendHookRefusal(path, refusal)
}

// LookupCommand is the command that explains one recorded refusal.
func LookupCommand(id string) string { return "pipelock explain event " + id }

// ConfigArg names configFile for a lookup command, by absolute path because the
// person's terminal is rarely in the agent's working directory.
func ConfigArg(configFile string) string {
	return " --config " + cliutil.QuoteCommandArg(AbsConfigPath(configFile), runtime.GOOS)
}

// AbsConfigPath makes configFile absolute, or returns it unchanged if the
// working directory is gone.
func AbsConfigPath(configFile string) string {
	if path, err := filepath.Abs(configFile); err == nil {
		return path
	}
	return configFile
}
