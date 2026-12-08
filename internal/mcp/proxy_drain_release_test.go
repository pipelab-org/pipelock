// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/mcp/transport"
	"github.com/luckyPipewrench/pipelock/internal/testwait"
)

// drainReleaseGrace is the shortened input-drain window these tests use so a
// stuck reader costs milliseconds, not the production five seconds.
const drainReleaseGrace = 100 * time.Millisecond

// stuckInputReader is a client input that is deliberately NOT an io.Closer.
// It hands out its first chunk, then blocks until the test feeds more, so the
// proxy's input goroutine cannot be woken by closing anything.
type stuckInputReader struct {
	first []byte
	feed  chan []byte
	// served is closed once the first chunk has been returned.
	served    chan struct{}
	servedOne sync.Once
}

func newStuckInputReader(first string) *stuckInputReader {
	return &stuckInputReader{first: []byte(first), feed: make(chan []byte), served: make(chan struct{})}
}

func (r *stuckInputReader) Read(p []byte) (int, error) {
	if len(r.first) > 0 {
		n := copy(p, r.first)
		r.first = r.first[n:]
		return n, nil
	}
	r.servedOne.Do(func() { close(r.served) })
	chunk, ok := <-r.feed
	if !ok {
		return 0, io.EOF
	}
	return copy(p, chunk), nil
}

// closableInputReader is a client input that is an io.Closer: Close wakes a
// blocked Read, as an os.File or pipe does.
type closableInputReader struct {
	first     []byte
	closeOnce sync.Once
	closed    chan struct{}
}

func newClosableInputReader(first string) *closableInputReader {
	return &closableInputReader{first: []byte(first), closed: make(chan struct{})}
}

func (r *closableInputReader) Read(p []byte) (int, error) {
	if len(r.first) > 0 {
		n := copy(p, r.first)
		r.first = r.first[n:]
		return n, nil
	}
	<-r.closed
	return 0, io.EOF
}

func (r *closableInputReader) Close() error {
	r.closeOnce.Do(func() { close(r.closed) })
	return nil
}

// recordingOutput is a client output that keeps what was written and records
// the interruption RunProxy applies. Writes keep working after the
// interruption so a write that should have been refused is visible.
type recordingOutput struct {
	mu        sync.Mutex
	buf       bytes.Buffer
	closed    bool
	armed     bool
	lateWrite chan struct{}
	lateOnce  sync.Once
}

func newRecordingOutput() *recordingOutput {
	return &recordingOutput{lateWrite: make(chan struct{})}
}

func (w *recordingOutput) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.armed {
		w.lateOnce.Do(func() { close(w.lateWrite) })
	}
	return w.buf.Write(p)
}

func (w *recordingOutput) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.closed = true
	return nil
}

// armLateWrite makes every write from now on count as late.
func (w *recordingOutput) armLateWrite() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.armed = true
}

func (w *recordingOutput) String() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.String()
}

func (w *recordingOutput) interrupted() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.closed
}

// drainTimeoutRunner starts a proxy whose upstream never answers, so the
// response timeout fires and the proxy is left with pending requests to answer.
type drainTimeoutRunner struct {
	name string
	run  func(ctx context.Context, in io.Reader, out io.Writer, logW io.Writer, opts MCPProxyOpts) error
}

func drainTimeoutRunners() []drainTimeoutRunner {
	return []drainTimeoutRunner{
		{name: "stdio", run: func(ctx context.Context, in io.Reader, out io.Writer, logW io.Writer, opts MCPProxyOpts) error {
			return RunProxy(ctx, in, out, logW, []string{"sleep", "30"}, opts)
		}},
		{name: "sandbox", run: func(ctx context.Context, in io.Reader, out io.Writer, logW io.Writer, opts MCPProxyOpts) error {
			child := exec.CommandContext(ctx, "sleep", "30")
			return runProxyWithSandbox(ctx, child, child.Start, in, out, logW, opts)
		}},
	}
}

func drainTimeoutOpts(t *testing.T) MCPProxyOpts {
	t.Helper()
	opts := buildTestOpts(testScannerWithAction(t, "warn"))
	opts.InputCfg = &InputScanConfig{
		Enabled:                true,
		Action:                 config.ActionBlock,
		OnParseError:           config.ActionBlock,
		ResponseTimeoutSeconds: 1,
	}
	opts.inputDrainGraceForTest = drainReleaseGrace
	return opts
}

func skipWithoutUnixShell(t *testing.T) {
	t.Helper()
	if runtime.GOOS == osWindows {
		t.Skip("subprocess test requires unix")
	}
}

// TestRunProxy_ResponseTimeoutDrainFailureReleasesInput covers a response
// timeout whose input drain gives up because the client input cannot be woken.
// The pending timeout reply must still reach the client, RunProxy must return
// within the drain grace, the output must be released, and the input goroutine
// that RunProxy had to abandon must not write to the caller's output after
// RunProxy returns.
func TestRunProxy_ResponseTimeoutDrainFailureReleasesInput(t *testing.T) {
	skipWithoutUnixShell(t)
	for _, tc := range drainTimeoutRunners() {
		t.Run(tc.name, func(t *testing.T) {
			in := newStuckInputReader(mcpToolCall(mcpAllowedTool, "") + "\n")
			out := newRecordingOutput()
			logBuf := &syncBuffer{}
			ctx, cancel := context.WithCancel(context.Background())
			t.Cleanup(cancel)
			// Release the abandoned input goroutine on every exit path.
			t.Cleanup(func() { close(in.feed) })

			done := make(chan error, 1)
			go func() { done <- tc.run(ctx, in, out, logBuf, drainTimeoutOpts(t)) }()

			select {
			case err := <-done:
				if !errors.Is(err, transport.ErrResponseTimeout) {
					t.Fatalf("RunProxy error = %v, want ErrResponseTimeout", err)
				}
			case <-time.After(testwait.Deadline(20 * time.Second)):
				t.Fatalf("RunProxy did not return when the input drain gave up\nlog:\n%s", logBuf.String())
			}

			if !strings.Contains(out.String(), `"code":-32000`) {
				t.Fatalf("pending timeout reply was not written before the output was released: %q", out.String())
			}
			if !out.interrupted() {
				t.Fatal("client output was not released after the input drain gave up")
			}

			// The abandoned goroutine is still blocked in Read. Give it a
			// request input scanning refuses; before it returns that would
			// reach the output drainer and be written to the caller's output.
			out.armLateWrite()
			secret := "sk-ant-" + strings.Repeat("z", 25)
			select {
			case in.feed <- []byte(makeRequest(99, "tools/call", map[string]string{"key": secret}) + "\n"):
			case <-time.After(testwait.Deadline(10 * time.Second)):
				t.Fatal("abandoned input goroutine is no longer reading")
			}
			select {
			case <-out.lateWrite:
				t.Fatalf("abandoned input goroutine wrote to the caller's output after RunProxy returned: %q", out.String())
			case <-time.After(testwait.Deadline(300 * time.Millisecond)):
			}
		})
	}
}

// TestRunProxy_ResponseTimeoutClosesClosableInput covers the closable half of
// the same drain: a reader that can be woken is closed, the drain then
// completes, and nothing needs abandoning.
func TestRunProxy_ResponseTimeoutClosesClosableInput(t *testing.T) {
	skipWithoutUnixShell(t)
	for _, tc := range drainTimeoutRunners() {
		t.Run(tc.name, func(t *testing.T) {
			in := newClosableInputReader(mcpToolCall(mcpAllowedTool, "") + "\n")
			t.Cleanup(func() { _ = in.Close() })
			out := newRecordingOutput()
			logBuf := &syncBuffer{}

			done := make(chan error, 1)
			go func() { done <- tc.run(context.Background(), in, out, logBuf, drainTimeoutOpts(t)) }()

			select {
			case err := <-done:
				if !errors.Is(err, transport.ErrResponseTimeout) {
					t.Fatalf("RunProxy error = %v, want ErrResponseTimeout", err)
				}
			case <-time.After(testwait.Deadline(20 * time.Second)):
				t.Fatalf("RunProxy did not return\nlog:\n%s", logBuf.String())
			}
			select {
			case <-in.closed:
			default:
				t.Fatal("closable client input was not closed")
			}
			if !strings.Contains(out.String(), `"code":-32000`) {
				t.Fatalf("expected the pending timeout reply, got %q", out.String())
			}
		})
	}
}

// TestRunProxy_ResponseTimeoutDrainFailureReleasesBlockedWrite covers a
// refusal write still blocked on the client when the response timeout fires.
// That write holds the output lock, so the pending timeout reply queues behind
// it; the release must fire after the grace, or RunProxy never returns.
func TestRunProxy_ResponseTimeoutDrainFailureReleasesBlockedWrite(t *testing.T) {
	skipWithoutUnixShell(t)
	for _, tc := range drainTimeoutRunners() {
		t.Run(tc.name, func(t *testing.T) {
			secret := "sk-ant-" + strings.Repeat("z", 25)
			in := newStuckInputReader(mcpToolCall(mcpAllowedTool, "") + "\n" +
				makeRequest(99, "tools/call", map[string]string{"key": secret}) + "\n")
			out := newBlockingRefusalWriter()
			logBuf := &syncBuffer{}
			ctx, cancel := context.WithCancel(context.Background())
			t.Cleanup(cancel)
			t.Cleanup(func() { close(in.feed) })
			t.Cleanup(func() { _ = out.Close() })

			done := make(chan error, 1)
			go func() { done <- tc.run(ctx, in, out, logBuf, drainTimeoutOpts(t)) }()

			select {
			case <-out.entered:
			case <-time.After(testwait.Deadline(10 * time.Second)):
				t.Fatal("refusal write never reached the client output")
			}
			select {
			case err := <-done:
				if !errors.Is(err, transport.ErrResponseTimeout) {
					t.Fatalf("RunProxy error = %v, want ErrResponseTimeout", err)
				}
			case <-time.After(testwait.Deadline(20 * time.Second)):
				t.Fatalf("RunProxy did not return while a write stayed blocked on the client\nlog:\n%s", logBuf.String())
			}
			select {
			case <-out.released:
			case <-time.After(testwait.Deadline(5 * time.Second)):
				t.Fatal("the blocked write was not released")
			}
		})
	}
}

// TestRunProxyWithSandbox_DrainTimeoutReleasesBlockedWriteWithoutReceipts
// covers the sandbox drain with receipts off: a refusal write still blocked on
// the client when the drain gives up must be released, not left behind.
func TestRunProxyWithSandbox_DrainTimeoutReleasesBlockedWriteWithoutReceipts(t *testing.T) {
	skipWithoutUnixShell(t)
	secret := "sk-ant-" + strings.Repeat("z", 25)
	in := newStuckInputReader(makeRequest(99, "tools/call", map[string]string{"key": secret}) + "\n")
	out := newBlockingRefusalWriter()
	logBuf := &syncBuffer{}
	opts := buildTestOpts(testScannerWithAction(t, "warn"))
	opts.InputCfg = &InputScanConfig{Enabled: true, Action: config.ActionBlock, OnParseError: config.ActionBlock}
	opts.inputDrainGraceForTest = drainReleaseGrace
	if opts.receiptEffects.enabled {
		t.Fatal("test must run with receipts off")
	}

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	t.Cleanup(func() { close(in.feed) })
	t.Cleanup(func() { _ = out.Close() })

	done := make(chan error, 1)
	go func() {
		child := exec.CommandContext(ctx, "cat")
		done <- runProxyWithSandbox(ctx, child, child.Start, in, out, logBuf, opts)
	}()

	select {
	case <-out.entered:
	case <-time.After(testwait.Deadline(10 * time.Second)):
		t.Fatal("refusal write never reached the client output")
	}
	// The wrapped server exits on its own while the write is blocked and the
	// client input stays open.
	cancel()
	select {
	case err := <-done:
		// The context cancel kills the wrapped server, so the exit status is
		// not under test; only that the call returned.
		_ = err
	case <-time.After(testwait.Deadline(20 * time.Second)):
		t.Fatalf("RunProxy did not return\nlog:\n%s", logBuf.String())
	}
	select {
	case <-out.released:
	case <-time.After(testwait.Deadline(5 * time.Second)):
		t.Fatalf("the blocked write was not released after the drain gave up\nlog:\n%s", logBuf.String())
	}
}

// TestRetirableStdioReaderDropsBufferedLinesAfterRetire is the bufio hole the
// byte-level gate does not close. One Read fills the framer with two lines.
// After the gate shuts, the second line must not be returned.
func TestRetirableStdioReaderDropsBufferedLinesAfterRetire(t *testing.T) {
	body := "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}\n{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"pong\"}\n"
	gate := &retirableReader{r: strings.NewReader(body)}
	reader := newRetirableStdioReader(gate)

	first, err := reader.ReadMessage()
	if err != nil {
		t.Fatalf("first message: %v", err)
	}
	if !bytes.Contains(first, []byte("ping")) {
		t.Fatalf("first message = %q", first)
	}
	// The framer has already buffered the second line. Prove that, then shut
	// the gate: a raw stdio reader would still yield it.
	raw := transport.NewStdioReader(strings.NewReader(body))
	if _, err := raw.ReadMessage(); err != nil {
		t.Fatalf("raw first message: %v", err)
	}
	secondRaw, err := raw.ReadMessage()
	if err != nil || !bytes.Contains(secondRaw, []byte("pong")) {
		t.Fatalf("raw reader did not buffer the second line (%q, %v); the regression would not be tested", secondRaw, err)
	}

	gate.retire()
	second, err := reader.ReadMessage()
	if len(second) != 0 || !errors.Is(err, io.EOF) {
		t.Fatalf("buffered message after retire = (%q, %v), want EOF", second, err)
	}
}

func TestRetirableReaderDropsDataAfterRetire(t *testing.T) {
	in := newStuckInputReader("")
	t.Cleanup(func() { close(in.feed) })
	gate := &retirableReader{r: in}

	type result struct {
		n   int
		err error
	}
	got := make(chan result, 1)
	go func() {
		buf := make([]byte, 16)
		n, err := gate.Read(buf)
		got <- result{n, err}
	}()
	select {
	case <-in.served:
	case <-time.After(testwait.Deadline(10 * time.Second)):
		t.Fatal("read never reached the underlying reader")
	}
	gate.retire()
	in.feed <- []byte("late request\n")
	select {
	case r := <-got:
		if r.n != 0 || !errors.Is(r.err, io.EOF) {
			t.Fatalf("read after retire = (%d, %v), want (0, EOF)", r.n, r.err)
		}
	case <-time.After(testwait.Deadline(10 * time.Second)):
		t.Fatal("read did not return")
	}
	if n, err := gate.Read(make([]byte, 4)); n != 0 || !errors.Is(err, io.EOF) {
		t.Fatalf("later read = (%d, %v), want (0, EOF)", n, err)
	}
}

func TestRetireMCPWritersRejectsWritesAndWaitsForInFlightWrite(t *testing.T) {
	var sink syncBuffer
	sw := &syncWriter{w: &sink}
	if err := sw.WriteMessage([]byte(`{"a":1}`)); err != nil {
		t.Fatalf("write before retire: %v", err)
	}
	retireMCPWriters(sw)
	if _, err := sw.Write([]byte("x")); !errors.Is(err, errMCPWriterRetired) {
		t.Fatalf("Write after retire error = %v, want errMCPWriterRetired", err)
	}
	if err := sw.WriteMessage([]byte(`{"b":2}`)); !errors.Is(err, errMCPWriterRetired) {
		t.Fatalf("WriteMessage after retire error = %v, want errMCPWriterRetired", err)
	}
	if got := sink.String(); got != "{\"a\":1}\n" {
		t.Fatalf("underlying writer saw %q, want only the pre-retire message", got)
	}
}

// TestRetireMCPWritersIsBoundedByABlockedWrite pins that a write blocked inside
// the caller's writer cannot keep the proxy from returning, and that writes
// queued behind it are still refused once it lets go.
func TestRetireMCPWritersIsBoundedByABlockedWrite(t *testing.T) {
	blocked := newBlockingRefusalWriter()
	t.Cleanup(func() { _ = blocked.Close() })
	sw := &syncWriter{w: blocked}

	writeDone := make(chan error, 1)
	go func() { writeDone <- sw.WriteMessage([]byte(`{"a":1}`)) }()
	select {
	case <-blocked.entered:
	case <-time.After(testwait.Deadline(10 * time.Second)):
		t.Fatal("write never reached the underlying writer")
	}

	retired := make(chan struct{})
	go func() {
		retireMCPWriters(sw)
		close(retired)
	}()
	select {
	case <-retired:
	case <-time.After(testwait.Deadline(logFlushGrace + 10*time.Second)):
		t.Fatal("retire waited unboundedly for a blocked write")
	}

	// A write that queued behind the blocked one must be refused, not written.
	queued := make(chan error, 1)
	go func() { queued <- sw.WriteMessage([]byte(`{"b":2}`)) }()
	_ = blocked.Close()
	if err := <-writeDone; err == nil {
		t.Fatal("the released write reported success")
	}
	select {
	case err := <-queued:
		if !errors.Is(err, errMCPWriterRetired) {
			t.Fatalf("queued write error = %v, want errMCPWriterRetired", err)
		}
	case <-time.After(testwait.Deadline(10 * time.Second)):
		t.Fatal("queued write never returned")
	}
}

// TestRetireMCPWritersBoundedWithWriteQueuedBehindBlockedWrite pins that a
// second write waiting for the writer behind one blocked inside the caller's
// writer cannot keep retirement from completing. Waiting for the write lock
// must not hold the lock that retirement takes to publish the flag.
func TestRetireMCPWritersBoundedWithWriteQueuedBehindBlockedWrite(t *testing.T) {
	blocked := newBlockingRefusalWriter()
	t.Cleanup(func() { _ = blocked.Close() })
	sw := &syncWriter{w: blocked}

	first := make(chan error, 1)
	go func() { first <- sw.WriteMessage([]byte(`{"a":1}`)) }()
	select {
	case <-blocked.entered:
	case <-time.After(testwait.Deadline(10 * time.Second)):
		t.Fatal("write never reached the underlying writer")
	}

	// The queued write signals once it has passed the first retirement check
	// and is about to wait for mu, which the blocked write holds. Retirement
	// happens only after that, so only the check taken under mu can refuse it.
	passedFirstCheck := make(chan struct{})
	var once sync.Once
	sw.admit.Lock()
	sw.beforeWriteLockForTest = func() { once.Do(func() { close(passedFirstCheck) }) }
	sw.admit.Unlock()
	queued := make(chan error, 1)
	go func() { queued <- sw.WriteMessage([]byte(`{"b":2}`)) }()
	select {
	case <-passedFirstCheck:
	case <-time.After(testwait.Deadline(10 * time.Second)):
		t.Fatal("queued write never passed the first retirement check")
	}

	retired := make(chan struct{})
	go func() {
		retireMCPWriters(sw)
		close(retired)
	}()
	select {
	case <-retired:
	case <-time.After(testwait.Deadline(logFlushGrace + 10*time.Second)):
		t.Fatal("retire blocked behind a write queued on a blocked caller writer")
	}

	_ = blocked.Close()
	if err := <-first; err == nil {
		t.Fatal("the released write reported success")
	}
	select {
	case err := <-queued:
		if !errors.Is(err, errMCPWriterRetired) {
			t.Fatalf("queued write error = %v, want errMCPWriterRetired", err)
		}
	case <-time.After(testwait.Deadline(10 * time.Second)):
		t.Fatal("queued write never returned")
	}
}

// TestRunProxy_TimeoutReplyWithOpaqueBlockedOutput exercises an output that
// deliberately hides Close and SetWriteDeadline from the proxy.
func TestRunProxy_TimeoutReplyWithOpaqueBlockedOutput(t *testing.T) {
	skipWithoutUnixShell(t)
	for _, tc := range drainTimeoutRunners() {
		t.Run(tc.name, func(t *testing.T) {
			secret := "sk-ant-" + strings.Repeat("z", 25)
			in := newStuckInputReader(mcpToolCall(mcpAllowedTool, "") + "\n" +
				makeRequest(99, "tools/call", map[string]string{"key": secret}) + "\n")
			out := newBlockingRefusalWriter()
			t.Cleanup(func() { close(in.feed); _ = out.Close() })
			ctx, cancel := context.WithCancel(context.Background())
			t.Cleanup(cancel)
			logBuf := &syncBuffer{}
			done := make(chan error, 1)
			opts := drainTimeoutOpts(t)
			go func() { done <- tc.run(ctx, in, struct{ io.Writer }{out}, logBuf, opts) }()
			select {
			case <-out.entered:
			case <-time.After(testwait.Deadline(10 * time.Second)):
				t.Fatal("refusal write never reached output")
			}
			select {
			case err := <-done:
				if !errors.Is(err, transport.ErrResponseTimeout) {
					t.Fatalf("runner error = %v, want response timeout", err)
				}
			case <-time.After(testwait.Deadline(5 * time.Second)):
				t.Fatalf("runner did not return with opaque blocked output: %s", logBuf.String())
			}
		})
	}
}

type releaseRecordingWriter struct {
	entered chan struct{}
	release chan struct{}
	once    sync.Once
	buf     syncBuffer
}

func (w *releaseRecordingWriter) Write(p []byte) (int, error) {
	w.once.Do(func() { close(w.entered); <-w.release })
	return w.buf.Write(p)
}

type drainSignalLog struct {
	buf     syncBuffer
	drained chan struct{}
	once    sync.Once
}

func (w *drainSignalLog) Write(p []byte) (int, error) {
	n, err := w.buf.Write(p)
	if bytes.Contains(p, []byte("timed out waiting for")) {
		w.once.Do(func() { close(w.drained) })
	}
	return n, err
}

func TestRunProxy_TimeoutReplyDeliveredWhenOpaqueOutputUnblocks(t *testing.T) {
	skipWithoutUnixShell(t)
	for _, tc := range drainTimeoutRunners() {
		t.Run(tc.name, func(t *testing.T) {
			secret := "sk-ant-" + strings.Repeat("z", 25)
			in := newStuckInputReader(mcpToolCall(mcpAllowedTool, "") + "\n" +
				makeRequest(99, "tools/call", map[string]string{"key": secret}) + "\n")
			out := &releaseRecordingWriter{entered: make(chan struct{}), release: make(chan struct{})}
			logW := &drainSignalLog{drained: make(chan struct{})}
			ctx, cancel := context.WithCancel(context.Background())
			t.Cleanup(cancel)
			t.Cleanup(func() { close(in.feed) })
			opts := drainTimeoutOpts(t)
			opts.inputDrainGraceForTest = time.Second
			done := make(chan error, 1)
			go func() { done <- tc.run(ctx, in, struct{ io.Writer }{out}, logW, opts) }()
			select {
			case <-out.entered:
			case <-time.After(testwait.Deadline(10 * time.Second)):
				close(out.release)
				t.Fatal("refusal write never reached output")
			}
			select {
			case <-logW.drained:
			case <-time.After(testwait.Deadline(10 * time.Second)):
				close(out.release)
				t.Fatal("input drain did not expire")
			}
			close(out.release)
			select {
			case err := <-done:
				if !errors.Is(err, transport.ErrResponseTimeout) {
					t.Fatalf("runner error = %v", err)
				}
			case <-time.After(testwait.Deadline(10 * time.Second)):
				t.Fatal("runner did not return")
			}
			if !strings.Contains(out.buf.String(), `"code":-32000`) {
				t.Fatalf("timeout reply missing: %q", out.buf.String())
			}
		})
	}
}
