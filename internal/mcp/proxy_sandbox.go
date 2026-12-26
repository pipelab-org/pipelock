// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"sync"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/mcp/tools"
	"github.com/luckyPipewrench/pipelock/internal/mcp/transport"
	"github.com/luckyPipewrench/pipelock/internal/sandbox"
	session "github.com/luckyPipewrench/pipelock/internal/session"
)

// AcquireSandboxRecorder retains one stdio invocation recorder for the child
// and its egress bridge or helper, including the task subject. The caller must call release
// after both transports stop. Capacity refusal emits the normal startup denial.
func AcquireSandboxRecorder(opts MCPProxyOpts) (MCPProxyOpts, func(), error) {
	release := func() {}
	if opts.Rec == nil && opts.Store != nil {
		key := session.NextInvocationKey("mcp-stdio")
		opts.Rec = opts.Store.GetOrCreate(key)
		if opts.Rec == nil {
			dropMCPDenial(opts, mcpStartupDenialAudit(mcpListenerCapacityDenialAudit()), "startup")
			return opts, release, session.ErrCapacity
		}
		release = func() { opts.Store.Delete(key) }
		if opts.taskSubject == "" {
			opts.taskSubject = key
		}
	}
	if opts.Rec != nil {
		if bound, ok := opts.Rec.(interface{ TaskSubject() string }); ok && opts.taskSubject == "" {
			// A caller-bound recorder keeps its subject, so its exact grants still match.
			opts.taskSubject = bound.TaskSubject()
		}
		if opts.taskSubject == "" {
			opts.taskSubject = session.NextInvocationKey("mcp-stdio")
		}
		session.BindTaskSubject(opts.Rec, opts.taskSubject)
	}
	return opts, release, nil
}

// RunProxyWithSandbox runs an MCP proxy with a sandboxed child process.
// It retains the legacy plain-command entry point for tests and callers that
// do not have a UID/GID map phase. Mapped sandbox launches must use
// RunProxyWithSandboxLaunch so target start is gated on parent hardening.
// Strict mode fails closed if orphan cleanup cannot be enabled. Every sandbox
// proxy attempts the same cleanup so a detached child cannot outlive its
// spawning session merely because the sandbox uses best-effort containment.
func RunProxyWithSandbox(ctx context.Context, sandboxCmd *exec.Cmd, clientIn io.Reader, clientOut io.Writer, logW io.Writer, opts MCPProxyOpts, strict ...bool) error {
	// Refuse a mapped command here rather than starting it ungated. This entry
	// point calls Start directly, so a mapped launch would get neither the map
	// ordering nor the parent hardening, and would get them missing silently.
	// A gate with an unguarded door beside it is not a gate.
	if sandbox.CmdNeedsHardeningGate(sandboxCmd) {
		return fmt.Errorf("mapped sandbox command must start through RunProxyWithSandboxLaunch so target start is gated on parent hardening")
	}
	return runProxyWithSandbox(ctx, sandboxCmd, sandboxCmd.Start, clientIn, clientOut, logW, opts, strict...)
}

// RunProxyWithSandboxLaunch runs a prepared sandbox launch with the explicit
// parent-hardening ordering selected by sandbox.PrepareSandboxLaunch.
func RunProxyWithSandboxLaunch(ctx context.Context, launch *sandbox.PreparedSandboxCmd, clientIn io.Reader, clientOut io.Writer, logW io.Writer, opts MCPProxyOpts, strict ...bool) error {
	if launch == nil || launch.Cmd == nil {
		return fmt.Errorf("sandbox launch is nil")
	}
	defer launch.Close()
	return runProxyWithSandbox(ctx, launch.Cmd, func() error {
		return launch.StartWithParentHardening(HardenProxyProcess)
	}, clientIn, clientOut, logW, opts, strict...)
}

func runProxyWithSandbox(ctx context.Context, sandboxCmd *exec.Cmd, start func() error, clientIn io.Reader, clientOut io.Writer, logW io.Writer, opts MCPProxyOpts, strict ...bool) error {
	// Capture before pipe setup and sandbox startup. The sandbox command
	// re-execs pipelock, then either execs the wrapped server or supervises it
	// for bridge mode, so this proxy process still owns the spawning session.
	startupParentWatch := parentWatchOpts{startPPID: os.Getppid()}
	if opts.Transport == "" {
		opts.Transport = "mcp_stdio"
	}
	if opts.ContractServer == "" {
		opts.ContractServer = mcpContractServerFromCommand([]string{sandboxCmd.Path})
	}
	isStrict := len(strict) > 0 && strict[0]
	// Probe orphan-cleanup availability. Production reads the memoized
	// process-wide capability so a startup report and this arming probe the
	// kernel once between them; the test seam simulates a supporting platform
	// and runs the injected probe directly so per-test failures stay isolated
	// from the process-wide cache.
	var cleanup CleanupCapability
	if opts.enableSubreaperForTest != nil {
		cleanup = classifyCleanupCapability(true, opts.enableSubreaperForTest)
	} else {
		cleanup = cleanupCapability()
	}
	subreaperEnabled := cleanup.State == CleanupAvailable
	if !subreaperEnabled {
		if isStrict {
			if cleanup.Err == nil {
				return errors.New("strict mode: child subreaper is unavailable on this platform")
			}
			return fmt.Errorf("strict mode: failed to set child subreaper: %w", cleanup.Err)
		}
		// Name the consequence, not just the failed call. An operator reading
		// "teardown will be incomplete" cannot tell what they are now exposed
		// to; degraded cleanup here means a detached descendant can outlive
		// the session and can wedge proxy shutdown by holding inherited I/O.
		// Use strict mode to refuse the launch instead of accepting that.
		// Suppressed when the caller already reported this at startup, so the
		// operator sees the warning once; the strict refusal above is never
		// suppressed, because reporting must not bypass a strict launch.
		if !opts.StartupCleanupReported {
			writeCleanupReport(logW, cleanup, true)
		}
	}
	var releaseRecorder func()
	var acquireErr error
	opts, releaseRecorder, acquireErr = AcquireSandboxRecorder(opts)
	if acquireErr != nil {
		return acquireErr
	}
	defer releaseRecorder()
	rec := opts.Rec
	defer recordMCPBaselineSample(opts, rec)

	safeClientOut := newMCPClientWriter(clientOut, opts)
	safeLogW := &syncWriter{w: logW, receiptMetrics: opts.Metrics}
	// Same arming order as RunProxy: settlement and the other shutdown defers
	// still see live intake, then the gate closes, then the writers retire.
	inputGate := &retirableReader{r: clientIn}
	defer retireMCPWriters(safeClientOut, safeLogW)
	defer safeLogW.flushReceiptFailures()
	defer func() { inputGate.retire() }()

	serverIn, err := sandboxCmd.StdinPipe()
	if err != nil {
		return fmt.Errorf("creating stdin pipe: %w", err)
	}
	serverOut, err := sandboxCmd.StdoutPipe()
	if err != nil {
		return fmt.Errorf("creating stdout pipe: %w", err)
	}
	sandboxCmd.Stderr = safeLogW
	// Bound Cmd.Wait's stderr copier even if an escaped writer survives cleanup.
	// Preserve a caller's shorter bound and configure it before Start.
	if sandboxCmd.WaitDelay <= 0 || sandboxCmd.WaitDelay > defaultParentExitGrace {
		sandboxCmd.WaitDelay = defaultParentExitGrace
	}
	// The sandbox launch preserves other SysProcAttr settings, but it must run
	// in its own process group before session teardown can safely signal its
	// subprocess tree.
	setupChildProcessGroup(sandboxCmd)

	// Start and claim as one step. Between fork and the claim the child is a
	// live process no session has registered, which is exactly what a sibling
	// session's sweep is entitled to reap.
	unlockStart := lockChildStart()
	if err := start(); err != nil {
		unlockStart()
		return fmt.Errorf("starting sandboxed MCP server %q: %w", sandboxCmd.Path, err)
	}
	releaseChild := protectDirectChild(sandboxCmd.Process.Pid)
	unlockStart()
	defer releaseChild()
	childPgid := captureChildPgid(sandboxCmd.Process.Pid)
	processExit := &processExitHandoff{}
	killDirectChild := func() bool {
		if sandboxCmd.Process == nil {
			return false
		}
		return sandboxCmd.Process.Kill() == nil
	}
	// The claim itself is made above, atomically with the start, and holds
	// whether or not this session's subreaper setup succeeded. The reaper
	// below registers the same claim again; the registry is counted, so both
	// releases are safe.
	if subreaperEnabled {
		reaperDone := make(chan struct{})
		defer close(reaperDone)
		startAdoptedReaper(sandboxCmd.Process.Pid, reaperDone)
	}

	// Proactive teardown on context cancellation, mirroring the plain stdio
	// path. exec.CommandContext delivers SIGKILL to the direct child's PID
	// only. That is enough when sandbox-init execs the server in place, and it
	// is not enough for a bridge supervisor or any descendant that inherited
	// stdout: the reader below never sees EOF, so this call cannot reach its
	// own teardown and cancellation hangs until the caller gives up.
	//
	// Closing our read end is the half that unblocks the scanner. Signalling
	// the group is the half that lets cooperative descendants exit. This is
	// not the ordinary exit path, where a group teardown would kill a server
	// that is still finishing; reaching here means the caller asked to stop.
	cancelDone := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			processExit.terminate(func() { signalProcessGroupTerm(childPgid) }, killDirectChild)
			_ = serverOut.Close()
		case <-cancelDone:
		}
	}()
	defer close(cancelDone)

	// The sandbox command is a subprocess tree just like the plain stdio
	// command. In normal mode sandbox-init execs the server in place; with the
	// bridge it remains a supervisor for the server. Either way, parent death
	// needs the full drain and process-group teardown rather than a context-only
	// cancellation.
	waitDone := make(chan struct{})
	sessionExit := &sessionExitState{}
	sessionCtx, stopSession := context.WithCancel(ctx)
	defer stopSession()
	defer opts.closeNativeInputOnStop(clientIn)()
	defer opts.nativeCapacity().OnStopAfter(opts.shutdownGrace(), func() {
		interruptNativeOutput(clientOut)
		_ = serverIn.Close()
		processExit.terminate(func() {
			terminateProcessGroup(childPgid)
			_ = killDirectChild()
		}, killDirectChild)
		_ = serverOut.Close()
	})()
	sessionOpts := startupParentWatch
	sessionGrace := defaultParentExitGrace
	if h := opts.sessionExitForTest; h != nil {
		sessionOpts = h.watch
		if h.grace > 0 {
			sessionGrace = h.grace
		}
	}
	if sessionOpts.startPPID > orphanedPPID {
		go runSessionBoundExit(sessionCtx, sessionOpts, sessionExitActions{
			onSessionExit: sessionExit.begin,
			stopIntake: func() {
				if c, ok := clientIn.(io.Closer); ok {
					_ = c.Close()
				}
			},
			closeServerStdin: func() { _ = serverIn.Close() },
			terminateTree: func() bool {
				// A descendant can retain stdout after it leaves the direct
				// process. Releasing our read end lets ForwardScanned return so
				// Wait and the post-exit orphan cleanup can run.
				_ = serverOut.Close()
				return processExit.terminate(func() {
					terminateProcessGroup(childPgid)
					_ = killDirectChild()
				}, killDirectChild)
			},
			waitDone: waitDone,
			grace:    sessionGrace,
			logW:     safeLogW,
		})
	}

	blockedCh := make(chan BlockedRequest, 16)

	toolCfg := opts.toolCfg()
	var fwdToolCfg *tools.ToolScanConfig
	if toolCfg != nil && toolCfg.Action != "" {
		fwdToolCfg = &tools.ToolScanConfig{
			Baseline:                tools.NewToolBaseline(),
			Action:                  toolCfg.Action,
			DetectDrift:             toolCfg.DetectDrift,
			NewToolAdmission:        toolCfg.NewToolAdmission,
			BindingUnknownAction:    toolCfg.BindingUnknownAction,
			BindingNoBaselineAction: toolCfg.BindingNoBaselineAction,
			ExtraPoison:             toolCfg.ExtraPoison,
			CredentialAcks:          toolCfg.CredentialAcks,
			Now:                     toolCfg.Now,
		}
	}

	var bindingCfg *SessionBindingConfig
	if fwdToolCfg != nil && fwdToolCfg.BindingUnknownAction != "" {
		bindingCfg = &SessionBindingConfig{
			Baseline:          fwdToolCfg.Baseline,
			UnknownToolAction: fwdToolCfg.BindingUnknownAction,
			NoBaselineAction:  fwdToolCfg.BindingNoBaselineAction,
		}
	}

	tracker := NewRequestTracker()

	// Resolve the live input config once so the action and core-only gate agree.
	inputCfg := opts.inputCfg()
	inputAction := config.ActionForward
	inputOnParseError := config.ActionBlock
	if inputCfg != nil {
		inputAction = inputCfg.Action
		inputOnParseError = inputCfg.OnParseError
	}

	// Build per-invocation opts with session-specific recorder.
	inputOpts := opts.withV3Session()
	inputOpts.ToolCfg = fwdToolCfg
	inputOpts.ToolCfgFn = nil
	defer inputOpts.settleV3Session(sessionCtx, safeLogW)
	inputOpts.Rec = rec
	inputOpts.WarnContext = sessionCtx
	inputOpts.closeStdioInput = sync.OnceFunc(func() { _ = serverIn.Close() })
	inputOpts.sessionExit = sessionExit
	reportReplyFailure, replyFailed := stdioLocalReplyFailure(clientIn, serverIn, serverOut, sessionExit, killDirectChild)
	inputOpts.onLocalV3ReplyFailure = reportReplyFailure
	inputOpts.stdioInputScanDisabled = inputCfg == nil || !inputCfg.Enabled

	// See RunProxy: a blocked non-closable clientIn can outlive this call.
	// The message gate drops lines already buffered by the framer once the
	// call is leaving, instead of only the next Read.
	inputDone := make(chan struct{})
	go func() {
		defer close(inputDone)
		defer inputOpts.closeStdioInput()
		clientReader := newRetirableStdioReader(inputGate)
		serverWriter := transport.NewStdioWriter(serverIn)
		ForwardScannedInput(clientReader, serverWriter, safeLogW,
			inputAction, inputOnParseError, blockedCh,
			bindingCfg, tracker, inputOpts)
	}()

	blockedDone := make(chan struct{})
	go func() {
		defer close(blockedDone)
		for blocked := range blockedCh {
			if inputGate.closed() {
				// The call is leaving and settlement has already run.
				continue
			}
			if wErr := deliverMCPInputResult(inputOpts, blocked, inputOpts.v3SendDenialWriter(safeClientOut, safeLogW, blocked)); wErr != nil {
				_, _ = fmt.Fprintf(safeLogW, "pipelock: failed to send block response: %v\n", wErr)
			}
		}
	}()

	fwdOpts := inputOpts
	fwdOpts.nativeStdio = true
	fwdOpts.ToolCfg = fwdToolCfg // session-specific baseline
	fwdOpts.ToolCfgFn = nil
	// Apply the optional per-read response timeout (no-op when disabled) so a
	// hung sandboxed upstream fails closed instead of hanging the agent.
	serverReader := fwdOpts.withResponseTimeout(transport.NewStdioReader(serverOut))
	_, scanErr := ForwardScanned(serverReader, safeClientOut, safeLogW, tracker, fwdOpts)
	scanErr = stdioReplyFailure(scanErr, replyFailed)
	if opts.outputForwardDoneForTest != nil {
		opts.outputForwardDoneForTest()
	}
	timedOut := errors.Is(scanErr, transport.ErrResponseTimeout)

	replyAdmissionFailed := errors.Is(scanErr, errMCPV3ReplyAdmission)
	downstreamWriteFailed := errors.Is(scanErr, errMCPDownstreamFrameWrite) || errors.Is(scanErr, io.ErrShortWrite)

	// Forwarding can fail while the sandboxed child is waiting for input.
	// Terminate the owned child before waiting for its exit.
	if (timedOut || replyAdmissionFailed || downstreamWriteFailed) && sandboxCmd.Process != nil {
		reason := "upstream response timeout"
		if replyAdmissionFailed {
			reason = "reply receipt admission failure"
		} else if downstreamWriteFailed {
			reason = "downstream frame write failure"
		}
		_, _ = fmt.Fprintf(safeLogW, "pipelock: terminating sandboxed MCP subprocess after %s\n", reason)
		if c, ok := clientIn.(io.Closer); ok {
			_ = c.Close()
		}
		_ = serverIn.Close()
		_ = sandboxCmd.Process.Kill()
	}

	// Do not signal the process group until the direct child has exited. Response
	// EOF can arrive while that child is still finishing, and an earlier teardown
	// turns its clean exit into SIGTERM. Linux observes the exit without reaping,
	// cleans up the still-owned process group, then lets exec.Cmd reap the child.
	// That preserves the direct exit status without leaking group descendants
	// when subreaper setup is unavailable.
	//
	// A sandbox child can also detach from the process group. Sweep adopted
	// descendants on both sides of Wait so inherited descriptors and narrow
	// reparenting races cannot keep the proxy alive.
	if subreaperEnabled {
		killAdoptedDescendants()
	}
	waitErr := waitForCommandWithProcessGroup(ctx, sandboxCmd, childPgid, processExit)
	close(waitDone)

	// Clean up the sandbox temp dir. No kill belongs here: Wait has already
	// reaped the direct child, so a Kill at this point can only return
	// os.ErrProcessDone, and once the PID is retired signaling it risks landing
	// on whatever the kernel assigns next. Termination happens before Wait,
	// above.
	sandbox.CleanupSandboxCmd(sandboxCmd)

	// Sweep once more after Wait for a descendant that exited or reparented in
	// the narrow interval around the first sweep.
	if subreaperEnabled {
		killAdoptedDescendants()
	}

	// A cancelled transport can still have signed refusals to finish.
	drainParent, drainGrace := ctx, opts.inputDrainGrace()
	if opts.receiptEffects.enabled {
		drainParent, drainGrace = context.WithoutCancel(ctx), sessionGrace
		if ctx.Err() != nil {
			if closer, ok := clientIn.(io.Closer); ok {
				_ = closer.Close()
			}
		}
	}
	drainCtx, drainCancel := context.WithTimeout(drainParent, drainGrace)
	defer drainCancel()
	drained := waitMCPInputDrain(drainCtx, inputDone, blockedDone)
	if !drained && opts.receiptEffects.enabled {
		interruptNativeOutput(clientOut)
		logAsync(safeLogW, "pipelock: timed out waiting for sandboxed MCP input drain\n")
	}
	scanErr = stdioReplyFailure(scanErr, replyFailed)
	// With receipts off nothing above released a client write still blocked
	// after the drain gave up. The pending timeout replies below go to the same
	// output, so it cannot be interrupted before they are written; the
	// timeout case releases it afterwards, and every other case has no reply
	// to protect and releases it here.
	releaseOutput := !drained && !opts.receiptEffects.enabled
	if releaseOutput {
		logAsync(safeLogW, "pipelock: timed out waiting for sandboxed MCP input drain\n")
		if !errors.Is(scanErr, transport.ErrResponseTimeout) {
			interruptNativeOutput(clientOut)
		}
	}
	if errors.Is(scanErr, transport.ErrResponseTimeout) {
		switch {
		case releaseOutput:
			emitPendingTimeoutResponsesReleasing(clientOut, safeClientOut, safeLogW, tracker, fwdOpts)
		case !opts.receiptEffects.enabled:
			emitPendingTimeoutResponses(safeClientOut, safeLogW, tracker, fwdOpts)
		case drained && drainCtx.Err() == nil:
			stop := context.AfterFunc(drainCtx, func() { interruptNativeOutput(clientOut) })
			fwdOpts.WarnContext = drainCtx
			emitPendingTimeoutResponses(safeClientOut, safeLogW, tracker, fwdOpts)
			stop()
		default:
			emitPendingIncompleteOutcomes(safeLogW, tracker, fwdOpts, "response_timeout")
		}
	} else {
		reason := stdioIncompleteReason(scanErr, "upstream_closed")
		if reason == "upstream_closed" && downstreamWriteFailed && opts.receiptEffects.enabled {
			reason = "downstream_write_failed"
		}
		emitPendingIncompleteOutcomes(safeLogW, tracker, fwdOpts, reason)
	}

	if err := opts.nativeCapacityStopError(); err != nil {
		return err
	}
	if scanErr != nil {
		return fmt.Errorf("scanning: %w", scanErr)
	}

	var exitErr *exec.ExitError
	if errors.As(waitErr, &exitErr) {
		return fmt.Errorf("%w: %w", ErrSubprocessExit, waitErr)
	}

	return waitErr
}
