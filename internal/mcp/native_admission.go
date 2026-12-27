// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/ael"
	"github.com/luckyPipewrench/pipelock/internal/audit"
	"github.com/luckyPipewrench/pipelock/internal/blockreason"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/deferred"
	"github.com/luckyPipewrench/pipelock/internal/mcp/transport"
	"github.com/luckyPipewrench/pipelock/internal/scanner"

	"github.com/luckyPipewrench/pipelock/internal/receipt"
)

// A listener request can produce the bounded kill-switch batch receipts plus
// the input, forwarding, and stream terminal decisions. Individual SSE
// messages take their own reservations.
const (
	nativeMCPPendingRecords = 14 + receipt.DLPWarningSlots
	nativeMCPRequestRecords = maxKillSwitchBatchReceipts + 15 + receipt.DLPWarningSlots
	nativeMCPEventRecords   = 7 + receipt.DLPWarningSlots
)

func (o MCPProxyOpts) admitNativeRequest(logW io.Writer) (receipt.EmitOpts, error) {
	var admission receipt.EmitOpts
	var err error
	if o.ReceiptGroup != nil && o.ReceiptGroup.Shards != nil {
		admission, err = o.ReceiptGroup.Shards.AdmitNative(receipt.EmitOpts{}, nativeMCPRequestRecords)
	} else {
		// Embedded listeners use the process writer. Its reservation still
		// counts against the group's shared stop coordinator.
		admission, err = o.receiptEmitter().AdmitNative(receipt.EmitOpts{}, nativeMCPRequestRecords)
	}
	return o.resolveNativeRequest(logW, admission, err)
}

func (o MCPProxyOpts) resolveNativeRequest(logW io.Writer, admission receipt.EmitOpts, err error) (receipt.EmitOpts, error) {
	admission, err = o.resolveNativeAdmission(logW, admission, err)
	if err != nil {
		return admission, err
	}
	if o.legacyReceiptsRequired() {
		admission = admission.WithResultOwner()
	}
	return admission.ReserveNativeTerminal()
}

func (o MCPProxyOpts) resolveNativeAdmission(logW io.Writer, admission receipt.EmitOpts, err error) (receipt.EmitOpts, error) {
	required := o.requireReceipts()
	return receipt.ResolveNativeAdmission(admission, err, required, o.receiptEffects.enabled, func(err error) {
		if o.Metrics == nil || !errors.Is(err, ael.ErrUnavailable) {
			logReceiptEmitFailure(logW, err, required, config.ActionBlock)
			return
		}
		// An append failure can wrap the same error after admission.
		// Only a reservation refusal belongs to this counter and window.
		o.Metrics.RecordEmitFailure(receipt.FailReasonAELAdmission)
		logReceiptDiagnostic(logW, err, "native_ael_admission")
		if required {
			logBlockReceiptAuditGap(logW, err)
		}
	})
}

func (o MCPProxyOpts) nativeWarningContext(ctx context.Context, admission receipt.EmitOpts) (context.Context, func()) {
	e := o.receiptEmitter()
	if o.ReceiptGroup != nil && o.ReceiptGroup.Shards != nil && admission.NativeLease != nil {
		e, _ = o.ReceiptGroup.Shards.SelectedEmitter(admission)
	}
	return receipt.WithDLPWarningBudget(ctx, e, admission)
}

func trackNativeOutcome(tracker *RequestTracker, id json.RawMessage, outcome TrackedRequestOutcome) error {
	_, err := trackMCPAdmittedOutcome(io.Discard, MCPProxyOpts{}, tracker, id, outcome, false)
	return err
}

var errMCPOutcomeRegistration = errors.New("could not reserve a pending receipt outcome for this request ID")

// A receipt-backed send needs an owned reply registration, even when it
// does not need to transfer a legacy response budget.
func trackMCPAdmittedOutcome(logW io.Writer, opts MCPProxyOpts, tracker *RequestTracker, id json.RawMessage, outcome TrackedRequestOutcome, requireRegistration bool) (*requestRegistration, error) {
	if outcome.Receipt.NativeLease == nil {
		// A v3 send must not reach upstream after its registration is evicted.
		outcome.pinned = requireRegistration
		registration := trackMCPOutcome(logW, opts, tracker, id, outcome)
		if registration == nil && requireRegistration {
			return nil, errMCPOutcomeRegistration
		}
		return registration, nil
	}
	lease, err := outcome.Receipt.NativeLease.Split(nativeMCPPendingRecords)
	if err != nil {
		return nil, err
	}
	outcome.Receipt.NativeLease = lease
	outcome.Receipt.NativeTerminalLease = nil
	outcome.ownsNativeLease = true
	registration := trackMCPOutcome(logW, opts, tracker, id, outcome)
	if registration == nil {
		lease.Release()
		return nil, errMCPOutcomeRegistration
	}
	return registration, nil
}

func nativeAdmissionDenial(id json.RawMessage, err error) BlockedRequest {
	message := receipt.NativeAdmissionRefusalText(err)
	// Only fixed request-tracking errors can add specific client text.
	switch {
	case errors.Is(err, errMCPOutcomeRegistration):
		message = errMCPOutcomeRegistration.Error()
	case errors.Is(err, ael.ErrInvalidLease):
		message = ael.ErrInvalidLease.Error()
	}
	return BlockedRequest{
		ID: id, IsNotification: isRPCNotification(id),
		LogMessage: err.Error(), ErrorCode: -32007, ErrorMessage: message,
		ErrorData: mcpBlockReasonData(blockreason.ReceiptEmissionFailed),
	}
}

func writeNativeAdmissionDenial(o MCPProxyOpts, logW io.Writer, out transport.MessageWriter, frame MCPFrame, err error) {
	denial := nativeAdmissionDenial(frame.ID, err)
	if denial.IsNotification {
		dropMCPInputNotification(o, logW, nativeAdmissionAudit(), frame)
		return
	}
	descriptor := nativeAdmissionAudit()
	denial.v3Evidence = mcpInputDenialEvidence(o, frame, descriptor, receipt.EmitOpts{})
	inputMCPDenial(o, descriptor, &denial)
	if writeErr := deliverMCPInputResult(o, denial, out); writeErr != nil {
		_, _ = fmt.Fprintf(logW, "pipelock: write capacity refusal: %v\n", writeErr)
	}
}

func nativeAdmissionAudit() mcpDenialAudit {
	return mcpInputGateBlockAudit(scanner.AuditReceiptEmission, mcpReceiptEmissionReason, audit.BlockClassInfrastructureError)
}

func (o MCPProxyOpts) shutdownGrace() time.Duration {
	if o.ListenerShutdownTimeout > 0 {
		return o.ListenerShutdownTimeout
	}
	return 5 * time.Second
}

func (o MCPProxyOpts) nativeCapacity() *ael.Capacity {
	if o.ReceiptGroup != nil && o.ReceiptGroup.Shards != nil {
		return o.ReceiptGroup.Shards.ProcessEmitter().NativeCapacity()
	}
	return o.receiptEmitter().NativeCapacity()
}

func (o MCPProxyOpts) nativeCapacityStopError() error {
	select {
	case <-o.nativeCapacity().Stopped():
		return ael.ErrCapacity
	default:
		return nil
	}
}

// Stop a stdio read that started before capacity was reached. The response
// side remains open to settle replies already tracked against reserved space.
func (o MCPProxyOpts) closeNativeInputOnStop(input io.Reader) func() {
	closer, ok := input.(io.Closer)
	stopped := o.nativeCapacity().Stopped()
	if !ok || stopped == nil {
		return func() {}
	}
	disarm := make(chan struct{})
	joined := make(chan struct{})
	go func() {
		defer close(joined)
		select {
		case <-stopped:
			_ = closer.Close()
		case <-disarm:
		}
	}()
	return func() {
		close(disarm)
		<-joined
	}
}

// Deferred resolution outlives the request input iteration. Transfer its
// slots for resolution and an eventual response before registering the hold.
// The response can take its own reservation before the resolution settles.
func (o MCPProxyOpts) splitDeferredAdmission() (MCPProxyOpts, func(), error) {
	lease, err := o.nativeAdmission.NativeLease.Split(2 * nativeMCPPendingRecords)
	if err != nil || lease == nil {
		return o, func() {}, err
	}
	o.nativeAdmission.NativeLease = lease
	o.nativeAdmission.NativeTerminalLease = nil
	ctx, finishWarnings := o.nativeWarningContext(o.warnContext(), o.nativeAdmission)
	o.WarnContext = ctx
	return o, func() {
		finishWarnings()
		lease.Release()
	}, nil
}

func watchCapacityDeferrals(ctx context.Context, o MCPProxyOpts) {
	manager := o.deferManager()
	stopped := o.nativeCapacity().Stopped()
	if manager == nil || stopped == nil {
		return
	}
	select {
	case <-stopped:
		manager.ResolveAll(config.ActionBlock, deferred.SourceCancel)
	case <-ctx.Done():
	}
}

// inputDrainGrace is how long a stdio proxy waits for its client-input
// goroutine once the server side is finished and receipts are off.
func (o MCPProxyOpts) inputDrainGrace() time.Duration {
	if o.inputDrainGraceForTest > 0 {
		return o.inputDrainGraceForTest
	}
	return 5 * time.Second
}

// interruptNativeOutput wakes stream writes on a deadline-aware output or pipe.
func interruptNativeOutput(out io.Writer) {
	if deadline, ok := out.(interface{ SetWriteDeadline(time.Time) error }); ok {
		if err := deadline.SetWriteDeadline(time.Now()); err == nil {
			return
		}
	}
	if closer, ok := out.(io.Closer); ok {
		_ = closer.Close()
	}
}
