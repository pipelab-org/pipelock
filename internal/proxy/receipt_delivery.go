// Copyright 2026 Pipelab
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"

	"github.com/luckyPipewrench/pipelock/internal/audit"
	"github.com/luckyPipewrench/pipelock/internal/blockreason"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/httpstream"
	"github.com/luckyPipewrench/pipelock/internal/receipt"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

type v3DeliveryWriter struct {
	http.ResponseWriter
	admissionID  string
	auditLogger  *audit.Logger
	auditContext audit.LogContext
	// activity is nil on surfaces without a listener decision.
	activity *handlerDecision
	// Only the forward audit needs the size of a replacement on denial.
	forwardRefusal *responseDeliveryWriter

	proxy       *Proxy
	cfg         *config.Config
	request     *http.Request
	options     receipt.EmitOpts
	token       *proxyEffectToken
	card        *proxyEffectToken
	denied      error
	writeErr    error
	status      int
	length      int64
	written     int64
	framed      bool
	hijacked    bool
	blockLogged atomic.Bool
	cancel      context.CancelCauseFunc
}

// v3Delivery returns the v3 delivery writer behind w, or nil for other formats.
func v3Delivery(w http.ResponseWriter) *v3DeliveryWriter {
	delivery, _ := w.(*v3DeliveryWriter)
	return delivery
}

// logBlockOnce writes the one blocked line for a response. The delivery writer
// and the stream scan can both see the same refusal, in either order. A nil
// writer has no second path.
func (w *v3DeliveryWriter) logBlockOnce(logger *audit.Logger, actx audit.LogContext, layer, reason string) {
	if logger != nil && (w == nil || w.blockLogged.CompareAndSwap(false, true)) {
		logger.LogBlocked(actx, layer, reason)
	}
}

// logStreamReceiptBlock records a stream stopped because its receipt could not
// be written, unless the client had already left.
func (w *v3DeliveryWriter) logStreamReceiptBlock(ctx context.Context, logger *audit.Logger, actx audit.LogContext, err error) {
	if !receiptClientCanceled(ctx, err) {
		w.logBlockOnce(logger, actx, receiptEmissionFailedLayer, receiptEmissionBlockReason)
	}
}

// logStreamScanError is logResponseScanError for a stream.
func (w *v3DeliveryWriter) logStreamScanError(logger *audit.Logger, actx audit.LogContext, reason string) {
	logger.LogError(actx, errors.New(reason))
	w.logBlockOnce(logger, actx, scanner.AuditResponseScanError, reason)
}

func (p *Proxy) startReceiptDelivery(w http.ResponseWriter, r *http.Request, cfg *config.Config, source receipt.EmitOpts) (http.ResponseWriter, func()) {
	if p == nil || !p.receiptEffects.enabled {
		return w, func() {}
	}
	delivery := &v3DeliveryWriter{
		ResponseWriter: w, proxy: p, cfg: cfg, request: r, options: deliveryEffectOptions(source),
		auditLogger: p.logger, auditContext: audit.NewRequestLogContext(source.RequestID),
	}
	return delivery, delivery.finish
}

func deliveryEffectOptions(source receipt.EmitOpts) receipt.EmitOpts {
	source.ParentActionID = source.ActionID
	source.ActionID = receipt.NewActionID()
	return source
}

func (w *v3DeliveryWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *v3DeliveryWriter) admit(opts receipt.EmitOpts) (*proxyEffectToken, error) {
	return w.proxy.admitEffect(w.request.Context(), w.cfg, opts, boundaryDownstreamDelivery)
}

func (w *v3DeliveryWriter) deny(err error) {
	w.activity.refuseDelivery(w.request.Context(), err)
	w.denied = err
	w.logStreamReceiptBlock(w.request.Context(), w.auditLogger, w.auditContext, err)
	clear(w.Header())
	if w.options.Transport == TransportReverse {
		writeReverseProxyResponseReceiptRefusal(w.ResponseWriter, w.options.RequestID)
	} else {
		dst := w.ResponseWriter
		if w.options.Transport == TransportForward {
			w.forwardRefusal = &responseDeliveryWriter{ResponseWriter: dst}
			dst = w.forwardRefusal
		}
		writeReceiptEffectRefusal(dst, w.options.RequestID, blockreason.ResponseReceiptFailed)
	}
	if w.cancel != nil {
		w.cancel(err)
	}
}

func (w *v3DeliveryWriter) denyAdmission(err error) {
	if !w.adaptiveRefused() {
		w.deny(err)
	}
}

func (w *v3DeliveryWriter) adaptiveRefused() bool {
	adaptive, ok := w.ResponseWriter.(*adaptiveRefusalWriter)
	if !ok || keepsOwnRefusal(w.Header()) || !adaptive.refuse() {
		return false
	}
	opts := w.options
	opts.ActionID = ""
	opts.Verdict, opts.Layer, opts.Pattern = config.ActionBlock, adaptive.Header().Get(blockreason.HeaderLayer), adaptiveBlockedReason
	w.proxy.refuseEffect(w.request.Context(), w.cfg, opts, boundaryDownstreamDelivery)
	w.denied = errReceiptAdaptiveRefusal
	if w.cancel != nil {
		w.cancel(w.denied)
	}
	return true
}

var errReceiptAdaptiveRefusal = errors.New("adaptive enforcement withheld proxy delivery")

func (w *v3DeliveryWriter) WriteHeader(status int) {
	if w.status != 0 || w.denied != nil || (status >= http.StatusBadRequest && w.adaptiveRefused()) {
		return
	}
	if status < http.StatusOK && status != http.StatusSwitchingProtocols {
		opts := w.options
		opts.ActionID = receipt.NewActionID()
		token, err := w.admit(opts)
		if err != nil {
			w.denyAdmission(err)
			return
		}
		w.ResponseWriter.WriteHeader(status)
		w.proxy.settleEffect(w.request.Context(), opts, token)
		return
	}
	w.status = status
	if w.Header().Get(blockreason.HeaderReason) == "" {
		token, err := w.admit(w.options)
		if (err != nil || status >= http.StatusBadRequest) && w.adaptiveRefused() {
			w.proxy.refuseAdmittedEffect(w.request.Context(), w.options, token)
			return
		}
		if err != nil {
			w.deny(err)
			return
		}
		w.token = token
		if w.Header().Get(blockreason.HeaderRecordedReceipt) == "" {
			blockreason.SetRecordedReceipt(w.Header(), w.admissionID)
		}
		w.length, w.framed = responseFrameLength(w.request, status, w.Header())
	}
	w.ResponseWriter.WriteHeader(status)
}

func responseFrameLength(r *http.Request, status int, header http.Header) (int64, bool) {
	if r.ProtoMajor != 1 || status < http.StatusOK || len(header.Values("Trailer")) != 0 || len(header.Values("Transfer-Encoding")) != 0 {
		return 0, false
	}
	for name := range header {
		if strings.HasPrefix(name, http.TrailerPrefix) {
			return 0, false
		}
	}
	if r.Method == http.MethodHead || status == http.StatusNoContent || status == http.StatusNotModified {
		return 0, true
	}
	length, err := strconv.ParseInt(header.Get("Content-Length"), 10, 64)
	return length, err == nil && length >= 0
}

func (w *v3DeliveryWriter) Write(body []byte) (int, error) {
	if w.status == 0 {
		w.WriteHeader(http.StatusOK)
	}
	if w.denied != nil {
		return 0, w.denied
	}
	n, err := w.ResponseWriter.Write(body)
	w.written += int64(n)
	if n != len(body) && err == nil {
		err = io.ErrShortWrite
	}
	if err != nil {
		w.writeErr = err
	}
	return n, err
}

func (w *v3DeliveryWriter) Flush() { _ = w.FlushError() }

func (w *v3DeliveryWriter) FlushError() error {
	if w.status == 0 {
		w.WriteHeader(http.StatusOK)
	}
	if w.denied != nil {
		return w.denied
	}
	err := http.NewResponseController(w.ResponseWriter).Flush()
	if err != nil {
		w.writeErr = err
	}
	return err
}

func (w *v3DeliveryWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	if w.status != 0 || w.hijacked {
		return nil, nil, http.ErrNotSupported
	}
	if w.denied != nil {
		return nil, nil, w.denied
	}
	token, err := w.admit(w.options)
	if err != nil {
		w.denyAdmission(err)
		return nil, nil, w.denied
	}
	conn, buf, err := http.NewResponseController(w.ResponseWriter).Hijack()
	if err != nil && conn == nil {
		if refuseErr := token.Refuse(w.request.Context()); refuseErr != nil {
			w.proxy.logReceiptEmissionFailure(w.options, refuseErr)
		}
		return nil, nil, err
	}
	w.token, w.hijacked = token, true
	return conn, buf, err
}

// completeCardAcceptance settles checks for a baseline change already applied.
func (w *v3DeliveryWriter) completeCardAcceptance(ctx context.Context) {
	w.proxy.confirmObservedEffect(ctx, w.options, w.card, true)
	w.card = nil
}

func (w *v3DeliveryWriter) finish() {
	ctx := w.request.Context()
	if w.card != nil && w.token == nil {
		w.proxy.refuseAdmittedEffect(ctx, w.options, w.card)
		w.card = nil
	}
	if w.token == nil {
		// An aborted stream makes net/http discard buffered writes. A denied
		// delivery has written only its fixed, framed refusal, whether adaptive
		// enforcement or receipt admission refused it. Keep the delivery blocked
		// even if the flush succeeds.
		if w.denied != nil {
			if err := flushResponseBeforeOutcome(w.ResponseWriter, w.request, w.cfg); err != nil {
				recordStreamError(ctx, w.proxy.logger, audit.NewRequestLogContext(w.options.RequestID), err)
			}
		}
		return
	}
	complete, flushErr := w.observeDelivery()
	for _, token := range []*proxyEffectToken{w.token, w.card} {
		if token != nil {
			if err := token.ConfirmDelivery(ctx, func() (bool, error) { return complete, flushErr }); err != nil {
				w.proxy.logReceiptEmissionFailure(w.options, err)
			}
		}
	}
}

func (w *v3DeliveryWriter) observeDelivery() (bool, error) {
	if w.hijacked || w.writeErr != nil || w.request.Context().Err() != nil {
		return false, w.writeErr
	}
	_, framed := responseFrameLength(w.request, w.status, w.Header())
	err := flushOutcomeResponse(w.ResponseWriter, w.request, w.cfg, true)
	observed := httpstream.CanObserveFlush(w.ResponseWriter)
	return observed && framed && w.framed && (w.request.Method == http.MethodHead || w.written == w.length), err
}

func setReceiptDeliveryShield(w http.ResponseWriter, summary *receipt.ShieldSummary) {
	if delivery, ok := w.(*v3DeliveryWriter); ok {
		delivery.options.Shield = summary
	}
}
