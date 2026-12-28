// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package recorder

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/luckyPipewrench/pipelock/internal/receiptcontent"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

// ContentScan is a clean receipt content scan performed by one recorder with
// its own receipt detector. Its fields are private so a caller cannot
// manufacture one; BindReceiptContent turns it into a ReceiptScan for the
// exact final detail bytes.
type ContentScan struct {
	producer  *receiptcontent.Producer
	detail    []byte
	mirror    receiptcontent.Outer
	hasMirror bool
	recorder  *Recorder
	kind      string
	digest    [32]byte
	off       bool
}

// ReceiptDetector returns the detector this recorder applies to receipt
// content, or nil when receipt redaction is disabled. NewWithScanner binds the
// quiet variant of its scanner, so repeated views emit no warn telemetry. The
// detector is owned by the recorder for its whole lifetime: a request-scanner
// reload never replaces it, and closing a reloaded request scanner does not
// stop text DLP, which reads immutable compiled patterns.
func (r *Recorder) ReceiptDetector() receiptcontent.Detector {
	if r == nil || r.nop || !r.cfg.Redact {
		return nil
	}
	if r.contentDetector != nil {
		return r.contentDetector
	}
	if r.contentCache != nil {
		return r.contentCache.Detect
	}
	return nil
}

// admitContentScan waits for one of the recorder's inspection slots. The caller
// runs its inspection with the returned context, then calls release.
//
// Receipt projections can spend very different amounts of CPU on fragment
// views. Admit only as many active projections per recorder as the process has
// CPUs, so a burst of short scans cannot keep a longer scan sharing a CPU with
// the whole burst. The slot covers inspection only and is returned before
// signing, appending or confirming.
func (r *Recorder) admitContentScan(ctx context.Context) (context.Context, func(), error) {
	slots := r.contentScanSlots
	if slots == nil {
		return ctx, func() {}, nil
	}
	select {
	case slots <- struct{}{}:
	default:
		if wait := r.contentScanWait.Load(); wait != nil {
			(*wait)()
		}
		select {
		case slots <- struct{}{}:
		case <-ctx.Done():
			return ctx, nil, errors.Join(scanner.ErrTextDLPIncomplete, ctx.Err())
		}
	}
	if hold := r.contentScanHold.Load(); hold != nil {
		(*hold)()
	}
	if err := ctx.Err(); err != nil {
		<-slots
		return ctx, nil, errors.Join(scanner.ErrTextDLPIncomplete, err)
	}
	// Different fragments can contain the same encoded segments. Reuse their
	// exact decoder results within this projection. Every candidate still runs
	// the detector with its own inspection budget.
	shared, done := scanner.WithSharedDecodes(ctx)
	return shared, func() { done(); <-slots }, nil
}

// ScanReceiptContent projects detail with the producer's registered schema
// and scans the projection with this recorder's receipt detector. A clean
// projection returns a ContentScan. Detector hits are returned in the report
// with a nil scan, so the producer can redact redactable values before
// signing and scan again; projection or budget refusals return a
// *receiptcontent.RejectionError. With redaction disabled nothing is scanned
// and the returned scan binds no content.
func (r *Recorder) ScanReceiptContent(ctx context.Context, p *receiptcontent.Producer, detail []byte) (receiptcontent.Report, *ContentScan, error) {
	return r.scanReceipt(ctx, p, detail, false)
}

func (r *Recorder) scanReceipt(ctx context.Context, p *receiptcontent.Producer, detail []byte, valuesOnly bool) (receiptcontent.Report, *ContentScan, error) {
	if p == nil {
		return receiptcontent.Report{}, nil, errors.New("recorder: receipt content scan requires a registered producer")
	}
	det := r.ReceiptDetector()
	if det == nil {
		return receiptcontent.Report{}, &ContentScan{recorder: r, kind: p.Kind(), off: true}, nil
	}
	ctx, release, err := r.admitContentScan(ctx)
	if err != nil {
		return receiptcontent.Report{}, nil, err
	}
	defer release()
	proj, err := p.Project(detail)
	if err != nil {
		return receiptcontent.Report{}, nil, err
	}
	var rep receiptcontent.Report
	switch {
	case r.contentDetector == nil && r.contentCache != nil && valuesOnly:
		rep, err = r.contentCache.ScanValues(ctx, proj)
	case r.contentDetector == nil && r.contentCache != nil:
		rep, err = r.contentCache.Scan(ctx, proj)
	default:
		rep, err = receiptcontent.Scan(ctx, det, proj)
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		switch {
		case errors.Is(err, scanner.ErrTextDLPIncomplete):
			err = errors.Join(err, ctxErr)
		case err == nil && rep.Clean():
			err = errors.Join(scanner.ErrTextDLPIncomplete, ctxErr)
		}
	}
	if err != nil || !rep.Clean() {
		return rep, nil, err
	}
	mirror, ok := proj.Mirror()
	return rep, &ContentScan{
		recorder: r, kind: p.Kind(), digest: proj.Digest(),
		producer: p, detail: bytes.Clone(detail), mirror: mirror, hasMirror: ok,
	}, nil
}

// ScanReceiptValues is ScanReceiptContent without the search for a secret split
// between fields. It is for detail the producer will shorten before signing, so
// it never returns a ContentScan: the producer must still pass what it keeps to
// ScanReceiptContent.
func (r *Recorder) ScanReceiptValues(ctx context.Context, p *receiptcontent.Producer, detail []byte) (receiptcontent.Report, *ContentScan, error) {
	rep, _, err := r.scanReceipt(ctx, p, detail, true)
	return rep, nil, err
}

// ReceiptSearchNeedsContext reports whether the split search must also read text
// the producer is about to drop: a loaded pattern counts only near a keyword, or
// the detector is a caller's own function that can't be asked.
func (r *Recorder) ReceiptSearchNeedsContext() bool {
	return r != nil && (r.contentCache == nil || r.contentDetector != nil || r.receiptScanner.HasKeywordDLP())
}

// recorderSessionProducer classifies a recorder session handle on its own.
// Every entry's SessionID must equal a session this recorder acquired, so the
// handle is validated once, when it is acquired, instead of on every entry.
var recorderSessionProducer = receiptcontent.Register(receiptcontent.Schema{
	Kind:   "pipelock.recorder_session.v1",
	Fields: map[string]receiptcontent.Class{"session_id": receiptcontent.RunSession},
})

// checkSessionContent validates a session handle before this recorder binds
// it. The operator base of a run session minted by this process is scanned
// as an identity and its generated suffix is excluded; any other handle is
// scanned whole. A hit is a typed rejection: a session handle names the
// evidence file and is never redacted.
func (r *Recorder) checkSessionContent(session string) error {
	det := r.ReceiptDetector()
	if det == nil {
		return nil
	}
	detail, err := json.Marshal(map[string]string{"session_id": session})
	if err != nil {
		return fmt.Errorf("recorder: marshal session handle: %w", err)
	}
	proj, err := recorderSessionProducer.Project(detail)
	if err != nil {
		return err
	}
	rep, err := receiptcontent.Scan(context.Background(), det, proj)
	if err != nil {
		return err
	}
	return rep.Err()
}

// ErrContentChanged means the final detail's content projection differs from
// the projection that was scanned. It indicates a producer bug: content must
// be frozen before the scan, and lock-owned stamps are generated fields.
var ErrContentChanged = errors.New("receipt content changed after scan")

// BindReceiptContent binds a clean ContentScan to the exact final detail
// bytes. When bytes or producer differ it reprojects and refuses a
// different digest, so generated fields stamped under a chain lock need no
// rescan while any content change does. The result is the ReceiptScan the
// write boundary checks byte for byte.
func (r *Recorder) BindReceiptContent(cs *ContentScan, p *receiptcontent.Producer, detail []byte) (ReceiptScan, error) {
	if cs == nil || cs.recorder != r || p == nil || cs.kind != p.Kind() {
		return ReceiptScan{}, errors.New("recorder: receipt content scan attestation is invalid")
	}
	// A scan owns its bytes. Producer identity matters because fixed-value
	// classifications can differ even for the same registered kind.
	if cs.producer == p && cs.hasMirror && bytes.Equal(cs.detail, detail) {
		mirror := cs.mirror
		return ReceiptScan{recorder: r, detail: cs.detail, outer: &mirror}, nil
	}
	var outer receiptcontent.Outer
	var ok bool
	if cs.off {
		var err error
		outer, err = p.Outer(detail)
		ok = err == nil
	} else {
		proj, err := p.Project(detail)
		if err != nil {
			return ReceiptScan{}, err
		}
		if proj.Digest() != cs.digest {
			return ReceiptScan{}, fmt.Errorf("recorder: %s: %w", p.Kind(), ErrContentChanged)
		}
		outer, ok = proj.Mirror()
	}
	if !ok {
		return ReceiptScan{}, &receiptcontent.RejectionError{Kind: p.Kind(), View: receiptcontent.ViewMalformed, Reason: "outer fields cannot be derived"}
	}
	return ReceiptScan{recorder: r, detail: bytes.Clone(detail), outer: &outer}, nil
}
