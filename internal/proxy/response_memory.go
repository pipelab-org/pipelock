// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bytes"
	"context"
	"errors"
	"io"
	"math"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/blockreason"
	"github.com/luckyPipewrench/pipelock/internal/config"
)

const (
	responsePrefix       = 64 << 10
	responseBaseline     = 150 << 20
	responseReadFloor    = 22 << 20
	responseScanCost     = 12
	responseReadStep     = 1 << 20
	responseWriteStep    = 8 << 10
	responseMemoryLayer  = "response_memory"
	responseMemoryReason = "response memory admission timed out (Go memory limit)"
)

var (
	processResponses  atomic.Pointer[responseQueue]
	errResponseMemory = errors.New(responseMemoryReason)
)

// SetMemoryLimits installs the shared allowances once at run startup. Bodies
// take turns under limit, the Go memory limit. safe is what Go may use before
// the kernel kills the process, or 0 if nothing enforces a limit.
// Reload changes individual read caps without replacing outstanding charges.
func SetMemoryLimits(limit, safe int64) {
	allowance := max(0, limit-responseBaseline)
	reads := max(responseReadFloor, allowance/4)
	processResponses.Store(&responseQueue{readLimit: reads, scanLimit: max(0, allowance-reads)})
	processRequests.Store(newRequestScans(limit, safe))
}

// responseQueue bounds buffered responses with two separate allowances. A body
// is charged for the bytes it holds as it arrives. A scan is charged for its
// working memory only once the whole body is here, so a slow download never
// holds the much larger scan allowance while it waits for the network.
type responseQueue struct {
	mu                  sync.Mutex
	readLimit, readUsed int64 // every buffer except the overflow response's
	largeUsed           int64 // the part of readUsed held by large buffers
	scanLimit, scanUsed int64
	// busy and largeBusy count holders in readUsed and largeUsed that aren't
	// waiting to read more. Each finishes without needing the read allowance.
	busy, largeBusy int
	// overflow is the one response that may read past the allowance. It holds
	// only its own size limit's worth and never counts against the others.
	overflow     *responseLease
	reads, scans []*responseWait
	// growing lets one response at a time copy into a larger buffer. The old
	// buffer isn't charged during the copy, so only one is ever left out.
	growing sync.Mutex
}

type responseWait struct {
	lease *responseLease
	size  int64
	ready chan struct{}
}

type responseLease struct {
	queue    *responseQueue
	patience time.Duration // left for waiting; zero means no limit of its own
	deadline time.Time     // the upstream request's own deadline
	held     int64         // body bytes
	scanning int64         // scan working memory
	sent     bool          // a passthrough's buffered start is gone
	client   func(time.Time)
	tail     *sentBody // what a second read left unread of a kept buffer
}

// settle grants every wait that now fits. Callers hold q.mu.
func (q *responseQueue) settle() {
	// Scans always finish, so they run in arrival order. One whose estimate
	// exceeds the whole allowance runs alone.
	for len(q.scans) > 0 {
		w := q.scans[0]
		if q.scanUsed != 0 && w.size > q.scanLimit-q.scanUsed {
			break
		}
		q.scans = slices.Delete(q.scans, 0, 1)
		q.scanUsed += w.size
		w.lease.scanning = w.size
		close(w.ready)
	}
	q.settleReads()
}

// settleReads lets a reader that fits pass earlier ones that don't.
func (q *responseQueue) settleReads() {
	before := q.overflow
	q.reads = slices.DeleteFunc(q.reads, func(w *responseWait) bool {
		l, large := w.lease, w.size > responseReadStep
		switch {
		case l == q.overflow || q.fits(l, w.size):
		case large && q.overflow == nil && q.largeBusy == 0:
			// Every large response is waiting, so none can finish and make
			// room. The oldest goes on outside the allowance.
			q.count(l, -1)
			q.overflow = l
		case !large && q.busy == 0:
			// The same for small ones, which can't exceed it by much.
		default:
			return false
		}
		q.count(l, -1)
		l.held = w.size
		q.count(l, 1)
		q.active(l, 1)
		close(w.ready)
		return true
	})
	if q.overflow != before {
		q.settleReads() // its old charge is free for readers already passed over
	}
}

// fits reports whether l may hold size bytes. Large buffers share three
// quarters of the allowance, so ordinary pages always have the rest.
func (q *responseQueue) fits(l *responseLease, size int64) bool {
	if size-l.held > q.readLimit-q.readUsed {
		return false
	}
	if size <= responseReadStep {
		return true
	}
	if l.large() {
		size -= l.held
	}
	return size <= q.readLimit/4*3-q.largeUsed
}

func (l *responseLease) large() bool { return l.held > responseReadStep }

func (q *responseQueue) count(l *responseLease, sign int64) {
	if l == q.overflow {
		return
	}
	q.readUsed += sign * l.held
	if l.large() {
		q.largeUsed += sign * l.held
	}
}

func (q *responseQueue) active(l *responseLease, sign int) {
	if l == q.overflow || l.held == 0 {
		return
	}
	q.busy += sign
	if l.large() {
		q.largeBusy += sign
	}
}

// wait queues for size bytes on one allowance and blocks until granted.
func (l *responseLease) wait(ctx context.Context, line *[]*responseWait, size int64) error {
	if errors.Is(ctx.Err(), context.Canceled) {
		return ctx.Err()
	}
	q := l.queue
	reading := line == &q.reads
	w := &responseWait{lease: l, size: size, ready: make(chan struct{})}
	q.mu.Lock()
	if reading {
		q.active(l, -1)
	}
	*line = append(*line, w)
	q.settle()
	q.mu.Unlock()
	select {
	case <-w.ready:
		if errors.Is(ctx.Err(), context.Canceled) {
			return ctx.Err()
		}
		return nil
	default:
	}
	caller := ctx
	if !l.deadline.IsZero() {
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(ctx, l.deadline)
		defer cancel()
	}
	if l.patience > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, l.patience)
		defer cancel()
	}
	start := time.Now()
	select {
	case <-w.ready:
		if errors.Is(caller.Err(), context.Canceled) {
			return caller.Err()
		}
		if ctx.Err() != nil {
			// The wait ran out as it was granted. release returns the charge.
			return errResponseMemory
		}
		if l.patience > 0 {
			l.patience = max(1, l.patience-time.Since(start))
		}
		return nil
	case <-ctx.Done():
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	select {
	case <-w.ready:
		// Granted while giving up. release returns it.
	default:
		i := slices.Index(*line, w)
		*line = slices.Delete(*line, i, i+1)
		if reading {
			q.active(l, 1)
		}
		q.settle()
	}
	if errors.Is(caller.Err(), context.Canceled) {
		return caller.Err()
	}
	return errResponseMemory
}

// scan replaces any earlier scan charge with one for a body of size bytes.
func (l *responseLease) scan(ctx context.Context, size int64) error {
	if l == nil || l.queue == nil {
		return nil
	}
	l.finishScan()
	if size <= responsePrefix {
		return nil
	}
	return l.wait(ctx, &l.queue.scans, size*responseScanCost)
}

// finishScan returns the scan charge and keeps the body's.
func (l *responseLease) finishScan() {
	if l == nil || l.queue == nil {
		return
	}
	q := l.queue
	q.mu.Lock()
	q.scanUsed -= l.scanning
	l.scanning = 0
	q.settle()
	q.mu.Unlock()
}

func (l *responseLease) release() {
	if l.queue == nil {
		return
	}
	if l.client != nil {
		l.client(time.Time{})
		l.client = nil
	}
	q := l.queue
	q.mu.Lock()
	q.scanUsed -= l.scanning
	l.scanning = 0
	q.dropBody(l)
	q.settle()
	q.mu.Unlock()
}

// dropBody returns the body charge. Callers hold q.mu and settle afterwards.
func (q *responseQueue) dropBody(l *responseLease) {
	q.active(l, -1)
	q.count(l, -1)
	l.held = 0
	if q.overflow == l {
		q.overflow = nil
	}
}

// passthrough streams a buffered start and then the rest of the upstream body.
// The start's charge is returned once it has been sent, so a long download
// doesn't keep other responses waiting for memory it no longer uses. When rest
// begins with more of the same buffer, the charge covers that part too.
func (l *responseLease) passthrough(start []byte, rest io.Reader) io.Reader {
	if l.tail != nil {
		l.tail.last = true
		return io.MultiReader(bytes.NewReader(start), rest)
	}
	return io.MultiReader(&sentBody{Reader: bytes.NewReader(start), lease: l, last: true}, rest)
}

// sentBody is a charged buffer. The read that finds it empty comes after its
// last bytes were written, so it lets go of the buffer then, and returns the
// charge if the buffer was the last one charged.
type sentBody struct {
	io.Reader
	lease *responseLease
	last  bool
}

func (b *sentBody) Read(p []byte) (int, error) {
	n, err := b.Reader.Read(p)
	if !errors.Is(err, io.EOF) {
		return n, err
	}
	b.Reader = http.NoBody
	if b.lease.tail == b {
		b.lease.tail = nil
	}
	if q := b.lease.queue; q != nil && b.last {
		q.mu.Lock()
		q.dropBody(b.lease)
		q.settle()
		q.mu.Unlock()
		b.lease.sent = true
	}
	return n, err
}

// deliver starts sending the scanned body, which stays charged until release.
// Without a server write timeout, a client that stopped reading would hold that
// charge for good, so each small chunk gets the idle time a tunnel gets. A
// client is cut off only if it reads less than one chunk in that time.
func (l *responseLease) deliver(w http.ResponseWriter, r *http.Request, cfg *config.Config) http.ResponseWriter {
	l.finishScan()
	server, _ := r.Context().Value(http.ServerContextKey).(*http.Server)
	if l.held == 0 || server != nil && server.WriteTimeout > 0 {
		return w
	}
	ctx, controller := r.Context(), http.NewResponseController(w)
	l.client = func(deadline time.Time) {
		if isNativeCapacityStop(context.Cause(ctx)) {
			_ = controller.SetWriteDeadline(time.Now())
			return
		}
		_ = controller.SetWriteDeadline(deadline)
		if isNativeCapacityStop(context.Cause(ctx)) {
			// Keep the cutoff a capacity stop has already set.
			_ = controller.SetWriteDeadline(time.Now())
		}
	}
	before := func() { l.client(l.writeDeadline(cfg)) }
	before() // headers may be flushed ahead of the body
	return &pacedWriter{ResponseWriter: w, before: before, after: func() { l.client(time.Time{}) }}
}

// writeDeadline bounds a write only while a charge is held. The rest of a
// passthrough download holds none, so a slow client may take its time.
func (l *responseLease) writeDeadline(cfg *config.Config) time.Time {
	if l.sent {
		return time.Time{}
	}
	return time.Now().Add(clientIdleTimeout(cfg))
}

// flush reports whether a charged body reached the client. It uses the same
// deadline as each write, which never outlives a capacity stop.
func (l *responseLease) flush(w http.ResponseWriter, r *http.Request, cfg *config.Config) error {
	if l.client != nil {
		l.client(l.writeDeadline(cfg))
	}
	err := http.NewResponseController(w).Flush()
	if l.client != nil {
		l.client(time.Time{})
	}
	if err == nil || errors.Is(err, http.ErrNotSupported) {
		return nil // an unsupported flush counts as it does for an uncharged body
	}
	if cause := context.Cause(r.Context()); isNativeCapacityStop(cause) {
		return cause
	}
	return err
}

// pacedWriter arms the deadline only while it writes. HTTP/2 resets a stream
// whose deadline passes, even when it is only waiting for the upstream.
type pacedWriter struct {
	http.ResponseWriter
	before, after func()
}

func (w *pacedWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *pacedWriter) Write(body []byte) (int, error) {
	written := 0
	for {
		chunk := body[written:min(len(body), written+responseWriteStep)]
		w.before()
		n, err := w.ResponseWriter.Write(chunk)
		w.after()
		written += n
		if err == nil && n != len(chunk) {
			err = io.ErrShortWrite
		}
		if err != nil || written == len(body) {
			return written, err
		}
	}
}

// pacedBody does the same for a body that httputil.ReverseProxy copies.
type pacedBody struct {
	io.ReadCloser
	before, after func()
}

func (b *pacedBody) Read(p []byte) (int, error) {
	b.after()
	n, err := b.ReadCloser.Read(p[:min(len(p), responseWriteStep)])
	b.before() // the copied bytes are written next
	return n, err
}

// readResponse reads up to capBytes and one probe byte, then takes the scan
// charge for what it read. The first 64 KiB never waits. A body past the cap
// isn't charged for a scan: the caller refuses it, streams it, or charges the
// part it goes on to scan.
func (b *sizeExemptScanBudget) readResponse(ctx context.Context, resp *http.Response, capBytes int64, cfg *config.Config, l *responseLease) ([]byte, error) {
	body, err := b.readUnscanned(ctx, resp, capBytes, cfg, l)
	if err != nil || int64(len(body)) > capBytes {
		return body, err
	}
	return body, l.scan(ctx, int64(len(body)))
}

// readUnscanned is readResponse for a body that no text scan will read.
func (b *sizeExemptScanBudget) readUnscanned(ctx context.Context, resp *http.Response, capBytes int64, cfg *config.Config, l *responseLease) ([]byte, error) {
	capBytes = min(capBytes, math.MaxInt64-1) // leave room for the probe byte
	if b.responses == nil {
		return io.ReadAll(io.LimitReader(resp.Body, capBytes+1))
	}
	l.finishScan()
	if l.queue == nil {
		l.queue = b.responses
		l.patience = time.Duration(max(0, cfg.FetchProxy.TimeoutSeconds)) * time.Second
		if resp.Request != nil {
			l.deadline, _ = resp.Request.Context().Deadline()
		}
	}
	if kept, ok := resp.Body.(*keptBody); ok {
		return l.reuse(ctx, resp, kept, capBytes+1)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, min(capBytes, responsePrefix)+1))
	if err != nil || capBytes <= responsePrefix || len(body) <= responsePrefix {
		return body, err
	}
	return l.readAll(ctx, resp.Body, body, resp.ContentLength, capBytes+1)
}

// keptBody is a body whose start is already in memory and charged, so a second
// buffered read can use those bytes instead of an uncharged copy.
type keptBody struct {
	io.Reader
	io.Closer
	start []byte
	rest  io.Reader // nil when start is the whole body
}

func keepBody(start []byte, rest io.ReadCloser) *keptBody {
	if rest == nil {
		return &keptBody{Reader: bytes.NewReader(start), Closer: http.NoBody, start: start}
	}
	return &keptBody{Reader: io.MultiReader(bytes.NewReader(start), rest), Closer: rest, start: start, rest: rest}
}

// reuse returns up to limit bytes of a kept body that nothing has read yet, and
// leaves the remainder in resp.Body.
func (l *responseLease) reuse(ctx context.Context, resp *http.Response, kept *keptBody, limit int64) ([]byte, error) {
	n := min(int64(len(kept.start)), limit)
	body := kept.start[:n:n] // an append must not overwrite the remainder
	var remainder []io.Reader
	if n < int64(len(kept.start)) { // an empty reader would keep the buffer alive
		tail := &sentBody{Reader: bytes.NewReader(kept.start[n:]), lease: l}
		if l.tail == nil { // an earlier one comes later in the body
			l.tail = tail
		}
		remainder = append(remainder, tail)
	}
	if kept.rest != nil {
		remainder = append(remainder, kept.rest)
	}
	resp.Body = readCloserWithClose{Reader: io.MultiReader(remainder...), Closer: kept.Closer}
	if n == limit || kept.rest == nil {
		return body, nil
	}
	return l.readAll(ctx, kept.rest, body, resp.ContentLength, limit)
}

// readAll extends body to EOF or limit bytes, charging each larger buffer
// before allocating it. declared only sizes the buffer; net/http checks it.
func (l *responseLease) readAll(ctx context.Context, r io.Reader, body []byte, declared, limit int64) ([]byte, error) {
	// ReadAll may have left spare capacity in the prefix buffer. Charge it
	// before reading into it, even when the next read is already EOF.
	if int64(cap(body)) > l.held {
		if err := l.wait(ctx, &l.queue.reads, int64(cap(body))); err != nil {
			return nil, err
		}
	}
	for have := int64(len(body)); have < limit; have = int64(len(body)) {
		if len(body) == cap(body) {
			size := 2 * have
			if declared >= have && declared < size {
				size = declared + 1 // one spare byte to see EOF
			}
			size = min(size, limit)
			if size > l.held {
				if err := l.wait(ctx, &l.queue.reads, size); err != nil {
					return nil, err
				}
			}
			l.queue.growing.Lock()
			next := make([]byte, have, size)
			copy(next, body)
			body = next
			l.queue.growing.Unlock()
		}
		n, err := r.Read(body[have:min(int64(cap(body)), limit)])
		body = body[:have+int64(n)]
		if errors.Is(err, io.EOF) {
			return body, nil
		}
		if err != nil {
			return body, err
		}
	}
	return body, nil
}

// chargedBody charges a continuation for the bytes it is about to add, in steps
// so that a slow download holds little more than it has buffered. The spare
// covers what buffering holds beyond the bytes themselves.
type chargedBody struct {
	io.Reader
	ctx   context.Context
	lease *responseLease
	have  int64
	spare int64 // percent of the bytes read that buffering holds on top
	extra int64 // anything else held beside the body
	err   error
}

func (b *chargedBody) Read(p []byte) (int, error) {
	if b.err != nil {
		return 0, b.err
	}
	p = p[:min(len(p), responsePrefix)]
	if b.reserve(int64(len(p))) != nil {
		return 0, b.err
	}
	n, err := b.Reader.Read(p)
	b.have += int64(n)
	return n, err
}

func (b *chargedBody) reserve(more int64) error {
	need := b.have + more
	if need += need*b.spare/100 + b.extra; need > b.lease.held {
		b.err = b.lease.wait(b.ctx, &b.lease.queue.reads, need+responseReadStep)
	}
	return b.err
}

func (l *responseLease) charged(ctx context.Context, prefix []byte, body io.Reader, spare int64) *chargedBody {
	if l.queue == nil {
		return nil
	}
	return &chargedBody{Reader: body, ctx: ctx, lease: l, have: int64(len(prefix)), spare: spare}
}

// responseMemoryInfo describes the refusal. The upstream has already answered,
// so only a request without side effects is offered for a retry.
func responseMemoryInfo(method string) blockreason.Info {
	info := blockInfoFor(blockreason.Timeout, responseMemoryLayer)
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodOptions, http.MethodTrace:
	default:
		info.Retry = blockreason.RetryNone
	}
	return info
}

// readStructuredAdmitted drops the scan charge while more of the body arrives,
// then takes one for the whole body before building the views to scan.
func (b *sizeExemptScanBudget) readStructuredAdmitted(ctx context.Context, prefix []byte, body io.Reader, cfg *config.Config, ordinaryCap int64, l *responseLease) ([]byte, *structuredResponseInspection, sizeExemptScanRelease, error) {
	l.finishScan()
	if !structuredJSONStartPossible(prefix) {
		return nil, nil, noopSizeExemptScanRelease, nil // nothing more is read
	}
	charged := l.charged(ctx, prefix, body, 25) // append grows a large slice by a quarter
	var admission structuredAdmission
	var scanErr error
	if charged != nil {
		// A full instance quota refuses at once, so don't queue for memory first.
		if !b.hasQuota(int64(len(prefix)), cfg.ResponseScanning.SizeExemptScanMaxInflightBytes) {
			return nil, nil, noopSizeExemptScanRelease, nil
		}
		body = charged
		admission.text = func(n int64) error {
			charged.extra += n
			return charged.reserve(0)
		}
		admission.views = func(size int64) error {
			scanErr = l.scan(ctx, size)
			return scanErr
		}
		// The reader copies the prefix into its own buffer first.
		charged.have *= 2
		if err := charged.reserve(0); err != nil {
			return nil, nil, noopSizeExemptScanRelease, err
		}
	}
	full, inspection, release := b.readStructuredResponse(ctx, prefix, body, cfg, ordinaryCap, admission)
	if inspection == nil {
		l.finishScan()
		if charged != nil && charged.err != nil {
			return nil, nil, release, charged.err
		}
		return nil, nil, release, scanErr
	}
	return full, inspection, release, nil
}

// readSizeExemptAdmitted does the same for a size-exempt host.
func (b *sizeExemptScanBudget) readSizeExemptAdmitted(ctx context.Context, host string, prefix []byte, body io.Reader, scanMaxBytes, inflightMaxBytes int, rem sizeRemedies, l *responseLease) ([]byte, sizeExemptScanRelease, *sizeExemptResponseReadError) {
	l.finishScan()
	// io.ReadAll joins its chunks into a second copy at the end, and the caller
	// keeps the prefix it copies first.
	if charged := l.charged(ctx, nil, io.MultiReader(bytes.NewReader(prefix), body), 100); charged != nil {
		charged.extra = int64(len(prefix))
		// A full instance quota refuses below at once. Otherwise wait for memory
		// without holding any quota, so other responses can still use it.
		if b.hasQuota(sizeExemptScanCeiling(scanMaxBytes), inflightMaxBytes) {
			if err := charged.reserve(charged.extra); err != nil {
				return nil, noopSizeExemptScanRelease, admissionFailure(err)
			}
		}
		prefix, body = nil, charged
	}
	full, release, failure := b.readBoundedSizeExemptResponse(host, prefix, body, scanMaxBytes, inflightMaxBytes, rem)
	if failure != nil {
		if errors.Is(failure.Err, errResponseMemory) {
			failure = admissionFailure(failure.Err)
		}
		return full, release, failure
	}
	err := l.scan(ctx, int64(len(full)))
	if err == nil {
		return full, release, nil
	}
	release()
	return nil, noopSizeExemptScanRelease, admissionFailure(err)
}

func admissionFailure(err error) *sizeExemptResponseReadError {
	if errors.Is(err, errResponseMemory) {
		return &sizeExemptResponseReadError{Kind: sizeExemptReadFailureInflight, Reason: responseMemoryReason, Err: err}
	}
	return &sizeExemptResponseReadError{Kind: sizeExemptReadFailureReadError, Reason: "response read error", Err: err}
}
