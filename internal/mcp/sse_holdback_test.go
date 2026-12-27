// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/mcp/transport"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
)

func sseEvents(values ...string) string {
	var b strings.Builder
	for _, v := range values {
		b.WriteString("data: " + v + "\n\n")
	}
	return b.String()
}

func sseTextDelta(text string) string {
	return `{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"` + text + `"}}`
}

func blockingA2ACfg() *config.A2AScanning {
	cfg := enabledA2ACfg()
	cfg.Action = config.ActionBlock
	return cfg
}

// sseHoldbackFiller is one clean event longer than the rolling scan window.
var sseHoldbackFiller = strings.Repeat("steady filler text ", rollingTailSize/19+1)

type sseTestScan func(ctx context.Context, body io.Reader, out io.Writer, opts GenericSSEScanOptions) error

func holdbackScans(sc *scanner.Scanner) map[string]sseTestScan {
	return map[string]sseTestScan{
		"generic": func(ctx context.Context, body io.Reader, out io.Writer, opts GenericSSEScanOptions) error {
			return ScanGenericSSEStreamWithOptions(ctx, body, out, nil, sc, enabledSSECfg(), opts)
		},
		"a2a": func(ctx context.Context, body io.Reader, out io.Writer, opts GenericSSEScanOptions) error {
			return ScanA2AStreamWithOptions(ctx, body, out, nil, sc, A2AStreamOptions{Config: blockingA2ACfg(), Warning: opts})
		},
	}
}

func TestSSEHoldback_BlockWithholdsEveryPartOfSplitMatch(t *testing.T) {
	sc := testA2AScanner(t)
	t.Cleanup(sc.Close)
	key := fakeAWSKey()
	words := strings.SplitAfter(a2aDepthInjection, " ")
	for name, scan := range holdbackScans(sc) {
		for _, tc := range []struct {
			name   string
			values []string
		}{
			{"credential deltas", []string{sseTextDelta("the id is "), sseTextDelta(key[:6]), sseTextDelta(key[6:13]), sseTextDelta(key[13:])}},
			{"wording deltas", []string{sseTextDelta(words[0]), sseTextDelta(words[1]), sseTextDelta(strings.Join(words[2:], ""))}},
		} {
			t.Run(name+"/"+tc.name, func(t *testing.T) {
				var out syncBuffer
				err := scan(t.Context(), strings.NewReader(sseEvents(tc.values...)), &out, GenericSSEScanOptions{})
				if (!errors.Is(err, ErrSSEStreamFinding) && !errors.Is(err, ErrA2AStreamFinding)) || !strings.Contains(err.Error(), "cross-event") {
					t.Fatalf("err = %v, want a cross-event finding", err)
				}
				if got := out.String(); got != "" {
					t.Fatalf("delivered %q before the match completed", got)
				}
			})
		}
	}
}

func TestSSEHoldback_LaterTextReleasesEarlierEvents(t *testing.T) {
	sc := testA2AScanner(t)
	t.Cleanup(sc.Close)
	for name, scan := range holdbackScans(sc) {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				pr, pw := io.Pipe()
				defer func() { _ = pw.Close() }()
				var out syncBuffer
				done := make(chan error, 1)
				go func() { done <- scan(t.Context(), pr, &out, GenericSSEScanOptions{}) }()
				early := sseEvents(sseTextDelta("first"), sseTextDelta("second"))
				_, _ = io.WriteString(pw, early)
				synctest.Wait()
				if out.String() != "" {
					t.Fatalf("delivered %q while a later event could still join it", out.String())
				}
				_, _ = io.WriteString(pw, sseEvents(sseTextDelta(sseHoldbackFiller)))
				synctest.Wait()
				if got := out.String(); got != early {
					t.Fatalf("after the window passed, delivered %q", got)
				}
				_ = pw.Close()
				if err := <-done; err != nil || !strings.Contains(out.String(), sseHoldbackFiller) {
					t.Fatalf("err=%v; the end of the stream must deliver the last event", err)
				}
			})
		})
	}
}

func TestSSEHoldback_QuietStreamDeliversAfterWait(t *testing.T) {
	sc := testA2AScanner(t)
	t.Cleanup(sc.Close)
	key := fakeAWSKey()
	for name, scan := range holdbackScans(sc) {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				pr, pw := io.Pipe()
				var out syncBuffer
				done := make(chan error, 1)
				go func() { done <- scan(t.Context(), pr, &out, GenericSSEScanOptions{}) }()
				first := sseEvents(sseTextDelta("id " + key[:10]))
				_, _ = io.WriteString(pw, first)
				<-time.After(sseHoldbackWait - time.Millisecond)
				synctest.Wait()
				if out.String() != "" {
					t.Fatalf("delivered %q before the wait ended", out.String())
				}
				<-time.After(time.Millisecond)
				synctest.Wait()
				if out.String() != first {
					t.Fatalf("a quiet stream delivered %q, want its event", out.String())
				}
				// The event that completes the match is still blocked.
				_, _ = io.WriteString(pw, sseEvents(sseTextDelta(key[10:])))
				if err := <-done; err == nil || !strings.Contains(err.Error(), "cross-event dlp") {
					t.Fatalf("err = %v, want the completing event blocked", err)
				}
				if out.String() != first {
					t.Fatalf("the completing event was delivered: %q", out.String())
				}
			})
		})
	}
}

// A stream of small events that never goes quiet must not keep an event back
// for longer than the wait either.
func TestSSEHoldback_SteadySmallEventsAreDelayedAtMostTheWait(t *testing.T) {
	sc := testA2AScanner(t)
	t.Cleanup(sc.Close)
	synctest.Test(t, func(t *testing.T) {
		pr, pw := io.Pipe()
		var out syncBuffer
		done := make(chan error, 1)
		go func() {
			done <- ScanGenericSSEStream(t.Context(), pr, &out, nil, sc, enabledSSECfg())
		}()
		_, _ = io.WriteString(pw, sseEvents("tick 0"))
		for i := 1; i <= 3; i++ {
			<-time.After(sseHoldbackWait / 2)
			_, _ = io.WriteString(pw, sseEvents("tick"))
		}
		synctest.Wait()
		if !strings.Contains(out.String(), "tick 0") {
			t.Fatalf("steady stream still withholds an event older than the wait: %q", out.String())
		}
		_ = pw.Close()
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	})
}

func TestSSEHoldback_ScanTimeDoesNotReleaseEvents(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newSSEHoldback(t.Context(), transport.NewSSEReader(strings.NewReader(sseEvents("second"))), true)
		delivered := 0
		if err := h.add(1, 1, "", func(string) error { delivered++; return nil }); err != nil {
			t.Fatal(err)
		}
		// The next event has already arrived, but the scan before it was slow.
		<-time.After(10 * sseHoldbackWait)
		event, readErr, deliverErr := h.next()
		if string(event) != "second" || readErr != nil || deliverErr != nil || delivered != 0 {
			t.Fatalf("event=%q read=%v deliver=%v delivered=%d", event, readErr, deliverErr, delivered)
		}
	})
}

func TestSSEHoldback_WarnedEventIsConfirmedWhenDelivered(t *testing.T) {
	sc := testA2AScanner(t)
	t.Cleanup(sc.Close)
	warned := sseEvents(a2aDepthInjection)
	for _, tc := range []struct {
		name      string
		body      string
		confirmed int
		out       string
	}{
		{"stream completes", warned, 1, warned},
		{"later event blocks", warned + sseEvents(fakeAWSKey()), 0, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out syncBuffer
			confirmed := 0
			err := ScanGenericSSEStreamWithOptions(t.Context(), strings.NewReader(tc.body), &out, nil, sc, enabledSSECfg(), GenericSSEScanOptions{
				ResponseScanExempt: true,
				ConfirmFinding:     func(error) error { confirmed++; return nil },
			})
			if (err != nil) != (tc.confirmed == 0) || confirmed != tc.confirmed || out.String() != tc.out {
				t.Fatalf("err=%v confirmed=%d out=%q", err, confirmed, out.String())
			}
		})
	}
}

// A required receipt can fail while the upstream is silent. The stream must
// end then, not when the upstream next sends something.
func TestSSEHoldback_A2AWriteFailureEndsSilentStream(t *testing.T) {
	sc := testA2AScanner(t)
	t.Cleanup(sc.Close)
	synctest.Test(t, func(t *testing.T) {
		pr, pw := io.Pipe()
		defer func() { _ = pw.Close() }()
		done := make(chan error, 1)
		go func() {
			done <- ScanA2AStreamWithOptions(t.Context(), pr, sseWriteFailure{err: io.ErrClosedPipe}, nil, sc, A2AStreamOptions{Config: blockingA2ACfg()})
		}()
		_, _ = io.WriteString(pw, sseEvents(sseTextDelta("pending")))
		<-time.After(sseHoldbackWait)
		synctest.Wait()
		select {
		case err := <-done:
			if !errors.Is(err, io.ErrClosedPipe) {
				t.Fatalf("delivery error = %v, want closed pipe", err)
			}
		default:
			t.Fatal("A2A stream still open after its delivery failed")
		}
	})
}

func TestSSEHoldback_DeliveryFailureEndsSilentStream(t *testing.T) {
	sc := testA2AScanner(t)
	t.Cleanup(sc.Close)
	synctest.Test(t, func(t *testing.T) {
		pr, pw := io.Pipe()
		var out syncBuffer
		done := make(chan error, 1)
		go func() {
			done <- ScanGenericSSEStreamWithOptions(t.Context(), pr, &out, nil, sc, enabledSSECfg(), GenericSSEScanOptions{
				ResponseScanExempt: true,
				ConfirmFinding:     func(error) error { return ErrReceiptRequired },
			})
		}()
		_, _ = io.WriteString(pw, sseEvents(a2aDepthInjection))
		<-time.After(sseHoldbackWait)
		synctest.Wait()
		select {
		case err := <-done:
			if !errors.Is(err, ErrReceiptRequired) || out.String() != "" {
				t.Fatalf("err=%v out=%q, want the receipt failure and no delivery", err, out.String())
			}
		default:
			t.Fatal("stream still open after its delivery failed")
		}
		_ = pw.Close() // the caller closes the body, which ends the read
	})
}

func TestSSEHoldback_CanceledDuringDeliveryDropsRemainingEvents(t *testing.T) {
	sc := testA2AScanner(t)
	t.Cleanup(sc.Close)
	first := sseEvents(sseTextDelta("first"))
	second := sseEvents(sseTextDelta("second"))
	for name, scan := range holdbackScans(sc) {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var out strings.Builder
			w := sseWriterFunc(func(p []byte) (int, error) {
				n, err := out.Write(p)
				if out.Len() >= len(first) {
					cancel()
				}
				return n, err
			})
			err := scan(ctx, strings.NewReader(first+second), w, GenericSSEScanOptions{})
			if !errors.Is(err, context.Canceled) || out.String() != first {
				t.Fatalf("err=%v out=%q, want cancellation after delivering the first event", err, out.String())
			}
		})
	}
}

type sseWriterFunc func([]byte) (int, error)

func (f sseWriterFunc) Write(p []byte) (int, error) { return f(p) }

func TestSSEHoldback_StreamEnd(t *testing.T) {
	sc := testA2AScanner(t)
	t.Cleanup(sc.Close)
	first := sseEvents(sseTextDelta("first"))
	boom := errors.New("boom")
	for name, scan := range holdbackScans(sc) {
		t.Run(name+"/read error", func(t *testing.T) {
			var out syncBuffer
			err := scan(t.Context(), &sseErrReader{payload: []byte(first), err: boom}, &out, GenericSSEScanOptions{})
			if !errors.Is(err, boom) || !strings.Contains(err.Error(), "stream read") || out.String() != "" {
				t.Fatalf("err=%v out=%q, want the read error and no held output", err, out.String())
			}
		})
		t.Run(name+"/read error drops held event", func(t *testing.T) {
			err := scan(t.Context(), &sseErrReader{payload: []byte(first), err: boom}, sseErrWriter{}, GenericSSEScanOptions{})
			if !errors.Is(err, boom) || !strings.Contains(err.Error(), "stream read") {
				t.Fatalf("err=%v, want the read error and no held delivery", err)
			}
		})
		for cause, body := range map[string]io.Reader{
			"read error wrapping EOF": &sseErrReader{payload: []byte(first), err: fmt.Errorf("upstream reset: %w", io.EOF)},
			"unfinished last event":   strings.NewReader(first + "data: final\n"),
		} {
			t.Run(name+"/"+cause, func(t *testing.T) {
				var out syncBuffer
				err := scan(t.Context(), body, &out, GenericSSEScanOptions{})
				if !errors.Is(err, transport.ErrIncompleteResponse) || out.String() != "" {
					t.Fatalf("err=%v out=%q, want an incomplete response and no held output", err, out.String())
				}
			})
		}
		for limit, second := range map[string]string{
			"line":  "data: " + strings.Repeat("x", transport.MaxLineSize+1),
			"event": strings.Repeat("data: "+strings.Repeat("x", transport.MaxLineSize/2)+"\n", 3),
		} {
			t.Run(name+"/"+limit+" over the reader limit", func(t *testing.T) {
				var out syncBuffer
				err := scan(t.Context(), strings.NewReader(first+second+"\n"), &out, GenericSSEScanOptions{})
				if err == nil || out.String() != "" {
					t.Fatalf("err=%v out=%q, want nothing delivered before unscanned text", err, out.String())
				}
			})
		}
		t.Run(name+"/canceled read error", func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			var out syncBuffer
			body := io.MultiReader(strings.NewReader(first), sseReaderFunc(func([]byte) (int, error) { cancel(); return 0, boom }))
			err := scan(ctx, body, &out, GenericSSEScanOptions{})
			if !errors.Is(err, boom) || out.String() != "" {
				t.Fatalf("err=%v out=%q, want nothing delivered after cancellation", err, out.String())
			}
		})
		t.Run(name+"/canceled end with nothing held", func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			body := sseReaderFunc(func([]byte) (int, error) { cancel(); return 0, io.EOF })
			if err := scan(ctx, body, io.Discard, GenericSSEScanOptions{}); !errors.Is(err, context.Canceled) {
				t.Fatalf("err=%v, want a canceled stream not reported as complete", err)
			}
		})
		t.Run(name+"/reader panic", func(t *testing.T) {
			body := io.MultiReader(strings.NewReader(first), sseReaderFunc(func([]byte) (int, error) { panic("reader") }))
			if err := scan(t.Context(), body, io.Discard, GenericSSEScanOptions{}); !errors.Is(err, ErrSSEStreamScanError) {
				t.Fatalf("err=%v, want an incomplete scan", err)
			}
		})
		t.Run(name+"/window write error", func(t *testing.T) {
			body := strings.NewReader(first + sseEvents(sseTextDelta(sseHoldbackFiller)) + first)
			if err := scan(t.Context(), body, sseErrWriter{}, GenericSSEScanOptions{}); err == nil || !strings.Contains(err.Error(), "stream write") {
				t.Fatalf("err=%v, want the write error", err)
			}
		})
	}
}

type sseReaderFunc func([]byte) (int, error)

func (f sseReaderFunc) Read(p []byte) (int, error) { return f(p) }

func TestSSEHoldback_WarnModeDeliversAtOnce(t *testing.T) {
	sc := testA2AScanner(t)
	t.Cleanup(sc.Close)
	warn := enabledSSECfg()
	warn.Action = config.ActionWarn
	warnA2A := enabledA2ACfg()
	warnA2A.Action = config.ActionWarn
	for name, scan := range map[string]func(context.Context, io.Reader, io.Writer) error{
		"generic": func(ctx context.Context, body io.Reader, out io.Writer) error {
			return ScanGenericSSEStream(ctx, body, out, nil, sc, warn)
		},
		"a2a": func(ctx context.Context, body io.Reader, out io.Writer) error {
			return ScanA2AStream(ctx, body, out, nil, sc, warnA2A)
		},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				pr, pw := io.Pipe()
				var out syncBuffer
				done := make(chan error, 1)
				go func() { done <- scan(t.Context(), pr, &out) }()
				_, _ = io.WriteString(pw, sseEvents(sseTextDelta("first")))
				synctest.Wait()
				if !strings.Contains(out.String(), "first") {
					t.Fatal("warn mode held an event")
				}
				_ = pw.Close()
				if err := <-done; err != nil {
					t.Fatal(err)
				}
			})
		})
	}
}

type sseFlusherFunc func()

func (f sseFlusherFunc) Flush() { f() }

// Holding the first event must not hold the response status with it.
func TestSSEHoldback_HeldEventFlushesHeadersOnce(t *testing.T) {
	sc := testA2AScanner(t)
	t.Cleanup(sc.Close)
	body := sseEvents(sseTextDelta("first"), sseTextDelta("second"))
	for name, scan := range map[string]func(io.Reader, io.Writer, http.Flusher) error{
		"generic": func(r io.Reader, w io.Writer, f http.Flusher) error {
			return ScanGenericSSEStream(t.Context(), r, w, f, sc, enabledSSECfg())
		},
		"a2a": func(r io.Reader, w io.Writer, f http.Flusher) error {
			return ScanA2AStream(t.Context(), r, w, f, sc, blockingA2ACfg())
		},
	} {
		t.Run(name, func(t *testing.T) {
			var out strings.Builder
			var flushed []int // bytes written at each flush
			err := scan(strings.NewReader(body), &out, sseFlusherFunc(func() { flushed = append(flushed, out.Len()) }))
			if err != nil || out.String() != body {
				t.Fatalf("err=%v out=%q", err, out.String())
			}
			if want := []int{0, len(body) - len(sseEvents(sseTextDelta("second"))), len(body)}; !slices.Equal(flushed, want) {
				t.Fatalf("flushed at %v bytes, want %v", flushed, want)
			}
		})
	}
}

func TestSSEHoldback_HeldBytesAreBounded(t *testing.T) {
	for _, tc := range []struct {
		name      string
		block     bool
		laterText int
		wantError bool
		wantSent  int
	}{
		{"still held", true, 1, true, 0},
		{"first event due", true, rollingTailSize, false, 1},
		{"warn", false, 1, false, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newSSEHoldback(t.Context(), nil, tc.block)
			delivered := 0
			send := func(string) error { delivered++; return nil }
			if err := h.add(1, maxHeldSSEBytes, "", send); err != nil {
				t.Fatalf("at limit: %v", err)
			}
			err := h.add(tc.laterText, tc.laterText, "", send)
			if tc.wantError {
				if !errors.Is(err, ErrSSEStreamScanError) {
					t.Fatalf("over limit: got %v, want incomplete scan", err)
				}
			} else if err != nil {
				t.Fatal(err)
			}
			if delivered != tc.wantSent || h.bytes > maxHeldSSEBytes {
				t.Fatalf("delivered=%d, want %d, held bytes=%d", delivered, tc.wantSent, h.bytes)
			}
		})
	}
}

func TestSSEHoldback_PersistedIDCountedOncePerRun(t *testing.T) {
	h := newSSEHoldback(t.Context(), nil, true)
	id := strings.Repeat("x", maxHeldSSEBytes/2)
	delivered := 0
	for range 3 {
		if err := h.add(1, 10, id, func(string) error { delivered++; return nil }); err != nil {
			t.Fatal(err)
		}
	}
	wantBytes := len(id) + 30
	if delivered != 0 || h.bytes != wantBytes {
		t.Fatalf("delivered=%d held=%d, want 0 and %d", delivered, h.bytes, wantBytes)
	}
	if err := h.releaseAll(); err != nil || delivered != 3 || h.bytes != 0 {
		t.Fatalf("err=%v delivered=%d held=%d", err, delivered, h.bytes)
	}
}

// The upstream can repeat the id field, and the reader then returns a new equal
// string for each event. Only one of them may stay in memory.
func TestSSEHoldback_RepeatedIDIsHeldOnce(t *testing.T) {
	id := strings.Repeat("x", 1024)
	stream := strings.Repeat("id: "+id+"\ndata: a\n\n", 3)
	reader := transport.NewSSEReader(strings.NewReader(stream))
	h := newSSEHoldback(t.Context(), reader, true)
	// Keep the strings live and compare their backing storage, not their contents.
	data := func(s string) uintptr { return reflect.ValueOf(s).Pointer() }
	var parsed, delivered []string
	for range 3 {
		event, readErr, deliverErr := h.next()
		if readErr != nil || deliverErr != nil {
			t.Fatalf("read=%v deliver=%v", readErr, deliverErr)
		}
		parsed = append(parsed, reader.LastEventID())
		if err := h.add(1, len(event), reader.LastEventID(), func(got string) error {
			if got != id {
				t.Errorf("delivered id %q", got)
			}
			delivered = append(delivered, got)
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	if data(parsed[0]) == data(parsed[1]) {
		t.Fatal("the reader reused the id string, so this test proves nothing")
	}
	if want := len(id) + 3; h.bytes != want {
		t.Fatalf("held=%d, want %d", h.bytes, want)
	}
	if err := h.releaseAll(); err != nil || h.bytes != 0 || len(delivered) != 3 {
		t.Fatalf("err=%v held=%d delivered=%d", err, h.bytes, len(delivered))
	}
	if data(delivered[1]) != data(delivered[0]) || data(delivered[2]) != data(delivered[0]) {
		t.Fatal("equal ids were kept as separate strings")
	}
}

// select picks at random when both channels are ready, so one try can pass by
// luck.
func TestSSEHoldback_FinishedReadBeatsTimeout(t *testing.T) {
	for range 100 {
		reads := make(chan sseRead, 1)
		reads <- sseRead{err: io.ErrUnexpectedEOF}
		timeout := make(chan time.Time, 1)
		timeout <- time.Time{}
		if read, ok := awaitSSERead(reads, timeout); !ok || !errors.Is(read.err, io.ErrUnexpectedEOF) {
			t.Fatalf("ok=%t err=%v, want the finished read", ok, read.err)
		}
	}
}

func TestSSEHoldback_ReadDuringDeliveryStopsLaterEvents(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		pr, pw := io.Pipe()
		h := newSSEHoldback(t.Context(), transport.NewSSEReader(pr), true)
		var delivered []string
		for _, name := range []string{"first", "second"} {
			if err := h.add(1, 1, "", func(string) error {
				delivered = append(delivered, name)
				if len(delivered) == 1 {
					// The next event arrives while the client is still reading.
					_, _ = io.WriteString(pw, sseEvents("completes a match"))
					synctest.Wait()
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
		}
		event, readErr, deliverErr := h.next()
		if string(event) != "completes a match" || readErr != nil || deliverErr != nil {
			t.Fatalf("event=%q read=%v deliver=%v", event, readErr, deliverErr)
		}
		if len(delivered) != 1 || delivered[0] != "first" {
			t.Fatalf("delivered %q, want only the first event", delivered)
		}
	})
}
