// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"context"
	"sync"
)

// DLPWarnContext carries per-request metadata for scanner observations.
// DLP and prompt-injection warnings share transport attribution, never content.
type DLPWarnContext struct {
	Method     string
	URL        string
	Target     string
	Resource   string
	ClientIP   string
	RequestID  string
	Agent      string
	ServerName string
	Transport  string // "fetch", "forward", "connect", "intercept", "reverse", "websocket", "mcp_stdio", "mcp_http"
	PolicyHash string
	// PromptInjectionMode belongs to the same scanner snapshot as PolicyHash.
	PromptInjectionMode string
}

type dlpWarnCtxKey struct{}

// WithDLPWarnContext attaches DLP warn metadata to a context.
func WithDLPWarnContext(ctx context.Context, wc DLPWarnContext) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, dlpWarnCtxKey{}, wc)
}

// DLPWarnContextFromCtx extracts DLP warn metadata from a context.
// Returns zero value if not set.
func DLPWarnContextFromCtx(ctx context.Context) DLPWarnContext {
	if ctx == nil {
		return DLPWarnContext{}
	}
	wc, _ := ctx.Value(dlpWarnCtxKey{}).(DLPWarnContext)
	return wc
}

type dlpWarnBufferKey struct{}

type bufferedDLPWarning struct {
	ctx      context.Context
	hook     func(context.Context, string, string)
	name     string
	severity string
}

type dlpWarnBuffer struct {
	mu       sync.Mutex
	warnings []bufferedDLPWarning
}

// BufferDLPWarnings defers warning hooks until replay is called. A caller
// scanning independent views concurrently gives each view its own buffer,
// joins those scans, then replays on the request goroutine in view order.
func BufferDLPWarnings(ctx context.Context) (context.Context, func()) {
	if ctx == nil {
		ctx = context.Background()
	}
	buffer := &dlpWarnBuffer{}
	return context.WithValue(ctx, dlpWarnBufferKey{}, buffer), func() {
		buffer.mu.Lock()
		warnings := buffer.warnings
		buffer.warnings = nil
		buffer.mu.Unlock()
		for _, warning := range warnings {
			if !bufferScanWarning(warning.ctx, func(ctx context.Context) { warning.hook(ctx, warning.name, warning.severity) }) {
				warning.hook(warning.ctx, warning.name, warning.severity)
			}
		}
	}
}

type scanWarnBufferKey struct{}

type scanWarnBuffer struct {
	mu    sync.Mutex
	calls []func()
}

// BufferScanWarnings defers every warning hook of a scan, of either kind, until
// replay runs them in the order the scan reported them. Unlike
// BufferInjectionWarnings, a canceled context does not drop them: a serial scan
// would already have run the hooks of a view that finished.
func BufferScanWarnings(ctx context.Context) (context.Context, func()) {
	if ctx == nil {
		ctx = context.Background()
	}
	buffer := &scanWarnBuffer{}
	return context.WithValue(ctx, scanWarnBufferKey{}, buffer), func() {
		buffer.mu.Lock()
		calls := buffer.calls
		buffer.calls = nil
		buffer.mu.Unlock()
		for _, call := range calls {
			call()
		}
	}
}

func bufferScanWarning(ctx context.Context, call func(context.Context)) bool {
	if ctx == nil {
		return false
	}
	buffer, _ := ctx.Value(scanWarnBufferKey{}).(*scanWarnBuffer)
	if buffer == nil {
		return false
	}
	callbackCtx := context.WithValue(ctx, scanWarnBufferKey{}, (*scanWarnBuffer)(nil))
	buffer.mu.Lock()
	buffer.calls = append(buffer.calls, func() { call(callbackCtx) })
	buffer.mu.Unlock()
	return true
}

func bufferDLPWarning(ctx context.Context, hook func(context.Context, string, string), match WarnMatch) bool {
	buffer, _ := ctx.Value(dlpWarnBufferKey{}).(*dlpWarnBuffer)
	if buffer == nil {
		return bufferScanWarning(ctx, func(ctx context.Context) { hook(ctx, match.PatternName, match.Severity) })
	}
	// Nested scans from a callback retain the ordinary immediate behavior.
	callbackCtx := context.WithValue(ctx, dlpWarnBufferKey{}, (*dlpWarnBuffer)(nil))
	buffer.mu.Lock()
	buffer.warnings = append(buffer.warnings, bufferedDLPWarning{ctx: callbackCtx, hook: hook, name: match.PatternName, severity: match.Severity})
	buffer.mu.Unlock()
	return true
}

type injectionWarnBufferKey struct{}

type bufferedInjectionWarning struct {
	ctx   context.Context
	hook  func(context.Context, []string)
	names []string
}

type injectionWarnBuffer struct {
	mu       sync.Mutex
	warnings []bufferedInjectionWarning
}

// BufferInjectionWarnings defers prompt-injection warning hooks until replay
// is called. Callers scanning independent views concurrently give each view
// its own buffer, join those scans, then replay on the request goroutine in
// deterministic view order.
func BufferInjectionWarnings(ctx context.Context) (context.Context, func()) {
	if ctx == nil {
		ctx = context.Background()
	}
	buffer := &injectionWarnBuffer{}
	return context.WithValue(ctx, injectionWarnBufferKey{}, buffer), func() {
		buffer.mu.Lock()
		warnings := buffer.warnings
		buffer.warnings = nil
		buffer.mu.Unlock()
		for _, warning := range warnings {
			if warning.ctx.Err() != nil {
				break
			}
			if !bufferScanWarning(warning.ctx, func(ctx context.Context) {
				if ctx.Err() == nil {
					warning.hook(ctx, warning.names)
				}
			}) {
				warning.hook(warning.ctx, warning.names)
			}
		}
	}
}

func bufferInjectionWarning(ctx context.Context, hook func(context.Context, []string), names []string) bool {
	if ctx == nil {
		return false
	}
	copied := append([]string(nil), names...)
	buffer, _ := ctx.Value(injectionWarnBufferKey{}).(*injectionWarnBuffer)
	if buffer == nil {
		return bufferScanWarning(ctx, func(ctx context.Context) { hook(ctx, copied) })
	}
	callbackCtx := context.WithValue(ctx, injectionWarnBufferKey{}, (*injectionWarnBuffer)(nil))
	buffer.mu.Lock()
	buffer.warnings = append(buffer.warnings, bufferedInjectionWarning{ctx: callbackCtx, hook: hook, names: copied})
	buffer.mu.Unlock()
	return true
}
