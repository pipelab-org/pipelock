// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package runtime

import (
	"errors"
	"net"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/testwait"
)

func TestRunAndReleaseListenerClosesOnEarlyReturn(t *testing.T) {
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	refused := errors.New("upstream preflight refused")
	if got := runAndReleaseListener(ln, func() error { return refused }); !errors.Is(got, refused) {
		t.Fatalf("error = %v, want %v", got, refused)
	}
	// A still-open listener would block; time out instead of hanging.
	if tcp, ok := ln.(*net.TCPListener); ok {
		_ = tcp.SetDeadline(time.Now().Add(testwait.Deadline(time.Second)))
	}
	if _, err := ln.Accept(); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("listener still open after early return: Accept err = %v", err)
	}
}
