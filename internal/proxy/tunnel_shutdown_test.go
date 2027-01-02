// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"context"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/testwait"
)

// Only a launcher opts a tunnel into closing with its context. The service's
// own server context also ends at shutdown, and its tunnels must not change.
func TestAfterTunnelShutdown(t *testing.T) {
	for _, tc := range []struct {
		name    string
		mark    bool
		stopped bool
		want    bool
	}{
		{name: "launcher", mark: true, want: true},
		{name: "launcher, tunnel already finished", mark: true, stopped: true},
		{name: "service"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if tc.mark {
				ctx = WithTunnelShutdown(ctx)
			}
			closed := make(chan struct{})
			stop := afterTunnelShutdown(ctx, func() { close(closed) })
			if tc.stopped {
				stop()
			}
			cancel()
			if !tc.want {
				// context.AfterFunc registered later on the same context runs
				// after cancellation too, so it orders this negative check.
				settled := make(chan struct{})
				context.AfterFunc(ctx, func() { close(settled) })
				<-settled
				select {
				case <-closed:
					t.Fatal("tunnel closed without an active launcher watch")
				default:
				}
				return
			}
			select {
			case <-closed:
			case <-time.After(testwait.Deadline(5 * time.Second)):
				t.Fatal("launcher shutdown did not close the tunnel")
			}
		})
	}
}
