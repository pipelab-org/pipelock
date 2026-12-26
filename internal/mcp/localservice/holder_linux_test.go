// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package localservice

import (
	"context"
	"os"
	"testing"
)

func TestHoldsConnection(t *testing.T) {
	h := startServer(t, modeServe, loopbackAny)
	conn := dialAccepted(t, h, "")
	v := NewVerifier()
	pid := h.cmd.Process.Pid
	if v.CheckHolder(t.Context(), conn, pid) != nil {
		t.Fatal("expected the responding process to hold the accepted connection")
	}
	if v.CheckHolder(t.Context(), conn, os.Getpid()) == nil {
		t.Fatal("client is not the server")
	}
	if v.CheckHolder(t.Context(), conn, 0) == nil {
		t.Fatal("missing pid matched")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if v.CheckHolder(ctx, conn, pid) == nil {
		t.Fatal("canceled observation matched")
	}
	v.procRoot = t.TempDir()
	if v.CheckHolder(t.Context(), conn, pid) == nil {
		t.Fatal("missing proc data matched")
	}
}
