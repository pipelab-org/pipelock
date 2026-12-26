// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package localservice

import (
	"context"
	"errors"
	"os"
	"strconv"
	"testing"
)

func TestCheckHolderRechecks(t *testing.T) {
	dir := strconv.Itoa(fakePID)
	for _, tc := range []struct {
		name   string
		change func(*fakeProc)
	}{
		{"socket", func(f *fakeProc) { f.writeTables("tcp", f.rows(fakeUID, fakeInode+1, 1)) }},
		{"descriptor", func(f *fakeProc) {
			f.remove(dir + "/fd/3")
			f.symlink("socket:["+strconv.FormatUint(fakeInode+1, 10)+"]", dir+"/fd/3")
		}},
		{"process", func(f *fakeProc) { f.write(dir+"/stat", statText("svc", fakeStart+1)) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeProc(t)
			if err := f.v.CheckHolder(t.Context(), f.client, fakePID); err != nil {
				t.Fatalf("stable holder: %v", err)
			}
			f.v.beforeRecheck = func() { tc.change(f) }
			if err := f.v.CheckHolder(t.Context(), f.client, fakePID); !errors.Is(err, ErrOwnerChanged) {
				t.Fatalf("changed holder: %v", err)
			}
		})
	}
}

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
