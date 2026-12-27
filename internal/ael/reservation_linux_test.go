// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package ael

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestNativeReservationReleasedAtClose(t *testing.T) {
	for _, tc := range []struct {
		name string
		end  func(*Emitter) error
	}{{"close", (*Emitter).EmitClose}, {"abort", (*Emitter).Abort}} {
		t.Run(tc.name, func(t *testing.T) {
			e, _, _ := newIncrementalRun(t)
			activity := Activity{Class: "read", Direction: "in", ID: "example"}
			lease, err := e.Reserve(1024, ActivityRecordLimit(len(activity.Class), len(activity.ID)))
			if err != nil {
				t.Fatal(err)
			}
			record, err := e.PrepareActivity(activity, lease)
			if err != nil {
				t.Fatal(err)
			}
			if err := record.ReserveStorage(); err != nil {
				t.Fatal(err)
			}
			if err := record.Append(true); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(e.Dir(), "recorders", "pipelock.jsonl")
			unused := func() int64 {
				info, err := os.Stat(path)
				if err != nil {
					t.Fatal(err)
				}
				stat, ok := info.Sys().(*syscall.Stat_t)
				if !ok {
					t.Fatal("missing block count")
				}
				return stat.Blocks*512 - info.Size()
			}
			if got := unused(); got < 512<<10 {
				t.Fatalf("live reservation = %d bytes", got)
			}
			lease.Release()
			if err := tc.end(e); err != nil {
				t.Fatal(err)
			}
			if got := unused(); got > 64<<10 {
				t.Fatalf("closed log keeps %d unused bytes", got)
			}
		})
	}
}
