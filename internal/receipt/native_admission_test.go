// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package receipt

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/ael"
	"github.com/luckyPipewrench/pipelock/internal/config"
)

func TestNativeAdmissionError(t *testing.T) {
	storage := &os.PathError{Op: "write", Path: filepath.Join(t.TempDir(), "receipt"), Err: os.ErrPermission}
	_, key := generateTestKey(t)
	writer := NewEmitter(EmitterConfig{Recorder: newTestRecorder(t, t.TempDir(), key), PrivKey: key})
	if err := writer.EmitSessionOpen(); err != nil {
		t.Fatal(err)
	}
	if err := writer.AbortNativeAEL(); err != nil {
		t.Fatal(err)
	}
	_, unavailable := writer.ReserveNativeRecords(1)
	if !errors.Is(unavailable, ael.ErrUnavailable) {
		t.Fatalf("failed writer reservation = %v", unavailable)
	}
	for _, tc := range []struct {
		name                     string
		err                      error
		required, v3, allow, log bool
	}{
		{name: "successful", allow: true},
		{name: "legacy optional", err: unavailable, allow: true, log: true},
		{name: "legacy required", err: unavailable, required: true, log: true},
		{name: "v3 optional", err: unavailable, v3: true, log: true},
		{name: "v3 required", err: unavailable, required: true, v3: true, log: true},
		{name: "capacity", err: ael.ErrCapacity},
		{name: "unknown", err: storage, log: true},
		{name: "invalid split", err: ael.ErrInvalidLease, log: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var logged error
			admission, got := ResolveNativeAdmission(EmitOpts{}, tc.err, tc.required, tc.v3, func(err error) { logged = err })
			defer admission.ReleaseNativeAdmission()
			if (got == nil) != tc.allow || (logged != nil) != tc.log ||
				got != nil && !errors.Is(got, tc.err) || logged != nil && !errors.Is(logged, tc.err) {
				t.Fatalf("admission returned %v, logged %v", got, logged)
			}
			if got == nil {
				return
			}
			want := "pipelock: receipt emission failed"
			if errors.Is(got, ael.ErrCapacity) {
				want = ael.ErrCapacity.Error()
			}
			if text := NativeAdmissionRefusalText(got); text != want {
				t.Errorf("client message = %q, want %q", text, want)
			}
		})
	}
}

func TestOptionalNativeWriterOutagePreservesLegacyAppendAndDrain(t *testing.T) {
	capacity := ael.NewCapacity(64 * 1024)
	_, key := generateTestKey(t)
	e := NewEmitter(EmitterConfig{Recorder: newTestRecorder(t, t.TempDir(), key), PrivKey: key, NativeCapacity: capacity})
	sibling := NewEmitter(EmitterConfig{Recorder: newTestRecorder(t, t.TempDir(), key), PrivKey: key, NativeCapacity: capacity})
	for _, writer := range []*Emitter{e, sibling} {
		if err := writer.EmitSessionOpen(); err != nil {
			t.Fatal(err)
		}
	}
	path := filepath.Join(e.nativeAEL.Dir(), "recorders", "pipelock.jsonl")
	before, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		t.Fatal(err)
	}
	legacyBefore, _ := e.HealthSnapshot()
	if err := e.AbortNativeAEL(); err != nil {
		t.Fatal(err)
	}
	opts, err := e.AdmitNative(EmitOpts{ActionID: NewActionID(), Verdict: config.ActionAllow, Transport: "fetch", Target: "https://api.vendor.example/"}, 4)
	opts, err = ResolveNativeAdmission(opts, err, false, false, func(error) {})
	if err != nil {
		t.Fatal(err)
	}
	defer opts.ReleaseNativeAdmission()
	if err := e.Emit(opts); !errors.Is(err, ael.ErrUnavailable) {
		t.Errorf("waived native emission = %v, want unavailable", err)
	}
	after, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Error("waived native emission changed the stream")
	}
	legacyAfter, _ := e.HealthSnapshot()
	if legacyAfter.ChainSeq != legacyBefore.ChainSeq+1 || e.HealthError() == nil {
		t.Errorf("failed native emission should append its legacy receipt, then mark the writer unhealthy: seq %d to %d, health=%v",
			legacyBefore.ChainSeq, legacyAfter.ChainSeq, e.HealthError())
	}
	// If a replacement writer is published before the old unit settles, the
	// old lease cannot append to it, and its release still settles the group.
	siblingBefore, _ := sibling.HealthSnapshot()
	if err := sibling.Emit(opts); !errors.Is(err, ael.ErrInvalidLease) {
		t.Errorf("waived emission to replacement writer = %v, want invalid lease", err)
	}
	siblingAfter, _ := sibling.HealthSnapshot()
	if siblingBefore.ChainSeq != siblingAfter.ChainSeq || sibling.HealthError() != nil {
		t.Error("stale lease changed the replacement writer")
	}
	if _, err := sibling.ReserveNativeRecords(1000); !errors.Is(err, ael.ErrCapacity) {
		t.Fatalf("stopping reservation = %v", err)
	}
	select {
	case <-capacity.Drained():
		t.Error("capacity drained before the waived obligation settled")
	default:
	}
	opts.ReleaseNativeAdmission()
	opts.ReleaseNativeAdmission()
	select {
	case <-capacity.Drained():
	default:
		t.Error("releasing the waived obligation did not settle capacity")
	}
}
