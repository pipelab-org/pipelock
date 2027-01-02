// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package evidencewitness

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/pqsig"
	"github.com/luckyPipewrench/pipelock/internal/testwait"
)

func exampleHead() Head {
	return Head{Format: V3, Chain: "example", Sequence: 1, Record: Digest([]byte("record")), Signer: Digest([]byte("signer")), State: Prefix}
}

func TestHeadRejectsInvalidFields(t *testing.T) {
	keyPath := filepath.Join(t.TempDir(), "witness.key")
	if _, err := pqsig.GenerateKeyFile(keyPath, KeyPurpose); err != nil {
		t.Fatalf("generate witness key: %v", err)
	}
	validKey, err := pqsig.LoadKeyFile(keyPath, KeyPurpose)
	if err != nil {
		t.Fatalf("load witness key: %v", err)
	}
	if _, err := sign(exampleHead(), validKey); err != nil {
		t.Fatalf("valid exampleHead failed to sign: %v", err)
	}
	for _, tc := range []struct {
		name   string
		change func(*Head)
	}{
		{"missing chain", func(h *Head) { h.Chain = "" }},
		{"wrong digest", func(h *Head) { h.Record = "wrong" }},
		{"wrong state", func(h *Head) { h.State = "wrong" }},
		{"unknown format", func(h *Head) { h.Format = "wrong" }},
		{"legacy closure", func(h *Head) { h.Format, h.State = Legacy, Closed }},
		{"legacy genesis", func(h *Head) { h.Format, h.Sequence = Legacy, 0 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			head := exampleHead()
			tc.change(&head)
			if _, err := sign(head, validKey); err == nil {
				t.Fatal("invalid head was signed")
			}
		})
	}
	if _, err := sign(exampleHead(), nil); err == nil {
		t.Fatal("sign accepted missing key")
	}
}

func TestVerifyRefusesMalformedHeadPackets(t *testing.T) {
	for _, input := range [][]byte{
		bytes.Repeat([]byte("x"), MaxPacketBytes+1),
		[]byte("{"),
		[]byte(`{"kind":"receipt-head-witness","version":3}`),
		[]byte(`{"kind":"receipt-head-witness","version":2,"head":{"format":"unknown"}}`),
	} {
		if _, err := Verify(input, nil); err == nil {
			t.Fatal("accepted invalid witness packet")
		}
	}
	if _, err := Verify([]byte(`{"kind":"receipt-head-witness","version":3}`), nil); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("unexpected version error: %v", err)
	}
	baseHead := `"head":{"format":"v3","chain":"22222222222222222222222222222222","sequence":0,"record":"` + Digest([]byte("r")) + `","signer":"` + Digest([]byte("s")) + `","state":"prefix"}`
	for _, tc := range []struct {
		name string
		raw  string
	}{
		{"missing version", `{"kind":"receipt-head-witness",` + baseHead + `,"signature":"x"}`},
		{"null version", `{"kind":"receipt-head-witness","version":null,` + baseHead + `,"signature":"x"}`},
		{"negative zero version", `{"kind":"receipt-head-witness","version":-0,` + baseHead + `,"signature":"x"}`},
		{"missing format", `{"kind":"receipt-head-witness","version":2,"head":{"chain":"22222222222222222222222222222222","sequence":0,"record":"` + Digest([]byte("r")) + `","signer":"` + Digest([]byte("s")) + `","state":"prefix"},"signature":"x"}`},
		{"null format", `{"kind":"receipt-head-witness","version":2,"head":{"format":null,"chain":"22222222222222222222222222222222","sequence":0,"record":"` + Digest([]byte("r")) + `","signer":"` + Digest([]byte("s")) + `","state":"prefix"},"signature":"x"}`},
		{"missing signature", `{"kind":"receipt-head-witness","version":2,` + baseHead + `}`},
		{"malformed signature line", `{"kind":"receipt-head-witness","version":2,` + baseHead + `,"signature":"not-a-signature"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := InspectV3([]byte(tc.raw))
			if err == nil || errors.Is(err, ErrUnsupported) {
				t.Fatalf("InspectV3(%s) = %v, want malformed non-unsupported error", tc.name, err)
			}
		})
	}
}

func TestWorkerRetriesFailedPublicationOnClose(t *testing.T) {
	dir := t.TempDir()
	seed := filepath.Join(t.TempDir(), "witness.seed")
	public, err := pqsig.GenerateKeyFile(seed, KeyPurpose)
	if err != nil {
		t.Fatal(err)
	}
	pins, err := pqsig.ParseKeys([]string{public})
	if err != nil {
		t.Fatal(err)
	}
	head := exampleHead()
	path := filepath.Join(dir, head.Filename())
	if err := os.Mkdir(path, 0o750); err != nil {
		t.Fatal(err)
	}
	failure := make(chan error, 2)
	w := Start(dir, seed, func(err error) { failure <- err })
	t.Cleanup(w.Close)
	w.Submit(head)
	select {
	case err := <-failure:
		if err == nil {
			t.Fatal("expected a publication error")
		}
	case <-time.After(testwait.Deadline(5 * time.Second)):
		t.Fatal("failed publication was not reported")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	w.Close()
	// #nosec G304 -- the packet is in the test's temporary output directory.
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := Verify(data, pins); err != nil || got != head {
		t.Fatalf("retried head = %+v, %v", got, err)
	}
}

func TestDisabledWorkerAndBoundedPendingChains(t *testing.T) {
	disabled := Start(t.TempDir(), "", nil)
	if disabled != nil {
		t.Fatal("unset seed created a worker")
	}
	disabled.Submit(Head{})
	disabled.Close()

	w := &Worker{pending: make(map[string]update), wake: make(chan struct{}, 1)}
	head := exampleHead()
	for i := range maxPendingChains + 1 {
		head.Chain = Digest([]byte(strconv.Itoa(i)))
		w.Submit(head)
	}
	if len(w.pending) != maxPendingChains || !w.dropped {
		t.Fatalf("pending=%d, overflow=%v", len(w.pending), w.dropped)
	}
	reports := 0
	_, failed := w.publish(t.TempDir(), filepath.Join(t.TempDir(), "missing"), nil, func(error) { reports++ })
	if !failed || reports != 2 || w.dropped {
		t.Fatalf("publish failure=%v, reports=%d, overflow=%v", failed, reports, w.dropped)
	}
}
