// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package evidencewitness

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/pqsig"
)

func TestWorkerKeepsAWitnessTheHistoryNoLongerReaches(t *testing.T) {
	key := filepath.Join(t.TempDir(), "seed")
	pin, err := pqsig.GenerateKeyFile(key, KeyPurpose)
	if err != nil {
		t.Fatal(err)
	}
	pins, err := pqsig.ParseKeys([]string{pin})
	if err != nil {
		t.Fatal(err)
	}
	signer := Digest([]byte("signer"))
	at := func(format string, seq uint64, record, state string) Head {
		return Head{Format: format, Chain: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", Sequence: seq, Record: Digest([]byte(record)), Signer: signer, State: state}
	}
	old := at(Legacy, 9, "nine", Prefix)
	for _, tc := range []struct {
		name     string
		old      Head
		observed *Head
		next     Head
		kept     bool
	}{
		{name: "longer chain", old: old, next: at(Legacy, 12, "twelve", Prefix)},
		{name: "same position", old: old, next: old},
		{name: "resumed at the witness", old: old, observed: &old, next: at(Legacy, 12, "twelve", Prefix)},
		{name: "shorter chain", old: old, next: at(Legacy, 5, "five", Prefix), kept: true},
		{name: "different record", old: old, next: at(Legacy, 9, "other", Prefix), kept: true},
		{name: "shortened, resumed and grown past it", old: old, observed: new(at(Legacy, 3, "three", Prefix)), next: at(Legacy, 12, "new twelve", Prefix), kept: true},
		{name: "changed, resumed and grown past it", old: old, observed: new(at(Legacy, 9, "other", Prefix)), next: at(Legacy, 12, "new twelve", Prefix), kept: true},
		{name: "open stream closes", old: at(V3, 4, "four", Prefix), next: at(V3, 4, "four", Closed)},
		{name: "closed stream reopens", old: at(V3, 4, "four", Closed), next: at(V3, 4, "four", Unsealed), kept: true},
		{name: "closed stream grows", old: at(V3, 4, "four", Closed), next: at(V3, 6, "six", Prefix), kept: true},
		{name: "group manifest changes", old: at(Group, 0, "close", Closed), next: at(Group, 0, "other", Closed), kept: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			first := Start(dir, key, func(err error) { t.Error(err) })
			first.Submit(tc.old)
			first.Close()

			var failure error
			next := Start(dir, key, func(err error) { failure = err })
			if tc.observed != nil {
				next.Observe(*tc.observed)
			}
			next.Submit(tc.next)
			next.Close()

			data, err := os.ReadFile(filepath.Clean(filepath.Join(dir, tc.old.Filename())))
			if err != nil {
				t.Fatal(err)
			}
			got, err := Verify(data, pins)
			if err != nil {
				t.Fatal(err)
			}
			want := tc.next
			if tc.kept {
				want = tc.old
			}
			if got != want || errors.Is(failure, ErrHistoryLost) != tc.kept || (failure != nil) != tc.kept {
				t.Fatalf("witness %+v, want %+v; failure %v", got, want, failure)
			}
			if !tc.kept {
				return
			}
			// Moving the old witness aside is the documented way to start again.
			if err := os.Remove(filepath.Join(dir, tc.old.Filename())); err != nil {
				t.Fatal(err)
			}
			again := Start(dir, key, func(err error) { t.Error(err) })
			again.Submit(tc.next)
			again.Close()
			if _, err := os.Stat(filepath.Join(dir, tc.old.Filename())); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestWorkerKeepsAnUnreadableWitness(t *testing.T) {
	key := filepath.Join(t.TempDir(), "seed")
	if _, err := pqsig.GenerateKeyFile(key, KeyPurpose); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	head := Head{Format: Legacy, Chain: "chain", Sequence: 2, Record: Digest([]byte("two")), Signer: Digest([]byte("signer")), State: Prefix}
	path := filepath.Join(dir, head.Filename())
	if err := os.WriteFile(path, []byte("damaged"), 0o600); err != nil {
		t.Fatal(err)
	}
	var failure error
	worker := Start(dir, key, func(err error) { failure = err })
	worker.Submit(head)
	worker.Close()
	if data, err := os.ReadFile(filepath.Clean(path)); err != nil || string(data) != "damaged" || failure == nil {
		t.Fatalf("file %q, read error %v, failure %v", data, err, failure)
	}
}
