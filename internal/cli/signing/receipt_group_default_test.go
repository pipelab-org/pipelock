// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package signing

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/receipt"
	"github.com/luckyPipewrench/pipelock/internal/receipt/v3"
	"github.com/luckyPipewrench/pipelock/internal/recorder"
)

func sealDefaultGroup(t *testing.T, set *receipt.ReceiptShardSet) {
	t.Helper()
	for _, emitter := range set.Emitters() {
		if err := emitter.EmitSessionClose("graceful_shutdown"); err != nil {
			t.Fatal(err)
		}
		if err := emitter.EmitTranscriptRoot(emitter.Session()); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := set.PublishClose(); err != nil {
		t.Fatal(err)
	}
}

func writeDefaultLegacyRun(t *testing.T, dir string, key ed25519.PrivateKey, session string) {
	t.Helper()
	rec, err := recorder.New(recorder.Config{Enabled: true, Dir: dir, SignCheckpoints: true}, nil, key)
	if err != nil {
		t.Fatal(err)
	}
	emitter := receipt.NewEmitter(receipt.EmitterConfig{Recorder: rec, PrivKey: key, Principal: "pipelock", Actor: "proxy", Session: session})
	if err := emitter.EmitSessionOpen(); err != nil {
		t.Fatal(err)
	}
	if err := emitter.Emit(receipt.EmitOpts{ActionID: receipt.NewActionID(), Verdict: "allow", Transport: "fetch", Method: "GET", Target: "https://api.vendor.example/legacy"}); err != nil {
		t.Fatal(err)
	}
	if err := emitter.EmitSessionClose("graceful_shutdown"); err != nil {
		t.Fatal(err)
	}
	if err := emitter.EmitTranscriptRoot(emitter.Session()); err != nil {
		t.Fatal(err)
	}
	if err := rec.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestVerifyReceiptDefaultGroupDirectoryAndMixedLegacy(t *testing.T) {
	for _, tc := range []struct {
		name          string
		whole, epochs bool
	}{
		{name: "chain"},
		{name: "whole-recorder", whole: true},
		{name: "chain across epochs", epochs: true},
		{name: "whole-recorder across epochs", whole: true, epochs: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pub, key, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			dir := t.TempDir()
			rec, err := recorder.New(recorder.Config{Enabled: true, Dir: dir, SignCheckpoints: true}, nil, key)
			if err != nil {
				t.Fatal(err)
			}
			set, err := receipt.OpenInitialReceiptShardSet(receipt.EmitterConfig{
				Recorder: rec, PrivKey: key, ConfigHash: "sha256:" + strings.Repeat("a", 64), Principal: "pipelock", Actor: "proxy",
			}, "proxy", 2, 0)
			if err != nil {
				t.Fatal(err)
			}
			sealDefaultGroup(t, set)
			if err := rec.Close(); err != nil {
				t.Fatal(err)
			}
			writeDefaultLegacyRun(t, dir, key, recorder.DefaultSessionBase)

			args := []string{"--chain", dir, "--key", hex.EncodeToString(pub)}
			if tc.whole {
				args = append(args, "--whole-recorder")
			}
			epoch := filepath.Join(dir, recorder.EpochsDirName, "000001")
			if tc.epochs {
				// Only the pre-upgrade root uses the shared legacy session.
				session, err := recorder.NewRunSessionID(recorder.DefaultSessionBase)
				if err != nil {
					t.Fatal(err)
				}
				writeDefaultLegacyRun(t, epoch, key, session)
				args = append(args, "--json")
			}
			cmd := VerifyReceiptCmd()
			var out bytes.Buffer
			cmd.SetOut(&out)
			cmd.SetErr(&out)
			cmd.SetArgs(legacyReceiptPrefixArgs(cmd, args))
			if err := cmd.Execute(); err != nil {
				t.Fatalf("default directory verification: %v\n%s", err, out.String())
			}
			if tc.epochs {
				var report struct {
					Valid  bool             `json:"valid"`
					Chains []chainCLIReport `json:"chains"`
				}
				if err := json.Unmarshal(out.Bytes(), &report); err != nil {
					t.Fatal(err)
				}
				if !report.Valid || len(report.Chains) != 3 || report.Chains[0].Scope != "receipt_group" ||
					!strings.Contains(report.Chains[1].Path, "(session proxy)") ||
					!strings.Contains(report.Chains[2].Path, epoch) || !strings.Contains(report.Chains[2].Path, "(session proxy.run.") {
					t.Fatalf("want signed group and both legacy sessions, got %s", out.String())
				}
				return
			}
			if !strings.Contains(out.String(), "GROUP_VALID") || !strings.Contains(out.String(), "(session proxy)") {
				t.Fatalf("group or legacy result missing: %s", out.String())
			}
			if !tc.whole {
				assertMixedGroupLabel(t, dir, hex.EncodeToString(pub), out.String(), "pass")
			}
		})
	}
}

func TestVerifyReceiptDefaultGroupDirectoryRejectsIncompleteAndOrphanGate(t *testing.T) {
	for _, orphan := range []bool{false, true} {
		t.Run(map[bool]string{false: "incomplete", true: "orphan-gate"}[orphan], func(t *testing.T) {
			pub, key, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			dir := t.TempDir()
			rec, err := recorder.New(recorder.Config{Enabled: true, Dir: dir, SignCheckpoints: true}, nil, key)
			if err != nil {
				t.Fatal(err)
			}
			set, err := receipt.OpenInitialReceiptShardSet(receipt.EmitterConfig{
				Recorder: rec, PrivKey: key, ConfigHash: "sha256:" + strings.Repeat("b", 64), Principal: "pipelock", Actor: "proxy",
			}, "proxy", 2, 0)
			if err != nil {
				t.Fatal(err)
			}
			open, _ := set.Opening()
			if err := rec.Close(); err != nil {
				t.Fatal(err)
			}
			if orphan {
				name, _ := receipt.ReceiptGroupFileName(open.GroupID, "open")
				if err := os.Remove(filepath.Join(dir, name)); err != nil {
					t.Fatal(err)
				}
			}
			cmd := VerifyReceiptCmd()
			var out bytes.Buffer
			cmd.SetOut(&out)
			cmd.SetErr(&out)
			cmd.SetArgs(legacyReceiptPrefixArgs(cmd, []string{"--chain", dir, "--key", hex.EncodeToString(pub)}))
			if err := cmd.Execute(); err == nil {
				t.Fatalf("invalid group returned success: %s", out.String())
			}
			want := "GROUP_INCOMPLETE"
			if orphan {
				want = "GROUP_INVALID"
			}
			if !strings.Contains(out.String(), want) {
				t.Fatalf("output lacks %s: %s", want, out.String())
			}
			assertMixedGroupLabel(t, dir, hex.EncodeToString(pub), out.String(), "failure")
		})
	}
}

func assertMixedGroupLabel(t *testing.T, dir, key, oldOutput, oldClass string) {
	t.Helper()
	label, _, _ := strings.Cut(oldOutput, " ")
	rows := mixedLegacyResults(t, dir, "--key", key, "--allow-prefix")
	groups := slices.DeleteFunc(rows, func(row v3.LegacyResult) bool { return row.Format != "receipt_group" })
	if len(groups) != 1 || groups[0].Verdict != label || groups[0].Class != oldClass {
		t.Fatalf("mixed group rows %+v differ from legacy class %q label %q", groups, oldClass, label)
	}
}
