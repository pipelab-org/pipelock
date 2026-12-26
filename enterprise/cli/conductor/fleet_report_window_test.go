//go:build enterprise

// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Elastic-2.0
// Licensed under the Elastic License 2.0. See enterprise/LICENSE.

package conductor

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/enterprise/conductor/controlplane"
	"github.com/luckyPipewrench/pipelock/enterprise/conductor/fleetreport"
	"github.com/luckyPipewrench/pipelock/internal/fleetreceipt"
	"github.com/luckyPipewrench/pipelock/internal/signing"
)

func TestFleetReportWindowReproducesSelection(t *testing.T) {
	installFleetLicense(t)
	dir := t.TempDir()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	store, err := controlplane.OpenSQLiteAuditStore(t.Context(), filepath.Join(dir, "audit.db"))
	if err != nil {
		t.Fatal(err)
	}
	ev := cliTestAcceptedAuditBatch(t, priv)
	ev.ReceivedAt = ev.ReceivedAt.Add(500 * time.Millisecond)
	_, err = store.IngestAuditBatch(t.Context(), ev)
	if closeErr := store.Close(); err != nil || closeErr != nil {
		t.Fatalf("ingest: %v close: %v", err, closeErr)
	}
	key, privReport, err := signing.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	keyPath := writeFleetReportKeyFile(t, dir, "report.key", "report-key", signing.PurposeFleetReportSigning, privReport)
	mint := func(t *testing.T, version int, from, to, auditKey string) (fleetreceipt.Predicate, error) {
		t.Helper()
		cmd := fleetReportCmd()
		cmd.SilenceUsage = true // Match the normal root command.
		var out bytes.Buffer
		cmd.SetOut(&out)
		cmd.SetErr(&bytes.Buffer{})
		args := []string{
			"--storage-dir", dir, "--org-id", "org-main", "--fleet-id", "prod", "--from", from, "--to", to, "--out", "-",
			"--report-version", strconv.Itoa(version), "--signing-key", keyPath,
		}
		if auditKey != "" {
			args = append(args, "--trusted-audit-key", auditKey)
		}
		cmd.SetArgs(args)
		if err := cmd.ExecuteContext(t.Context()); err != nil {
			if out.Len() != 0 {
				t.Fatal("output on refused report")
			}
			return fleetreceipt.Predicate{}, err
		}
		env, err := fleetreceipt.UnmarshalEnvelope(out.Bytes())
		if err != nil {
			t.Fatal(err)
		}
		verified, err := fleetreceipt.VerifyEnvelope(env, map[string]ed25519.PublicKey{"report-key": key})
		if err != nil {
			t.Fatal(err)
		}
		return verified.Statement.Predicate, nil
	}
	run := func(t *testing.T, version int, from, to string) (fleetreceipt.Predicate, error) {
		t.Helper()
		return mint(t, version, from, to, "id=audit-key-1,inline="+hex.EncodeToString(pub)+",org=org-main,fleet=prod,instance=pl-1")
	}
	const (
		start = "2026-06-13T00:15:01Z"
		end   = "2026-06-13T00:15:02Z"
	)
	for _, version := range []int{1, 2} {
		t.Run(strconv.Itoa(version), func(t *testing.T) {
			if _, err := mint(t, version, start, end, ""); err == nil || !strings.Contains(err.Error(), "no enrolled audit key") {
				t.Fatalf("missing --trusted-audit-key: %v", err)
			}
			p, err := run(t, version, "2026-06-12T20:15:01.000-04:00", "2026-06-13T01:15:02+01:00")
			if err != nil {
				t.Fatal(err)
			}
			w := p.ReportWindow
			if w.Start != start || w.End != end || len(p.SourceBatches) != 1 {
				t.Fatalf("unexpected window or selection: %+v", w)
			}
			again, err := run(t, version, w.Start, w.End)
			if err != nil || len(again.SourceBatches) != 1 || again.SourceBatches[0].BatchID != ev.Envelope.BatchID || again.SourceBatches[0].EnvelopeHash != p.SourceBatches[0].EnvelopeHash {
				t.Fatalf("signed bounds did not reproduce the source set: %v", err)
			}
			if _, err := run(t, version, end, "2026-06-13T00:15:03Z"); !errors.Is(err, fleetreport.ErrNoEvidence) {
				t.Fatalf("empty interval: %v", err)
			}
			for _, pair := range [][2]string{
				{"2026-06-13T00:15:00Z", "2026-06-13T00:15:01.750Z"},
				{start, "2026-06-13T00:15:01.750Z"},
				{"2026-06-13T00:15:01.250Z", end},
				{start, "2026-06-13T00:15:02.0000000001Z"},
				{"2026-06-13T00:15:01,0000000001Z", end},
			} {
				if _, err := run(t, version, pair[0], pair[1]); err == nil || !strings.Contains(err.Error(), "whole seconds") {
					t.Fatalf("unrepresentable window %v: %v", pair, err)
				}
			}
		})
	}
}

func TestFleetReportWindowRefusalPrecedesSigning(t *testing.T) {
	dir := t.TempDir()
	opts := fleetReportOptions{
		from: "2026-06-13T00:00:00.1Z", to: "2026-06-13T00:00:01Z", orgID: "org-main", fleetID: "prod",
		conductorID: "conductor", storageDir: dir, signingKey: filepath.Join(dir, "missing.key"), out: filepath.Join(dir, "report.dsse"),
	}
	cmd := fleetReportCmd()
	cmd.SetContext(t.Context())
	if err := runFleetReport(cmd, opts); err == nil || !strings.Contains(err.Error(), "whole seconds") {
		t.Fatalf("window check: %v", err)
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
		t.Fatalf("unexpected output files: %v", err)
	}
}
