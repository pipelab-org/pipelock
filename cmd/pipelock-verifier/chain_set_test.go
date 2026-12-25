// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/receipt/v3"
)

// The run-chain fixtures are real evidence directories written by pipelock
// runs; each variant's expect.json is generated from the Go reference.
const runChainFixtures = "../../sdk/conformance/testdata/run-chains"

type runChainExpectation struct {
	Valid  bool `json:"valid"`
	Chains []struct {
		Session string `json:"session"`
	} `json:"chains"`
	Linked []struct {
		Trust string `json:"trust"`
	} `json:"linked"`
	Unlinked []string `json:"unlinked"`
	Findings []struct {
		Kind    string `json:"kind"`
		Session string `json:"session"`
	} `json:"findings"`
}

func readRunChainFixture(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Clean(filepath.Join(runChainFixtures, name)))
	if err != nil {
		t.Fatalf("read %s: %v", name, err)
	}
	return strings.TrimSpace(string(data))
}

func TestChainDirManagedEpochs(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	for _, target := range []string{dir, filepath.Join(dir, "epochs", "000001")} {
		if err := os.CopyFS(target, os.DirFS(filepath.Join(runChainFixtures, "valid"))); err != nil {
			t.Fatal(err)
		}
	}
	key := readRunChainFixture(t, "signer-key.hex")
	args := []string{"chain", "--dir", dir, "--key", key}
	stdout, stderr, code := runRoot(t, append(args, "--json", "--allow-prefix")...)
	var report chainSetReport
	if err := json.Unmarshal([]byte(stdout), &report); err != nil || code != 0 || !report.Valid ||
		len(report.Chains) != 4 || len(report.Continuity.Linked) != 2 || len(report.Continuity.Unlinked) != 2 ||
		!strings.Contains(report.Chains[2].Path, "000001") {
		t.Fatalf("expected one report for both locations, exit %d, error %v: %s %s", code, err, stdout, stderr)
	}
	stdout, stderr, code = runRoot(t, args...)
	if code != 3 || strings.Count(stdout, "RESTART CONTINUITY OK") != 2 {
		t.Fatalf("expected both reports with unproven ends, exit %d: %s %s", code, stdout, stderr)
	}
}

func TestChainDir_RunChainFixturesMatchGoReference(t *testing.T) {
	t.Parallel()
	key := readRunChainFixture(t, "signer-key.hex")
	for _, v := range []string{
		"valid", "tampered-predecessor", "tampered-successor", "link-edited", "link-deleted",
		"double-successor", "link-wrong-tail", "link-appended", "key-rotated",
	} {
		t.Run(v, func(t *testing.T) {
			t.Parallel()
			var exp runChainExpectation
			if err := json.Unmarshal([]byte(readRunChainFixture(t, filepath.Join(v, "expect.json"))), &exp); err != nil {
				t.Fatal(err)
			}
			stdout, stderr, code := runRoot(t, "chain", "--allow-prefix", filepath.Join(runChainFixtures, v), "--dir", "--key", key, "--json")
			wantCode := 1
			if exp.Valid {
				wantCode = 0
			}
			if code != wantCode {
				t.Fatalf("exit %d, want %d\nstdout: %s\nstderr: %s", code, wantCode, stdout, stderr)
			}
			var got chainSetReport
			if err := json.Unmarshal([]byte(stdout), &got); err != nil {
				t.Fatalf("decode report: %v\n%s", err, stdout)
			}
			compareReceiptV3LegacyRunSet(t, v, key, code, got)
			if got.Valid != exp.Valid || got.Base != "proxy" {
				t.Fatalf("valid=%v base=%q, want valid=%v base proxy", got.Valid, got.Base, exp.Valid)
			}
			if len(got.Chains) != len(exp.Chains) {
				t.Fatalf("chains %d, want %d", len(got.Chains), len(exp.Chains))
			}
			for i := range exp.Chains {
				if got.Chains[i].Session != exp.Chains[i].Session {
					t.Fatalf("chain %d session %q, want %q", i, got.Chains[i].Session, exp.Chains[i].Session)
				}
			}
			if strings.Join(got.Continuity.Unlinked, ",") != strings.Join(exp.Unlinked, ",") {
				t.Fatalf("unlinked %v, want %v", got.Continuity.Unlinked, exp.Unlinked)
			}
			var gotFindings, wantFindings []string
			for _, f := range got.Continuity.Findings {
				gotFindings = append(gotFindings, f.Kind+"@"+f.Session)
			}
			for _, f := range exp.Findings {
				wantFindings = append(wantFindings, f.Kind+"@"+f.Session)
			}
			sort.Strings(gotFindings)
			sort.Strings(wantFindings)
			if strings.Join(gotFindings, ",") != strings.Join(wantFindings, ",") {
				t.Fatalf("findings %v, want %v", gotFindings, wantFindings)
			}
			// A run the base check rejected must never be reported valid.
			if !exp.Valid {
				for i, c := range got.Chains {
					for _, f := range exp.Findings {
						if f.Kind == "corrupt_chain" && f.Session == c.Session && c.Valid {
							t.Fatalf("chain %d (%s) reported valid despite a corrupt action chain", i, c.Session)
						}
					}
				}
			}
		})
	}
}

func compareReceiptV3LegacyRunSet(t *testing.T, fixture, key string, code int, old chainSetReport) {
	t.Helper()
	const opener = "11111111111111111111111111111111-0000000000000000.receipt-v3.jsonl"
	dir := copyFixtureDir(t, fixture)
	data, err := os.ReadFile("../../sdk/conformance/testdata/v3/g01-valid-line/" + opener)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, opener), data, 0o600); err != nil {
		t.Fatal(err)
	}
	stdout, stderr, _ := runRoot(t, "chain", "--allow-prefix", dir, "--dir", "--key", key, "--json")
	var mixed v3.Result
	if err := json.Unmarshal([]byte(stdout), &mixed); err != nil {
		t.Fatalf("decode mixed result: %v, stdout %s, stderr %s", err, stdout, stderr)
	}
	failed := slices.ContainsFunc(mixed.Legacy, func(row v3.LegacyResult) bool { return row.Class == "failure" })
	if len(mixed.Legacy) == 0 || failed != (code != 0) {
		t.Fatalf("mixed legacy class differs from exit %d: %+v", code, mixed.Legacy)
	}
	if !old.Continuity.Healthy && !slices.ContainsFunc(mixed.Legacy, func(row v3.LegacyResult) bool {
		return row.Chain == old.Base && row.Class == "failure" && row.Verdict == "INVALID"
	}) {
		t.Fatalf("mixed legacy report lacks the old base failure for %q: %+v", old.Base, mixed.Legacy)
	}
}

func TestChainDir_ExplicitSessionKeepsSingleSession(t *testing.T) {
	t.Parallel()
	key := readRunChainFixture(t, "signer-key.hex")
	dir := filepath.Join(runChainFixtures, "valid")
	var exp runChainExpectation
	if err := json.Unmarshal([]byte(readRunChainFixture(t, "valid/expect.json")), &exp); err != nil {
		t.Fatal(err)
	}
	session := exp.Chains[0].Session
	stdout, stderr, code := runRoot(t, "chain", "--allow-prefix", dir, "--dir", "--key", key, "--session", session, "--json")
	if code != 0 {
		t.Fatalf("exit %d\n%s\n%s", code, stdout, stderr)
	}
	var single map[string]any
	if err := json.Unmarshal([]byte(stdout), &single); err != nil {
		t.Fatal(err)
	}
	if _, ok := single["continuity"]; ok {
		t.Fatal("explicit --session must keep the single-session report")
	}
	if single["valid"] != true {
		t.Fatalf("single-session report: %v", single)
	}

	// The legacy base named explicitly has no shards here, as before.
	stdout, _, code = runRoot(t, "chain", "--allow-prefix", dir, "--dir", "--key", key, "--session", "proxy", "--json")
	if code != 1 || !strings.Contains(stdout, "no receipts in chain") {
		t.Fatalf("explicit legacy session: exit %d\n%s", code, stdout)
	}
}

func TestChainDir_RunChainHumanOutput(t *testing.T) {
	t.Parallel()
	key := readRunChainFixture(t, "signer-key.hex")
	stdout, stderr, code := runRoot(t, "chain", "--allow-prefix", filepath.Join(runChainFixtures, "valid"), "--dir", "--key", key)
	if code != 0 {
		t.Fatalf("exit %d\n%s\n%s", code, stdout, stderr)
	}
	for _, want := range []string{
		`RESTART CONTINUITY OK: base "proxy": 2 chain(s), 1 linked, 1 unlinked, 0 link finding(s)`,
		"(same_key)",
		"  unlinked: proxy.run.",
		"  result:     VALID",
	} {
		if !strings.Contains(stdout, want) {
			t.Fatalf("output lacks %q:\n%s", want, stdout)
		}
	}
}

func TestChainSetReportsRecorderChangedDistinctly(t *testing.T) {
	t.Parallel()
	var r chainSetReport
	r.Base = "proxy"
	r.Continuity.Findings = []chainSetFinding{{Kind: "corrupt_chain", Session: "proxy.run.a", Detail: "shard size changed", EvidenceChanged: true}}
	reason := chainSetFailureReason(r)
	if !strings.Contains(reason, "changed while it was being verified") || strings.Contains(reason, "rejected") {
		t.Fatalf("changed recorder reported as a rejection: %s", reason)
	}
	var out bytes.Buffer
	emitContinuity(&out, r)
	if !strings.Contains(out.String(), "RECORDER CHANGED DURING VERIFICATION") {
		t.Fatalf("summary does not mark the change:\n%s", out.String())
	}
	data, err := json.Marshal(r.Continuity.Findings[0])
	if err != nil || !strings.Contains(string(data), `"evidence_changed":true`) {
		t.Fatalf("JSON drops the flag: %s %v", data, err)
	}
	// Positive control: an ordinary finding keeps the old JSON and wording.
	plain, _ := json.Marshal(chainSetFinding{Kind: "corrupt_chain", Session: "s", Detail: "d"})
	if strings.Contains(string(plain), "evidence_changed") {
		t.Fatalf("ordinary finding gained a field: %s", plain)
	}
	r.Continuity.Findings[0].EvidenceChanged = false
	if !strings.Contains(chainSetFailureReason(r), "rejected") {
		t.Fatal("ordinary finding no longer reads as a rejection")
	}
}
