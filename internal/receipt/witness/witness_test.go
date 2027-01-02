// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package witness

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"filippo.io/mldsa"

	"github.com/luckyPipewrench/pipelock/internal/receipt/v3"
)

func fixture(t *testing.T, name string) ([]string, ed25519.PublicKey) {
	t.Helper()
	dir := filepath.Join("..", "..", "..", "sdk", "conformance", "testdata", "v3", name)
	var req struct {
		Inputs []string
		Keys   []string
	}
	if err := json.Unmarshal(read(t, filepath.Join(dir, "request.json")), &req); err != nil {
		t.Fatal(err)
	}
	keys, err := v3.DecodeKeys(req.Keys)
	if err != nil {
		t.Fatal(err)
	}
	for i, path := range req.Inputs {
		req.Inputs[i] = filepath.Join(dir, path)
	}
	return req.Inputs, keys[0]
}

func read(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func write(t *testing.T, path string, data []byte) string {
	t.Helper()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestWitnessExactBytesAndPins(t *testing.T) {
	paths, receipt := fixture(t, "g01-explicit-v3")
	otherValid, _ := fixture(t, "g01-four-signatures")
	otherStream, _ := fixture(t, "g05-completed")
	dir := t.TempDir()
	private := filepath.Join(dir, "key.json")
	pin, err := GenerateKey(private)
	if err != nil {
		t.Fatal(err)
	}
	public := write(t, filepath.Join(dir, "pub"), []byte(pin))
	otherKey, err := GenerateKey(filepath.Join(dir, "other-key.json"))
	if err != nil {
		t.Fatal(err)
	}
	otherPublic := write(t, filepath.Join(dir, "other-pub"), []byte(otherKey))
	packet := filepath.Join(dir, "witness.json")
	if got := Sign(t.Context(), paths, receipt, private, packet); got.ExitCode != 0 {
		t.Fatalf("sign: %+v", got)
	}
	original := read(t, packet)
	stream := read(t, paths[0])
	altered := bytes.Clone(stream)
	altered[0] = '['
	for _, tc := range []struct {
		name   string
		paths  []string
		pin    ed25519.PublicKey
		keys   []string
		packet string
		code   int
		stage  string
	}{
		{"valid", paths, receipt, []string{public}, packet, 0, "verified"},
		{"rotated pins", paths, receipt, []string{otherPublic, public}, packet, 0, "verified"},
		{"wrong receipt pin", paths, make(ed25519.PublicKey, ed25519.PublicKeySize), []string{public}, packet, 1, "not_checked"},
		{"wrong witness pin", paths, receipt, []string{otherPublic}, packet, 1, "failed"},
		{"missing witness", paths, receipt, []string{public}, filepath.Join(dir, "missing"), 2, "failed"},
		{"missing pins", paths, receipt, nil, packet, 2, "failed"},
		{"swapped stream", otherStream, receipt, []string{public}, packet, 1, "failed"},
		{"different valid encoding", otherValid, receipt, []string{public}, packet, 1, "failed"},
		{"altered line", []string{write(t, filepath.Join(dir, "altered"), altered)}, receipt, []string{public}, packet, 1, "not_checked"},
		{"extra newline", []string{write(t, filepath.Join(dir, "extra"), append(bytes.Clone(stream), '\n'))}, receipt, []string{public}, packet, 1, "not_checked"},
		{"truncated", []string{write(t, filepath.Join(dir, "truncated"), stream[:len(stream)-1])}, receipt, []string{public}, packet, 3, "not_checked"},
		{"open", []string{write(t, filepath.Join(dir, "open"), stream[:bytes.LastIndexByte(stream[:len(stream)-1], '\n')+1])}, receipt, []string{public}, packet, 3, "not_checked"},
		{"version", paths, receipt, []string{public}, write(t, filepath.Join(dir, "version"), bytes.Replace(original, []byte(`"version":1`), []byte(`"version":2`), 1)), 3, "failed"},
		{"algorithm", paths, receipt, []string{public}, write(t, filepath.Join(dir, "algorithm"), bytes.Replace(original, []byte("ml-dsa-87"), []byte("ml-dsa-44"), 1)), 3, "failed"},
		{"duplicate", paths, receipt, []string{public}, write(t, filepath.Join(dir, "duplicate"), append([]byte(`{"version":1,`), original[1:]...)), 1, "failed"},
		{"alias", paths, receipt, []string{public}, write(t, filepath.Join(dir, "alias"), bytes.Replace(original, []byte("version"), []byte("Version"), 1)), 1, "failed"},
		{"unknown field", paths, receipt, []string{public}, write(t, filepath.Join(dir, "unknown"), append([]byte(`{"extra":0,`), original[1:]...)), 1, "failed"},
		{"oversized", paths, receipt, []string{public}, write(t, filepath.Join(dir, "oversized"), bytes.Repeat([]byte(" "), 32<<10)), 1, "failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := Verify(t.Context(), tc.paths, tc.pin, tc.keys, tc.packet)
			if got.ExitCode != tc.code || got.Witness != tc.stage || (got.Error == "") != (tc.code == 0) {
				t.Fatalf("verify: %+v, want %d, %s", got, tc.code, tc.stage)
			}
		})
	}

	if got := Sign(t.Context(), paths, receipt, private, packet); got.ExitCode != 2 || !bytes.Equal(read(t, packet), original) {
		t.Fatalf("sign overwrite: %+v", got)
	}
	if _, err := GenerateKey(private); err == nil {
		t.Fatal("key overwrite succeeded")
	}
}

func TestWitnessContinuedHistory(t *testing.T) {
	paths, receipt := fixture(t, "g05-writer-rollover")
	dir := t.TempDir()
	private := filepath.Join(dir, "key.json")
	pin, err := GenerateKey(private)
	if err != nil {
		t.Fatal(err)
	}
	public := []string{write(t, filepath.Join(dir, "pub"), []byte(pin))}
	packet := filepath.Join(dir, "witness.json")
	if got := Sign(t.Context(), paths[:1], receipt, private, packet); got.ExitCode != 0 {
		t.Fatalf("sign first stream: %+v", got)
	}
	if got := Verify(t.Context(), paths, receipt, public, packet); got.ExitCode != 1 || got.Receipt != "VALID" {
		t.Fatalf("continued history matched first stream's witness: %+v", got)
	}
	full := filepath.Join(dir, "full-witness.json")
	if got := Sign(t.Context(), paths, receipt, private, full); got.ExitCode != 0 {
		t.Fatalf("sign history: %+v", got)
	}
	if got := Verify(t.Context(), paths, receipt, public, full); got.ExitCode != 0 {
		t.Fatalf("verify history: %+v", got)
	}
	reversed := slices.Clone(paths)
	slices.Reverse(reversed)
	if got := Verify(t.Context(), reversed, receipt, public, full); got.ExitCode != 1 || got.Receipt != "VALID" {
		t.Fatalf("reordered history matched witness: %+v", got)
	}
}

// Stream results are sorted by ID. A successor that sorts before its root is
// the ordinary half of random rollovers, and the witness must still sign it.
func TestWitnessSignsRolloverWhenSuccessorSortsFirst(t *testing.T) {
	dir := t.TempDir()
	evidence := filepath.Join(dir, "evidence")
	if err := os.Mkdir(evidence, 0o750); err != nil {
		t.Fatal(err)
	}
	receiptKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, ed25519.SeedSize))
	// Lineage, then a root that sorts after its successor.
	random := bytes.NewReader(slices.Concat(
		bytes.Repeat([]byte{0x01}, 16),
		bytes.Repeat([]byte{0xff}, 16),
		bytes.Repeat([]byte{0x11}, 16),
		bytes.Repeat([]byte{0x22}, 32),
	))
	writer, err := v3.OpenStreamWriter(t.Context(), v3.StreamWriterOptions{
		Dir: evidence, SigningKey: receiptKey, Random: random,
		Coverage: v3.Coverage{
			ReceiptsRequired: true,
			Surfaces:         []string{"fetch"},
			RedactionRuleset: v3.Ruleset{Hash: v3.Digest([]byte("rules")), ID: "example", Version: "1"},
		},
		Identity:   v3.Writer{Instance: "example", Product: "example", Version: "1"},
		PolicyHash: v3.Digest([]byte("policy")),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := writer.WriteHeartbeat(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := writer.Rollover(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(t.Context(), nil); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(evidence)
	if err != nil {
		t.Fatal(err)
	}
	var paths []string
	for _, entry := range entries {
		if strings.HasSuffix(entry.Name(), ".receipt-v3.jsonl") {
			paths = append(paths, filepath.Join(evidence, entry.Name()))
		}
	}
	slices.Sort(paths)
	if len(paths) < 2 || !strings.HasPrefix(filepath.Base(paths[0]), "11") {
		t.Fatalf("expected the successor shard to sort first, got %v", paths)
	}
	key := filepath.Join(dir, "witness-key.json")
	pin, err := GenerateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	packet := filepath.Join(dir, "witness.json")
	got := Sign(t.Context(), paths, receiptKey.Public().(ed25519.PublicKey), key, packet)
	if got.ExitCode != 0 || got.Witness != "signed" || got.Receipt != "VALID" {
		t.Fatalf("rotated history whose successor sorts first was not witnessed: %+v", got)
	}
	verified := Verify(t.Context(), paths, receiptKey.Public().(ed25519.PublicKey), []string{write(t, filepath.Join(dir, "pub"), []byte(pin))}, packet)
	if verified.ExitCode != 0 || verified.Witness != "verified" {
		t.Fatalf("verify rotated history: %+v", verified)
	}
}

func TestWitnessConformance(t *testing.T) {
	for _, profile := range []string{"witness-v1", "witness-v2"} {
		t.Run(profile, func(t *testing.T) {
			testWitnessConformance(t, profile)
		})
	}
}

func testWitnessConformance(t *testing.T, profile string) {
	t.Helper()
	dir := filepath.Join("..", "..", "..", "sdk", "conformance", "testdata", profile)
	var request struct {
		Receipt string   `json:"receipt_key"`
		Keys    []string `json:"witness_keys"`
	}
	var cases []struct {
		Inputs   []string `json:"inputs"`
		Witness  string   `json:"witness"`
		Keys     []string `json:"witness_keys"`
		ExitCode int      `json:"exit_code"`
	}
	if err := json.Unmarshal(read(t, filepath.Join(dir, "request.json")), &request); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(read(t, filepath.Join(dir, "expect.json")), &cases); err != nil {
		t.Fatal(err)
	}
	keys, err := v3.DecodeKeys([]string{request.Receipt})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range cases {
		t.Run(tc.Witness, func(t *testing.T) {
			for i, path := range tc.Inputs {
				tc.Inputs[i] = filepath.Join(dir, path)
			}
			pins := tc.Keys
			if pins == nil {
				pins = request.Keys
			}
			pinPaths := make([]string, 0, len(pins))
			for _, pin := range pins {
				pinPaths = append(pinPaths, filepath.Join(dir, pin))
			}
			got := Verify(t.Context(), tc.Inputs, keys[0], pinPaths, filepath.Join(dir, tc.Witness))
			if got.ExitCode != tc.ExitCode || (got.Witness == "verified") != (tc.ExitCode == 0) {
				t.Fatalf("verify: %+v, expected exit %d", got, tc.ExitCode)
			}
			if profile == "witness-v1" && got.Receipt != "VALID" {
				t.Fatalf("v1 corpus receipts should validate: %+v", got)
			}
		})
	}
}

func TestWitnessInputRejections(t *testing.T) {
	paths, receipt := fixture(t, "g01-explicit-v3")
	dir := t.TempDir()
	output := filepath.Join(dir, "out")
	key := filepath.Join(dir, "key")
	pin, err := GenerateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	pub := write(t, filepath.Join(dir, "pub"), []byte(pin))
	badPub := write(t, filepath.Join(dir, "bad.pub"), []byte("not a public key"))
	receiptKey := write(t, filepath.Join(dir, "receipt-key"), []byte(`{"purpose":"receipt-signing","private":"fixture"}`))
	private := read(t, key)
	for _, tc := range []struct {
		name           string
		paths          []string
		receipt        ed25519.PublicKey
		key            string
		receiptOutcome string
		code           int
	}{
		{"missing input", []string{filepath.Join(dir, "missing")}, receipt, key, "not_verified", 2},
		{"directory refused", []string{dir}, receipt, key, "not_verified", 2},
		{"multiple unnamed files", append(slices.Clone(paths), paths[0]), receipt, key, "not_verified", 2},
		{"receipt pin required", paths, nil, key, "not_verified", 2},
		{"receipt key refused", paths, receipt, receiptKey, "VALID", 2},
		{"unknown purpose", paths, receipt, write(t, filepath.Join(dir, "other-key"), bytes.Replace(private, []byte(keyPurpose), []byte("other-role"), 1)), "VALID", 2},
		{"invalid seed", paths, receipt, write(t, filepath.Join(dir, "bad-seed"), []byte(`{"version":1,"algorithm":"ml-dsa-87","purpose":"receipt-witness-signing","seed":"x"}`)), "VALID", 2},
		{"missing private key", paths, receipt, filepath.Join(dir, "missing-key"), "VALID", 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := Sign(t.Context(), tc.paths, tc.receipt, tc.key, output)
			if got.ExitCode != tc.code || got.Receipt != tc.receiptOutcome {
				t.Fatalf("sign: %+v", got)
			}
			if _, err := os.Stat(output); !os.IsNotExist(err) {
				t.Fatalf("failed signing published output: %v", err)
			}
		})
	}
	if got := Sign(t.Context(), paths, receipt, key, output); got.ExitCode != 0 {
		t.Fatalf("sign: %+v", got)
	}
	for _, bad := range []string{badPub, filepath.Join(dir, "missing-public")} {
		if got := Verify(t.Context(), paths, receipt, []string{pub, bad}, output); got.ExitCode != 2 || got.Witness != "failed" {
			t.Fatalf("accepted invalid pin alongside a valid pin: %+v", got)
		}
	}
	for _, malformed := range []string{`{}`, `{"version":1,"algorithm":"ml-dsa-87","signature":"!"}`, `{"version":2,"algorithm":"ml-dsa-87"}`, `null`} {
		path := write(t, filepath.Join(dir, "malformed"), []byte(malformed))
		if got := Verify(t.Context(), paths, receipt, []string{pub}, path); got.ExitCode != 1 || got.Witness != "failed" {
			t.Fatalf("accepted malformed witness: %+v", got)
		}
	}
	parsedPin, err := ParsePublicPin(pin)
	if err != nil {
		t.Fatal(err)
	}
	unsupPaths, _ := fixture(t, "g01-unsupported-version")
	v2Dir := filepath.Join("..", "..", "..", "sdk", "conformance", "testdata", "witness-v2")
	badSig := read(t, filepath.Join(v2Dir, "padded-line.json"))
	if got := VerifyV3Files(t.Context(), unsupPaths, receipt, []*mldsa.PublicKey{parsedPin}, badSig); got.ExitCode != 1 || got.Witness != "failed" {
		t.Fatalf("VerifyV3Files malformed v2 signature with unsupported receipt: %+v, want exit 1", got)
	}
	if got := VerifyV3Files(t.Context(), []string{dir}, receipt, []*mldsa.PublicKey{parsedPin}, []byte("{not json")); got.ExitCode != 1 || got.Witness != "failed" {
		t.Fatalf("VerifyV3Files malformed packet with directory: %+v, want exit 1", got)
	}
	if got := VerifyV3Files(t.Context(), []string{dir}, receipt, []*mldsa.PublicKey{parsedPin}, read(t, filepath.Join(v2Dir, "prefix.json"))); got.ExitCode != 3 || got.Witness != "unsupported" {
		t.Fatalf("VerifyV3Files valid packet with directory: %+v, want exit 3", got)
	}
}

func TestWitnessSnapshotRejections(t *testing.T) {
	paths, receipt := fixture(t, "g05-writer-rollover")
	keyDir := t.TempDir()
	keyPath := filepath.Join(keyDir, "witness.key")
	pin, err := GenerateKey(keyPath)
	if err != nil {
		t.Fatalf("generate witness key: %v", err)
	}
	pinPath := write(t, filepath.Join(keyDir, "witness.pub"), []byte(pin))
	witnessPath := filepath.Join(keyDir, "witness.json")
	if signed := Sign(t.Context(), paths, receipt, keyPath, witnessPath); signed.ExitCode != 0 {
		t.Fatalf("sign baseline witness: %+v", signed)
	}
	if baseline := Verify(t.Context(), paths, receipt, []string{pinPath}, witnessPath); baseline.ExitCode != 0 {
		t.Fatalf("verify baseline witness: %+v", baseline)
	}
	for _, tc := range []struct {
		name  string
		paths []string
		stop  bool
	}{
		{"duplicate shard name", []string{paths[0], paths[0]}, false},
		{"cancelled copy", paths, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if tc.stop {
				cancel()
			}
			got := Verify(ctx, tc.paths, receipt, []string{pinPath}, witnessPath)
			if got.ExitCode != 2 || got.Receipt != "not_verified" {
				t.Fatalf("verify: %+v", got)
			}
		})
	}
}

func TestWitnessKeyFilePermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix file permissions")
	}
	paths, receipt := fixture(t, "g01-explicit-v3")
	dir := t.TempDir()
	key := filepath.Join(dir, "witness-key.json")
	if _, err := GenerateKey(key); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(key)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("expected owner-only key file: %v, %v", info, err)
	}
	// #nosec G302 -- The synthetic key deliberately has a too-permissive mode.
	if err := os.Chmod(key, 0o640); err != nil {
		t.Fatal(err)
	}
	got := Sign(t.Context(), paths, receipt, key, filepath.Join(dir, "witness.json"))
	if got.ExitCode != 2 || got.Receipt != "VALID" || got.Witness != "failed" {
		t.Fatalf("sign: %+v", got)
	}
}

func TestWitnessRefusesTwoLineages(t *testing.T) {
	root, receipt := fixture(t, "g01-explicit-v3")
	continued, _ := fixture(t, "g05-writer-rollover")
	dir := t.TempDir()
	first := write(t, filepath.Join(dir, "11111111111111111111111111111111-0000000000000000.receipt-v3.jsonl"), read(t, root[0]))
	files := append(slices.Clone(continued), first)
	result, err := v3.VerifyPaths(t.Context(), files, v3.Options{Keys: []ed25519.PublicKey{receipt}})
	if err != nil || result.Verdict != "VALID" || len(result.Histories) != 2 {
		t.Fatalf("fixture must contain two individually valid histories: %+v, %v", result, err)
	}
	got := Sign(t.Context(), files, receipt, "", filepath.Join(dir, "witness.json"))
	if got.ExitCode != 3 || got.Receipt != "VALID" || got.Witness != "not_checked" {
		t.Fatalf("sign: %+v", got)
	}
}
