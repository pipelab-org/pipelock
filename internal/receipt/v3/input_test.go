// Copyright 2026 Pipelab
// SPDX-License-Identifier: Apache-2.0

package v3

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"testing/iotest"

	contract "github.com/luckyPipewrench/pipelock/internal/contract/receipt"
	"github.com/luckyPipewrench/pipelock/internal/evidencename"
)

func TestCallerOptionsParse(t *testing.T) {
	stream := strings.Repeat("1", 32)
	headID := Digest(nil)
	key := strings.Repeat("ab", ed25519.PublicKeySize)
	caller := CallerOptions{
		Keys:                  []string{key},
		ExpectHeads:           []string{stream + ":2:" + headID},
		ExpectSequences:       []string{stream + ":1"},
		AcceptDiscontinuities: []string{headID},
		AllowPartialHistories: []string{stream},
		ExpectLineage:         stream,
		Format:                "v3",
		AllowPrefix:           true,
		AllowUnpinned:         true,
	}
	want := Options{
		Keys:                  []ed25519.PublicKey{bytes.Repeat([]byte{0xab}, ed25519.PublicKeySize)},
		ExpectHeads:           []Head{{Stream: stream, Position: Position{Record: headID, Seq: 2}}},
		ExpectSequences:       []Sequence{{Stream: stream, Seq: 1}},
		AcceptDiscontinuities: []string{headID},
		AllowPartialHistories: []string{stream},
		ExpectLineage:         stream,
		ExplicitV3:            true,
		AllowPrefix:           true,
		AllowUnpinned:         true,
	}
	got, err := caller.Parse(1)
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("caller options lost or altered a verification requirement: %v", err)
	}

	for _, tc := range []struct {
		name      string
		caller    CallerOptions
		fileCount int
		want      string
	}{
		{"unknown format", CallerOptions{Format: "unknown"}, 1, "format must be v3"},
		{"multiple files", CallerOptions{Format: "v3"}, 2, "requires exactly one file"},
		{"explicit format with directory", CallerOptions{Format: "v3", Directory: true}, 1, "only to a single file"},
		{"short key", CallerOptions{Keys: []string{"ab"}}, 1, "lowercase hexadecimal"},
		{"uppercase key", CallerOptions{Keys: []string{strings.ToUpper(key)}}, 1, "lowercase hexadecimal"},
		{"malformed key", CallerOptions{Keys: []string{strings.Repeat("z", len(key))}}, 1, "decode public key"},
		{"malformed head", CallerOptions{ExpectHeads: []string{stream + ":2"}}, 1, "expected head"},
		{"malformed sequence", CallerOptions{ExpectSequences: []string{stream + ":01"}}, 1, "expected sequence"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := tc.caller.Parse(tc.fileCount); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Parse error = %v, want %q", err, tc.want)
			}
		})
	}
}

func TestCallerResultBytes(t *testing.T) {
	result := UseHostVerifier(Options{AllowUnpinned: true, AllowPrefix: true})
	if result.Counts.Scope != "not_appraised" {
		t.Fatalf("browser fallback appraisal scope = %q", result.Counts.Scope)
	}
	for _, tc := range []struct {
		output    string
		canonical func() ([]byte, error)
	}{
		{"result", result.JSON},
		{"projection", result.Projection},
		{"unknown", nil},
	} {
		t.Run(tc.output, func(t *testing.T) {
			data, err := result.ResultBytes(tc.output)
			if tc.canonical == nil {
				if IsV3Output(tc.output) || err == nil || data != nil {
					t.Fatalf("unsupported output was accepted: %v", err)
				}
				return
			}
			want, canonicalErr := tc.canonical()
			if !IsV3Output(tc.output) || err != nil || canonicalErr != nil || !bytes.Equal(data, append(want, '\n')) {
				t.Fatalf("output differs from the canonical document with a terminal newline: %v, %v", err, canonicalErr)
			}
		})
	}
}

func TestCallerPins(t *testing.T) {
	stream := strings.Repeat("1", 32)
	head := Digest(nil)
	for _, tc := range []struct {
		seq  string
		want int64
		ok   bool
	}{
		{"1", 1, true},
		{"9007199254740991", 9007199254740991, true},
		{"", 0, false},
		{"-1", 0, false},
		{"01", 0, false},
		{"+1", 0, false},
		{"9007199254740992", 0, false},
	} {
		t.Run(tc.seq, func(t *testing.T) {
			pin, err := ParseSequence(stream + ":" + tc.seq)
			if (err == nil) != tc.ok || tc.ok && (pin.Stream != stream || pin.Seq != tc.want) {
				t.Fatalf("sequence %+v, error %v", pin, err)
			}
			pos, err := ParseHead(stream + ":" + tc.seq + ":" + head)
			if (err == nil) != tc.ok || tc.ok && (pos.Record != head || pos.Seq != tc.want || pos.Stream != stream) {
				t.Fatalf("head %+v, error %v", pos, err)
			}
		})
	}
	for _, key := range []string{"gg", "00"} {
		if _, err := DecodeKeys([]string{key}); err == nil {
			t.Fatalf("accepted malformed key %q", key)
		}
	}
	for _, opts := range []Options{
		{Directory: true, ExplicitV3: true},
		{ExpectLineage: "bad"},
		{AllowPartialHistories: []string{"bad"}},
		{AcceptDiscontinuities: []string{"bad"}},
	} {
		if err := opts.validate(); err == nil {
			t.Fatal("accepted invalid verification options")
		}
	}
}

func TestHasRecordedStream(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	check := func(dir string, want, wantErr bool) {
		t.Helper()
		got, err := HasRecordedStream(dir)
		if got != want || (err != nil) != wantErr {
			t.Fatalf("HasRecordedStream(%q) = %v, %v, want %v, error=%v", dir, got, err, want, wantErr)
		}
	}
	check(filepath.Join(root, "missing"), false, false)
	check(root, false, false)
	check(filepath.Join(corpusRoot, "g02-valid-signature"), true, false)
	check(filepath.Join(corpusRoot, "g01-empty-v3-file"), false, true)
	check(filepath.Join(corpusRoot, "g01-bom"), false, true)

	// A planned cutover leaves the old format in place until a stream exists.
	inventory := "receipt-v3-cutover-" + strings.Repeat("0", 64) + ".json"
	if err := os.WriteFile(filepath.Join(root, inventory), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	check(root, false, false)
	check(filepath.Join(root, inventory), false, true)
	name := strings.Repeat("a", 32) + "-0000000000000000"
	if err := os.WriteFile(filepath.Join(root, name+".receipt-v4.jsonl"), []byte(layoutPrefix), 0o600); err != nil {
		t.Fatal(err)
	}
	check(root, false, true)
}

func TestHasRecordedStreamDoesNotFollowLinks(t *testing.T) {
	root := t.TempDir()
	target, err := filepath.Abs(filepath.Join(corpusRoot, "g02-valid-signature"))
	if err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "original")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("cannot create symlink: %v", err)
	}
	if found, err := HasRecordedStream(link); err == nil || found {
		t.Fatalf("linked directory: %v, %v", found, err)
	}
	name := strings.Repeat("1", 32) + "-0000000000000000.receipt-v3.jsonl"
	if err := os.Symlink(filepath.Join(target, name), filepath.Join(root, name)); err != nil {
		t.Fatal(err)
	}
	if found, err := HasRecordedStream(root); err == nil || found {
		t.Fatalf("linked stream: %v, %v", found, err)
	}
}

func TestInputClaims(t *testing.T) {
	dir := t.TempDir()
	profile := filepath.Join(dir, "example.jsonl")
	if err := os.WriteFile(profile, []byte(evidencename.ReceiptProfilePrefix), 0o600); err != nil {
		t.Fatal(err)
	}
	contentDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(contentDir, "activation-receipts.jsonl"), []byte(evidencename.ReceiptProfilePrefix), 0o600); err != nil {
		t.Fatal(err)
	}
	unknownProfile := filepath.Join(dir, "example.receipt-v4.jsonl")
	if err := os.WriteFile(unknownProfile, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, path              string
		directory, claim, fails bool
	}{
		{"filename", unknownProfile, false, true, false},
		{"content", profile, false, true, false},
		{"directory", dir, true, true, false},
		{"directory content", contentDir, true, true, false},
		{"empty directory", t.TempDir(), true, false, false},
		{"missing directory", filepath.Join(dir, "absent"), true, false, true},
		{"missing file", filepath.Join(dir, "absent"), false, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			claim, err := ClaimsInput(tc.path, tc.directory)
			if claim != tc.claim || (err != nil) != tc.fails {
				t.Fatalf("claim %t, error %v", claim, err)
			}
		})
	}
}

func TestBoundedLineReads(t *testing.T) {
	fault := errors.New("read failed")
	big := strings.Repeat("x", maxLineBytes+1)
	for _, tc := range []struct {
		name, data string
		err        error
		complete   bool
		length     int
	}{
		{"complete", "entry\n", nil, true, 6},
		{"last partial", "entry", nil, false, 5},
		{"overlong line", big + "\n", nil, true, 16},
		{"overlong tail", big, nil, false, 16},
		{"immediate error", "", fault, false, 0},
		{"error during drain", big, fault, false, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var reader io.Reader = strings.NewReader(tc.data)
			if tc.err != nil {
				reader = io.MultiReader(reader, iotest.ErrReader(tc.err))
			}
			input := bufio.NewReaderSize(reader, 16)
			line, complete, err := readBounded(t.Context(), input)
			if !errors.Is(err, tc.err) || complete != tc.complete || len(line) != tc.length {
				t.Fatalf("length %d, complete %t, error %v", len(line), complete, err)
			}
		})
	}
}

func TestVerificationReadErrors(t *testing.T) {
	empty := t.TempDir()
	path := filepath.Join(empty, "absent")
	for _, tc := range []struct {
		name  string
		paths []string
		opts  Options
	}{
		{"missing directory", []string{path}, Options{Directory: true}},
		{"missing named stream", []string{filepath.Join(empty, strings.Repeat("1", 32)+"-0000000000000000"+layoutFileSuffix)}, Options{}},
		{"directory with non-file", []string{empty}, Options{ExplicitV3: true}},
		{"invalid directory scope", nil, Options{Directory: true}},
		{"invalid explicit scope", nil, Options{ExplicitV3: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := VerifyPaths(t.Context(), tc.paths, tc.opts); err == nil {
				t.Fatal("expected a verification input error")
			}
		})
	}
	_, err := VerifyPaths(t.Context(), nil, Options{LegacyEnd: &LegacyEnd{}})
	const want = "legacy endpoint expectations require mixed directory scope and an expected head or sequence"
	if err == nil || err.Error() != want {
		t.Fatalf("legacy endpoint error = %v, want %q", err, want)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := VerifyPaths(ctx, nil, Options{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled verification: %v", err)
	}
}

func TestRecordStagingRefusesDisappearedEvidence(t *testing.T) {
	ctx := t.Context()
	store, err := newStore(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer store.close()

	stream := signedStream(t, 1, nil, &Cutover{Inventory: EmptyInventoryDigest()})
	path := stream.write(t.TempDir())
	file, ok := identify(path)
	if !ok {
		t.Fatal("signed test stream was not identified")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	v := verification{ctx: ctx, store: store}
	if err := v.stageFiles([]inputFile{file}); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("stage disappeared evidence: got %v, want %v", err, os.ErrNotExist)
	}
}

func TestResultCanonicalStrings(t *testing.T) {
	raw, err := canonicalJSON(map[string]string{
		"string": "quote\": slash/ <>& \\ \b\f\n\r\t\x01\u2028\u2029",
	})
	if err != nil {
		t.Fatal(err)
	}
	want := "{\"string\":\"quote\\\": slash/ <>& \\\\ \\b\\f\\n\\r\\t\\u0001\u2028\u2029\"}"
	if string(raw) != want {
		t.Fatalf("canonical value %q, want %q", raw, want)
	}
	if _, err := canonicalJSON(make(chan struct{})); err == nil {
		t.Fatal("serialized an unsupported result value")
	}
}

func TestWireRejectsMalformedMembers(t *testing.T) {
	stream := signedStream(t, 1, nil, &Cutover{Inventory: EmptyInventoryDigest()})
	for _, tc := range []struct {
		name, from, to string
	}{
		{"signature prefix", ",\"sig\":\"", ", \"sig\":\""},
		{"signature terminator", "\"}],\"payload\":", "\"} ],\"payload\":"},
		{"payload type", "\"payload\":{", "\"payload\":["},
	} {
		t.Run(tc.name, func(t *testing.T) {
			line := bytes.Replace(stream.lines, []byte(tc.from), []byte(tc.to), 1)
			if bytes.Equal(line, stream.lines) {
				t.Fatal("test did not change the line")
			}
			if exported, code := ExportDSSE(line); exported != nil || code != codeLineLayout {
				t.Fatalf("invalid line exported: %s, %q", code, exported)
			}
		})
	}
	record, code := parseLine(stream.lines, "")
	if code != "" {
		t.Fatal(code)
	}
	if code := checkSignature(record, validatedKey{}, ""); code != codeSignatureKey {
		t.Fatalf("used a key outside the signer's identity: %s", code)
	}
}

func TestParserRefusesTruncatedValues(t *testing.T) {
	for _, data := range []string{`{"first":`, `{"first":"`, `{"first":"\`, `{"first?":1}`, `{first:1}`} {
		t.Run(data, func(t *testing.T) {
			cursor := payloadParser{data: []byte(data)}
			if _, ok := cursor.object(1); ok {
				t.Fatalf("accepted malformed payload %q", data)
			}
		})
	}
}

func TestDirectoryClaimsAfterUnreadableCandidate(t *testing.T) {
	dir := t.TempDir()
	unreadable := filepath.Join(dir, "activation-receipts.jsonl")
	if err := os.WriteFile(unreadable, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(unreadable, 0); err != nil {
		t.Skipf("cannot make candidate unreadable: %v", err)
	}
	if _, err := ClaimsInput(dir, true); err == nil {
		t.Skip("candidate remains readable")
	}
	path := filepath.Join(dir, "z.receipt-v4.jsonl")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if claimed, err := ClaimsInput(dir, true); !claimed || err != nil {
		t.Fatalf("directory claim = %t, error = %v", claimed, err)
	}
}

func TestEvidenceDiscoveryFollowsDirectoryPath(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "resolved")
	child := filepath.Join(dir, "child")
	if err := os.MkdirAll(child, 0o750); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "link")
	if err := os.Symlink(child, link); err != nil {
		t.Skipf("cannot create symbolic link: %v", err)
	}
	stream := signedStream(t, 1, nil, &Cutover{Inventory: EmptyInventoryDigest()})
	stream.close()
	stream.write(dir)
	path := link + string(os.PathSeparator) + ".."
	result, err := VerifyPaths(t.Context(), []string{path}, Options{Directory: true})
	if err != nil || result.Verdict != "SELF-CONSISTENT ONLY" {
		t.Fatalf("resolved directory verdict = %q, error = %v", result.Verdict, err)
	}
}

func TestSchemaMutationHandlesInvalidShapes(t *testing.T) {
	stream := signedStream(t, 1, nil, &Cutover{Inventory: EmptyInventoryDigest()})
	stream.add(kindAction, []int{1})
	line := bytes.SplitAfter(stream.lines, []byte{'\n'})[1]
	if _, code := parseLine(line, ""); code != codeCommonSchema {
		t.Fatalf("non-object body: got %s, want %s", code, codeCommonSchema)
	}
	parseLine(line, codeCommonSchema)
	for _, fields := range []map[string]any{
		{},
		{"policy": map[string]any{}, "redaction": map[string]any{"classes": []any{"example"}}},
	} {
		var record Record
		record.Kind, record.BodyV, record.values = kindAction, 1, fields
		if _, code := checkBody(record, ""); code != codeBodySchema {
			t.Fatalf("malformed action: got %s, want %s", code, codeBodySchema)
		}
		checkBody(record, codeBodySchema)
	}
}

func TestBoundedLineDrainCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	reader := bufio.NewReaderSize(strings.NewReader(strings.Repeat("x", 64)+"\n"), 16)
	cancel()
	if _, _, err := readBounded(ctx, reader); !errors.Is(err, context.Canceled) {
		t.Fatalf("oversized line drain error = %v", err)
	}
}

func TestValidateLegacyOptions(t *testing.T) {
	keys := []ed25519.PublicKey{make(ed25519.PublicKey, ed25519.PublicKeySize)}
	bindings := &contract.ChainVerifyOptions{}
	const scopeError = "legacy options require mixed directory scope"
	const groupError = "--group requires pinned keys and no other legacy selection"
	for _, tc := range []struct {
		name string
		opts Options
		want string
	}{
		{"file with session", Options{LegacySelection: LegacySelection{Session: "example"}}, scopeError},
		{"file with group", Options{LegacySelection: LegacySelection{Group: "example"}}, scopeError},
		{"file with bindings", Options{LegacySelection: LegacySelection{Bindings: bindings}}, scopeError},
		{"group without keys", Options{Directory: true, LegacySelection: LegacySelection{Group: "example"}}, groupError},
		{"group with session", Options{Directory: true, Keys: keys, LegacySelection: LegacySelection{Group: "example", Session: "example"}}, groupError},
		{"group with unpinned allowed", Options{Directory: true, Keys: keys, AllowUnpinned: true, LegacySelection: LegacySelection{Group: "example"}}, groupError},
		{"group with bindings", Options{Directory: true, Keys: keys, LegacySelection: LegacySelection{Group: "example", Bindings: bindings}}, groupError},
		{"group with endpoint", Options{Directory: true, Keys: keys, LegacyEnd: &LegacyEnd{Head: Digest(nil)}, LegacySelection: LegacySelection{Group: "example"}}, groupError},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.opts.validate(); err == nil || err.Error() != tc.want {
				t.Fatalf("validate() = %v, want %q", err, tc.want)
			}
		})
	}
}

func TestExplicitV3InventoryNameIsStream(t *testing.T) {
	path := filepath.Join(t.TempDir(), "receipt-v3-cutover-"+strings.Repeat("a", 64)+".json")
	files, legacy, inventory, _, err := discover([]string{path}, Options{ExplicitV3: true}, "")
	if err != nil || len(files) != 1 || len(legacy) != 0 || len(inventory) != 0 {
		t.Fatalf("explicit v3: files=%v legacy=%v inventory=%v err=%v", files, legacy, inventory, err)
	}
}

func TestCoreLoneChainLinkNeedsHost(t *testing.T) {
	dir := t.TempDir()
	name := "11111111111111111111111111111111-0000000000000000.receipt-v3.jsonl"
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "sdk", "conformance", "testdata", "v3", "g04-absent-max-write-error-pin", name))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, name), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "chain-link-alone.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	result, err := verifyCorePaths(t.Context(), []string{dir}, Options{Directory: true, AllowUnpinned: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range result.Findings {
		if f.Code == codeUseHostVerifier {
			return
		}
	}
	t.Fatalf("missing core fallback: %+v", result.Findings)
}

// verifyCorePaths is a test-only reference for verifiers that do not read old formats.
func verifyCorePaths(ctx context.Context, paths []string, opts Options) (Result, error) {
	return verifyPathsWithCutover(ctx, paths, opts, "", nil, func(v *verification, old []string, inventories map[string][]string, files []inputFile) (map[string]stagedRecord, error) {
		host := false
		if len(files) != 0 {
			for _, path := range old {
				if !opts.Directory || legacyCandidate(filepath.Base(path)) || coreExtraCandidate(filepath.Base(path)) {
					host = true
				}
			}
			for id := range inventories {
				if id != EmptyInventoryDigest() {
					host = true
				}
			}
			for _, stream := range v.streams {
				if c := stream.body.LegacyCutover; c != nil && c.Inventory != EmptyInventoryDigest() {
					host = true
				}
			}

		}
		if host {
			v.addCode(codeUseHostVerifier, "")
			return map[string]stagedRecord{}, nil
		}
		return v.verifyCutover(old, inventories, files)
	}, coreDiscover)
}

// In addition to legacyCandidate, continuity and AEL discovery use these names:
// chain_set.go:358; internal/ael/emitter.go:138; group_inventory.go:83.
func coreExtraCandidate(name string) bool {
	return name == "ael" || strings.HasPrefix(name, "chain-link-") && strings.HasSuffix(name, ".json")
}

func coreDiscover(paths []string, opts Options, skip string) ([]inputFile, []string, map[string][]string, int, error) {
	if !opts.Directory {
		if opts.ExplicitV3 {
			return discover(paths, opts, skip)
		}
		var selected, old []string
		hasV3 := false
		for _, path := range paths {
			if _, ok := identify(path); ok {
				hasV3 = true
				selected = append(selected, path)
				continue
			}
			if _, ok := inventoryID(filepath.Base(path)); ok {
				selected = append(selected, path)
				continue
			}
			old = append(old, path)
		}
		if !hasV3 {
			return discover(paths, opts, skip)
		}
		files, _, inventories, ignored, err := discover(selected, Options{}, skip)
		return files, old, inventories, ignored, err
	}
	dir, entries, err := readInputDirectory(paths[0])
	if err != nil {
		return nil, nil, nil, 0, err
	}
	var selected, old []string
	ignored := 0
	for _, entry := range entries {
		name := entry.Name()
		path := filepath.Join(dir, name)
		_, v3 := identify(path)
		if !v3 && (legacyCandidate(name) || coreExtraCandidate(name)) {
			if name != "ael" && !entry.Type().IsRegular() {
				return nil, nil, nil, 0, errors.New("evidence path is not a regular file")
			}
			old = append(old, path)
			continue
		}
		_, inventory := inventoryID(name)
		if v3 || inventory {
			if !entry.Type().IsRegular() {
				return nil, nil, nil, 0, errors.New("evidence path is not a regular file")
			}
			selected = append(selected, path)
		} else {
			ignored++
		}
	}
	files, _, inventories, _, err := discover(selected, Options{}, skip)
	return files, old, inventories, ignored, err
}

func TestDiscoveryRejectsProfileNamedDirectory(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "empty.receipt-v3.jsonl"), 0o750); err != nil {
		t.Fatal(err)
	}
	_, _, _, _, err := discover([]string{dir}, Options{Directory: true}, "")
	if err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Fatalf("discover = %v, want non-regular evidence error", err)
	}
}

func TestNestedReceiptProfileDiscovery(t *testing.T) {
	root := t.TempDir()
	child := filepath.Join(root, "child")
	nested := filepath.Join(child, "nested")
	if err := os.MkdirAll(nested, 0o750); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := nestedReceiptProfile(root, entries); err != nil || got != "" {
		t.Fatalf("empty tree: %q, %v", got, err)
	}
	if err := os.WriteFile(filepath.Join(nested, "stream.receipt-v3.jsonl"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := nestedReceiptProfile(root, entries); err != nil || got != nested {
		t.Fatalf("nested profile: %q, %v", got, err)
	}
	if _, _, _, _, err := discover([]string{root}, Options{Directory: true}, ""); err == nil || !strings.Contains(err.Error(), "outside this directory verification") {
		t.Fatalf("discover: %v", err)
	}
	if err := os.RemoveAll(child); err != nil {
		t.Fatal(err)
	}
	if _, err := nestedReceiptProfile(root, entries); err == nil {
		t.Fatal("removed child accepted")
	}
}

func TestNestedReceiptProfilePropagatesUnidentifiedContent(t *testing.T) {
	root := t.TempDir()
	child := filepath.Join(root, "child")
	if err := os.Mkdir(child, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(child, "evidence-proxy-0.jsonl"), []byte(strings.Repeat(" ", (64<<10)+1)), 0o600); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := nestedReceiptProfile(root, entries); !errors.Is(err, evidencename.ErrReceiptContentUnidentified) {
		t.Fatalf("nested profile: %v", err)
	}
	if _, _, _, _, err := discover([]string{root}, Options{Directory: true}, ""); !errors.Is(err, evidencename.ErrReceiptContentUnidentified) {
		t.Fatalf("discover: %v", err)
	}
	if !ClaimsContent([]byte("  "+evidencename.ReceiptProfilePrefix)) || ClaimsContent([]byte("{}")) {
		t.Fatal("content claim mismatch")
	}
}
