// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/testwait"
)

func TestKnownPrefixDeltaParity(t *testing.T) {
	const secret = "sample-value-" + "Q9mN3pK7wR4x"
	const second = "sample-secondary-" + "H7vY8tC5dW3n"
	t.Setenv("TEST_RECEIPT_DELTA_SECRET", secret)
	t.Setenv("TEST_RECEIPT_DELTA_SECOND", second)
	cfg := config.Defaults()
	cfg.DLP.ScanEnv = true
	sc := WithoutTextProofs(MustNew(cfg))
	t.Cleanup(sc.Close)

	payload := []byte("v=" + secret + " another=" + second)
	base32Hex := rawBase32Hex.EncodeToString(payload)
	growingShort := strings.TrimSuffix(strings.Repeat("1e5,", minDecimalCodeRun), ",")
	for _, tc := range []struct {
		name, text             string
		minimum                int
		cleanBase, wantSecret  bool
		wantDelta, wantRebuild bool
		wantResume             bool
	}{
		{name: "ascii join", text: "status=0189 workspace-reader panel-809 ordinary catalog", cleanBase: true, wantDelta: true},
		{name: "url join", text: "get https://api.vendor.example/catalog%2Fitems/q-1089?status=ok", wantDelta: true},
		{name: "hex prefix", text: hex.EncodeToString(payload) + "f!", wantSecret: true, wantDelta: true},
		{name: "base64 prefix", text: base64.RawStdEncoding.EncodeToString(payload) + "!?", wantSecret: true, wantDelta: true},
		{name: "base32 prefix", text: base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(payload) + "!?", wantSecret: true, wantDelta: true},
		{name: "base32hex prefix", text: base32Hex + "W!?", wantSecret: true, wantDelta: true},
		{name: "base32hex stripped with glue", text: "." + base32Hex[:14] + "/" + base32Hex[14:], wantSecret: true, wantDelta: true},
		{name: "nested base64 and base32hex", text: base64.StdEncoding.EncodeToString([]byte("." + base32Hex)), wantSecret: true, wantDelta: true},
		{name: "short filtered parent grows", text: growingShort, minimum: 4 * minDecimalCodeRun, wantRebuild: true},
		{name: "new entity root", text: base64.RawStdEncoding.EncodeToString([]byte(strings.Repeat("&#33;", 8))) + "!", wantRebuild: true},
		{name: "candidate cap and resume", text: resumedProductionCarrier(t), wantRebuild: true, wantResume: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			minimum := tc.minimum
			if minimum == 0 {
				minimum = minKnownSecretSubstringLen
			}
			memo := &decodingMemo{knownPrefixMinimum: uint8(minimum)}
			base, baseRun := memo.decodeOnce(tc.text)
			if !baseRun.complete {
				t.Fatal("fixture needs a completed ordinary walk")
			}
			key := decodingMemoKey{text: tc.text, includeURL: true, minPrefix: minimum, knownCredit: maxDecodeCandidates - len(base)}
			delta, reused := decodeKnownPrefixDelta(key, baseRun)
			if tc.wantDelta && (!reused || !baseRun.knownOnlyBranch) {
				t.Fatalf("fixture did not reuse a base walk with known-only work (base=%d, steps=%d)", len(base), len(baseRun.knownSteps))
			}
			if tc.cleanBase {
				root := baseRun.knownSteps[0]
				if len(base) == 0 || root.recovery != 0 || !root.extraHex {
					t.Fatalf("fixture needs only the stripped hex branch at the root, got %+v", root)
				}
			}
			if tc.wantRebuild && reused {
				t.Fatal("fixture needs the canonical walk")
			}

			var canonicalRun, gotRun decodedRun
			want := (&decodingMemo{}).decodeKnownSecretRun(tc.text, minimum, base, &canonicalRun)
			if tc.wantResume && (len(baseRun.knownSteps) == 0 || !canonicalRun.complete || !canonicalRun.resumed) {
				t.Fatal("fixture needs to enter the delta walk and reach a resumable candidate stop")
			}
			got := memo.decodeKnownSecretRunAfterBase(tc.text, minimum, base, &gotRun, &baseRun)
			if reused && (!slices.Equal(delta.views, want) || delta.complete != canonicalRun.complete || delta.resumed != canonicalRun.resumed) {
				t.Fatal("incremental walk changed canonical views, order, or flags")
			}
			if !slices.Equal(got, want) || gotRun.complete != canonicalRun.complete || gotRun.resumed != canonicalRun.resumed ||
				memo.inspectionIncomplete() == gotRun.complete {
				t.Fatal("production decode changed canonical views, order, or flags")
			}
			if tc.wantSecret && !slices.ContainsFunc(got, func(view decodedResult) bool {
				return strings.Contains(view.text, secret) && strings.Contains(view.text, second)
			}) {
				t.Fatal("fixture lost a planted value")
			}
			if tc.wantSecret {
				roots := newKnownSecretRoots(tc.text)
				secrets := []string{second, secret}
				const pattern = "Environment Variable Leak"
				wantMatches := sc.checkSecretsInRoots(secrets, roots, pattern, "env", &decodingMemo{})
				gotMatches := sc.checkSecretsInRoots(secrets, roots, pattern, "env", &decodingMemo{knownPrefixMinimum: uint8(minimum)})
				if len(wantMatches) == 0 || !reflect.DeepEqual(gotMatches, wantMatches) {
					t.Fatal("known-secret findings or spans differ from canonical")
				}
			}
		})
	}
}

// TestKnownPrefixDeltaReadsCompressedPrefixes covers a file in text that only a
// partial decode recovers. The base walk never saw it, so the incremental walk must
// leave it to the canonical one, which refuses a file it cannot read to the end.
func TestKnownPrefixDeltaReadsCompressedPrefixes(t *testing.T) {
	const minimum = minKnownSecretSubstringLen
	plain, proofs := inertTestScanner(t, true), inertTestScanner(t, true)
	plain.inertSegmentsOnce.Do(func() {}) // leaves every proof unset
	proofs.inertSegmentsFor("").offered.Store(largeTextPayoff)
	filler := strings.Repeat("each page holds up to fifty records. ", 80)
	file := gzipText(filler[:148])
	carrier := base64.StdEncoding.EncodeToString(file[:15])
	short := base64.StdEncoding.EncodeToString(file[:10])
	for name, text := range map[string]string{
		"in a sentence":  "by  " + carrier,
		"with a break":   short[:2] + "\r\n" + short[2:],
		"with two lines": short[:3] + "\n" + short[3:5] + "\n" + short[5:],
	} {
		t.Run(name, func(t *testing.T) {
			inner := base64.RawStdEncoding.EncodeToString([]byte(text + "ab"))
			split := inner[:15] + "-" + inner[15:] // one alphabet ends here and the other goes on
			line := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString([]byte(split[:min(35, len(split))]))

			memo := &decodingMemo{knownPrefixMinimum: minimum}
			base, baseRun := memo.decodeOnce(line)
			key := decodingMemoKey{text: line, includeURL: true, minPrefix: minimum, knownCredit: maxDecodeCandidates - len(base)}
			if memo.inspectionIncomplete() || !baseRun.complete {
				t.Fatal("the ordinary walk sees the file already, so the case tests nothing")
			}
			if _, reused := decodeKnownPrefixDelta(key, baseRun); reused {
				t.Error("the incremental walk passed over a file")
			}
			canonical := &decodingMemo{}
			var canonicalRun, gotRun decodedRun
			want := canonical.decodeKnownSecretRun(line, minimum, base, &canonicalRun)
			got := memo.decodeKnownSecretRunAfterBase(line, minimum, base, &gotRun, &baseRun)
			if !slices.Equal(got, want) || memo.compressionIssue != canonical.compressionIssue || memo.compressionIssue.kind != "gzip" {
				t.Errorf("walks differ: %+v, canonical %+v", memo.compressionIssue, canonical.compressionIssue)
			}
			for _, text := range []string{line, "note " + line + " ends", filler + line + " " + filler} {
				if plain.ScanTextForDLP(t.Context(), text).Clean {
					t.Fatal("the scan without proofs reads the file, so the case tests nothing")
				}
				if proofs.ScanTextForDLP(t.Context(), text).Clean {
					t.Errorf("a text of %d bytes was cleared although it holds a file that cannot be read", len(text))
				}
			}
		})
	}
}

// TestCarriesNoWrapperTriesWhatTheWalkTries compares the shared check with the walk
// it stands for, on whole carriers of every length with a line break anywhere.
func TestCarriesNoWrapperTriesWhatTheWalkTries(t *testing.T) {
	file := gzipText("each page holds up to fifty records")
	found := 0
	for n := 2; n <= len(file); n += 1 + n/12 {
		for _, encode := range []func([]byte) string{base64.StdEncoding.EncodeToString, base64.RawURLEncoding.EncodeToString, base32.StdEncoding.EncodeToString, hex.EncodeToString} {
			coded := encode(file[:n])
			for at := range len(coded) {
				for _, text := range []string{coded, coded[:at] + "\n" + coded[at:], " " + coded[:at] + "\r\n" + coded[at:] + "\n", "a " + coded[:at] + "\n" + coded[at:]} {
					walk := compressionWalk{ctx: t.Context()}
					walk.expandDLP(nil, text, 0, 0)
					if walk.touched {
						if found++; carriesNoWrapper(text) {
							t.Fatalf("the walk reads a file in %q", text)
						}
					}
				}
			}
		}
	}
	if found < 100 {
		t.Fatalf("the walk read only %d files", found)
	}
}

func TestKnownPrefixDeltaUntracedMemoEntry(t *testing.T) {
	key := decodingMemoKey{text: "carrier", includeURL: true, knownMinimum: minKnownSecretSubstringLen}
	memo := &decodingMemo{}
	memo.retainDecode(key, nil, true)
	if result := memo.views[key]; !result.complete || !result.knownOnlyBranch {
		t.Fatal("a retained result without probe evidence claimed known-prefix coverage")
	}
}

func TestKnownPrefixDeltaByteStop(t *testing.T) {
	// An errored root adds a view larger than the recursive byte allowance.
	// That admission is free, but its second layer must stop the walk.
	inner := "%21" + strings.Repeat("!", maxDecodeTotalBytes)
	carrier := base64.RawStdEncoding.EncodeToString([]byte(inner)) + "!"
	minimum := minKnownSecretSubstringLen
	memo := &decodingMemo{knownPrefixMinimum: uint8(minimum)}
	base, baseRun := memo.decodeOnce(carrier)
	if !baseRun.complete || len(baseRun.knownSteps) == 0 {
		t.Fatal("fixture needs an eligible base trace")
	}
	key := decodingMemoKey{text: carrier, includeURL: true, minPrefix: minimum, knownCredit: maxDecodeCandidates - len(base)}
	if _, reused := decodeKnownPrefixDelta(key, baseRun); reused {
		t.Fatal("byte exhaustion did not fall back")
	}
	var canonical, candidate decodedRun
	want := (&decodingMemo{}).decodeKnownSecretRun(carrier, minimum, base, &canonical)
	got := memo.decodeKnownSecretRunAfterBase(carrier, minimum, base, &candidate, &baseRun)
	if canonical.complete || canonical.resumed || !slices.ContainsFunc(want, func(view decodedResult) bool { return view.text == inner }) {
		t.Fatal("fixture did not reach the recursive byte stop")
	}
	if !slices.Equal(got, want) || candidate.complete || candidate.resumed || !memo.inspectionIncomplete() {
		t.Fatal("delta fallback changed the partial walks or byte refusal")
	}
}

func TestKnownPrefixDeltaInboundRollingCorpusParity(t *testing.T) {
	unit := "On Monday, begin at the garden and continue to the museum. The guide recommends an early visit because the paths are quieter then. "
	prose512 := strings.Repeat(unit, 5)[:512]
	prose3k := strings.Repeat(unit, 26)[:3100]
	jsonUnit := `{"type":"response.output_text.delta","delta":"garden "}` + "\n"
	json4k := strings.Repeat(jsonUnit, 76)[:4096]

	const minimum = minKnownSecretSubstringLen
	for _, tc := range []struct {
		name, text string
	}{
		{"prose_512", prose512},
		{"prose_3k", prose3k},
		{"json_4k", json4k},
	} {
		t.Run(tc.name, func(t *testing.T) {
			memo := &decodingMemo{inbound: true, knownPrefixMinimum: minimum}
			var baseRun decodedRun
			base := memo.decodeRun(tc.text, true, 0, 0, &baseRun)
			if !baseRun.complete {
				t.Fatal("inbound base walk did not complete")
			}
			key := decodingMemoKey{text: tc.text, includeURL: true, minPrefix: minimum, inbound: true}
			delta, reused := decodeKnownPrefixDelta(key, baseRun)
			if !reused {
				t.Fatalf("expected inbound decodeKnownPrefixDelta reuse on %s (base=%d, steps=%d)", tc.name, len(base), len(baseRun.knownSteps))
			}
			var canonicalRun, gotRun decodedRun
			want := (&decodingMemo{inbound: true}).decodeKnownSecretRun(tc.text, minimum, base, &canonicalRun)
			got := memo.decodeKnownSecretRunAfterBase(tc.text, minimum, base, &gotRun, &baseRun)
			if !slices.Equal(delta.views, want) || delta.complete != canonicalRun.complete || delta.resumed != canonicalRun.resumed {
				t.Fatalf("delta mismatch on %s: got %d views (complete=%v), want %d views (complete=%v)", tc.name, len(delta.views), delta.complete, len(want), canonicalRun.complete)
			}
			if !slices.Equal(got, want) || gotRun.complete != canonicalRun.complete || gotRun.resumed != canonicalRun.resumed {
				t.Fatalf("memo delta mismatch on %s", tc.name)
			}
		})
	}
}

func TestStreamSharedDecodesPrunesEphemeralAndPreservesShort(t *testing.T) {
	ctx, nextEvent, release := WithStreamSharedDecodes(t.Context())
	defer release()
	shared := sharedDecodesFrom(ctx)
	if shared == nil {
		t.Fatal("expected stream-scoped sharedDecodes on context")
	}

	shortKey := decodingMemoKey{text: strings.Repeat("a", streamSharedMaxKeyBytes), includeURL: true, inbound: true}
	longKey := decodingMemoKey{text: shortKey.text + "b", includeURL: true, inbound: true}
	_, _, _ = shared.decode(shortKey)
	_, _, _ = shared.decode(longKey)
	_ = shared.normalize(shortKey.text)
	_ = shared.normalize(longKey.text)

	shared.mu.Lock()
	_, hasShortBefore := shared.store.views[shortKey]
	_, hasLongBefore := shared.store.views[longKey]
	shared.mu.Unlock()
	if !hasShortBefore || !hasLongBefore {
		t.Fatalf("expected both short (%v) and long (%v) keys cached before nextEvent", hasShortBefore, hasLongBefore)
	}

	nextEvent()

	shared.mu.Lock()
	_, hasShortAfter := shared.store.views[shortKey]
	_, hasLongAfter := shared.store.views[longKey]
	_, hasShortNormAfter := shared.store.normalized[shortKey.text]
	_, hasLongNormAfter := shared.store.normalized[longKey.text]
	shared.mu.Unlock()
	if !hasShortAfter || !hasShortNormAfter {
		t.Fatalf("expected short keys preserved across nextEvent (view=%v, norm=%v)", hasShortAfter, hasShortNormAfter)
	}
	if hasLongAfter || hasLongNormAfter {
		t.Fatalf("expected ephemeral long keys pruned on nextEvent (view=%v, norm=%v)", hasLongAfter, hasLongNormAfter)
	}
}

func TestStreamSharedDecodesReleasesMatchBudget(t *testing.T) {
	ctx, nextEvent, release := WithStreamSharedDecodes(t.Context())
	defer release()
	shared := sharedDecodesFrom(ctx)
	initial := shared.store.retainedBytes
	shared.store.retainDecodedMatches(decodedMatchKey{text: strings.Repeat("garden ", 100)}, nil)
	if shared.store.decodedMatchesBytes == 0 {
		t.Fatal("expected a retained match entry")
	}
	nextEvent()
	if shared.store.retainedBytes != initial {
		t.Fatalf("after clearing matches retained %d bytes, want %d", shared.store.retainedBytes, initial)
	}
}

// A scan holding an old context can overlap release of the pooled store.
// Deterministically pause right before cache publication, release the store,
// re-borrow it, and verify the released scan adds neither entries nor charges
// to the store while still returning accurate matches.
func TestStreamSharedDecodesConcurrentRelease(t *testing.T) {
	sc := WithoutTextProofs(MustNew(testConfig()))
	t.Cleanup(sc.Close)
	// Keep the simulated reuse private to this test. A released pool
	// entry could otherwise be in use by an unrelated parallel test.
	shared := &sharedDecodes{streamScoped: true}
	key := decodedMatchKey{scanner: sc, text: "The garden opens on Monday morning."}

	reached := make(chan struct{})
	proceed := make(chan struct{})
	var closeProceedOnce sync.Once
	closeProceed := func() { closeProceedOnce.Do(func() { close(proceed) }) }
	t.Cleanup(closeProceed)
	shared.mu.Lock()
	shared.beforePublish = func() {
		close(reached)
		<-proceed
	}
	shared.mu.Unlock()

	done := make(chan []TextDLPMatch, 1)
	go func() {
		done <- shared.matchDecoded(key, &decodingMemo{})
	}()

	timer := time.NewTimer(testwait.Deadline(10 * time.Second))
	defer timer.Stop()
	select {
	case <-reached:
	case matches := <-done:
		t.Fatalf("worker exited before beforePublish with matches %v", matches)
	case <-timer.C:
		t.Fatal("timed out waiting for beforePublish")
	}

	// Simulate a fresh borrow on the same recycled store.
	shared.mu.Lock()
	shared.epoch++
	shared.released = false
	shared.clearAllLocked()
	shared.streamScoped = true
	shared.mu.Unlock()

	closeProceed()
	matches := <-done
	if len(matches) != 0 {
		t.Fatalf("unexpected matches after release: %v", matches)
	}

	shared.mu.Lock()
	shortEntries := len(shared.shortDecodedMatches)
	shortBytes := shared.shortDecodedBytes
	longEntries := len(shared.store.decodedMatches)
	longBytes := shared.store.decodedMatchesBytes
	shared.mu.Unlock()
	if shortEntries != 0 || shortBytes != 0 || longEntries != 0 || longBytes != 0 {
		t.Fatalf("released scan polluted new borrow: short=(%d,%dB) long=(%d,%dB)",
			shortEntries, shortBytes, longEntries, longBytes)
	}
}

func TestSharedDecodesStaleContext(t *testing.T) {
	for _, stream := range []bool{false, true} {
		ctx := t.Context()
		var release func()
		var next func()
		if stream {
			ctx, next, release = WithStreamSharedDecodes(ctx)
		} else {
			ctx, release = WithSharedDecodes(ctx)
		}
		shared := sharedDecodesFrom(ctx)
		if shared == nil {
			t.Fatal("missing initial borrow")
		}
		// Model a later borrower without relying on sync.Pool reuse.
		shared.mu.Lock()
		shared.epoch++
		shared.nonCardCleanText = "current event"
		shared.mu.Unlock()
		if next != nil {
			next()
		}
		if sharedDecodesFrom(ctx) != nil || shared.nonCardCleanText != "current event" {
			t.Errorf("stream=%t: stale context or event callback reached a later borrow", stream)
		}
		shared.mu.Lock()
		shared.epoch--
		shared.mu.Unlock()
		release()
		if sharedDecodesFrom(ctx) != nil {
			t.Errorf("stream=%t: released context still exposes pooled store", stream)
		}
	}
}

func TestStreamSharedDecodesReleaseWithActiveScans(t *testing.T) {
	ctx, _, release := WithStreamSharedDecodes(t.Context())
	first := contextDecodes(ctx, true)
	second := contextDecodes(ctx, true)
	if first == nil || second != first {
		t.Fatal("concurrent scans should share one borrow")
	}
	done := make(chan struct{})
	go func() {
		release()
		close(done)
	}()
	<-done
	first.endScan()
	if contextDecodes(ctx, true) != nil {
		t.Fatal("released context admitted a new scan")
	}
	second.mu.Lock()
	held := second.streamScoped && second.activeScans == 1 && second.released
	second.mu.Unlock()
	second.endScan()
	if !held {
		t.Fatal("store recycled before final scan returned")
	}
}
