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
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
)

func TestKnownPrefixDeltaParity(t *testing.T) {
	const secret = "sample-value-" + "Q9mN3pK7wR4x"
	const second = "sample-secondary-" + "H7vY8tC5dW3n"
	t.Setenv("TEST_RECEIPT_DELTA_SECRET", secret)
	t.Setenv("TEST_RECEIPT_DELTA_SECOND", second)
	cfg := config.Defaults()
	cfg.DLP.ScanEnv = true
	sc := MustNew(cfg)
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
