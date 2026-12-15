// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"encoding/base32"
	"encoding/base64"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/luckyPipewrench/pipelock/internal/config"
)

func TestStreamPhaseArena_DifferentialAssembledLayer(t *testing.T) {
	cfg := config.Defaults()
	cfg.Internal = nil
	sc := MustNew(cfg)
	t.Cleanup(sc.Close)

	plan := sc.reassemblyPlan
	if plan == nil || plan.assembled == nil {
		t.Fatal("missing reassembly plan")
	}

	// Build a corpus with prose, JSON envelopes, planted encoded secrets,
	// and digits across every crop residue modulo 2, 4, and 8.
	fakeAnt := strings.Join([]string{"sk", "ant", "api03", strings.Repeat("A", 82)}, "-")
	fakeAWS := strings.Join([]string{"AKIA", "IOSF", "ODNN7", "EXAMPLE"}, "")
	fakePAN := strings.Join([]string{"4532", "0151", "1283", "0366"}, " ")
	secretB64 := base64.StdEncoding.EncodeToString([]byte(fakeAnt))
	secretB32 := base32.StdEncoding.EncodeToString([]byte(fakeAWS))
	secretHex := "414b4941" + "494f53464f444e4e374558414d504c45"
	parts := []string{
		`{"type":"content_block_delta","delta":{"text":"morning hills and green valleys "}}`,
		`{"type":"content_block_delta","delta":{"text":"` + secretB64[:24] + `"}}`,
		`{"type":"content_block_delta","delta":{"text":"` + secretB64[24:64] + `"}}`,
		`{"type":"content_block_delta","delta":{"text":"` + secretB64[64:] + `"}}`,
		`{"type":"content_block_delta","delta":{"text":"` + fakePAN + ` and ` + secretB32 + `"}}`,
		`{"type":"content_block_delta","delta":{"text":"` + secretHex + ` quiet roads "}}`,
		strings.Repeat(`{"type":"content_block_delta","delta":{"text":"brighter leaves fresher stones "}}`, 12),
	}

	arena := NewStreamPhaseArena(plan)
	if arena == nil {
		t.Fatal("NewStreamPhaseArena returned nil")
	}

	var window string
	for step := range 120 {
		chunk := parts[step%len(parts)]
		if step%7 == 0 {
			// Exercise irregular single-byte and odd-residue crops.
			chunk = chunk[(step*5+3)%min(9, len(chunk)):]
		}
		window += chunk
		if len(window) > 12000 {
			crop := len(window) - 9000 + (step % 11)
			window = window[crop:]
		}
		rawL, rawR, ok := arena.SyncTail(window)
		if !ok {
			t.Fatalf("step %d: SyncTail failed", step)
		}

		windows := []struct {
			name string
			text string
			l, r int
		}{
			{"long", window, rawL, rawR},
		}
		if len(window) > 4096 {
			fixed := window[len(window)-4096:]
			fL, fR, fok := arena.SubWindowSuffix(fixed)
			if !fok {
				t.Fatalf("step %d: SubWindowSuffix failed", step)
			}
			windows = append(windows, struct {
				name string
				text string
				l, r int
			}{"fixed", fixed, fL, fR})
		}

		for _, w := range windows {
			for _, tc := range []struct {
				patterns    textDLPPatternSet
				decoderOnly bool
				skip        uint8
				budgetStart int
			}{
				{textDLPAllPatterns, false, 0, 0},
				{textDLPNonCardPatterns, false, 0, 0},
				{textDLPCardPatterns, false, 0, 0},
				{textDLPAllPatterns, true, 0, 0},
				{textDLPAllPatterns, false, 0, maxDecodeTotalBytes - 128}, // force Incomplete mid-layer
				{textDLPAllPatterns, false, 1 << 0, 0},
			} {
				coldB := &assembledBudget{
					used:        tc.budgetStart,
					patterns:    tc.patterns,
					decoderOnly: tc.decoderOnly,
				}
				arenaB := &assembledBudget{
					used:        tc.budgetStart,
					patterns:    tc.patterns,
					decoderOnly: tc.decoderOnly,
				}
				want := assembledLayer(plan, w.text, coldB, tc.skip)
				got, handled := arena.AssembledLayerWindow(w.text, w.l, w.r, arenaB, tc.skip)
				if !handled {
					t.Fatalf("step %d %s: arena returned handled=false", step, w.name)
				}
				if !reflect.DeepEqual(got, want) ||
					arenaB.used != coldB.used ||
					arenaB.incomplete != coldB.incomplete ||
					arenaB.admitted != coldB.admitted ||
					arenaB.stopped != coldB.stopped {
					t.Fatalf("step %d %s (pat=%v do=%v skip=%d start=%d): mismatch\n got=%+v (used=%d inc=%v adm=%v)\nwant=%+v (used=%d inc=%v adm=%v)",
						step, w.name, tc.patterns, tc.decoderOnly, tc.skip, tc.budgetStart,
						got, arenaB.used, arenaB.incomplete, arenaB.admitted,
						want, coldB.used, coldB.incomplete, coldB.admitted)
				}
			}
		}
	}
}

func TestStreamPhaseArena_DifferentialStrippedCarrierDecodes(t *testing.T) {
	cfg := config.Defaults()
	cfg.Internal = nil
	sc := MustNew(cfg)
	t.Cleanup(sc.Close)

	arena := NewStreamPhaseArena(sc.reassemblyPlan)
	supportedSamples := []string{
		`{"delta":"The quick brown fox jumps over 12345 lazy dogs"}`,
		`{"delta":"abc+/def-_0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"}`,
		strings.Repeat(`{"k":"hello world 1234"}`, 80),
		strings.Repeat(`{"k":"hello world 1234"}`, 300), // > 4096 symbols (handled as empty)
		`{"a":"` + base64.RawStdEncoding.EncodeToString([]byte("secret-value-0123456789")) + `"}`,
		`{"a":"` + base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString([]byte("secret-value-0123456789")) + `"}`,
	}

	var b64Handled [5]int
	for idx, s := range supportedSamples {
		for crop := 0; crop < min(12, len(s)-8); crop++ {
			sub := s[crop:]
			rawL, rawR, ok := arena.SyncTail(sub)
			if !ok {
				t.Fatalf("sample %d crop %d: SyncTail failed", idx, crop)
			}
			for _, minPrefix := range []int{0, 12} {
				// Base64 Std (codec 1) and Base64 URL (codec 2)
				for _, tc := range []struct {
					codec  int
					tok    encodedTokenKind
					padEnc *base64.Encoding
					rawEnc *base64.Encoding
				}{
					{1, encodedTokenBase64Std, base64.StdEncoding, base64.RawStdEncoding},
					{2, encodedTokenBase64URL, base64.URLEncoding, base64.RawURLEncoding},
				} {
					gotPad, gotRaw, handled := arena.ArenaStrippedCarrierDecodes(tc.codec, rawL, rawR, minPrefix)
					if !handled {
						t.Fatalf("supported sample %d crop %d codec %d minPrefix %d: expected handled=true", idx, crop, tc.codec, minPrefix)
					}
					b64Handled[tc.codec]++
					var wantPad, wantRaw string
					if norm := normalizeEncodedToken(sub, tc.tok); norm != "" {
						buf := make([]byte, base64DecodeScratchLen(norm))
						res := decodeBase64PaddingVariantsProbed(norm, tc.padEnc, tc.rawEnc, buf, minPrefix, nil)
						wantPad, wantRaw = res[0], res[1]
					}
					if gotPad != wantPad || gotRaw != wantRaw {
						t.Fatalf("sample %d crop %d codec %d minPrefix %d:\n got=(%q, %q)\nwant=(%q, %q)",
							idx, crop, tc.codec, minPrefix, gotPad, gotRaw, wantPad, wantRaw)
					}
				}
				// Base32 Std (codec 3) and Base32 Hex (codec 4)
				for _, tc := range []struct {
					codec int
					tok   encodedTokenKind
					enc   base32Alphabet
				}{
					{3, encodedTokenBase32, base32Alphabets[0]},
					{4, encodedTokenBase32Hex, base32Alphabets[1]},
				} {
					gotPad, gotRaw, handled := arena.ArenaStrippedCarrierDecodes(tc.codec, rawL, rawR, minPrefix)
					if !handled {
						t.Fatalf("supported sample %d crop %d codec %d minPrefix %d: expected handled=true", idx, crop, tc.codec, minPrefix)
					}
					b64Handled[tc.codec]++
					var wantPad, wantRaw string
					var norm string
					if tc.tok == encodedTokenBase32 {
						norm = normalizeFoldedBase32Token(sub)
					} else {
						norm = normalizeFoldedToken(sub, tc.tok)
					}
					if norm != "" {
						var views []decodedResult
						views = appendBase32AlphabetDecodes(views, norm, minPrefix, []base32Alphabet{tc.enc}, nil)
						// Verify exact match against individual padded/raw decodes.
						wantPad = decodeSingleBase32Variant(norm, tc.enc.padded, minPrefix)
						wantRaw = decodeSingleBase32Variant(norm, tc.enc.raw, minPrefix)
						_ = views
					}
					if gotPad != wantPad || gotRaw != wantRaw {
						t.Fatalf("sample %d crop %d codec %d minPrefix %d:\n got=(%q, %q)\nwant=(%q, %q)",
							idx, crop, tc.codec, minPrefix, gotPad, gotRaw, wantPad, wantRaw)
					}
				}
			}
		}
	}
	for codec := 1; codec <= 4; codec++ {
		if b64Handled[codec] == 0 {
			t.Fatalf("codec %d was never handled on supported fixtures", codec)
		}
	}
	// Verify padded Base32 with trailing symbols falls back cleanly to canonical decoding.
	paddedB32 := `{"a":"MZXW6YQ=EXTRA"}`
	rawL, rawR, ok := arena.SyncTail(paddedB32)
	if !ok {
		t.Fatal("padded Base32 fallback sample: SyncTail failed")
	}
	if _, _, handled := arena.ArenaStrippedCarrierDecodes(3, rawL, rawR, 0); handled {
		t.Fatal("padded Base32 with trailing symbols: expected handled=false fallback")
	}
}

func decodeSingleBase32Variant(value string, enc *base32.Encoding, minPrefix int) string {
	dst := make([]byte, enc.DecodedLen(len(value)))
	n, err := enc.Decode(dst, []byte(value))
	if minPrefix > 0 {
		if err != nil || len(value)%8 != 0 {
			if rec := recoverKnownValuePrefixInto(value, dst[:n], minPrefix, 8, 5, err, nil, enc, nil); rec != "" {
				return rec
			}
		}
		if err == nil && n >= minPrefix {
			return string(dst[:n])
		}
		return ""
	}
	if err == nil && n >= 1 {
		return string(dst[:n])
	}
	return ""
}

func TestStreamPhaseArena_DifferentialDecodeWalk(t *testing.T) {
	sc, err := New(config.Defaults())
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	arena := NewStreamPhaseArena(sc.reassemblyPlan)
	samples := []string{
		`{"choices":[{"delta":{"content":"hello world "}}]}`,
		`{"delta":"abc+/def-_0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"}`,
		`{"delta":"abc-_0123456789ABCDEFGHIJKLMNOPQRSTUV234567"}`,
		`{"delta":"abc+/0123456789ABCDEFGHIJKLMNOPQRSTUV234567"}`,
		`{"delta":"padded=value=here=0123456789ABCDEF"}`,
		strings.Repeat(`{"choices":[{"delta":{"content":"hills "}}]}`, 85),
		strings.Repeat(`{"choices":[{"delta":{"content":"hills "}}]}`, 420),
		strings.Repeat(`event: response.output_text.delta`+"\n"+`data: {"type":"response.output_text.delta","item_id":"msg_01","sequence_number":123,"delta":"river "}`+"\n\n", 40),
		`{"a":"` + base64.RawStdEncoding.EncodeToString([]byte("secret-value-0123456789-abcdef")) + `"}`,
		`{"a":"` + base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString([]byte("secret-value-0123456789-abcdef")) + `"}`,
	}

	for idx, s := range samples {
		for crop := 0; crop < min(9, len(s)-8); crop++ {
			sub := s[crop:]
			rawL, rawR, ok := arena.SyncTail(sub)
			if !ok {
				t.Fatalf("sample %d crop %d: SyncTail failed", idx, crop)
			}
			win := &arenaWindowBinding{text: sub, arena: arena, rawL: rawL, rawR: rawR}
			for _, inbound := range []bool{false, true} {
				for _, knownMin := range []uint8{0, 12} {
					baseKey := decodingMemoKey{
						text:             sub,
						includeURL:       true,
						inbound:          inbound,
						reportWorkLimits: inbound,
						knownMinimum:     knownMin,
					}
					wantBase := evaluateDecode(baseKey)
					gotBase := evaluateDecodeWithArena(baseKey, win, nil)
					if !reflect.DeepEqual(gotBase, wantBase) {
						t.Fatalf("base mismatch sample=%d crop=%d inbound=%v knownMin=%d:\n got=%+v\nwant=%+v",
							idx, crop, inbound, knownMin, gotBase, wantBase)
					}
					if knownMin > 0 {
						credit := 0
						if !inbound {
							credit = max(0, maxDecodeCandidates-len(wantBase.views))
						}
						knownKey := decodingMemoKey{
							text:             sub,
							includeURL:       true,
							minPrefix:        int(knownMin),
							knownCredit:      credit,
							inbound:          inbound,
							reportWorkLimits: inbound,
						}
						baseRun := &decodedRun{key: baseKey, memoDecode: wantBase, set: true}
						wantKnown := evaluateDecodeAfterBase(knownKey, baseRun)
						gotKnown := evaluateDecodeAfterBaseWithArena(knownKey, baseRun, win, nil)
						if !reflect.DeepEqual(gotKnown, wantKnown) {
							t.Fatalf("known mismatch sample=%d crop=%d inbound=%v:\n got=%+v\nwant=%+v",
								idx, crop, inbound, gotKnown, wantKnown)
						}
					}
				}
			}
		}
	}
}

func TestStreamPhaseArena_BinaryChildAndLongSegments(t *testing.T) {
	sc, err := New(config.Defaults())
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	arena := NewStreamPhaseArena(sc.reassemblyPlan)
	// Build a binary-heavy buffer containing '=', 0xF3, '%', '+', '&', '\\',
	// simulating depth-1 decoded base64/base32 binary noise.
	var b []byte
	for i := range 2200 {
		b = append(b, byte((i*73+19)&0xff))
	}
	binStr := string(b)
	rawL, rawR, ok := arena.SyncTail(binStr)
	if !ok {
		t.Fatal("SyncTail binary failed")
	}
	// Verify polynomial rolling AssembledFingerprint matches cold assembledFingerprint.
	wantFP := assembledFingerprint(binStr)
	gotFP, fpOK := arena.AssembledFingerprint(rawL, rawR)
	if !fpOK || gotFP != wantFP {
		t.Fatalf("AssembledFingerprint mismatch: got=%v want=%v ok=%v", gotFP, wantFP, fpOK)
	}
	// Verify evaluateDecodeWithArena matches cold evaluateDecode on binary with interior '='.
	for _, crop := range []int{0, 1, 7, 13, 255, 600} {
		sub := binStr[crop : len(binStr)-crop]
		w := &arenaWindowBinding{text: sub, arena: arena, rawL: rawL + crop, rawR: rawR - crop}
		for _, inbound := range []bool{false, true} {
			for _, knownMin := range []uint8{0, 12} {
				key := decodingMemoKey{text: sub, includeURL: true, inbound: inbound, reportWorkLimits: inbound, knownMinimum: knownMin}
				want := evaluateDecode(key)
				got := evaluateDecodeWithArena(key, w, nil)
				if !reflect.DeepEqual(got, want) {
					t.Fatalf("binary decode mismatch crop=%d inbound=%v knownMin=%d:\n got=%+v\nwant=%+v", crop, inbound, knownMin, got, want)
				}
			}
		}
	}
	// Verify WalkLongSegments matches walkTextDLPSegments for minLen=10 and minLen=12.
	prose := `{"choices":[{"delta":{"content":"short words supercalifragilistic frag#piece1234567890 ok "}}]}`
	prose = strings.Repeat(prose, 5)
	pL, pR, ok := arena.SyncTail(prose)
	if !ok {
		t.Fatal("SyncTail prose failed")
	}
	for _, crop := range []int{0, 5, 19, 37} {
		sub := prose[crop : len(prose)-crop]
		for _, minLen := range []int{10, 12, 20} {
			var want, got []string
			walkTextDLPSegments(sub, func(seg string, _ int) bool {
				if len(seg) >= minLen {
					want = append(want, seg)
				}
				return true
			})
			if !arena.WalkLongSegments(sub, pL+crop, pR-crop, minLen, func(seg string, _ int) bool {
				if len(seg) >= minLen {
					got = append(got, seg)
				}
				return true
			}) {
				t.Fatalf("WalkLongSegments returned false for crop=%d minLen=%d", crop, minLen)
			}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("WalkLongSegments mismatch crop=%d minLen=%d:\n got=%v\nwant=%v", crop, minLen, got, want)
			}
		}
	}
}

var _ = fmt.Sprintf

func TestStreamPhaseArena_Base32PaddingParity(t *testing.T) {
	sc := MustNew(testConfig())
	t.Cleanup(sc.Close)
	arena := NewStreamPhaseArena(sc.reassemblyPlan)
	for _, token := range []string{"MY======", "CP======", "MZXW6YQ="} {
		for _, suffix := range []string{"", "A", "AB", "ABCDEFGH"} {
			text := strings.Repeat(" ", 256) + token + suffix
			want := referenceAppendBase32Decodes(appendTextEncodingViews(nil, text), token+suffix)
			left, right, ok := arena.SyncTail(text)
			if !ok {
				t.Fatal("failed to register padded input")
			}
			win := &arenaWindowBinding{text: text, arena: arena, rawL: left, rawR: right}
			for _, binding := range []*arenaWindowBinding{nil, win} {
				got := decodeEncodingsByClassProbedWithArena(nil, text, 0, decoderBase32, nil, binding)
				if !reflect.DeepEqual(got, want) {
					t.Fatalf("token=%q suffix=%q arena=%v: got %v, want %v", token, suffix, binding != nil, got, want)
				}
			}
		}
	}
}

func TestStreamPhaseArena_LongRollingStreamExceeds96KiBStaysAccelerated(t *testing.T) {
	sc := MustNew(testConfig())
	t.Cleanup(sc.Close)
	arena := NewStreamPhaseArena(sc.reassemblyPlan)

	const winLen = 16 << 10
	chunk := strings.Repeat("ordinary rolling prose words ", 4)
	win := strings.Repeat(chunk, winLen/len(chunk)+1)
	win = win[len(win)-winLen:]

	// Append >120 KiB of deltas across rolling windows (past the 96 KiB
	// phaseArenaMaxSymbols limit) and verify the arena rebuilds cleanly
	// instead of setting a.failed permanently.
	totalAppended := 0
	for step := 0; totalAppended < 120<<10; step++ {
		delta := fmt.Sprintf("step%05d quiet rolling text ", step)
		totalAppended += len(delta)
		win = win[len(delta):] + delta
		rawL, rawR, ok := arena.SyncTail(win)
		if !ok || arena.failed || rawR-rawL != len(win) {
			t.Fatalf("step %d (appended=%d): SyncTail failed=%v ok=%v span=%d want=%d",
				step, totalAppended, arena.failed, ok, rawR-rawL, len(win))
		}
	}
}

func TestStreamPhaseArena_SyncTailBoundedOnRepetitiveShorterWindow(t *testing.T) {
	sc := MustNew(testConfig())
	t.Cleanup(sc.Close)
	arena := NewStreamPhaseArena(sc.reassemblyPlan)

	// Place a valid suffix-prefix overlap 100 matching 32-byte anchors past
	// minOff (exceeding maxSyncTailProbeAttempts=32) so bounded search must
	// fall back to a clean rebuild (rawL == 0) instead of scanning exhaustively
	// to rawL == 1920.
	first := strings.Repeat("A", 2048) + "Q" + strings.Repeat("B", 2048)
	if _, _, ok := arena.SyncTail(first); !ok {
		t.Fatal("initial SyncTail failed")
	}
	second := strings.Repeat("A", 128) + "Q" + strings.Repeat("B", 2048) + strings.Repeat("C", 100)
	rawL, rawR, ok := arena.SyncTail(second)
	if !ok || rawR-rawL != len(second) || string(arena.slab[rawL:rawR]) != second {
		t.Fatalf("shorter repetitive SyncTail failed: ok=%v span=%d want=%d", ok, rawR-rawL, len(second))
	}
	if rawL != 0 {
		t.Fatalf("expected bounded SyncTail to fall back to rebuild (rawL=0) after anchor cap, got rawL=%d", rawL)
	}
}
