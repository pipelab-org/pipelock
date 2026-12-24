// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"context"
	"encoding/base64"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/cardtest"
	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/normalize"
)

const (
	testSessionA = "session-a"
	testSessionB = "session-b"
	testSessionC = "session-c"
	testSessionD = "session-d"

	// 300 second window (5 minutes), matching entropy budget default.
	testWindowSecs = 300

	// Fake AWS key suffix, built as constant to avoid repetition.
	// Combined with prefix at runtime to avoid gosec G101.
	testAWSKeySuffix = "IOSF" + "ODNN7EXAMPLE"
)

// testFragmentScanner creates a Scanner with default DLP patterns and SSRF disabled.
func testFragmentScanner() *Scanner {
	cfg := config.Defaults()
	cfg.Internal = nil // disable SSRF (no DNS in unit tests)
	cfg.SSRF.IPAllowlist = []string{"127.0.0.0/8", "::1/128"}
	return MustNew(cfg)
}

func TestFragmentBuffer_OpportunisticCleanup(t *testing.T) {
	fb := NewFragmentBuffer(1024, 10, 1)
	expiredAt := time.Now().Add(-2 * time.Second)
	fb.sessions["expired"] = &sessionBuffer{
		fragments:  []fragment{{data: []byte("old"), at: expiredAt}},
		totalBytes: 3,
	}
	fb.lastCleanup = time.Now().Add(-2 * time.Second)

	fb.Append(testCEEIdentity("active"), []byte("fresh"))

	if _, exists := fb.sessions["expired"]; exists {
		t.Fatal("expired fragment session survived opportunistic cleanup")
	}
	if _, exists := fb.sessions["active"]; !exists {
		t.Fatal("active fragment session was not preserved")
	}
}

func TestFragmentBuffer_AppendAndScan_SplitCredential(t *testing.T) {
	// Split an AWS key across two fragments. DLP should catch the concatenated form.
	fb := NewFragmentBuffer(65536, 1000, testWindowSecs)
	defer fb.Close()

	sc := testFragmentScanner()
	defer sc.Close()

	// Build fake AWS key at runtime to avoid gosec G101.
	part1 := "AKI" + "A"
	part2 := testAWSKeySuffix

	fb.Append(testCEEIdentity(testSessionA), []byte(part1))
	fb.Append(testCEEIdentity(testSessionA), []byte(part2))

	matches := fb.ScanForSecrets(context.Background(), testCEEStream(testSessionA), sc)
	if len(matches) == 0 {
		t.Fatal("expected DLP match on concatenated AWS key fragments, got none")
	}

	found := false
	for _, m := range matches {
		if m.PatternName != "" {
			found = true
			break
		}
	}
	if !found {
		t.Error("expected at least one match with a pattern name")
	}
}

// A complete credential in one request is handled by ordinary body DLP. It
// must not suppress a distinct occurrence of that same pattern completed by
// later requests.
func TestFragmentBuffer_CompleteDecoyDoesNotSuppressLaterSplitOccurrence(t *testing.T) {
	fb := NewFragmentBuffer(65536, 1000, testWindowSecs)
	t.Cleanup(fb.Close)
	sc := testFragmentScanner()
	t.Cleanup(sc.Close)

	decoy := "AKIA" + testAWSKeySuffix
	owner := testCEEIdentity(testSessionA)
	stream := testCEEStream(testSessionA)
	appendFragmentWithSource(t, fb, owner, stream, []byte("decoy"), []byte("benign decoy "+decoy+" then another "+decoy+" "), sc)
	appendFragmentWithSource(t, fb, owner, stream, []byte("prefix"), []byte("AKI"), sc)
	matches := appendFragmentWithSource(t, fb, owner, stream, []byte("suffix"), []byte("A"+testAWSKeySuffix), sc)
	for _, match := range matches {
		if len(match.Contributors) == 2 && string(match.Contributors[0]) == "prefix" && string(match.Contributors[1]) == "suffix" {
			return
		}
	}
	t.Fatalf("cross-request credential was not attributed to its split requests: %+v", matches)
}

func TestFragmentBuffer_CompleteShortPatternDoesNotSuppressLongCrossPattern(t *testing.T) {
	cfg, err := config.LoadBytes([]byte("dlp:\n  patterns:\n    - name: Short token\n      regex: 'SHORT[A-Z]{4}'\n      severity: high\n    - name: Long token\n      regex: 'SHORT[A-Z]{8}'\n      severity: high\n"))
	if err != nil {
		t.Fatal(err)
	}
	cfg.Internal = nil
	sc := MustNew(cfg)
	t.Cleanup(sc.Close)
	fb := NewFragmentBuffer(65536, 1000, testWindowSecs)
	t.Cleanup(fb.Close)

	fb.Append(testCEEIdentity(testSessionA), []byte("SHORTABCD"))
	fb.Append(testCEEIdentity(testSessionA), []byte("EFGH"))
	matches := fb.ScanForSecrets(context.Background(), testCEEStream(testSessionA), sc)
	for _, match := range matches {
		if match.PatternName == "Long token" {
			return
		}
	}
	t.Fatalf("complete short-pattern occurrence suppressed longer cross-fragment rule: %+v", matches)
}

func TestFragmentBuffer_NormalizedCoordinatesRetainExactAttribution(t *testing.T) {
	cfg, err := config.LoadBytes([]byte("dlp:\n  patterns:\n    - name: Normalized token\n      regex: 'SECRET[A-Z]{2}'\n      severity: high\n"))
	if err != nil {
		t.Fatal(err)
	}
	cfg.Internal = nil
	sc := MustNew(cfg)
	t.Cleanup(sc.Close)
	fb := NewFragmentBuffer(64, 2, testWindowSecs)
	t.Cleanup(fb.Close)
	owner := testCEEIdentity(testSessionA)
	stream := testCEEStream(testSessionA)

	appendFragmentWithSource(t, fb, owner, stream, []byte("prefix"), []byte("\x01\x01\x01\x01SECRET"), sc)
	matches := appendFragmentWithSource(t, fb, owner, stream, []byte("suffix"), []byte("AB"), sc)
	for _, match := range matches {
		if match.PatternName != "Normalized token" {
			continue
		}
		if len(match.Contributors) != 2 || string(match.Contributors[0]) != "prefix" || string(match.Contributors[1]) != "suffix" {
			t.Fatalf("normalized-view contributors = %q, want exact source requests", match.Contributors)
		}
		return
	}
	t.Fatalf("normalized cross-fragment match reported clean: %+v", matches)
}

func TestFragmentBuffer_MultipassNormalizedCoordinatesRetainExactAttribution(t *testing.T) {
	cfg, err := config.LoadBytes([]byte("dlp:\n  patterns:\n    - name: Multipass token\n      regex: 'SECRET[A-Z]{2}'\n      severity: high\n"))
	if err != nil {
		t.Fatal(err)
	}
	cfg.Internal = nil
	sc := MustNew(cfg)
	t.Cleanup(sc.Close)
	fb := NewFragmentBuffer(64, 2, testWindowSecs)
	t.Cleanup(fb.Close)
	owner := testCEEIdentity(testSessionA)
	stream := testCEEStream(testSessionA)

	appendFragmentWithSource(t, fb, owner, stream, []byte("prefix"), []byte("ёёёёSECRET"), sc)
	matches := appendFragmentWithSource(t, fb, owner, stream, []byte("suffix"), []byte("AB"), sc)
	for _, match := range matches {
		if match.PatternName != "Multipass token" {
			continue
		}
		if len(match.Contributors) != 2 || string(match.Contributors[0]) != "prefix" || string(match.Contributors[1]) != "suffix" {
			t.Fatalf("multipass normalized contributors = %q, want exact source requests", match.Contributors)
		}
		return
	}
	t.Fatalf("multipass normalized cross-fragment match reported clean: %+v", matches)
}

func TestFragmentBuffer_CrossBoundaryNormalizationCompositionRetainsExactAttribution(t *testing.T) {
	cfg, err := config.LoadBytes([]byte("dlp:\n  patterns:\n    - name: Composed-boundary token\n      regex: 'SECRET[A-Z]{2}'\n      severity: high\n"))
	if err != nil {
		t.Fatal(err)
	}
	cfg.Internal = nil
	sc := MustNew(cfg)
	t.Cleanup(sc.Close)
	fb := NewFragmentBuffer(64, 2, testWindowSecs)
	t.Cleanup(fb.Close)
	owner := testCEEIdentity(testSessionA)
	stream := testCEEStream(testSessionA)
	jamoPrefix, prefixStable := normalizeFragmentForDLP([]byte("\u1100"))
	secretPrefix, secretStable := normalizeFragmentForDLP([]byte("\u1161SECRET"))
	if !prefixStable || !secretStable {
		t.Fatal("individual jamo fragments did not reach normalization fixed points")
	}
	joined := string(append(jamoPrefix, secretPrefix...))
	if got := normalize.ForDLP(joined); got != joined {
		t.Fatalf("joined fragment fixed points changed on scanner normalization: %q -> %q", joined, got)
	}

	appendFragmentWithSource(t, fb, owner, stream, []byte("jamo-prefix"), []byte("\u1100"), sc)
	appendFragmentWithSource(t, fb, owner, stream, []byte("secret-prefix"), []byte("\u1161SECRET"), sc)
	matches := appendFragmentWithSource(t, fb, owner, stream, []byte("secret-suffix"), []byte("AB"), sc)
	if len(matches) != 1 || matches[0].PatternName != "Composed-boundary token" ||
		len(matches[0].Contributors) != 2 || string(matches[0].Contributors[0]) != "secret-prefix" || string(matches[0].Contributors[1]) != "secret-suffix" {
		t.Fatalf("cross-boundary normalization result = %+v, want exact secret-bearing contributors", matches)
	}
}

func TestFragmentBuffer_CompleteDecoyDoesNotDropEncodedCrossMatch(t *testing.T) {
	fb := NewFragmentBuffer(65536, 1000, testWindowSecs)
	t.Cleanup(fb.Close)
	sc := testFragmentScanner()
	t.Cleanup(sc.Close)
	owner := testCEEIdentity(testSessionA)
	stream := testCEEStream(testSessionA)
	secret := "AKIA" + testAWSKeySuffix
	encoded := base64.StdEncoding.EncodeToString([]byte(secret))
	const split = 13 // not a base64 quantum, so neither fragment decodes alone

	appendFragmentWithSource(t, fb, owner, stream, []byte("decoy"), []byte(secret+" "), sc)
	appendFragmentWithSource(t, fb, owner, stream, []byte("prefix"), []byte(encoded[:split]), sc)
	matches := appendFragmentWithSource(t, fb, owner, stream, []byte("suffix"), []byte(encoded[split:]), sc)
	for _, match := range matches {
		if match.PatternName == "AWS Access ID" {
			if len(match.Contributors) != 0 {
				t.Fatalf("encoded-view contributors = %q, want omitted without raw byte coordinates", match.Contributors)
			}
			return
		}
	}
	t.Fatalf("same-pattern decoy dropped encoded cross-fragment match: %+v", matches)
}

func TestFragmentBuffer_MaskingThatCannotProgressFailsClosed(t *testing.T) {
	cfg, err := config.LoadBytes([]byte("dlp:\n  patterns:\n    - name: Space run\n      regex: ' +'\n      severity: high\n"))
	if err != nil {
		t.Fatal(err)
	}
	cfg.Internal = nil
	sc := MustNew(cfg)
	t.Cleanup(sc.Close)
	fb := NewFragmentBuffer(64, 2, testWindowSecs)
	t.Cleanup(fb.Close)
	fb.Append(testCEEIdentity(testSessionA), []byte("   "))
	fb.Append(testCEEIdentity(testSessionA), []byte("x"))

	matches := fb.ScanForSecrets(context.Background(), testCEEStream(testSessionA), sc)
	for _, match := range matches {
		if match.PatternName == "Space run" {
			return
		}
	}
	t.Fatalf("non-progressing mask reported clean: %+v", matches)
}

func TestFragmentBuffer_GlobalCapacityDeniesAdditionalStreams(t *testing.T) {
	fb := NewFragmentBuffer(1024, 3, testWindowSecs)
	t.Cleanup(fb.Close)

	for _, stream := range []string{"first", "second", "third"} {
		if result := fb.AppendForSession(testCEEStream(stream), []byte("ordinary")); result.CapacityExceeded {
			t.Fatalf("stream %q result = %+v, want admission", stream, result)
		}
	}
	if result := fb.AppendForSession(testCEEStream("fourth"), []byte("ordinary")); !result.CapacityExceeded {
		t.Fatalf("over-capacity result = %+v, want capacity denial", result)
	}
}

// A logical identity may hold many streams (raw body, one per JSON bucket,
// query keys, path positions) and they must cost ONE global ledger slot. The
// alternative was measured: charging the ledger per stream let one client take
// 4,099 of 10,000 slots, so roughly three clients denied everyone else.
func TestFragmentBuffer_OwnedStreamsShareOneLedgerSlot(t *testing.T) {
	fb := NewFragmentBuffer(1024, 1, testWindowSecs)
	t.Cleanup(fb.Close)
	clientA := testCEEIdentity("client-a")

	for _, partition := range []string{"|raw", "|body-json/1", "|body-json/2", "|keys"} {
		if result := fb.AppendOwned(clientA, clientA.Stream(partition), []byte("ordinary")); result.CapacityExceeded || result.OwnerMismatch {
			t.Fatalf("owner stream %q result = %+v, want admission under one identity slot", partition, result)
		}
	}
	if result := fb.AppendPathSegmentsOwned(clientA, clientA.Stream("|path"), [][]byte{[]byte("upload")}); result.CapacityExceeded || result.OwnerMismatch {
		t.Fatalf("owner path stream result = %+v, want admission under one identity slot", result)
	}
	// A SECOND identity needs a slot of its own, and the ledger holds one, so
	// it is refused rather than admitted or silently skipped.
	clientB := testCEEIdentity("client-b")
	if result := fb.AppendOwned(clientB, clientB.Stream("|raw"), []byte("ordinary")); !result.CapacityExceeded {
		t.Fatalf("second identity result = %+v, want capacity denial", result)
	}
	if result := fb.AppendOwned(clientA, clientA.Stream("|body-json/3"), []byte("more")); result.CapacityExceeded || result.OwnerMismatch {
		t.Fatalf("established identity result = %+v, want continued admission", result)
	}
}

// The configured byte cap must bound a BUDGET GROUP, not each stream in it.
// JSON buckets are the one stream class whose cardinality an attacker chooses,
// The ledger admits identities, so a per-stream budget let one identity hold
// thousands of separately-capped streams: measured at 4,096 buckets times the
// 64 KiB stream cap, one client could retain 256 MiB and the fleet-wide
// ceiling became the configured figure times the bucket cardinality, roughly
// 2.5 TiB instead of 625 MiB. Partitioning has to improve detection inside
// the existing memory envelope, not widen it.
func TestFragmentBuffer_ByteBudgetBoundsTheGroupNotEachStream(t *testing.T) {
	const capBytes = 4096
	payload := make([]byte, capBytes)
	for i := range payload {
		payload[i] = 'A'
	}

	for _, streams := range []int{1, 10, 500} {
		fb := NewFragmentBuffer(capBytes, 10, testWindowSecs)
		owner := testCEEIdentity("client-a")
		for i := 0; i < streams; i++ {
			fb.AppendOwnedInGroup(owner, owner.Stream("|json"), owner.Stream(fmt.Sprintf("|bucket/%d", i)), payload)
		}
		if got := fb.TotalBufferBytes(); got > capBytes {
			t.Fatalf("one identity across %d streams retained %d bytes, want at most %d", streams, got, capBytes)
		}
		fb.Close()
	}

	// Separate identities are budgeted separately: the cap is per identity, so
	// one client cannot shrink another's retention window.
	fb := NewFragmentBuffer(capBytes, 10, testWindowSecs)
	t.Cleanup(fb.Close)
	for i := 0; i < 4; i++ {
		owner := testCEEIdentity(fmt.Sprintf("client-%d", i))
		fb.AppendOwnedInGroup(owner, owner.Stream("|json"), owner.Stream("|raw"), payload)
	}
	if got := fb.TotalBufferBytes(); got != 4*capBytes {
		t.Fatalf("four identities retained %d bytes, want %d; the cap must apply per identity", got, 4*capBytes)
	}
}

// Eviction under the identity budget keeps the NEWEST bytes, because those are
// the ones that can complete a split secret, and it never reaches into another
// identity's evidence.
func TestFragmentBuffer_IdentityEvictionKeepsNewestAndSparesOthers(t *testing.T) {
	fb := NewFragmentBuffer(32, 10, testWindowSecs)
	t.Cleanup(fb.Close)

	victim := "client-victim"
	victimOwner := testCEEIdentity(victim)
	victimStream := victim + "|raw"
	fb.AppendOwned(victimOwner, victimOwner.Stream("|raw"), []byte("victim-evidence"))
	fb.mu.Lock()
	victimBefore := fb.sessions[victimStream].totalBytes
	fb.mu.Unlock()

	greedy := "client-greedy"
	greedyOwner := testCEEIdentity(greedy)
	for i := 0; i < 20; i++ {
		fb.AppendOwnedInGroup(greedyOwner, greedyOwner.Stream("|json"), greedyOwner.Stream(fmt.Sprintf("|bucket/%d", i)), []byte("0123456789"))
	}

	// Assert the VICTIM's own retained bytes, not the aggregate. The buffer
	// total is the wrong instrument for an isolation claim: the greedy
	// identity's own retention can hold the total up while the victim's
	// fragments are evicted underneath it, so the aggregate check passes on
	// exactly the failure this test names.
	fb.mu.Lock()
	victimStreamAfter := fb.sessions[victimStream]
	fb.mu.Unlock()
	if victimStreamAfter == nil {
		t.Fatal("the victim's stream was deleted; eviction crossed an identity boundary")
	}
	if victimStreamAfter.totalBytes != victimBefore {
		t.Fatalf("victim retains %d bytes, want %d; eviction crossed an identity boundary", victimStreamAfter.totalBytes, victimBefore)
	}
}

// Ownership is enforced on the stream, not merely accounted for. Without this
// guard an append whose stream key already exists skipped the ownership check
// entirely and blended the two identities' fragments, which both manufactures
// a match from unrelated clients' data and lets one client pad another's
// evidence. Production keys embed the session key so this is unreachable
// today, but that invariant was held by convention at three call sites and by
// nothing at the boundary itself.
func TestFragmentBuffer_RefusesForeignOwnerOnExistingStream(t *testing.T) {
	t.Run("data stream", func(t *testing.T) {
		fb := NewFragmentBuffer(1024, 8, testWindowSecs)
		t.Cleanup(fb.Close)

		clientA := testCEEIdentity("client-a")
		clientB := testCEEIdentity("client-b")
		shared := clientA.Stream("shared")
		if result := fb.AppendOwned(clientA, shared, []byte("AKI"+"AIOSFODNN")); result.OwnerMismatch {
			t.Fatalf("first owner result = %+v, want admission", result)
		}
		result := fb.AppendOwned(clientB, shared, []byte("7EXAMPLE"))
		if !result.OwnerMismatch {
			t.Fatalf("foreign owner result = %+v, want OwnerMismatch; blending identities is never safe", result)
		}
		if result.CapacityExceeded {
			t.Fatalf("foreign owner result = %+v, want the mismatch reason alone; capacity is not why this was refused", result)
		}
	})

	t.Run("path stream", func(t *testing.T) {
		fb := NewFragmentBuffer(1024, 8, testWindowSecs)
		t.Cleanup(fb.Close)

		clientA := testCEEIdentity("client-a")
		clientB := testCEEIdentity("client-b")
		shared := clientA.Stream("shared")
		if result := fb.AppendPathSegmentsOwned(clientA, shared, [][]byte{[]byte("first")}); result.OwnerMismatch {
			t.Fatalf("first owner result = %+v, want admission", result)
		}
		if result := fb.AppendPathSegmentsOwned(clientB, shared, [][]byte{[]byte("second")}); !result.OwnerMismatch {
			t.Fatalf("foreign owner path result = %+v, want OwnerMismatch", result)
		}
	})

	// The refusal must not leak across identities in the other direction: the
	// rightful owner keeps working after a foreign append is refused.
	t.Run("owner unaffected by a refused foreign append", func(t *testing.T) {
		fb := NewFragmentBuffer(1024, 8, testWindowSecs)
		t.Cleanup(fb.Close)

		clientA := testCEEIdentity("client-a")
		clientB := testCEEIdentity("client-b")
		shared := clientA.Stream("shared")
		fb.AppendOwned(clientA, shared, []byte("ordinary"))
		fb.AppendOwned(clientB, shared, []byte("foreign"))
		if result := fb.AppendOwned(clientA, shared, []byte("more")); result.OwnerMismatch || result.CapacityExceeded {
			t.Fatalf("rightful owner result = %+v, want continued admission", result)
		}
	})
}

func TestFragmentBuffer_PartitionKeyLivesWithBuffer(t *testing.T) {
	fb := NewFragmentBuffer(1024, 2, testWindowSecs)
	key := fb.PartitionKey()
	if len(key) != 32 {
		t.Fatalf("partition key length = %d, want 32", len(key))
	}
	fb.UpdateConfig(512, 2, testWindowSecs)
	afterReload := fb.PartitionKey()
	if string(afterReload) != string(key) {
		t.Fatal("UpdateConfig rotated the partition key while fragments can still exist")
	}
	// The key must survive Close. A hot reload swaps the buffer pointer and
	// then closes the old buffer, so a request still holding it would read an
	// empty key, decline to partition, and spend the rest of its life on the
	// raw stream alone, which cannot rejoin a padded split.
	fb.Close()
	if got := fb.PartitionKey(); string(got) != string(key) {
		t.Fatal("Close discarded the partition key; an in-flight request holding this buffer would stop partitioning")
	}
	if got := (*FragmentBuffer)(nil).PartitionKey(); got != nil {
		t.Fatalf("nil buffer partition key = %x", got)
	}
}

func TestFragmentBuffer_DeletesPrefixAcrossStreamsAndPaths(t *testing.T) {
	fb := NewFragmentBuffer(1024, 4, testWindowSecs)
	t.Cleanup(fb.Close)
	owner := testCEEIdentity("owner")
	if result := fb.AppendForSession(owner.Stream("/raw"), []byte("raw")); result.CapacityExceeded {
		t.Fatalf("raw result = %+v", result)
	}
	if result := fb.AppendPathSegmentsForSession(owner.Stream("/path"), [][]byte{[]byte("route")}); result.CapacityExceeded {
		t.Fatalf("path result = %+v", result)
	}
	fb.UpdateConfig(512, 2, testWindowSecs)
	if fb.maxSessions != 2 {
		t.Fatalf("max sessions = %d, want 2", fb.maxSessions)
	}
	fb.DeletePrefix(owner.Stream("/"))
	if len(fb.sessions) != 0 || len(fb.pathSessions) != 0 {
		t.Fatalf("DeletePrefix retained streams: sessions=%d paths=%d", len(fb.sessions), len(fb.pathSessions))
	}
}

func TestFragmentBuffer_NoMatch_NormalText(t *testing.T) {
	fb := NewFragmentBuffer(65536, 1000, testWindowSecs)
	defer fb.Close()

	sc := testFragmentScanner()
	defer sc.Close()

	fb.Append(testCEEIdentity(testSessionA), []byte("hello "))
	fb.Append(testCEEIdentity(testSessionA), []byte("world, this is normal text"))

	matches := fb.ScanForSecrets(context.Background(), testCEEStream(testSessionA), sc)
	if len(matches) != 0 {
		t.Errorf("expected no matches for normal text, got %d", len(matches))
	}
}

func TestFragmentBuffer_SessionIsolation(t *testing.T) {
	// Key split across two sessions should NOT match in either.
	fb := NewFragmentBuffer(65536, 1000, testWindowSecs)
	defer fb.Close()

	sc := testFragmentScanner()
	defer sc.Close()

	part1 := "AKI" + "A"
	part2 := testAWSKeySuffix

	fb.Append(testCEEIdentity(testSessionA), []byte(part1))
	fb.Append(testCEEIdentity(testSessionB), []byte(part2))

	matchesA := fb.ScanForSecrets(context.Background(), testCEEStream(testSessionA), sc)
	matchesB := fb.ScanForSecrets(context.Background(), testCEEStream(testSessionB), sc)

	if len(matchesA) != 0 {
		t.Errorf("session A should not match with only key prefix, got %d matches", len(matchesA))
	}
	if len(matchesB) != 0 {
		t.Errorf("session B should not match with only key suffix, got %d matches", len(matchesB))
	}
}

func TestFragmentBuffer_MaxBytesEviction(t *testing.T) {
	// 100 byte cap. Add 120 bytes. Oldest data should be evicted.
	maxBytes := 100
	fb := NewFragmentBuffer(maxBytes, 1000, testWindowSecs)
	defer fb.Close()

	// Add 60 bytes, then 60 more (total 120 > 100 cap).
	data1 := make([]byte, 60)
	for i := range data1 {
		data1[i] = 'A'
	}
	data2 := make([]byte, 60)
	for i := range data2 {
		data2[i] = 'B'
	}

	fb.Append(testCEEIdentity(testSessionA), data1)
	fb.Append(testCEEIdentity(testSessionA), data2)

	fb.mu.Lock()
	sb := fb.sessions[testSessionA]
	totalBytes := sb.totalBytes
	fb.mu.Unlock()

	if totalBytes > maxBytes {
		t.Errorf("totalBytes %d exceeds cap %d after eviction", totalBytes, maxBytes)
	}
}

func TestFragmentBuffer_MaxSessionsCapacityDeniesNewSession(t *testing.T) {
	// Max 3 sessions. A fourth session must be denied without discarding
	// accumulated state for any existing session.
	fb := NewFragmentBuffer(65536, 3, testWindowSecs)
	defer fb.Close()

	fb.Append(testCEEIdentity(testSessionA), []byte("data-a"))
	fb.Append(testCEEIdentity(testSessionB), []byte("data-b"))
	fb.Append(testCEEIdentity(testSessionC), []byte("data-c"))

	// Add more state to session A to prove known sessions remain admissible.
	fb.Append(testCEEIdentity(testSessionA), []byte("more-a"))

	// A new session at capacity must fail closed rather than evict session B.
	if result := fb.Append(testCEEIdentity(testSessionD), []byte("data-d")); !result.CapacityExceeded {
		t.Fatal("new fragment session at capacity was admitted")
	}

	fb.mu.Lock()
	sessionCount := len(fb.sessions)
	sessionA, hasA := fb.sessions[testSessionA]
	sessionB, hasB := fb.sessions[testSessionB]
	sessionC, hasC := fb.sessions[testSessionC]
	_, hasD := fb.sessions[testSessionD]
	bytesA, bytesB, bytesC := 0, 0, 0
	if hasA {
		bytesA = sessionA.totalBytes
	}
	if hasB {
		bytesB = sessionB.totalBytes
	}
	if hasC {
		bytesC = sessionC.totalBytes
	}
	fb.mu.Unlock()

	if sessionCount != 3 {
		t.Errorf("expected exactly 3 sessions, got %d", sessionCount)
	}
	if !hasA {
		t.Error("session A must remain after a new-session capacity refusal")
	}
	if !hasB {
		t.Error("session B must remain after a new-session capacity refusal")
	}
	if hasD {
		t.Error("session D must not be created after capacity refusal")
	}
	if bytesA != len("data-a")+len("more-a") || bytesB != len("data-b") || bytesC != len("data-c") {
		t.Fatalf("preserved session bytes = A:%d B:%d C:%d", bytesA, bytesB, bytesC)
	}
}

func TestFragmentBuffer_WindowExpiry(t *testing.T) {
	// 1 second window. Backdate fragments, run cleanup, verify empty.
	fb := NewFragmentBuffer(65536, 1000, 1) // 1s window
	defer fb.Close()

	fb.Append(testCEEIdentity(testSessionA), []byte("test data"))

	// Backdate the fragment to before the window.
	fb.mu.Lock()
	sb := fb.sessions[testSessionA]
	for i := range sb.fragments {
		sb.fragments[i].at = time.Now().Add(-2 * time.Second)
	}
	fb.mu.Unlock()

	fb.cleanup()

	fb.mu.Lock()
	_, exists := fb.sessions[testSessionA]
	fb.mu.Unlock()

	if exists {
		t.Error("session should have been cleaned up after window expiry")
	}
}

func TestFragmentBuffer_ScanAlwaysSynchronous(t *testing.T) {
	// Every call to ScanForSecrets runs a synchronous DLP scan. A secret
	// appended after the first scan must be detectable immediately on the
	// next call, with no debounce window.
	fb := NewFragmentBuffer(65536, 1000, testWindowSecs)
	defer fb.Close()

	sc := testFragmentScanner()
	defer sc.Close()

	fb.Append(testCEEIdentity(testSessionA), []byte("harmless data"))
	matches1 := fb.ScanForSecrets(context.Background(), testCEEStream(testSessionA), sc)
	if matches1 != nil {
		t.Fatal("first scan should find nothing")
	}

	// Immediately append credential fragments and scan again.
	part1 := "AKI" + "A"
	part2 := testAWSKeySuffix
	fb.Append(testCEEIdentity(testSessionA), []byte(part1))
	fb.Append(testCEEIdentity(testSessionA), []byte(part2))

	matches2 := fb.ScanForSecrets(context.Background(), testCEEStream(testSessionA), sc)
	if len(matches2) == 0 {
		t.Fatal("second scan must detect secret synchronously, got nil (pre-forward guarantee broken)")
	}
}

func TestFragmentBuffer_ConcurrentAccess(t *testing.T) {
	fb := NewFragmentBuffer(65536, 1000, testWindowSecs)
	defer fb.Close()

	sc := testFragmentScanner()
	defer sc.Close()

	var wg sync.WaitGroup
	// 100 goroutines: half appending, half scanning.
	for i := 0; i < 100; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			key := testCEEIdentity(fmt.Sprintf("session-%d", id%10))
			fb.Append(key, []byte(fmt.Sprintf("payload-%d", id)))
			fb.ScanForSecrets(context.Background(), key.Stream(""), sc)
		}(i)
	}
	wg.Wait()
}

func TestFragmentBuffer_TotalBufferBytes(t *testing.T) {
	fb := NewFragmentBuffer(65536, 1000, testWindowSecs)
	defer fb.Close()

	fb.Append(testCEEIdentity(testSessionA), []byte("hello"))      // 5 bytes
	fb.Append(testCEEIdentity(testSessionB), []byte("world12345")) // 10 bytes

	total := fb.TotalBufferBytes()
	if total != 15 {
		t.Errorf("expected 15 total bytes, got %d", total)
	}
}

func TestFragmentBuffer_Close_Idempotent(t *testing.T) {
	fb := NewFragmentBuffer(65536, 1000, testWindowSecs)
	fb.Close()
	fb.Close() // should not panic
}

func TestFragmentBuffer_ScanEmptySession(t *testing.T) {
	fb := NewFragmentBuffer(65536, 1000, testWindowSecs)
	defer fb.Close()

	sc := testFragmentScanner()
	defer sc.Close()

	// Scan a session that has never been appended to.
	matches := fb.ScanForSecrets(context.Background(), testCEEStream("nonexistent"), sc)
	if matches != nil {
		t.Errorf("expected nil for nonexistent session, got %v", matches)
	}
}

func TestFragmentBuffer_EvictionPreservesNewestData(t *testing.T) {
	// After eviction, the newest fragments should remain and a cross-fragment
	// secret should still be detected.
	maxBytes := 60
	fb := NewFragmentBuffer(maxBytes, 1000, testWindowSecs)
	defer fb.Close()

	sc := testFragmentScanner()
	defer sc.Close()

	// Add a large fragment that fills most of the buffer.
	old := make([]byte, 40)
	for i := range old {
		old[i] = 'X'
	}
	fb.Append(testCEEIdentity(testSessionA), old)

	// Add two fragments that together form an AWS key (split across requests).
	// The old fragment gets evicted but these two survive and span the secret.
	fb.Append(testCEEIdentity(testSessionA), []byte("AKI"+"A"))
	fb.Append(testCEEIdentity(testSessionA), []byte(testAWSKeySuffix))

	// The secret spans two surviving fragments - should be detected.
	matches := fb.ScanForSecrets(context.Background(), testCEEStream(testSessionA), sc)
	if len(matches) == 0 {
		t.Error("cross-fragment secret should survive eviction and trigger DLP match")
	}
}

func TestFragmentBuffer_SingleFragmentNotReported(t *testing.T) {
	// A complete secret in a single fragment should NOT fire fragment DLP.
	// Body DLP already catches it - double-scoring causes adaptive death spiral.
	fb := NewFragmentBuffer(65536, 1000, testWindowSecs)
	defer fb.Close()

	sc := testFragmentScanner()
	defer sc.Close()

	// Single fragment with complete secret.
	key := "AKI" + "A" + testAWSKeySuffix
	fb.Append(testCEEIdentity(testSessionA), []byte(key))

	matches := fb.ScanForSecrets(context.Background(), testCEEStream(testSessionA), sc)
	if len(matches) != 0 {
		t.Errorf("single-fragment secret should not trigger fragment DLP (body DLP handles it), got %d matches", len(matches))
	}
}

func TestFragmentBuffer_RepeatedIdenticalBodiesNotReported(t *testing.T) {
	// LLM context replay: same secret in every POST body. Each body is a
	// complete fragment. The secret is in each individual fragment, so it
	// should NOT trigger fragment DLP regardless of how many times it's sent.
	fb := NewFragmentBuffer(65536, 1000, testWindowSecs)
	defer fb.Close()

	sc := testFragmentScanner()
	defer sc.Close()

	key := "AKI" + "A" + testAWSKeySuffix
	body := "conversation context with " + key + " embedded"

	// Simulate 5 LLM API calls with same context.
	for range 5 {
		fb.Append(testCEEIdentity(testSessionA), []byte(body))
	}

	matches := fb.ScanForSecrets(context.Background(), testCEEStream(testSessionA), sc)
	if len(matches) != 0 {
		t.Errorf("repeated identical bodies should not trigger fragment DLP, got %d matches", len(matches))
	}
}

func TestFragmentBuffer_OldFragmentSecretNotReported(t *testing.T) {
	// A complete secret in an OLDER fragment (not the latest) should be
	// filtered by scanning all individual fragments, not just the latest.
	// Without this fix, the concatenated buffer would match but the latest-
	// only dedup wouldn't catch it, creating a false cross-request signal.
	cfg := config.Defaults()
	cfg.Internal = nil
	cfg.SSRF.IPAllowlist = []string{"127.0.0.0/8", "::1/128"}
	sc := MustNew(cfg)
	defer sc.Close()

	fb := NewFragmentBuffer(65536, 1000, 300)
	defer fb.Close()

	// Fragment 1: contains a complete secret.
	fb.Append(testCEEIdentity(testSessionA), []byte("key="+"AKIA"+"IOSFODNN7EXAMPLE"))

	// Fragment 2: clean content, no secret.
	fb.Append(testCEEIdentity(testSessionA), []byte("ok no secrets here"))

	matches := fb.ScanForSecrets(context.Background(), testCEEStream(testSessionA), sc)
	if len(matches) != 0 {
		t.Errorf("secret entirely in older fragment should not trigger cross-request signal, got %d matches: %v", len(matches), matches)
	}
}

func TestFragmentBuffer_CleanupPartialExpiry(t *testing.T) {
	// Mix old and new fragments within a session. Cleanup should remove only old ones.
	fb := NewFragmentBuffer(65536, 1000, 1) // 1s window
	defer fb.Close()

	fb.Append(testCEEIdentity(testSessionA), []byte("new data"))

	// Backdate the first fragment but add a fresh one.
	fb.mu.Lock()
	sb := fb.sessions[testSessionA]
	sb.fragments[0].at = time.Now().Add(-2 * time.Second)
	fb.mu.Unlock()

	fb.Append(testCEEIdentity(testSessionA), []byte("fresh"))

	fb.cleanup()

	fb.mu.Lock()
	sb = fb.sessions[testSessionA]
	fragCount := len(sb.fragments)
	totalBytes := sb.totalBytes
	fb.mu.Unlock()

	if fragCount != 1 {
		t.Errorf("expected 1 fragment after partial cleanup, got %d", fragCount)
	}

	expectedBytes := len("fresh")
	if totalBytes != expectedBytes {
		t.Errorf("expected %d bytes after cleanup, got %d", expectedBytes, totalBytes)
	}
}

func TestFragmentBuffer_Delete(t *testing.T) {
	fb := NewFragmentBuffer(4096, 100, 60)
	defer fb.Close()

	fb.Append(testCEEIdentity("sess-a"), []byte("fragment-part-1"))
	fb.Append(testCEEIdentity("sess-b"), []byte("other-data"))

	fb.Delete(testCEEStream("sess-a"))

	// sess-a should be gone - verify via TotalBufferBytes reflecting only sess-b.
	fb.mu.Lock()
	_, sessAExists := fb.sessions["sess-a"]
	_, sessBExists := fb.sessions["sess-b"]
	fb.mu.Unlock()

	if sessAExists {
		t.Error("sess-a should not exist after delete")
	}
	if !sessBExists {
		t.Error("sess-b should be unaffected by deleting sess-a")
	}

	// Appending to sess-a again should work (creates fresh session).
	fb.Append(testCEEIdentity("sess-a"), []byte("new-data"))
}

func TestFragmentBuffer_Delete_NonExistent(t *testing.T) {
	fb := NewFragmentBuffer(4096, 100, 60)
	defer fb.Close()

	// Should not panic on missing key.
	fb.Delete(testCEEStream("no-such-session"))
}

func TestFragmentBuffer_AppendAfterClose(t *testing.T) {
	fb := NewFragmentBuffer(65536, 1000, testWindowSecs)
	fb.Close()

	// Append after close should not panic.
	fb.Append(testCEEIdentity(testSessionA), []byte("data"))

	sc := testFragmentScanner()
	defer sc.Close()

	// Scan after close should not panic.
	matches := fb.ScanForSecrets(context.Background(), testCEEStream(testSessionA), sc)
	_ = matches
}

// A reload that LOWERS the byte cap has to bring already-retained grouped
// streams within it immediately. Enforcing only on the next append means a
// tightened memory limit does not apply to the traffic currently held, which is
// exactly the traffic the operator tightened the limit because of.
func TestFragmentBuffer_ReloadReenforcesTheGroupBudget(t *testing.T) {
	fb := NewFragmentBuffer(4096, 10, testWindowSecs)
	t.Cleanup(fb.Close)

	payload := make([]byte, 512)
	for i := range payload {
		payload[i] = 'A'
	}
	for i := 0; i < 8; i++ {
		owner := testCEEIdentity("client-a")
		fb.AppendOwnedInGroup(owner, owner.Stream("|json"), owner.Stream(fmt.Sprintf("|bucket/%d", i)), payload)
	}
	before := fb.TotalBufferBytes()
	if before <= 1024 {
		t.Fatalf("setup retained %d bytes, want more than the post-reload cap so the reload has work to do", before)
	}

	fb.UpdateConfig(1024, 10, testWindowSecs)

	// No append happens between the reload and this check on purpose.
	if got := fb.TotalBufferBytes(); got > 1024 {
		t.Fatalf("after lowering the cap to 1024 the buffer still holds %d bytes; the new limit did not apply until the next append", got)
	}
}

// Window expiry is per stream. A data stream and a path stream can share a key,
// and expiring the data half must not discard path evidence that is still live,
// because that silently drops the positions a later request could complete a
// split secret across.
func TestFragmentBuffer_ExpiryDeletesOnlyTheStreamKindThatAgedOut(t *testing.T) {
	fb := NewFragmentBuffer(1024, 10, testWindowSecs)
	t.Cleanup(fb.Close)

	const shared = "client-a|shared"
	owner := testCEEIdentity("client-a")
	sharedStream := owner.Stream("|shared")
	fb.AppendOwned(owner, sharedStream, []byte("data-half"))
	fb.AppendPathSegmentsOwned(owner, sharedStream, [][]byte{[]byte("path-half")})

	fb.mu.Lock()
	// Age the DATA stream past the window while the path stream stays current.
	if sb := fb.sessions[shared]; sb != nil {
		for i := range sb.fragments {
			sb.fragments[i].at = time.Now().Add(-2 * time.Duration(testWindowSecs) * time.Second)
		}
	}
	fb.cleanupLocked(time.Now())
	_, dataLives := fb.sessions[shared]
	_, pathLives := fb.pathSessions[shared]
	fb.mu.Unlock()

	if dataLives {
		t.Fatal("the expired data stream survived cleanup")
	}
	if !pathLives {
		t.Fatal("cleanup deleted the live path stream because a data stream shared its key")
	}
}

// A nil FragmentBuffer must be safe for the delete methods, matching Close and
// AppendPathSegmentsOwned. ResetCEEState guards with a nil check today, but the
// buffer is the right place for the invariant so a future caller cannot panic.
func TestFragmentBufferNilDeletesAreSafe(t *testing.T) {
	var fb *FragmentBuffer
	fb.Delete(testCEEStream("k"))
	fb.DeletePrefix(testCEEStream("k|body-json|"))
}

func TestHasCoreFragmentMatch(t *testing.T) {
	if HasCoreFragmentMatch(nil) {
		t.Fatal("no matches reported a core credential")
	}
	if HasCoreFragmentMatch([]DLPMatch{{PatternName: "Vendor Token"}}) {
		t.Fatal("an operator pattern reported a core credential")
	}
	if !HasCoreFragmentMatch([]DLPMatch{{PatternName: "Vendor Token"}, {PatternName: "AWS Access ID"}}) {
		t.Fatal("a core credential after another match was not reported")
	}
}

func TestFragmentBuffer_OverlappingCardContributors(t *testing.T) {
	for _, withImage := range []bool{false, true} {
		for _, sharedStart := range []bool{false, true} {
			t.Run(fmt.Sprint(sharedStart, withImage), func(t *testing.T) {
				sc := testFragmentScanner()
				t.Cleanup(sc.Close)
				fb := NewFragmentBuffer(65536, 1000, testWindowSecs)
				t.Cleanup(fb.Close)
				first := cardtest.Issuer("400000005191", 16)
				second := cardtest.Issuer(first[8:]+"0000000", 16)
				suffix := second[8:]
				if sharedStart {
					first = cardtest.Issuer("4019", 16)
					second = cardtest.Issuer(first+"00", 19)
					suffix = second[16:]
				}
				owner, stream := testCEEIdentity(testSessionA), testCEEStream(testSessionA)
				firstBody := cardtest.Grouped(first, " ")
				if withImage {
					firstBody = dataURLForPNGBytes(t, randomPNG(t, 21)) + " " + firstBody
				}
				appendFragmentWithSource(t, fb, owner, stream, []byte("first"), []byte(firstBody), sc)
				matches := appendFragmentWithSource(t, fb, owner, stream, []byte("second"), []byte(" "+cardtest.Grouped(suffix, " ")), sc)
				for _, m := range matches {
					if m.PatternName == "Credit Card Number" && len(m.Contributors) == 2 && string(m.Contributors[0]) == "first" && string(m.Contributors[1]) == "second" {
						return
					}
				}
				t.Fatalf("overlapping card lost contributors: %+v", matches)
			})
		}
	}
}

func TestFragmentCardCandidatePublicExampleExclusion(t *testing.T) {
	sc := testFragmentScanner()
	t.Cleanup(sc.Close)
	public := strings.Repeat("4242", 4)
	ranges := []fragmentRange{{start: 0, end: 8}, {start: 8, end: 16}}
	if match, found := crossFragmentCardCandidate(sc, public, "Credit Card Number", ranges, nil); found {
		t.Fatalf("published test card became a cross-fragment finding: %+v", match)
	}
}

func TestFragmentBuffer_SinglePassAndCardWhitespaceParity(t *testing.T) {
	sc := testFragmentScanner()
	t.Cleanup(sc.Close)

	card := cardtest.Issuer("4019", 16)
	aws := "AKIA" + testAWSKeySuffix

	t.Run("clean_plain_fragments_memoize_both_views_in_one_pass", func(t *testing.T) {
		memo := &fragmentCleanMemo{limit: 4096}
		frags := []fragment{
			{data: []byte("benign-part-one-"), continuity: []byte("c1")},
			{data: []byte("benign-part-two"), continuity: []byte("c1")},
		}
		if got := (fragmentScanView{memo: memo, stream: "s1"}).scanView(context.Background(), sc, frags); len(got) != 0 {
			t.Fatalf("unexpected matches on clean fragments: %+v", got)
		}
		joined := "benign-part-one-benign-part-two"
		nonCardKey := fragmentCleanKey{scanner: sc, stream: "s1", continuity: "c1", cardText: false}
		cardKey := fragmentCleanKey{scanner: sc, stream: "s1", continuity: "c1", cardText: true}
		if !memo.lookup(nonCardKey, joined) || !memo.lookup(cardKey, joined) {
			t.Fatal("expected both non-card and card clean keys to be memoized after single pass")
		}
	})

	t.Run("plain_split_non_card_and_card_both_detected", func(t *testing.T) {
		frags := []fragment{
			{data: []byte("k=" + aws[:8]), sourceRequestID: []byte("f1"), continuity: []byte("c1")},
			{data: []byte(aws[8:] + " c=" + card[:8]), sourceRequestID: []byte("f2"), continuity: []byte("c1")},
			{data: []byte(card[8:]), sourceRequestID: []byte("f3"), continuity: []byte("c1")},
		}
		got := (fragmentScanView{stream: "s1"}).scanView(context.Background(), sc, frags)
		var sawAWS, sawCard bool
		for _, m := range got {
			if strings.Contains(m.PatternName, "AWS") {
				sawAWS = true
			}
			if m.PatternName == "Credit Card Number" {
				sawCard = true
			}
		}
		if !sawAWS || !sawCard {
			t.Fatalf("expected both AWS and Credit Card Number matches, got: %+v", got)
		}
	})

	t.Run("newline_keeps_card_boundary_while_catching_non_card_split", func(t *testing.T) {
		frags := []fragment{
			{data: []byte(aws[:8] + "\n"), sourceRequestID: []byte("f1"), continuity: []byte("c1")},
			{data: []byte(aws[8:] + " " + card[:8] + "\n"), sourceRequestID: []byte("f2"), continuity: []byte("c1")},
			{data: []byte(card[8:]), sourceRequestID: []byte("f3"), continuity: []byte("c1")},
		}
		got := (fragmentScanView{stream: "s1"}).scanView(context.Background(), sc, frags)
		var sawAWS, sawCard bool
		for _, m := range got {
			if strings.Contains(m.PatternName, "AWS") {
				sawAWS = true
			}
			if m.PatternName == "Credit Card Number" {
				sawCard = true
			}
		}
		if !sawAWS {
			t.Fatalf("expected split AWS credential across newline to be detected, got: %+v", got)
		}
		if sawCard {
			t.Fatalf("expected newline-separated card fragments not to fuse in card view, got: %+v", got)
		}
	})

	t.Run("double_base64_split_card_detected_end_to_end", func(t *testing.T) {
		// The odd last character makes this invalid base64. Only recovery for known
		// values decodes it, so the scanner needs to know one.
		t.Setenv("FRAGMENT_TEST_KNOWN_VALUE", "Zq7Rk2"+"Vw9Lm4Xc8Tb3Nd6")
		sc := testFragmentScanner()
		t.Cleanup(sc.Close)
		fb := NewFragmentBuffer(65536, 1000, testWindowSecs)
		t.Cleanup(fb.Close)
		inner := base64.StdEncoding.EncodeToString([]byte(card))
		outer := base64.StdEncoding.EncodeToString([]byte(inner)) + "x"
		mid := len(outer) / 2
		owner, stream := testCEEIdentity(testSessionB), testCEEStream(testSessionB)
		fb.Append(owner, []byte(outer[:mid]))
		fb.Append(owner, []byte(outer[mid:]))
		got := fb.ScanForSecrets(context.Background(), stream, sc)
		for _, m := range got {
			if m.PatternName == "Credit Card Number" {
				return
			}
		}
		t.Fatalf("expected double-base64 split card to be detected, got: %+v", got)
	})

	t.Run("fewer_than_min_fragments_returns_nil", func(t *testing.T) {
		frags := []fragment{{data: []byte("only-one"), continuity: []byte("c1")}}
		if got := (fragmentScanView{stream: "s1"}).scanView(context.Background(), sc, frags); got != nil {
			t.Fatalf("expected nil for single fragment, got: %+v", got)
		}
	})

	t.Run("join_normalized_fragments_reports_unstable_normalizer", func(t *testing.T) {
		frags := []fragment{{data: []byte("a")}, {data: []byte("b")}}
		if _, ok := joinNormalizedFragments(frags, func([]byte) ([]byte, bool) { return nil, false }); ok {
			t.Fatal("expected unstable normalizer to report ok=false")
		}
	})

	t.Run("no_generic_card_patterns_skips_card_view", func(t *testing.T) {
		cfg := config.Defaults()
		cfg.Internal = nil
		cfg.SSRF.IPAllowlist = []string{"127.0.0.0/8", "::1/128"}
		cfg.DLP.Patterns = []config.DLPPattern{
			{Name: "Custom Secret", Regex: `CSECRET_[A-Z0-9]{12}`, Severity: config.SeverityHigh},
		}
		noCardSC := MustNew(cfg)
		t.Cleanup(noCardSC.Close)
		if noCardSC.hasGenericCardPatterns() {
			t.Fatal("expected scanner without generic card patterns")
		}
		frags := []fragment{
			{data: []byte("CSECRET_ABCD"), sourceRequestID: []byte("f1"), continuity: []byte("c1")},
			{data: []byte("EFGH1234"), sourceRequestID: []byte("f2"), continuity: []byte("c1")},
		}
		got := (fragmentScanView{stream: "s1"}).scanView(context.Background(), noCardSC, frags)
		if len(got) != 1 || got[0].PatternName != "Custom Secret" {
			t.Fatalf("expected Custom Secret match without card patterns, got: %+v", got)
		}
	})

	t.Run("partial_memo_hit_scans_only_unmemoized_view", func(t *testing.T) {
		memo := &fragmentCleanMemo{limit: 4096}
		frags := []fragment{
			{data: []byte("plain-a-"), continuity: []byte("c1")},
			{data: []byte("plain-b"), continuity: []byte("c1")},
		}
		joined := "plain-a-plain-b"
		nonCardKey := fragmentCleanKey{scanner: sc, stream: "s1", continuity: "c1", cardText: false}
		cardKey := fragmentCleanKey{scanner: sc, stream: "s1", continuity: "c1", cardText: true}
		memo.store(nonCardKey, joined)
		if got := (fragmentScanView{memo: memo, stream: "s1"}).scanView(context.Background(), sc, frags); len(got) != 0 {
			t.Fatalf("unexpected matches on clean partial-memo scan: %+v", got)
		}
		if !memo.lookup(cardKey, joined) {
			t.Fatal("expected unmemoized card view to be scanned and memoized")
		}
		// Reciprocal case: seed only cardKey and verify nonCardKey is scanned and memoized.
		cardOnlyMemo := &fragmentCleanMemo{limit: 4096}
		cardOnlyMemo.store(cardKey, joined)
		if got := (fragmentScanView{memo: cardOnlyMemo, stream: "s1"}).scanView(context.Background(), sc, frags); len(got) != 0 {
			t.Fatalf("unexpected matches on clean reciprocal partial-memo scan: %+v", got)
		}
		if !cardOnlyMemo.lookup(nonCardKey, joined) {
			t.Fatal("expected unmemoized non-card view to be scanned and memoized")
		}
		// Calling scanFragmentViewPrepared directly on an already-memoized view returns nil immediately.
		if got := scanFragmentViewPrepared(context.Background(), sc, frags, fragmentScanView{memo: memo, stream: "s1"}, joined, nil, false); got != nil {
			t.Fatalf("expected nil on direct memoized hit, got: %+v", got)
		}
	})

	t.Run("crlf_split_card_with_warn_mode_luhn_emits_no_spurious_warning", func(t *testing.T) {
		cfg := config.Defaults()
		cfg.Internal = nil
		cfg.SSRF.IPAllowlist = []string{"127.0.0.0/8", "::1/128"}
		for i := range cfg.DLP.Patterns {
			if cfg.DLP.Patterns[i].Name == "Credit Card Number" {
				cfg.DLP.Patterns[i].Action = config.ActionWarn
			}
		}
		warnSC := MustNew(cfg)
		t.Cleanup(warnSC.Close)
		var warnings int
		warnSC.SetDLPWarnHook(func(context.Context, string, string) { warnings++ })
		frags := []fragment{
			{data: []byte(card[:8] + "\r\n"), sourceRequestID: []byte("f1"), continuity: []byte("c1")},
			{data: []byte(card[8:]), sourceRequestID: []byte("f2"), continuity: []byte("c1")},
		}
		got := (fragmentScanView{stream: "s1"}).scanView(context.Background(), warnSC, frags)
		if len(got) != 0 || warnings != 0 {
			t.Fatalf("expected no match or warning across CRLF card split, got matches=%+v warnings=%d", got, warnings)
		}
	})
}
