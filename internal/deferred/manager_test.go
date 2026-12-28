// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package deferred

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/luckyPipewrench/pipelock/internal/config"
	"github.com/luckyPipewrench/pipelock/internal/testwait"
)

func TestManagerResolutionPreservesAdmissionShard(t *testing.T) {
	m := NewManager(Config{Enabled: true, Timeout: time.Second})
	var resolved Resolution
	if err := m.Hold(HeldAction{
		DeferID: "held-shard", ActionID: "held-shard", Target: "tool", SizeBytes: 1,
		ShardIndex: 1, ShardSelected: true,
		Authority: AuthoritySnapshot{SessionID: "session"},
		Resolve:   func(res Resolution) { resolved = res },
	}); err != nil {
		t.Fatal(err)
	}
	if err := m.Resolve("held-shard", config.ActionBlock, SourceContext); err != nil {
		t.Fatal(err)
	}
	if resolved.ShardIndex != 1 || !resolved.ShardSelected {
		t.Fatalf("resolution shard = %d selected=%t", resolved.ShardIndex, resolved.ShardSelected)
	}
}

func TestManagerTimeoutResolvesBlockOnce(t *testing.T) {
	ch := make(chan Resolution, 2)
	m := NewManager(Config{
		Enabled:              true,
		Timeout:              10 * time.Millisecond,
		MaxPending:           1,
		MaxPendingPerSession: 1,
		MaxPendingBytes:      1024,
	})
	err := m.Hold(HeldAction{
		DeferID:   "d1",
		ActionID:  "d1",
		Target:    "tool",
		SizeBytes: 1,
		Authority: AuthoritySnapshot{SessionID: "s1", SessionIDOriginal: "s1"},
		Resolve: func(res Resolution) {
			ch <- res
		},
	})
	if err != nil {
		t.Fatalf("Hold returned error: %v", err)
	}
	select {
	case got := <-ch:
		if got.FinalDecision != "block" || got.ResolutionSource != SourceTimeout {
			t.Fatalf("resolution = (%q,%q), want block timeout", got.FinalDecision, got.ResolutionSource)
		}
	case <-time.After(testwait.Deadline(250 * time.Millisecond)):
		t.Fatal("timeout did not resolve")
	}
	if err := m.Resolve("d1", "allow", SourceContext); !errors.Is(err, ErrNotFound) {
		t.Fatalf("resolve after timeout error = %v, want ErrNotFound", err)
	}
	select {
	case got := <-ch:
		t.Fatalf("double resolution delivered: %+v", got)
	default:
	}
}

func TestManagerBeforeAllowClaimsOrBlocksBeforeResolution(t *testing.T) {
	for _, tc := range []struct {
		name         string
		claim        bool
		wantDecision string
		wantSource   string
	}{
		{"claim", true, config.ActionAllow, SourceContext},
		{"activation", false, config.ActionBlock, SourceKillSwitch},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := NewManager(Config{Enabled: true, Timeout: time.Second})
			released := false
			var got Resolution
			err := m.Hold(HeldAction{
				DeferID: "held", ActionID: "held", Target: "tool", SizeBytes: 1,
				Authority:   AuthoritySnapshot{SessionID: "session"},
				BeforeAllow: func() (func(), bool) { return func() { released = true }, tc.claim },
				Resolve:     func(res Resolution) { got = res },
			})
			if err != nil {
				t.Fatal(err)
			}
			if err := m.Resolve("held", config.ActionAllow, SourceContext); err != nil {
				t.Fatal(err)
			}
			if got.FinalDecision != tc.wantDecision || got.ResolutionSource != tc.wantSource {
				t.Fatalf("resolution = (%s, %s), want (%s, %s)", got.FinalDecision, got.ResolutionSource, tc.wantDecision, tc.wantSource)
			}
			if released != tc.claim {
				t.Fatalf("release = %v, want %v", released, tc.claim)
			}
		})
	}
}

func TestManagerCapacityRejectsNewHold(t *testing.T) {
	m := NewManager(Config{
		Enabled:              true,
		Timeout:              time.Second,
		MaxPending:           1,
		MaxPendingPerSession: 1,
		MaxPendingBytes:      1024,
	})
	base := HeldAction{
		DeferID:   "d1",
		ActionID:  "d1",
		Target:    "tool",
		SizeBytes: 1,
		Authority: AuthoritySnapshot{SessionID: "s1", SessionIDOriginal: "s1"},
		Resolve:   func(Resolution) {},
	}
	if err := m.Hold(base); err != nil {
		t.Fatalf("first Hold returned error: %v", err)
	}
	base.DeferID = "d2"
	base.ActionID = "d2"
	if err := m.Hold(base); !errors.Is(err, ErrCapacity) {
		t.Fatalf("second Hold error = %v, want ErrCapacity", err)
	}
	if err := m.Resolve("d1", "allow", SourceContext); err != nil {
		t.Fatalf("original hold was evicted or lost: %v", err)
	}
}

func TestManagerAdmissionRejectionsAreJournaled(t *testing.T) {
	tests := []struct {
		name        string
		wantErr     error
		wantSource  string
		wantDeferID string
		reject      func(t *testing.T, m *Manager, base HeldAction) error
	}{
		{
			name:        "capacity",
			wantErr:     ErrCapacity,
			wantSource:  SourceCapacity,
			wantDeferID: "d2",
			reject: func(t *testing.T, m *Manager, base HeldAction) error {
				t.Helper()
				if err := m.Hold(base); err != nil {
					t.Fatalf("first Hold: %v", err)
				}
				base.DeferID = "d2"
				base.ActionID = "d2"
				return m.Hold(base)
			},
		},
		{
			name:        "duplicate_defer_id",
			wantSource:  SourceDuplicateDeferID,
			wantDeferID: "d1",
			reject: func(t *testing.T, m *Manager, base HeldAction) error {
				t.Helper()
				if err := m.Hold(base); err != nil {
					t.Fatalf("first Hold: %v", err)
				}
				return m.Hold(base)
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "deferred-actions.jsonl")
			m := NewManager(Config{
				Enabled:              true,
				Timeout:              time.Hour,
				MaxPending:           1,
				MaxPendingPerSession: 1,
				MaxPendingBytes:      1024,
				JournalPath:          path,
			})
			base := HeldAction{
				DeferID:   "d1",
				ActionID:  "d1",
				Target:    "tool",
				Surface:   SurfaceMCPStdio,
				Method:    "tools/call",
				Reason:    "defer test",
				SizeBytes: 1,
				Authority: AuthoritySnapshot{SessionID: "s1", SessionIDOriginal: "s1"},
				Resolve:   func(Resolution) {},
			}
			err := tc.reject(t, m, base)
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("Hold error = %v, want %v", err, tc.wantErr)
				}
			} else if err == nil || !strings.Contains(err.Error(), "already exists") {
				t.Fatalf("Hold error = %v, want duplicate error", err)
			}
			entries := readJournalEntries(t, path)
			gotDenials := 0
			heldEntries := 0
			for _, entry := range entries {
				if entry.DeferID != tc.wantDeferID {
					continue
				}
				switch entry.State {
				case StateAdmissionRejected:
					if entry.Source != tc.wantSource {
						t.Fatalf("admission rejection has wrong source: %+v", entry)
					}
					gotDenials++
					if entry.Target != base.Target || entry.Method != base.Method || entry.Surface != base.Surface {
						t.Fatalf("rejection journal entry lost action fields: %+v", entry)
					}
				case StateHeld:
					heldEntries++
				case StateResolvedAllow, StateResolvedBlock, StateResolvedStepUp:
					t.Fatalf("rejected id %q must not have a resolved lifecycle entry: %+v", tc.wantDeferID, entry)
				default:
					t.Fatalf("unexpected journal state for id %q: %+v", tc.wantDeferID, entry)
				}
			}
			if gotDenials != 1 {
				t.Fatalf("admission-rejected entries for id %q = %d, want 1; entries=%+v", tc.wantDeferID, gotDenials, entries)
			}
			// The duplicate case's rejected id is a live hold (one StateHeld);
			// the capacity case's id was never held (zero).
			wantHeld := 0
			if tc.wantSource == SourceDuplicateDeferID {
				wantHeld = 1
			}
			if heldEntries != wantHeld {
				t.Fatalf("StateHeld entries for id %q = %d, want %d", tc.wantDeferID, heldEntries, wantHeld)
			}
		})
	}
}

func TestManagerCapacityRejectsOverflowSize(t *testing.T) {
	m := NewManager(Config{
		Enabled:              true,
		Timeout:              time.Second,
		MaxPending:           4,
		MaxPendingPerSession: 4,
		MaxPendingBytes:      8,
	})
	if err := m.Hold(HeldAction{
		DeferID:   "huge",
		ActionID:  "huge",
		Target:    "tool",
		SizeBytes: 9,
		Authority: AuthoritySnapshot{SessionID: "s1", SessionIDOriginal: "s1"},
		Resolve:   func(Resolution) {},
	}); !errors.Is(err, ErrCapacity) {
		t.Fatalf("Hold oversized error = %v, want ErrCapacity", err)
	}
}

func TestValidateActionRejectsUnsupportedSurface(t *testing.T) {
	err := ValidateAction(SurfaceFetch, config.ActionDefer)
	if err == nil {
		t.Fatal("ValidateAction(fetch, defer) succeeded, want error")
	}
	if !strings.Contains(err.Error(), "defer is not yet supported on fetch:") {
		t.Fatalf("error = %q, want registry rejection wording", err.Error())
	}
	if err := ValidateAction(SurfaceMCPStdio, config.ActionDefer); err != nil {
		t.Fatalf("ValidateAction(mcp_stdio, defer) = %v", err)
	}
}

func TestSurfaceRegistryUnknownAndCopy(t *testing.T) {
	support := LookupSurface("new_surface")
	if support.Status != StatusNotYetSupported || !strings.Contains(support.RejectReason, "not registered") {
		t.Fatalf("unknown surface support = %+v", support)
	}
	first := SupportedSurfaces()
	if len(first) == 0 {
		t.Fatal("SupportedSurfaces returned no entries")
	}
	first[0].Surface = "mutated"
	second := SupportedSurfaces()
	if second[0].Surface == "mutated" {
		t.Fatal("SupportedSurfaces returned shared backing storage")
	}
	if err := ValidateAction(SurfaceFetch, config.ActionAllow); err != nil {
		t.Fatalf("ValidateAction non-defer = %v", err)
	}
}

func TestPolicyStringHelpers(t *testing.T) {
	policy := ResolutionPolicy{
		Timeout:              2 * time.Second,
		MaxPending:           3,
		MaxPendingPerSession: 2,
		MaxPendingBytes:      512,
		MaxCascadeDepth:      4,
	}
	got := policy.String()
	for _, want := range []string{`"max_pending":3`, `"max_pending_per_session":2`, `"max_pending_bytes":512`, `"max_cascade_depth":4`} {
		if !strings.Contains(got, want) {
			t.Fatalf("ResolutionPolicy.String() = %q, want %s", got, want)
		}
	}
	receiptPolicy := ReceiptPolicyString(policy, config.DeferResolutionPolicy{
		AllowOn:  config.DeferAllowOn{Approval: true},
		StepUpOn: config.DeferStepUpOn{ApprovalRequestsHuman: true},
	})
	for _, want := range []string{"approval", "approval_requests_human"} {
		if !strings.Contains(receiptPolicy, want) {
			t.Fatalf("ReceiptPolicyString() = %q, want %s", receiptPolicy, want)
		}
	}
	withCascade := ReceiptPolicyStringFor(ReceiptPolicyOptions{
		Bounds: policy,
		Cascade: &ReceiptCascade{
			ParentDeferID: "parent",
			CascadeDepth:  2,
			Linkage:       LinkageSessionPendingAncestor,
		},
	})
	var parsed ReceiptPolicy
	if err := json.Unmarshal([]byte(withCascade), &parsed); err != nil {
		t.Fatalf("ReceiptPolicyStringFor cascade JSON: %v", err)
	}
	if parsed.Cascade == nil || parsed.Cascade.ParentDeferID != "parent" || parsed.Cascade.CascadeDepth != 2 || parsed.Cascade.Linkage != LinkageSessionPendingAncestor {
		t.Fatalf("parsed cascade policy = %+v", parsed.Cascade)
	}
}

func TestManagerDefaultsNilHelpersAndValidation(t *testing.T) {
	m := NewManager(Config{})
	policy := m.Policy()
	if policy.Timeout != DefaultTimeoutSeconds*time.Second ||
		policy.MaxPending != DefaultMaxPending ||
		policy.MaxPendingPerSession != DefaultMaxPendingSession ||
		policy.MaxPendingBytes != DefaultMaxPendingBytes ||
		policy.MaxCascadeDepth != DefaultMaxCascadeDepth {
		t.Fatalf("default policy = %+v", policy)
	}
	if m.Enabled() {
		t.Fatal("zero config manager should be disabled")
	}
	if err := m.Hold(HeldAction{}); !errors.Is(err, ErrDisabled) {
		t.Fatalf("disabled Hold error = %v, want ErrDisabled", err)
	}

	var nilManager *Manager
	if nilManager.Enabled() {
		t.Fatal("nil manager enabled")
	}
	if got := nilManager.Policy(); got != (ResolutionPolicy{}) {
		t.Fatalf("nil Policy = %+v, want zero", got)
	}
	if got := nilManager.JournalPath(); got != "" {
		t.Fatalf("nil JournalPath = %q, want empty", got)
	}
	if got := nilManager.Snapshot(); got != nil {
		t.Fatalf("nil Snapshot = %+v, want nil", got)
	}
	if _, ok := nilManager.Held("missing"); ok {
		t.Fatal("nil Held returned ok")
	}
	nilManager.ResolveAll(config.ActionBlock, SourceCancel)
	nilManager.ResolveToolInventory("sess", config.ActionBlock)
	nilManager.ResolvePolicyReload(func(HeldAction) (string, error) { return config.ActionBlock, nil })
	if err := nilManager.RecordRestartRecovery(HeldAction{}); !errors.Is(err, ErrDisabled) {
		t.Fatalf("nil RecordRestartRecovery = %v, want ErrDisabled", err)
	}
	if err := nilManager.Resolve("missing", "", ""); !errors.Is(err, ErrDisabled) {
		t.Fatalf("nil Resolve = %v, want ErrDisabled", err)
	}
}

func TestManagerHoldValidationAndSnapshotCopies(t *testing.T) {
	m := NewManager(Config{Enabled: true, Timeout: time.Hour})
	base := HeldAction{
		DeferID:   "d1",
		ActionID:  "d1",
		Target:    "tool",
		SizeBytes: -10,
		Payload:   []byte("payload"),
		Authority: AuthoritySnapshot{SessionID: "s1", SessionIDOriginal: "orig"},
		Resolve:   func(Resolution) {},
	}
	missingID := base
	missingID.DeferID = ""
	if err := m.Hold(missingID); err == nil || !strings.Contains(err.Error(), "defer_id is required") {
		t.Fatalf("missing id Hold error = %v", err)
	}
	missingResolve := base
	missingResolve.Resolve = nil
	if err := m.Hold(missingResolve); err == nil || !strings.Contains(err.Error(), "resolve callback is required") {
		t.Fatalf("missing resolve Hold error = %v", err)
	}
	resolved := false
	base.ResolveWithReleaseRefusal = func(Resolution, func(string) Resolution) { resolved = true }
	if err := m.Hold(base); err != nil {
		t.Fatalf("Hold valid returned error: %v", err)
	}
	if err := m.Hold(base); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("duplicate Hold error = %v", err)
	}
	held, ok := m.Held("d1")
	if !ok {
		t.Fatal("Held(d1) returned false")
	}
	if held.SizeBytes != 0 {
		t.Fatalf("negative SizeBytes normalized to %d, want 0", held.SizeBytes)
	}
	if held.Resolve != nil || held.ResolveWithReleaseRefusal != nil {
		t.Fatal("Held returned a live resolution callback")
	}
	if snapshot := m.Snapshot(); len(snapshot) != 1 || snapshot[0].Resolve != nil || snapshot[0].ResolveWithReleaseRefusal != nil {
		t.Fatal("Snapshot did not return a hold with its resolution callbacks cleared")
	}
	held.Payload[0] = 'X'
	again, ok := m.Held("d1")
	if !ok || string(again.Payload) != "payload" {
		t.Fatalf("Held returned shared payload or missing hold: %+v ok=%v", again, ok)
	}
	if _, ok := m.Held("missing"); ok {
		t.Fatal("Held(missing) returned true")
	}
	if err := m.Resolve("d1", "", ""); err != nil {
		t.Fatalf("Resolve default returned error: %v", err)
	}
	if !resolved {
		t.Fatal("manager did not invoke the stored resolution callback")
	}
	if _, ok := m.Held("d1"); ok {
		t.Fatal("Held returned true after resolve")
	}
}

func TestResolveApprovalRequiresAffirmativePolicy(t *testing.T) {
	ch := make(chan Resolution, 1)
	m := NewManager(Config{Enabled: true, Timeout: time.Second})
	err := m.Hold(HeldAction{
		DeferID:   "d1",
		ActionID:  "d1",
		Target:    "tool",
		SizeBytes: 1,
		Authority: AuthoritySnapshot{SessionID: "s1", SessionIDOriginal: "orig"},
		RulePolicy: config.DeferResolutionPolicy{
			AllowOn: config.DeferAllowOn{PolicyPermits: true},
		},
		Resolve: func(res Resolution) { ch <- res },
	})
	if err != nil {
		t.Fatalf("Hold returned error: %v", err)
	}
	if err := m.ResolveApproval("d1", config.ActionAllow); err != nil {
		t.Fatalf("ResolveApproval returned error: %v", err)
	}
	got := <-ch
	if got.FinalDecision != config.ActionBlock || got.ResolutionSource != SourceApproval {
		t.Fatalf("approval without allow_on.approval resolved %+v, want block approval", got)
	}
}

func TestResolveApprovalAllowsConfiguredStepUp(t *testing.T) {
	ch := make(chan Resolution, 1)
	m := NewManager(Config{Enabled: true, Timeout: time.Second})
	err := m.Hold(HeldAction{
		DeferID:   "d1",
		ActionID:  "d1",
		Target:    "tool",
		SizeBytes: 1,
		Authority: AuthoritySnapshot{SessionID: "s1", SessionIDOriginal: "orig"},
		RulePolicy: config.DeferResolutionPolicy{
			StepUpOn: config.DeferStepUpOn{ApprovalRequestsHuman: true},
		},
		Resolve: func(res Resolution) { ch <- res },
	})
	if err != nil {
		t.Fatalf("Hold returned error: %v", err)
	}
	if err := m.ResolveApproval("d1", config.ActionAsk); err != nil {
		t.Fatalf("ResolveApproval returned error: %v", err)
	}
	got := <-ch
	if got.FinalDecision != config.ActionAsk || got.ResolutionSource != SourceApproval {
		t.Fatalf("approval step-up resolved %+v, want ask approval", got)
	}
}

func TestResolvePolicyReloadAllowBlockAndStillHeld(t *testing.T) {
	m := NewManager(Config{Enabled: true, Timeout: time.Hour})
	resolved := make(chan Resolution, 3)
	for _, action := range []HeldAction{
		{
			DeferID:   "allow",
			ActionID:  "allow",
			Target:    "tool",
			SizeBytes: 1,
			Authority: AuthoritySnapshot{SessionID: "s1", SessionIDOriginal: "orig"},
			RulePolicy: config.DeferResolutionPolicy{
				AllowOn: config.DeferAllowOn{PolicyPermits: true},
			},
		},
		{
			DeferID:   "block",
			ActionID:  "block",
			Target:    "tool",
			SizeBytes: 1,
			Authority: AuthoritySnapshot{SessionID: "s2", SessionIDOriginal: "orig"},
		},
		{
			DeferID:   "still-held",
			ActionID:  "still-held",
			Target:    "tool",
			SizeBytes: 1,
			Authority: AuthoritySnapshot{SessionID: "s3", SessionIDOriginal: "orig"},
			RulePolicy: config.DeferResolutionPolicy{
				AllowOn: config.DeferAllowOn{PolicyPermits: true},
			},
		},
	} {
		action := action
		action.Resolve = func(res Resolution) { resolved <- res }
		if err := m.Hold(action); err != nil {
			t.Fatalf("Hold(%s) returned error: %v", action.DeferID, err)
		}
	}

	m.ResolvePolicyReload(func(held HeldAction) (string, error) {
		switch held.DeferID {
		case "allow":
			return config.ActionAllow, nil
		case "block":
			return config.ActionBlock, nil
		case "still-held":
			return config.ActionDefer, nil
		default:
			return config.ActionBlock, nil
		}
	})

	got := map[string]Resolution{}
	for i := 0; i < 2; i++ {
		res := <-resolved
		got[res.DeferID] = res
	}
	if got["allow"].FinalDecision != config.ActionAllow || got["allow"].ResolutionSource != SourcePolicyReload {
		t.Fatalf("allow reload resolution = %+v", got["allow"])
	}
	if got["block"].FinalDecision != config.ActionBlock || got["block"].ResolutionSource != SourcePolicyReload {
		t.Fatalf("block reload resolution = %+v", got["block"])
	}
	if err := m.Resolve("still-held", config.ActionBlock, SourceTimeout); err != nil {
		t.Fatalf("defer reload result did not remain held: %v", err)
	}
}

func TestResolvePolicyReloadErrorBlocks(t *testing.T) {
	ch := make(chan Resolution, 1)
	m := NewManager(Config{Enabled: true, Timeout: time.Hour})
	if err := m.Hold(HeldAction{
		DeferID:   "d1",
		ActionID:  "d1",
		Target:    "tool",
		SizeBytes: 1,
		Authority: AuthoritySnapshot{SessionID: "s1", SessionIDOriginal: "orig"},
		Resolve:   func(res Resolution) { ch <- res },
	}); err != nil {
		t.Fatalf("Hold returned error: %v", err)
	}
	m.ResolvePolicyReload(func(HeldAction) (string, error) {
		return "", errors.New("parse failed")
	})
	got := <-ch
	if got.FinalDecision != config.ActionBlock || got.ResolutionSource != SourcePolicyReload {
		t.Fatalf("reload error resolved %+v, want block policy_reload", got)
	}
}

func TestManagerDerivesSessionPendingAncestorLinkage(t *testing.T) {
	tests := []struct {
		name      string
		session   string
		wantChain bool
	}{
		{name: "named session", session: "s1", wantChain: true},
		// An empty session ID is not an identity: unrelated session-less
		// flows must never be linked into one ancestry chain.
		{name: "empty session stays unlinked", session: "", wantChain: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := NewManager(Config{Enabled: true, Timeout: time.Hour, MaxPending: 8, MaxPendingPerSession: 8, MaxCascadeDepth: 8})
			for i, id := range []string{"a", "b", "c"} {
				if err := m.Hold(HeldAction{
					DeferID:   id,
					ActionID:  id,
					Target:    "tool",
					SizeBytes: 1,
					Authority: AuthoritySnapshot{SessionID: tt.session, SessionIDOriginal: tt.session},
					Resolve:   func(Resolution) {},
				}); err != nil {
					t.Fatalf("Hold(%s): %v", id, err)
				}
				held, ok := m.Held(id)
				if !ok {
					t.Fatalf("Held(%s) missing", id)
				}
				wantDepth := 1
				if tt.wantChain {
					wantDepth = i + 1
				}
				if held.CascadeDepth != wantDepth || held.Linkage != LinkageSessionPendingAncestor {
					t.Fatalf("Held(%s) depth/linkage = %d/%q, want depth %d", id, held.CascadeDepth, held.Linkage, wantDepth)
				}
			}
			b, _ := m.Held("b")
			c, _ := m.Held("c")
			if tt.wantChain {
				if b.ParentDeferID != "a" || c.ParentDeferID != "b" {
					t.Fatalf("parents b=%q c=%q, want a/b", b.ParentDeferID, c.ParentDeferID)
				}
			} else if b.ParentDeferID != "" || c.ParentDeferID != "" {
				t.Fatalf("session-less holds linked: b parent=%q c parent=%q, want none", b.ParentDeferID, c.ParentDeferID)
			}
		})
	}
}

func TestManagerEmptySessionDenialDoesNotCascadeToStrangers(t *testing.T) {
	m := NewManager(Config{Enabled: true, Timeout: time.Hour, MaxPending: 8, MaxPendingPerSession: 8, MaxCascadeDepth: 8})
	resolved := make(chan Resolution, 2)
	for _, id := range []string{"a", "b"} {
		if err := m.Hold(HeldAction{
			DeferID:   id,
			ActionID:  id,
			Target:    "tool",
			SizeBytes: 1,
			Authority: AuthoritySnapshot{},
			Resolve:   func(res Resolution) { resolved <- res },
		}); err != nil {
			t.Fatalf("Hold(%s): %v", id, err)
		}
	}
	if err := m.Resolve("a", config.ActionBlock, SourceApproval); err != nil {
		t.Fatalf("Resolve(a): %v", err)
	}
	got := <-resolved
	if got.DeferID != "a" {
		t.Fatalf("resolved %q first, want a", got.DeferID)
	}
	if _, ok := m.Held("b"); !ok {
		t.Fatal("unrelated session-less hold b was cascade-resolved by a's denial")
	}
	select {
	case res := <-resolved:
		t.Fatalf("unexpected cascade resolution %+v for unrelated hold", res)
	default:
	}
}

func TestManagerLinkageResetAndCrossSessionIsolation(t *testing.T) {
	m := NewManager(Config{Enabled: true, Timeout: time.Hour, MaxPending: 8, MaxPendingPerSession: 8, MaxCascadeDepth: 8})
	resolved := make(chan Resolution, 4)
	hold := func(id, session string) {
		t.Helper()
		if err := m.Hold(HeldAction{
			DeferID:   id,
			ActionID:  id,
			Target:    "tool",
			SizeBytes: 1,
			Authority: AuthoritySnapshot{SessionID: session, SessionIDOriginal: session},
			Resolve:   func(res Resolution) { resolved <- res },
		}); err != nil {
			t.Fatalf("Hold(%s): %v", id, err)
		}
	}
	hold("a", "s1")
	hold("b", "s2")
	b, _ := m.Held("b")
	if b.ParentDeferID != "" || b.CascadeDepth != 1 {
		t.Fatalf("cross-session hold linked: %+v", b)
	}
	if err := m.Resolve("a", config.ActionAllow, SourceApproval); err != nil {
		t.Fatalf("Resolve(a): %v", err)
	}
	<-resolved
	hold("c", "s1")
	c, _ := m.Held("c")
	if c.ParentDeferID != "" || c.CascadeDepth != 1 {
		t.Fatalf("reset hold = %+v, want root depth 1", c)
	}
}

func TestManagerCascadeLimitDenialJournal(t *testing.T) {
	tests := []struct {
		name             string
		breakJournalPath bool
		wantJournalEntry bool
	}{
		{
			name:             "journals terminal denial once",
			wantJournalEntry: true,
		},
		{
			name:             "journal write failure preserves denial",
			breakJournalPath: true,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "deferred-actions.jsonl")
			var warnings strings.Builder
			m := NewManager(Config{
				Enabled:              true,
				Timeout:              time.Hour,
				MaxPending:           8,
				MaxPendingPerSession: 8,
				MaxCascadeDepth:      2,
				JournalPath:          path,
				Warningf: func(format string, args ...any) {
					_, _ = fmt.Fprintf(&warnings, format, args...)
				},
			})
			for _, id := range []string{"a", "b"} {
				if err := m.Hold(HeldAction{
					DeferID:   id,
					ActionID:  id,
					Target:    "tool",
					Surface:   SurfaceMCPStdio,
					Method:    "tools/call",
					Reason:    "defer test",
					SizeBytes: 1,
					Authority: AuthoritySnapshot{SessionID: "s1", SessionIDOriginal: "s1"},
					Resolve:   func(Resolution) {},
				}); err != nil {
					t.Fatalf("Hold(%s): %v", id, err)
				}
			}
			if tc.breakJournalPath {
				m.cfg.JournalPath = t.TempDir()
			}
			err := m.Hold(HeldAction{
				DeferID:   "c",
				ActionID:  "c",
				Target:    "tool",
				Surface:   SurfaceMCPStdio,
				Method:    "tools/call",
				Reason:    "defer test",
				SizeBytes: 1,
				Authority: AuthoritySnapshot{SessionID: "s1", SessionIDOriginal: "s1"},
				Resolve:   func(Resolution) {},
			})
			var limitErr *CascadeLimitError
			if !errors.Is(err, ErrCascadeLimit) || !errors.As(err, &limitErr) {
				t.Fatalf("Hold(c) error = %v, want CascadeLimitError", err)
			}
			if limitErr.Depth != 3 || limitErr.Limit != 2 || limitErr.ParentDeferID != "b" {
				t.Fatalf("limit error = %+v", limitErr)
			}
			if HoldFailureSource(err) != SourceCascadeLimit {
				t.Fatalf("HoldFailureSource = %q, want cascade_limit", HoldFailureSource(err))
			}
			if _, ok := m.Held("c"); ok {
				t.Fatal("limit-denied action was held")
			}
			pending, journalErr := PendingJournal(path)
			if journalErr != nil {
				t.Fatalf("PendingJournal: %v", journalErr)
			}
			if len(pending) != 2 {
				t.Fatalf("pending journal count = %d, want 2", len(pending))
			}
			entries := readJournalEntries(t, path)
			gotDenials := 0
			for _, entry := range entries {
				if entry.DeferID != "c" {
					continue
				}
				if entry.State == StateHeld {
					t.Fatalf("limit-denied action has held journal entry: %+v", entry)
				}
				if entry.State == StateAdmissionRejected && entry.Source == SourceCascadeLimit {
					gotDenials++
					if entry.ParentDeferID != "b" || entry.CascadeDepth != 3 || entry.Linkage != LinkageSessionPendingAncestor {
						t.Fatalf("cascade-limit journal entry = %+v", entry)
					}
				}
			}
			if tc.wantJournalEntry && gotDenials != 1 {
				t.Fatalf("cascade-limit denial journal entries = %d, want 1; entries=%+v", gotDenials, entries)
			}
			if !tc.wantJournalEntry && gotDenials != 0 {
				t.Fatalf("cascade-limit denial journal entries after write failure = %d, want 0", gotDenials)
			}
			if tc.breakJournalPath {
				gotWarning := warnings.String()
				for _, want := range []string{"event=deferred_journal_write_failed", "audit_gap=true", "source=cascade_limit", "defer_id=c", "parent_defer_id=b", "cascade_depth=3"} {
					if !strings.Contains(gotWarning, want) {
						t.Fatalf("warning %q missing %q", gotWarning, want)
					}
				}
			} else if warnings.String() != "" {
				t.Fatalf("unexpected warning on successful journal write: %q", warnings.String())
			}
		})
	}
}

func TestManagerResolveJournalFailureFailsClosed(t *testing.T) {
	tests := []struct {
		name             string
		breakJournalPath bool
		wantDecision     string
		wantSource       string
		wantPending      int
	}{
		{
			name:         "terminal_allow_is_journaled",
			wantDecision: config.ActionAllow,
			wantSource:   SourceApproval,
			wantPending:  0,
		},
		{
			name:             "terminal_allow_with_unavailable_journal_blocks",
			breakJournalPath: true,
			wantDecision:     config.ActionBlock,
			wantSource:       SourceCancel,
			wantPending:      1,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			journalPath := filepath.Join(t.TempDir(), "deferred-actions.jsonl")
			resolved := make(chan Resolution, 2)
			m := NewManager(Config{
				Enabled:              true,
				Timeout:              time.Hour,
				MaxPending:           4,
				MaxPendingPerSession: 4,
				MaxPendingBytes:      1024,
				JournalPath:          journalPath,
			})
			t.Cleanup(func() { m.ResolveAll(config.ActionBlock, SourceCancel) })
			held := HeldAction{
				DeferID:   "held-action",
				ActionID:  "action-1",
				Target:    "tool",
				Surface:   SurfaceMCPStdio,
				Method:    "tools/call",
				Reason:    "awaiting approval",
				SizeBytes: 1,
				Authority: AuthoritySnapshot{SessionID: "session-1", SessionIDOriginal: "session-1"},
				Resolve:   func(res Resolution) { resolved <- res },
			}
			if err := m.Hold(held); err != nil {
				t.Fatalf("Hold: %v", err)
			}

			if tc.breakJournalPath {
				// A directory cannot be opened for append. Keep the earlier valid
				// journal path intact so recovery observes its held entry.
				m.cfg.JournalPath = t.TempDir()
			}
			if err := m.Resolve(held.DeferID, config.ActionAllow, SourceApproval); err != nil {
				t.Fatalf("Resolve: %v", err)
			}

			got := waitResolution(t, resolved)
			if got.FinalDecision != tc.wantDecision || got.ResolutionSource != tc.wantSource {
				t.Fatalf("resolution = (%q, %q), want (%q, %q)", got.FinalDecision, got.ResolutionSource, tc.wantDecision, tc.wantSource)
			}
			if _, ok := m.Held(held.DeferID); ok {
				t.Fatal("resolved hold remained live")
			}
			if pending := m.Snapshot(); len(pending) != 0 {
				t.Fatalf("pending holds = %+v, want none", pending)
			}
			select {
			case duplicate := <-resolved:
				t.Fatalf("duplicate resolution delivered: %+v", duplicate)
			default:
			}

			pending, err := PendingJournal(journalPath)
			if err != nil {
				t.Fatalf("PendingJournal: %v", err)
			}
			if len(pending) != tc.wantPending {
				t.Fatalf("recovery pending holds = %+v, want %d", pending, tc.wantPending)
			}
			if tc.wantPending == 1 && (pending[0].DeferID != held.DeferID || pending[0].ActionID != held.ActionID) {
				t.Fatalf("recovery hold = %+v, want original held action", pending[0])
			}
			entries := readJournalEntries(t, journalPath)
			if tc.breakJournalPath {
				if len(entries) != 1 || entries[0].State != StateHeld {
					t.Fatalf("journal after failed terminal write = %+v, want original held entry only", entries)
				}
				recovery := NewManager(Config{Enabled: true, JournalPath: journalPath})
				if err := recovery.RecordRestartRecovery(pending[0]); err != nil {
					t.Fatalf("RecordRestartRecovery: %v", err)
				}
				pending, err = PendingJournal(journalPath)
				if err != nil {
					t.Fatalf("PendingJournal after restart recovery: %v", err)
				}
				if len(pending) != 0 {
					t.Fatalf("recovery pending holds after restart recovery = %+v, want none", pending)
				}
				entries = readJournalEntries(t, journalPath)
				if len(entries) != 2 || entries[1].State != StateResolvedBlock || entries[1].Source != SourceRestartRecovery {
					t.Fatalf("journal after restart recovery = %+v, want held then resolved_block recovery", entries)
				}
				return
			}
			if len(entries) != 3 ||
				entries[1].State != StateHeld || !entries[1].ReleasePending || entries[1].Source != SourceApproval ||
				entries[2].State != StateResolvedAllow || entries[2].Source != SourceApproval {
				t.Fatalf("journal after allow = %+v, want held, release-pending held, then resolved_allow approval", entries)
			}
		})
	}
}

func readJournalEntries(t *testing.T, path string) []journalEntry {
	t.Helper()
	data, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		t.Fatalf("ReadFile journal: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	entries := make([]journalEntry, 0, len(lines))
	for _, line := range lines {
		if line == "" {
			continue
		}
		var entry journalEntry
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			t.Fatalf("Unmarshal journal line %q: %v", line, err)
		}
		entries = append(entries, entry)
	}
	return entries
}

func TestManagerSequentialRatchetBoundedByCascadeDepth(t *testing.T) {
	m := NewManager(Config{Enabled: true, Timeout: time.Hour, MaxPending: 8, MaxPendingPerSession: 2, MaxCascadeDepth: 3})
	resolved := make(chan Resolution, 3)
	hold := func(id string) error {
		return m.Hold(HeldAction{
			DeferID:   id,
			ActionID:  id,
			Target:    "tool",
			SizeBytes: 1,
			Authority: AuthoritySnapshot{SessionID: "s1", SessionIDOriginal: "s1"},
			Resolve:   func(res Resolution) { resolved <- res },
		})
	}
	for _, id := range []string{"a", "b"} {
		if err := hold(id); err != nil {
			t.Fatalf("Hold(%s): %v", id, err)
		}
	}
	if err := m.Resolve("a", config.ActionAllow, SourceApproval); err != nil {
		t.Fatalf("Resolve(a): %v", err)
	}
	<-resolved
	if err := hold("c"); err != nil {
		t.Fatalf("Hold(c): %v", err)
	}
	if err := m.Resolve("b", config.ActionAllow, SourceApproval); err != nil {
		t.Fatalf("Resolve(b): %v", err)
	}
	<-resolved
	err := hold("d")
	if !errors.Is(err, ErrCascadeLimit) {
		t.Fatalf("Hold(d) error = %v, want ErrCascadeLimit", err)
	}
	if got := len(m.Snapshot()); got != 1 {
		t.Fatalf("pending count = %d, want 1", got)
	}
}

func TestManagerDefaultBurstCompatUsesSessionCapacityBeforeCascadeLimit(t *testing.T) {
	m := NewManager(Config{Enabled: true, Timeout: time.Hour})
	for i := 0; i < DefaultMaxPendingSession; i++ {
		id := fmt.Sprintf("d%d", i)
		if err := m.Hold(HeldAction{
			DeferID:   id,
			ActionID:  id,
			Target:    "tool",
			SizeBytes: 1,
			Authority: AuthoritySnapshot{SessionID: "s1", SessionIDOriginal: "s1"},
			Resolve:   func(Resolution) {},
		}); err != nil {
			t.Fatalf("Hold(%s): %v", id, err)
		}
	}
	err := m.Hold(HeldAction{
		DeferID:   "overflow",
		ActionID:  "overflow",
		Target:    "tool",
		SizeBytes: 1,
		Authority: AuthoritySnapshot{SessionID: "s1", SessionIDOriginal: "s1"},
		Resolve:   func(Resolution) {},
	})
	if !errors.Is(err, ErrCapacity) || errors.Is(err, ErrCascadeLimit) {
		t.Fatalf("overflow error = %v, want capacity only", err)
	}
	if HoldFailureSource(err) != SourceCapacity {
		t.Fatalf("HoldFailureSource = %q, want capacity", HoldFailureSource(err))
	}
}

func TestManagerCascadeBlockDescendantsAndAllowDoesNotPropagate(t *testing.T) {
	t.Run("block cascades descendants", func(t *testing.T) {
		m := NewManager(Config{Enabled: true, Timeout: time.Hour, MaxPending: 8, MaxPendingPerSession: 8, MaxCascadeDepth: 8})
		resolved := make(chan Resolution, 3)
		for _, id := range []string{"a", "b", "c"} {
			if err := m.Hold(HeldAction{
				DeferID:   id,
				ActionID:  id,
				Target:    "tool",
				SizeBytes: 1,
				Authority: AuthoritySnapshot{SessionID: "s1", SessionIDOriginal: "s1"},
				Resolve:   func(res Resolution) { resolved <- res },
			}); err != nil {
				t.Fatalf("Hold(%s): %v", id, err)
			}
		}
		if err := m.Resolve("a", config.ActionBlock, SourceApproval); err != nil {
			t.Fatalf("Resolve(a): %v", err)
		}
		got := map[string]Resolution{}
		for i := 0; i < 3; i++ {
			res := <-resolved
			got[res.DeferID] = res
		}
		if got["a"].ResolutionSource != SourceApproval {
			t.Fatalf("parent source = %q, want approval", got["a"].ResolutionSource)
		}
		for _, id := range []string{"b", "c"} {
			if got[id].FinalDecision != config.ActionBlock || got[id].ResolutionSource != SourceCascade {
				t.Fatalf("%s resolution = %+v, want block cascade", id, got[id])
			}
			if got[id].CascadeDepth == 0 || got[id].Linkage != LinkageSessionPendingAncestor {
				t.Fatalf("%s linkage fields missing: %+v", id, got[id])
			}
		}
	})

	t.Run("allow leaves child held", func(t *testing.T) {
		m := NewManager(Config{Enabled: true, Timeout: time.Hour, MaxPending: 4, MaxPendingPerSession: 4, MaxCascadeDepth: 4})
		resolved := make(chan Resolution, 2)
		for _, id := range []string{"a", "b"} {
			if err := m.Hold(HeldAction{
				DeferID:   id,
				ActionID:  id,
				Target:    "tool",
				SizeBytes: 1,
				Authority: AuthoritySnapshot{SessionID: "s1", SessionIDOriginal: "s1"},
				Resolve:   func(res Resolution) { resolved <- res },
			}); err != nil {
				t.Fatalf("Hold(%s): %v", id, err)
			}
		}
		if err := m.Resolve("a", config.ActionAllow, SourceApproval); err != nil {
			t.Fatalf("Resolve(a): %v", err)
		}
		if got := <-resolved; got.DeferID != "a" || got.FinalDecision != config.ActionAllow {
			t.Fatalf("parent resolution = %+v", got)
		}
		if _, ok := m.Held("b"); !ok {
			t.Fatal("child was resolved by parent allow")
		}
		if err := m.Resolve("b", config.ActionAllow, SourceApproval); err != nil {
			t.Fatalf("Resolve(b): %v", err)
		}
		if got := <-resolved; got.DeferID != "b" || got.FinalDecision != config.ActionAllow || got.ResolutionSource != SourceApproval {
			t.Fatalf("child resolution = %+v", got)
		}
	})
}

func TestManagerParentBlockCallbackCannotAllowChildBeforeCascade(t *testing.T) {
	m := NewManager(Config{Enabled: true, Timeout: time.Hour, MaxPending: 4, MaxPendingPerSession: 4, MaxCascadeDepth: 4})
	resolved := make(chan Resolution, 2)
	if err := m.Hold(HeldAction{
		DeferID:   "a",
		ActionID:  "a",
		Target:    "tool",
		SizeBytes: 1,
		Authority: AuthoritySnapshot{SessionID: "s1", SessionIDOriginal: "s1"},
		Resolve: func(res Resolution) {
			if err := m.Resolve("b", config.ActionAllow, SourceApproval); err != nil && !errors.Is(err, ErrNotFound) {
				t.Errorf("Resolve(b allow) from parent callback: %v", err)
			}
			resolved <- res
		},
	}); err != nil {
		t.Fatalf("Hold(a): %v", err)
	}
	if err := m.Hold(HeldAction{
		DeferID:   "b",
		ActionID:  "b",
		Target:    "tool",
		SizeBytes: 1,
		Authority: AuthoritySnapshot{SessionID: "s1", SessionIDOriginal: "s1"},
		Resolve:   func(res Resolution) { resolved <- res },
	}); err != nil {
		t.Fatalf("Hold(b): %v", err)
	}
	if err := m.Resolve("a", config.ActionBlock, SourceApproval); err != nil {
		t.Fatalf("Resolve(a): %v", err)
	}
	got := map[string]Resolution{}
	for i := 0; i < 2; i++ {
		res := waitResolution(t, resolved)
		got[res.DeferID] = res
	}
	if got["b"].FinalDecision != config.ActionBlock || got["b"].ResolutionSource != SourceCascade {
		t.Fatalf("child resolution = %+v, want fail-closed cascade block", got["b"])
	}
}

func TestManagerTimeoutAndStepUpCascadeBlockChildren(t *testing.T) {
	t.Run("timeout", func(t *testing.T) {
		resolved := make(chan Resolution, 2)
		m := NewManager(Config{Enabled: true, Timeout: time.Hour, MaxPending: 4, MaxPendingPerSession: 4, MaxCascadeDepth: 4})
		for _, id := range []string{"a", "b"} {
			if err := m.Hold(HeldAction{
				DeferID:   id,
				ActionID:  id,
				Target:    "tool",
				SizeBytes: 1,
				Authority: AuthoritySnapshot{SessionID: "s1", SessionIDOriginal: "s1"},
				Resolve:   func(res Resolution) { resolved <- res },
			}); err != nil {
				t.Fatalf("Hold(%s): %v", id, err)
			}
		}
		if err := m.Resolve("a", config.ActionBlock, SourceTimeout); err != nil {
			t.Fatalf("Resolve(a timeout): %v", err)
		}
		got := map[string]Resolution{}
		for i := 0; i < 2; i++ {
			res := waitResolution(t, resolved)
			got[res.DeferID] = res
		}
		if got["a"].ResolutionSource != SourceTimeout || got["b"].ResolutionSource != SourceCascade {
			t.Fatalf("timeout cascade resolutions = %+v", got)
		}
	})

	t.Run("step up", func(t *testing.T) {
		resolved := make(chan Resolution, 2)
		m := NewManager(Config{Enabled: true, Timeout: time.Hour, MaxPending: 4, MaxPendingPerSession: 4, MaxCascadeDepth: 4})
		for _, action := range []HeldAction{
			{
				DeferID:   "a",
				ActionID:  "a",
				Target:    "tool",
				SizeBytes: 1,
				Authority: AuthoritySnapshot{SessionID: "s1", SessionIDOriginal: "s1"},
				RulePolicy: config.DeferResolutionPolicy{
					StepUpOn: config.DeferStepUpOn{ApprovalRequestsHuman: true},
				},
			},
			{
				DeferID:   "b",
				ActionID:  "b",
				Target:    "tool",
				SizeBytes: 1,
				Authority: AuthoritySnapshot{SessionID: "s1", SessionIDOriginal: "s1"},
			},
		} {
			action := action
			action.Resolve = func(res Resolution) { resolved <- res }
			if err := m.Hold(action); err != nil {
				t.Fatalf("Hold(%s): %v", action.DeferID, err)
			}
		}
		if err := m.ResolveApproval("a", config.ActionAsk); err != nil {
			t.Fatalf("ResolveApproval(a): %v", err)
		}
		got := map[string]Resolution{}
		for i := 0; i < 2; i++ {
			res := <-resolved
			got[res.DeferID] = res
		}
		if got["a"].FinalDecision != config.ActionAsk || got["b"].ResolutionSource != SourceCascade {
			t.Fatalf("step-up cascade resolutions = %+v", got)
		}
	})
}

func TestManagerCascadeFixpointCatchesAttachDuringCascade(t *testing.T) {
	m := NewManager(Config{Enabled: true, Timeout: time.Hour, MaxPending: 8, MaxPendingPerSession: 8, MaxCascadeDepth: 8})
	resolved := make(chan Resolution, 4)
	for _, id := range []string{"a", "b", "c"} {
		id := id
		if err := m.Hold(HeldAction{
			DeferID:   id,
			ActionID:  id,
			Target:    "tool",
			SizeBytes: 1,
			Authority: AuthoritySnapshot{SessionID: "s1", SessionIDOriginal: "s1"},
			Resolve: func(res Resolution) {
				if res.DeferID == "b" && res.ResolutionSource == SourceCascade {
					if err := m.Hold(HeldAction{
						DeferID:   "d",
						ActionID:  "d",
						Target:    "tool",
						SizeBytes: 1,
						Authority: AuthoritySnapshot{SessionID: "s1", SessionIDOriginal: "s1"},
						Resolve:   func(res Resolution) { resolved <- res },
					}); err != nil {
						t.Errorf("Hold(d) during cascade: %v", err)
					}
				}
				resolved <- res
			},
		}); err != nil {
			t.Fatalf("Hold(%s): %v", id, err)
		}
	}
	if err := m.Resolve("a", config.ActionBlock, SourceApproval); err != nil {
		t.Fatalf("Resolve(a): %v", err)
	}
	got := map[string]Resolution{}
	for i := 0; i < 4; i++ {
		res := waitResolution(t, resolved)
		got[res.DeferID] = res
	}
	for _, id := range []string{"b", "c", "d"} {
		if got[id].FinalDecision != config.ActionBlock || got[id].ResolutionSource != SourceCascade {
			t.Fatalf("%s resolution = %+v, want cascade block", id, got[id])
		}
	}
	if got["d"].ParentDeferID != "c" || got["d"].CascadeDepth != 4 {
		t.Fatalf("attach-during-cascade child linkage = %+v, want parent c depth 4", got["d"])
	}
	if pending := m.Snapshot(); len(pending) != 0 {
		t.Fatalf("pending after cascade fixpoint = %+v, want none", pending)
	}
}

func TestManagerConcurrentResolveAllAndCascadeResolveExactlyOnce(t *testing.T) {
	for iter := 0; iter < 25; iter++ {
		m := NewManager(Config{Enabled: true, Timeout: time.Hour, MaxPending: 16, MaxPendingPerSession: 16, MaxCascadeDepth: 16})
		resolved := make(chan Resolution, 8)
		for i := 0; i < 8; i++ {
			id := fmt.Sprintf("d%d", i)
			if err := m.Hold(HeldAction{
				DeferID:   id,
				ActionID:  id,
				Target:    "tool",
				SizeBytes: 1,
				Authority: AuthoritySnapshot{SessionID: "s1", SessionIDOriginal: "s1"},
				Resolve:   func(res Resolution) { resolved <- res },
			}); err != nil {
				t.Fatalf("iter %d Hold(%s): %v", iter, id, err)
			}
		}
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			_ = m.Resolve("d0", config.ActionBlock, SourceApproval)
		}()
		go func() {
			defer wg.Done()
			m.ResolveAll(config.ActionBlock, SourceKillSwitch)
		}()
		wg.Wait()

		seen := map[string]Resolution{}
		for i := 0; i < 8; i++ {
			res := waitResolution(t, resolved)
			if _, exists := seen[res.DeferID]; exists {
				t.Fatalf("iter %d duplicate resolution for %s", iter, res.DeferID)
			}
			if res.FinalDecision != config.ActionBlock {
				t.Fatalf("iter %d resolution = %+v, want block", iter, res)
			}
			seen[res.DeferID] = res
		}
		select {
		case extra := <-resolved:
			t.Fatalf("iter %d extra resolution: %+v", iter, extra)
		default:
		}
		if pending := m.Snapshot(); len(pending) != 0 {
			t.Fatalf("iter %d pending after concurrent resolve = %+v, want none", iter, pending)
		}
	}
}

func TestResolveToolInventoryScopesBySession(t *testing.T) {
	m := NewManager(Config{Enabled: true, Timeout: time.Hour, MaxPending: 4, MaxPendingPerSession: 4})
	resolved := make(chan Resolution, 2)
	for _, action := range []HeldAction{
		{
			DeferID:   "matching",
			ActionID:  "matching",
			Target:    "tool",
			SizeBytes: 1,
			Authority: AuthoritySnapshot{SessionID: "mcp_stdio", SessionIDOriginal: "orig-a"},
			RulePolicy: config.DeferResolutionPolicy{
				AllowOn: config.DeferAllowOn{ToolInventoryBaseline: true},
			},
		},
		{
			DeferID:   "other-session",
			ActionID:  "other-session",
			Target:    "tool",
			SizeBytes: 1,
			Authority: AuthoritySnapshot{SessionID: "mcp_http", SessionIDOriginal: "orig-b"},
			RulePolicy: config.DeferResolutionPolicy{
				AllowOn: config.DeferAllowOn{ToolInventoryBaseline: true},
			},
		},
	} {
		action := action
		action.Resolve = func(res Resolution) { resolved <- res }
		if err := m.Hold(action); err != nil {
			t.Fatalf("Hold(%s) returned error: %v", action.DeferID, err)
		}
	}

	m.ResolveToolInventory("mcp_stdio", config.ActionAllow)
	got := <-resolved
	if got.DeferID != "matching" || got.FinalDecision != config.ActionAllow || got.ResolutionSource != SourceToolInventory {
		t.Fatalf("resolution = %+v, want matching allow tool_inventory", got)
	}
	if _, ok := m.Held("other-session"); !ok {
		t.Fatal("other-session hold was resolved by different session inventory")
	}
	select {
	case got := <-resolved:
		t.Fatalf("unexpected cross-session resolution: %+v", got)
	default:
	}
	if err := m.Resolve("other-session", config.ActionBlock, SourceCancel); err != nil {
		t.Fatalf("cleanup Resolve returned error: %v", err)
	}
}

func TestResolveAllKillSwitchBlocksHeldActions(t *testing.T) {
	ch := make(chan Resolution, 2)
	m := NewManager(Config{Enabled: true, Timeout: time.Hour})
	for _, id := range []string{"d1", "d2"} {
		if err := m.Hold(HeldAction{
			DeferID:   id,
			ActionID:  id,
			Target:    "tool",
			SizeBytes: 1,
			Authority: AuthoritySnapshot{SessionID: "s1", SessionIDOriginal: "orig"},
			Resolve:   func(res Resolution) { ch <- res },
		}); err != nil {
			t.Fatalf("Hold(%s) returned error: %v", id, err)
		}
	}
	m.ResolveAll(config.ActionBlock, SourceKillSwitch)
	for i := 0; i < 2; i++ {
		got := <-ch
		if got.FinalDecision != config.ActionBlock {
			t.Fatalf("kill switch resolution = %+v, want block", got)
		}
		if got.ResolutionSource != SourceKillSwitch && got.ResolutionSource != SourceCascade {
			t.Fatalf("kill switch resolution = %+v, want kill_switch or cascade", got)
		}
	}
}

func TestCloseJournalPreventsLateRecovery(t *testing.T) {
	path := filepath.Join(t.TempDir(), "deferred-actions.jsonl")
	m := NewManager(Config{Enabled: true, JournalPath: path})
	m.CloseJournal()
	if err := m.RecordRestartRecovery(HeldAction{DeferID: "late"}); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("late recovery after close: %v", err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("late recovery created a journal: %v", err)
	}
}

func TestRecordRestartRecoveryClearsPendingJournal(t *testing.T) {
	path := t.TempDir() + "/deferred-actions.jsonl"
	m := NewManager(Config{Enabled: true, Timeout: time.Hour, JournalPath: path})
	held := HeldAction{
		DeferID:   "d1",
		ActionID:  "d1",
		Target:    "tool",
		Surface:   SurfaceMCPStdio,
		SizeBytes: 1,
		Authority: AuthoritySnapshot{SessionID: "s1", SessionIDOriginal: "orig"},
		Resolve:   func(Resolution) {},
	}
	if err := m.Hold(held); err != nil {
		t.Fatalf("Hold returned error: %v", err)
	}
	pending, err := PendingJournal(path)
	if err != nil {
		t.Fatalf("PendingJournal returned error: %v", err)
	}
	if len(pending) != 1 {
		t.Fatalf("pending count = %d, want 1", len(pending))
	}
	if err := m.RecordRestartRecovery(pending[0]); err != nil {
		t.Fatalf("RecordRestartRecovery returned error: %v", err)
	}
	pending, err = PendingJournal(path)
	if err != nil {
		t.Fatalf("PendingJournal after recovery returned error: %v", err)
	}
	if len(pending) != 0 {
		t.Fatalf("pending count after recovery = %d, want 0", len(pending))
	}
	_ = m.Resolve("d1", config.ActionBlock, SourceCancel)
}

func TestPendingJournalRoundTripsCascadeFieldsAndPreUpgradeEntries(t *testing.T) {
	t.Run("receipt shard survives held and release pending rows", func(t *testing.T) {
		for _, index := range []int{0, 1} {
			t.Run(fmt.Sprintf("shard %d", index), func(t *testing.T) {
				path := filepath.Join(t.TempDir(), "deferred-actions.jsonl")
				m := NewManager(Config{Enabled: true, Timeout: time.Hour, MaxPending: 4, MaxPendingPerSession: 4, JournalPath: path})
				held := HeldAction{
					DeferID: "held", ActionID: "action", Surface: SurfaceMCPStdio, SizeBytes: 1,
					ShardIndex: index, ShardSelected: true,
					Authority: AuthoritySnapshot{SessionID: "session"}, Resolve: func(Resolution) {},
				}
				if err := m.Hold(held); err != nil {
					t.Fatal(err)
				}
				check := func() {
					t.Helper()
					pending, err := PendingJournal(path)
					if err != nil || len(pending) != 1 {
						t.Fatalf("pending = %+v, err = %v", pending, err)
					}
					if pending[0].ShardIndex != index || !pending[0].ShardSelected {
						t.Fatalf("recovered shard = %d selected=%t", pending[0].ShardIndex, pending[0].ShardSelected)
					}
				}
				check()
				if err := m.appendJournal(releasePendingEntry(held, SourceOperator)); err != nil {
					t.Fatal(err)
				}
				check()
			})
		}
	})

	t.Run("roundtrip cascade fields", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "deferred-actions.jsonl")
		m := NewManager(Config{Enabled: true, Timeout: time.Hour, MaxPending: 4, MaxPendingPerSession: 4, MaxCascadeDepth: 4, JournalPath: path})
		for _, id := range []string{"a", "b"} {
			if err := m.Hold(HeldAction{
				DeferID:   id,
				ActionID:  id,
				Target:    "tool",
				Surface:   SurfaceMCPStdio,
				SizeBytes: 1,
				Authority: AuthoritySnapshot{SessionID: "s1", SessionIDOriginal: "s1"},
				Resolve:   func(Resolution) {},
			}); err != nil {
				t.Fatalf("Hold(%s): %v", id, err)
			}
		}
		pending, err := PendingJournal(path)
		if err != nil {
			t.Fatalf("PendingJournal: %v", err)
		}
		byID := map[string]HeldAction{}
		for _, held := range pending {
			byID[held.DeferID] = held
		}
		if byID["b"].ParentDeferID != "a" || byID["b"].CascadeDepth != 2 || byID["b"].Linkage != LinkageSessionPendingAncestor {
			t.Fatalf("roundtripped child = %+v", byID["b"])
		}
	})

	t.Run("pre-upgrade entry", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "deferred-actions.jsonl")
		line := `{"defer_id":"legacy","action_id":"legacy-action","state":"deferred_held","authority":{"SessionID":"s1","SessionIDOriginal":"s1"},"timestamp":"2026-07-03T00:00:00Z"}` + "\n"
		if err := os.WriteFile(path, []byte(line), 0o600); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}
		pending, err := PendingJournal(path)
		if err != nil {
			t.Fatalf("PendingJournal: %v", err)
		}
		if len(pending) != 1 || pending[0].CascadeDepth != 0 || pending[0].ParentDeferID != "" || pending[0].Linkage != "" {
			t.Fatalf("pre-upgrade pending = %+v", pending)
		}
	})
}

func TestPendingJournalTerminalEntryBeforeHeldFailsClosed(t *testing.T) {
	path := filepath.Join(t.TempDir(), "deferred-actions.jsonl")
	entries := []journalEntry{
		{
			DeferID:   "denied",
			ActionID:  "denied",
			State:     StateResolvedBlock,
			Source:    SourceCascadeLimit,
			Timestamp: time.Now().UTC(),
		},
		{
			DeferID:   "denied",
			ActionID:  "denied",
			State:     StateHeld,
			Timestamp: time.Now().UTC(),
		},
	}
	var data []byte
	for _, entry := range entries {
		line, err := json.Marshal(entry)
		if err != nil {
			t.Fatalf("Marshal journal entry: %v", err)
		}
		data = append(data, line...)
		data = append(data, '\n')
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if _, err := PendingJournal(path); err == nil || !strings.Contains(err.Error(), "held entry after terminal state") {
		t.Fatalf("PendingJournal error = %v, want held-after-terminal integrity error", err)
	}
}

func TestPendingJournalEmptyMissingMalformedAndLongLine(t *testing.T) {
	pending, err := PendingJournal("")
	if err != nil || pending != nil {
		t.Fatalf("PendingJournal empty = (%+v,%v), want nil nil", pending, err)
	}
	pending, err = PendingJournal(filepath.Join(t.TempDir(), "missing.jsonl"))
	if err != nil || pending != nil {
		t.Fatalf("PendingJournal missing = (%+v,%v), want nil nil", pending, err)
	}
	malformed := filepath.Join(t.TempDir(), "bad.jsonl")
	if err := os.WriteFile(malformed, []byte("{not-json}\n"), 0o600); err != nil {
		t.Fatalf("WriteFile malformed: %v", err)
	}
	if _, err := PendingJournal(malformed); err == nil || !strings.Contains(err.Error(), "parse defer journal") {
		t.Fatalf("PendingJournal malformed error = %v, want parse error", err)
	}
	unknownState := filepath.Join(t.TempDir(), "unknown-state.jsonl")
	line, err := json.Marshal(journalEntry{DeferID: "future", ActionID: "future", State: "future_state", Timestamp: time.Now().UTC()})
	if err != nil {
		t.Fatalf("Marshal unknown state entry: %v", err)
	}
	if err := os.WriteFile(unknownState, append(line, '\n'), 0o600); err != nil {
		t.Fatalf("WriteFile unknown state: %v", err)
	}
	if _, err := PendingJournal(unknownState); err == nil || !strings.Contains(err.Error(), "unknown state") {
		t.Fatalf("PendingJournal unknown state error = %v, want integrity error", err)
	}
	longLine := filepath.Join(t.TempDir(), "long.jsonl")
	if err := os.WriteFile(longLine, []byte(strings.Repeat("x", 1024*1024+1)), 0o600); err != nil {
		t.Fatalf("WriteFile long: %v", err)
	}
	if _, err := PendingJournal(longLine); err == nil || !strings.Contains(err.Error(), "scan defer journal") {
		t.Fatalf("PendingJournal long line error = %v, want scan error", err)
	}
}

func TestAppendJournalFailsClosedOnPathErrors(t *testing.T) {
	parentFile := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(parentFile, []byte("x"), 0o600); err != nil {
		t.Fatalf("WriteFile parent: %v", err)
	}
	m := NewManager(Config{Enabled: true, JournalPath: filepath.Join(parentFile, "journal.jsonl")})
	if err := m.appendJournal(journalEntry{DeferID: "d1"}); err == nil {
		t.Fatal("appendJournal with file parent succeeded, want mkdir error")
	}

	dirPath := t.TempDir()
	m = NewManager(Config{Enabled: true, JournalPath: dirPath})
	if err := m.appendJournal(journalEntry{DeferID: "d1"}); err == nil {
		t.Fatal("appendJournal with directory path succeeded, want open/write error")
	}
}

func TestManagerTimerRace(t *testing.T) {
	m := NewManager(Config{
		Enabled:              true,
		Timeout:              time.Nanosecond,
		MaxPending:           512,
		MaxPendingPerSession: 512,
		MaxCascadeDepth:      512,
		MaxPendingBytes:      1024 * 1024,
	})
	var wg sync.WaitGroup
	for i := 0; i < 128; i++ {
		id := fmt.Sprintf("d%d", i)
		wg.Add(1)
		err := m.Hold(HeldAction{
			DeferID:   id,
			ActionID:  id,
			Target:    "tool",
			SizeBytes: 1,
			Authority: AuthoritySnapshot{SessionID: "s1", SessionIDOriginal: "orig"},
			Resolve: func(Resolution) {
				wg.Done()
			},
		})
		if err != nil {
			wg.Done()
			t.Fatalf("Hold returned error: %v", err)
		}
	}
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(testwait.Deadline(time.Second)):
		t.Fatal("timer resolutions did not complete")
	}
}

func waitResolution(t *testing.T, ch <-chan Resolution) Resolution {
	t.Helper()
	select {
	case res := <-ch:
		return res
	case <-time.After(testwait.Deadline(250 * time.Millisecond)):
		t.Fatal("timed out waiting for deferred resolution")
	}
	return Resolution{}
}

// A duplicate-defer_id rejection must NOT terminalize the live hold it collides
// with: replaying the journal must still recover the original held action.
func TestManagerDuplicateRejectionDoesNotDropLiveHoldOnReplay(t *testing.T) {
	path := filepath.Join(t.TempDir(), "deferred-actions.jsonl")
	m := NewManager(Config{
		Enabled:              true,
		Timeout:              time.Hour,
		MaxPending:           8,
		MaxPendingPerSession: 8,
		MaxPendingBytes:      1024,
		JournalPath:          path,
	})
	base := HeldAction{
		DeferID:   "live-1",
		ActionID:  "live-1",
		Target:    "tool",
		Surface:   SurfaceMCPStdio,
		Method:    "tools/call",
		Reason:    "defer test",
		SizeBytes: 1,
		Authority: AuthoritySnapshot{SessionID: "s1", SessionIDOriginal: "s1"},
		Resolve:   func(Resolution) {},
	}
	if err := m.Hold(base); err != nil {
		t.Fatalf("first Hold: %v", err)
	}
	// The duplicate carries DISTINCT metadata plus caller-supplied lineage, so
	// the test proves recovery kept the ORIGINAL (not the rejection) and that
	// the rejection cannot inject false ancestry into the journal.
	duplicate := base
	duplicate.ActionID = "rejected-attempt"
	duplicate.Target = "rejected-tool"
	duplicate.ParentDeferID = "attacker-parent"
	duplicate.CascadeDepth = 99
	duplicate.Linkage = "attacker-linkage"
	if err := m.Hold(duplicate); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("duplicate Hold error = %v, want duplicate rejection", err)
	}
	pending, err := PendingJournal(path)
	if err != nil {
		t.Fatalf("PendingJournal: %v", err)
	}
	var recovered *HeldAction
	for i := range pending {
		if pending[i].DeferID == "live-1" {
			recovered = &pending[i]
		}
	}
	if recovered == nil {
		t.Fatalf("live hold live-1 was dropped from recovery by the duplicate rejection; pending=%+v", pending)
	}
	if recovered.ActionID != "live-1" || recovered.Target != "tool" {
		t.Fatalf("recovery returned the rejection's metadata, not the live hold: %+v", recovered)
	}
	// The admission-rejection entry must carry no caller-supplied lineage.
	for _, entry := range readJournalEntries(t, path) {
		if entry.State == StateAdmissionRejected {
			if entry.ParentDeferID != "" || entry.CascadeDepth != 0 || entry.Linkage != "" {
				t.Fatalf("admission rejection retained caller-supplied lineage: %+v", entry)
			}
		}
	}
}

// TestResolveApprovalResultReportsAppliedDecision pins that the operator-facing
// result is the terminal decision that was applied, not the one that was asked
// for. The operator API used to echo the approval's own allow while the kill
// switch (or a release gate) had already closed the call, so the operator was
// told a cancelled call had been allowed.
func TestResolveApprovalResultReportsAppliedDecision(t *testing.T) {
	tests := []struct {
		name         string
		input        string
		beforeAllow  func() (func(), bool)
		prepare      func(Resolution) (Resolution, func())
		wantDecision string
		wantSource   string
	}{
		{"approve, nothing objects", config.ActionAllow, func() (func(), bool) { return func() {}, true }, nil, config.ActionAllow, SourceOperator},
		{"approve, kill switch closed it", config.ActionAllow, func() (func(), bool) { return nil, false }, nil, config.ActionBlock, SourceKillSwitch},
		{
			"approve, release gate closed it", config.ActionAllow, func() (func(), bool) { return func() {}, true },
			func(res Resolution) (Resolution, func()) {
				res.FinalDecision = config.ActionBlock
				res.ResolutionSource = SourceUpstreamContract
				return res, nil
			}, config.ActionBlock, SourceUpstreamContract,
		},
		{"deny", config.ActionBlock, nil, nil, config.ActionBlock, SourceOperator},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := NewManager(Config{Enabled: true, Timeout: time.Second})
			var got Resolution
			rp := config.DeferResolutionPolicy{}
			rp.AllowOn.Approval = true
			if err := m.Hold(HeldAction{
				DeferID: "held", ActionID: "held", Target: "tool", SizeBytes: 1,
				Authority:   AuthoritySnapshot{SessionID: "session"},
				RulePolicy:  rp,
				BeforeAllow: tt.beforeAllow,
				Prepare:     tt.prepare,
				Resolve:     func(res Resolution) { got = res },
			}); err != nil {
				t.Fatal(err)
			}
			decision, err := m.ResolveApprovalResult("held", tt.input, SourceOperator)
			if err != nil {
				t.Fatal(err)
			}
			if decision != tt.wantDecision {
				t.Fatalf("reported decision = %q, want %q", decision, tt.wantDecision)
			}
			if got.FinalDecision != decision {
				t.Fatalf("reported %q but the call resolved %q", decision, got.FinalDecision)
			}
			if got.ResolutionSource != tt.wantSource {
				t.Fatalf("resolution source = %q, want %q", got.ResolutionSource, tt.wantSource)
			}
		})
	}
}

func TestManagerUsesLockedJournal(t *testing.T) {
	path := filepath.Join(t.TempDir(), "journal")
	file, err := os.OpenFile(filepath.Clean(path), os.O_CREATE|os.O_APPEND|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	m := NewManager(Config{JournalPath: path})
	m.UseLockedJournal(file)
	m.fileSync = func(got *os.File) error {
		if got != file {
			t.Fatal("reopened the journal instead of using its locked handle")
		}
		return got.Sync()
	}
	if err := m.RecordRestartRecovery(HeldAction{DeferID: "one"}); err != nil {
		t.Fatal(err)
	}
	// A failed handle must never cause a second open by pathname.
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	if err := RecordRestartRecoveryJournal(file, HeldAction{DeferID: "two"}); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("closed handle: %v", err)
	}
}

func TestLockedJournalAppendsAfterUnterminatedRow(t *testing.T) {
	path := filepath.Join(t.TempDir(), "journal")
	const rows = `{"defer_id":"one","action_id":"a","state":"deferred_held"}` + "\n" +
		`{"defer_id":"two","action_id":"b","state":"deferred_held"}`
	if err := os.WriteFile(path, []byte(rows), 0o600); err != nil {
		t.Fatal(err)
	}
	file, err := os.OpenFile(filepath.Clean(path), os.O_APPEND|os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	pending, err := ReadPendingJournal(file)
	if err != nil || len(pending) != 2 {
		t.Fatalf("pending=%d, err=%v", len(pending), err)
	}
	for _, held := range pending {
		if err := RecordRestartRecoveryJournal(file, held); err != nil {
			t.Fatal(err)
		}
	}
	// The next start must still be able to read every row.
	if pending, err := PendingJournal(path); err != nil || len(pending) != 0 {
		t.Fatalf("after recovery pending=%d, err=%v", len(pending), err)
	}
	data, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(data), rows+"\n") || strings.Count(string(data), "\n") != 4 {
		t.Fatalf("journal = %q", data)
	}
}

func TestJournalPartialWriteStopsFurtherAppends(t *testing.T) {
	for _, tc := range []struct {
		name, row string
		wantErr   error
	}{
		{"fragment", "{}\n", os.ErrClosed},
		{"delimiter only", "\n{}\n", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "journal")
			file, err := os.OpenFile(filepath.Clean(path), os.O_CREATE|os.O_APPEND|os.O_RDWR, 0o600)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = file.Close() }()
			m := NewManager(Config{JournalPath: path})
			m.UseLockedJournal(file)
			held := HeldAction{DeferID: "late", ActionID: "call"}
			if tc.row[0] == '\n' {
				// The previous append lost only its final newline.
				if _, err := file.WriteString(`{"state":"deferred_held","defer_id":"late","action_id":"call"}`); err != nil {
					t.Fatal(err)
				}
			}
			if err := m.writeJournalRow(shortJournalWriter{file, 1}, journalEntry{}, []byte(tc.row)); !errors.Is(err, io.ErrShortWrite) {
				t.Fatalf("partial write: %v", err)
			}
			if err := m.RecordRestartRecovery(held); !errors.Is(err, tc.wantErr) {
				t.Fatalf("append after partial write: %v", err)
			}
			if tc.wantErr == nil {
				if pending, err := PendingJournal(path); err != nil || len(pending) != 0 {
					t.Fatalf("pending=%d after correction: %v", len(pending), err)
				}
			}
		})
	}
}

type shortJournalWriter struct {
	file *os.File
	n    int
}

func (w shortJournalWriter) Write(p []byte) (int, error) {
	n, err := w.file.Write(p[:w.n])
	return n, errors.Join(err, io.ErrShortWrite)
}

// A failed allow can still leave a complete row. The refusal must be able to
// reopen it, or a restart would treat the blocked call as already released.
func TestJournalMissingNewlineKeepsRefusedReleasePending(t *testing.T) {
	path := filepath.Join(t.TempDir(), "journal")
	file, err := os.OpenFile(filepath.Clean(path), os.O_CREATE|os.O_APPEND|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	m := NewManager(Config{JournalPath: path})
	m.UseLockedJournal(file)
	held := HeldAction{DeferID: "one", ActionID: "call", AfterJournal: func(Resolution) error {
		return errors.New("corrective receipt failed")
	}}
	if err := m.appendJournal(journalEntryFromHeld(held, StateHeld, "")); err != nil {
		t.Fatal(err)
	}
	row, err := json.Marshal(journalEntryFromHeld(held, StateResolvedAllow, SourceApproval))
	if err != nil {
		t.Fatal(err)
	}
	if err := m.writeJournalRow(shortJournalWriter{file, len(row)}, journalEntryFromHeld(held, StateResolvedAllow, SourceApproval), append(row, '\n')); !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("short write: %v", err)
	}
	if _, err := PendingJournal(path); err == nil || !strings.Contains(err.Error(), "never confirmed") {
		t.Fatalf("read an unconfirmed allow as released: %v", err)
	}
	if res := m.blockLateRelease(&held, Resolution{FinalDecision: config.ActionAllow}, ReasonReleaseNotJournaled); res.FinalDecision != config.ActionBlock {
		t.Fatalf("resolution = %+v", res)
	}
	if pending, err := PendingJournal(path); err != nil || len(pending) != 1 {
		t.Fatalf("after refusal pending=%d, err=%v", len(pending), err)
	}
}

// When storage rejects both corrections, no later append may finish the allow
// row for the refused call. A restart must refuse the journal instead.
func TestJournalUnconfirmedAllowBlocksOtherAppends(t *testing.T) {
	path := filepath.Join(t.TempDir(), "journal")
	file, err := os.OpenFile(filepath.Clean(path), os.O_CREATE|os.O_APPEND|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	m := NewManager(Config{JournalPath: path})
	m.UseLockedJournal(file)
	refused := HeldAction{DeferID: "one", ActionID: "call"}
	other := HeldAction{DeferID: "two", ActionID: "other"}
	for _, held := range []HeldAction{refused, other} {
		if err := m.appendJournal(journalEntryFromHeld(held, StateHeld, "")); err != nil {
			t.Fatal(err)
		}
	}
	allow := journalEntryFromHeld(refused, StateResolvedAllow, SourceApproval)
	row, err := json.Marshal(allow)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.writeJournalRow(shortJournalWriter{file, len(row)}, allow, append(row, '\n')); !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("short write: %v", err)
	}
	m.cfg.JournalWriteGuard = func(func() error) error { return errors.New("disk full") }
	if res := m.blockLateRelease(&refused, Resolution{FinalDecision: config.ActionAllow}, ReasonReleaseNotJournaled); res.FinalDecision != config.ActionBlock {
		t.Fatalf("resolution = %+v", res)
	}
	m.cfg.JournalWriteGuard = nil

	if err := m.RecordRestartRecovery(other); !errors.Is(err, errUnconfirmedAllow) {
		t.Fatalf("unrelated append after unconfirmed allow: %v", err)
	}
	if pending, err := PendingJournal(path); err == nil || !strings.Contains(err.Error(), "never confirmed") {
		t.Fatalf("restart read the refused call as released: pending=%d, err=%v", len(pending), err)
	}
	// Once the refused call's own correction lands, other holds can continue.
	for _, held := range []HeldAction{refused, other} {
		if err := m.RecordRestartRecovery(held); err != nil {
			t.Fatal(err)
		}
	}
	if pending, err := PendingJournal(path); err != nil || len(pending) != 0 {
		t.Fatalf("after correction pending=%d, err=%v", len(pending), err)
	}
}

// A complete corrective row on a locked journal supersedes the unconfirmed allow
// even if that correction loses only its own trailing newline.
func TestJournalUnconfirmedAllowClearsOnUnterminatedCorrection(t *testing.T) {
	refused := HeldAction{DeferID: "one", ActionID: "call"}
	other := HeldAction{DeferID: "two", ActionID: "other"}
	for _, tc := range []struct {
		name        string
		correction  func() journalEntry
		wantPending int
	}{
		{
			name: "refusal pending without newline",
			correction: func() journalEntry {
				e := journalEntryFromHeld(refused, StateAdmissionRejected, SourceCancel)
				e.RefusalPending = true
				return e
			},
			wantPending: 1,
		},
		{
			name: "resolved block without newline",
			correction: func() journalEntry {
				return journalEntryFromHeld(refused, StateResolvedBlock, SourceCancel)
			},
			wantPending: 0,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "journal")
			file, err := os.OpenFile(filepath.Clean(path), os.O_CREATE|os.O_APPEND|os.O_RDWR, 0o600)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = file.Close() }()
			m := NewManager(Config{JournalPath: path})
			m.UseLockedJournal(file)
			for _, held := range []HeldAction{refused, other} {
				if err := m.appendJournal(journalEntryFromHeld(held, StateHeld, "")); err != nil {
					t.Fatal(err)
				}
			}
			allow := journalEntryFromHeld(refused, StateResolvedAllow, SourceApproval)
			allowRow, err := json.Marshal(allow)
			if err != nil {
				t.Fatal(err)
			}
			if err := m.writeJournalRow(shortJournalWriter{file, len(allowRow)}, allow, append(allowRow, '\n')); !errors.Is(err, io.ErrShortWrite) {
				t.Fatalf("short allow write: %v", err)
			}
			corr := tc.correction()
			corrRow, err := json.Marshal(corr)
			if err != nil {
				t.Fatal(err)
			}
			corrData := append(append([]byte{'\n'}, corrRow...), '\n')
			if err := m.writeJournalRow(shortJournalWriter{file, len(corrData) - 1}, corr, corrData); !errors.Is(err, io.ErrShortWrite) {
				t.Fatalf("short correction write: %v", err)
			}
			if err := m.RecordRestartRecovery(other); err != nil {
				t.Fatalf("unrelated append after unterminated correction: %v", err)
			}
			pending, err := PendingJournal(path)
			if err != nil || len(pending) != tc.wantPending {
				t.Fatalf("pending=%d, err=%v, want %d", len(pending), err, tc.wantPending)
			}
		})
	}
}
