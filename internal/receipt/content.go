// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package receipt

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"github.com/luckyPipewrench/pipelock/internal/receiptcontent"
	"github.com/luckyPipewrench/pipelock/internal/recorder"
	"github.com/luckyPipewrench/pipelock/internal/scanner"
	"github.com/luckyPipewrench/pipelock/internal/session"
)

// ActionReceiptContentKind is the content-boundary kind of a signed v1 action
// receipt as written to the recorder.
const ActionReceiptContentKind = "pipelock.action_receipt.v1"

const (
	cContent    = receiptcontent.Content
	cIdentity   = receiptcontent.Identity
	cGenerated  = receiptcontent.Generated
	cEnum       = receiptcontent.Enum
	cProvenID   = receiptcontent.ProvenID
	cDynamic    = receiptcontent.Dynamic
	cRunSession = receiptcontent.RunSession
	// A policy hash this process computed from its configuration is a
	// generated digest; an override a caller chose stays content.
	cComputedDigest = receiptcontent.ComputedDigest
)

// actionReceiptProducer is the only capability that may exclude the
// emitter's own generated fields from a v1 receipt projection. It is
// unexported: other packages can project a v1 receipt only as unproven.
var actionReceiptProducer = receiptcontent.Register(receiptcontent.Schema{
	Kind:   ActionReceiptContentKind,
	Fields: actionReceiptFields(),
	FixedValues: map[string][]string{
		"action_record.transport": {"proxy", "fetch", "forward", "connect", "intercept", "websocket", "mcp_http", "mcp_stdio", "reverse", sessionControlTransport},
		"action_record.target":    {sessionOpenTarget, sessionHeartbeatTarget, sessionCloseTarget},
		// The unattributed-agent sentinel. Operators cannot configure it as an
		// agent name, so the text is always Pipelock's own.
		"action_record.actor": {anonymousAgent},
		// Layer names are Pipelock's decision labels. A name missing from this
		// list stays a client fragment: the list only spends search work, it
		// never removes a value from any view.
		"action_record.layer":  receiptLayerNames,
		"action_record.method": standardHTTPMethods,
	},
	Enums: actionReceiptEnums,
	Outer: actionReceiptOuter,
})

var standardHTTPMethods = receiptcontent.StandardHTTPMethods()

// actionReceiptEnums are the closed vocabularies of a v1 receipt. A value
// outside its list is still scanned as content.
var actionReceiptEnums = map[string][]string{
	"action_record.action_type":       actionTypeNames(),
	"action_record.side_effect_class": {string(SideEffectNone), string(SideEffectExternalRead), string(SideEffectExternalWrite), string(SideEffectFinancial), string(SideEffectPhysical)},
	"action_record.reversibility":     {string(ReversibilityFull), string(ReversibilityCompensatable), string(ReversibilityIrreversible), string(ReversibilityUnknown)},
	"action_record.verdict":           {"block", "allow", "warn", "ask", "strip", "forward", "defer"},
	"action_record.decision_phase":    {DecisionPhaseIntent, DecisionPhaseOutcome, DecisionPhaseDefer, DecisionPhaseResolution},
	"action_record.session_control.kind": {
		string(SessionControlOpen), string(SessionControlHeartbeat), string(SessionControlClose),
	},
	// Taint and authority labels are decision codes Pipelock derives, never
	// caller text; a value outside these lists is still scanned as content.
	// Each fragment-search candidate costs a full detector call, so these
	// constants must not multiply the search.
	"action_record.session_taint_level": {"trusted", "internal_generated", "allowlisted_reference", "external_low_risk", "external_untrusted", "external_hostile"},
	"action_record.authority_kind":      {"unknown", "external", "policy", "user_broad", "user_exact", "operator_override"},
	"action_record.taint_decision":      {"allow", "warn", "ask", "block"},
	"action_record.taint_decision_reason": {
		"taint_safe_read_only_action", "trusted_or_allowlisted_context", "taint_permissive_observe_only",
		"sensitive_action_after_hostile_external_exposure", "fail_safe_low_confidence_read_after_untrusted_exposure",
		"protected_write_after_untrusted_external_exposure", "elevated_write_after_untrusted_external_exposure",
		"mutating_exec_after_untrusted_external_exposure", "secret_use_after_untrusted_external_exposure",
		"external_publish_after_untrusted_external_exposure", "mutating_network_after_untrusted_external_exposure",
		"no_taint_escalation_required", "http_effect_unknown_after_untrusted_exposure",
		"external_publish_observed_after_untrusted_exposure",
	},
	// The request method comes from the client; only the standard methods
	// are a known vocabulary.
	"action_record.method":                      standardHTTPMethods,
	"action_record.recent_taint_sources[].kind": receiptcontent.StandardTaintSourceKinds(),
	"action_record.shield.pipeline":             receiptcontent.StandardShieldPipelines(),
}

// anonymousAgent is the agent name Pipelock records for a request that names
// no agent (see edition.ExtractAgent). Configuration reserves it.
const anonymousAgent = "anonymous"

// receiptLayerNames are the decision layers Pipelock writes into receipts:
// scanner names and the proxy's own block and outcome layers.
var receiptLayerNames = []string{
	"outcome", "receipt_emission_failed", "receipt_emission", "core_dlp", "core_ssrf", "core_response",
	"dlp", "body_dlp", "header_dlp", "dlp_header", "denial_of_wallet", "parser", "scheme", "length",
	"ssrf", "ssrf_metadata", "allowlist", "blocklist", "domain_block", "ratelimit", "entropy",
	"subdomain_entropy", "databudget", "budget", "path_traversal", "crlf_injection", "context",
	"mcp_tool_scanning", "mcp_tool_scan", "mcp_response_scan", "mcp_input_scanning", "mcp_input_scan",
	"mcp_contract", "mcp_transport_admission", "response_scan", "response_scan_error", "response_size",
	"response_decision", "cross_request", "media_policy", "kill_switch", "ws_protocol",
	"tls_response_blocked", "tls_authority_mismatch", "taint_policy", "browser_shield", "browser_cache",
	"shield_oversize", "shield_uninspectable", "authenticated_artifact", "unscannable_passthrough",
	"a2a_header", "a2a_response", "a2a_card_signature", "a2a_card_drift", "session_close",
	"session_capacity", "session_deny", "identity_reload", "git_protection", "contract", "authority",
	"request_policy", "mediation_envelope", "credential_audience_receipt", "issuer_allow_receipt",
	"dlp_credential_audience_allow", "dlp_issuer_cookie_allow", "airlock", "address_protection",
	"adaptive_enforcement", "canary", "guard", "scanner", "evidence_selfaudit_violation",
}

// groupGateProducer is the group opener's capability for its gate entries.
var groupGateProducer = receiptcontent.Register(receiptcontent.Schema{
	Kind:   recorder.GroupGateContentKind,
	Fields: recorder.GroupGateFields(),
	Outer:  recorder.GroupGateOuter,
})

// transcriptRootProducer classifies a transcript root. Every value is the
// emitter's own chain state except the session handle, whose operator base is
// an identity.
var transcriptRootProducer = receiptcontent.Register(receiptcontent.Schema{
	Kind: "pipelock.transcript_root.v1",
	Fields: map[string]receiptcontent.Class{
		"session_id":    cRunSession,
		"final_seq":     cGenerated,
		"root_hash":     cGenerated,
		"receipt_count": cGenerated,
		"start_time":    cGenerated,
		"end_time":      cGenerated,
	},
	Outer: transcriptRootOuter,
})

// transcriptRootOuter derives a root's mirror. It no longer embeds the root
// hash prefix: generated values never enter mirror text.
func transcriptRootOuter(detail []byte) (receiptcontent.Outer, error) {
	var root TranscriptRoot
	if err := json.Unmarshal(detail, &root); err != nil {
		return receiptcontent.Outer{}, fmt.Errorf("decode transcript root mirror fields: %w", err)
	}
	return receiptcontent.Outer{
		Type:      recorder.TranscriptRootEntryType,
		EventKind: recorder.TranscriptRootEntryType,
		Summary:   fmt.Sprintf("transcript_root: %d receipts", root.ReceiptCount),
	}, nil
}

func actionTypeNames() []string {
	out := make([]string, 0, len(allActionTypes))
	for t := range allActionTypes {
		out = append(out, string(t))
	}
	return out
}

// actionReceiptFields classifies every JSON path of a v1 receipt. Generated
// fields are stamped by the emitter or derived from its own key and chain
// state and never come from EmitOpts. Identity fields are pairing handles:
// a hit rejects the receipt instead of collapsing identities into one marker.
// TestActionReceiptSchemaCoversEveryField fails when a field is unclassified.
func actionReceiptFields() map[string]receiptcontent.Class {
	f := map[string]receiptcontent.Class{
		"version":       cGenerated,
		"signature":     cGenerated,
		"signer_key":    cGenerated,
		"ext":           cDynamic,
		"ext.*":         cContent,
		"action_record": cContent,
	}
	ar := func(path string, c receiptcontent.Class) { f["action_record."+path] = c }
	for path, c := range map[string]receiptcontent.Class{
		"version":                             cGenerated,
		"action_id":                           cProvenID,
		"parent_action_id":                    cProvenID,
		"action_type":                         cEnum,
		"timestamp":                           cGenerated,
		"principal":                           cContent,
		"actor":                               cContent,
		"target":                              cContent,
		"intent":                              cContent,
		"side_effect_class":                   cEnum,
		"reversibility":                       cEnum,
		"policy_hash":                         cComputedDigest,
		"verdict":                             cEnum,
		"decision_phase":                      cEnum,
		"defer_id":                            cProvenID,
		"resolution_policy":                   cContent,
		"resolution_source":                   cContent,
		"session_id":                          cIdentity,
		"session_id_original":                 cIdentity,
		"session_taint_level":                 cEnum,
		"session_contaminated":                cContent,
		"recent_taint_sources":                cContent,
		"recent_taint_sources[]":              cContent,
		"recent_taint_sources[].url":          cContent,
		"recent_taint_sources[].kind":         cEnum,
		"recent_taint_sources[].level":        receiptcontent.AuthoredScalar,
		"recent_taint_sources[].timestamp":    receiptcontent.AuthoredScalar,
		"recent_taint_sources[].receipt_id":   cIdentity,
		"recent_taint_sources[].match_reason": cContent,
		"session_task_id":                     receiptcontent.ProvenTaskID,
		"session_task_label":                  cContent,
		"authority_kind":                      cEnum,
		"taint_decision":                      cEnum,
		"taint_decision_reason":               cEnum,
		"task_override_applied":               cContent,
		"contract_winning_source":             cContent,
		"contract_live_verdict":               cContent,
		"contract_rule_id":                    cContent,
		"active_manifest_hash":                cComputedDigest,
		"contract_hash":                       cComputedDigest,
		"contract_selector_id":                cContent,
		"contract_generation":                 cContent,
		"transport":                           cContent,
		"method":                              cEnum,
		"layer":                               cContent,
		// The pattern is free text Pipelock formats per decision (an outcome
		// line interpolates status, size and reason). It is scanned alone, in
		// the structured projection and in the joined values, but does not
		// multiply the fragment search.
		"pattern":                       receiptcontent.Standalone,
		"severity":                      cContent,
		"request_id":                    receiptcontent.ProvenRequestID,
		"chain_prev_hash":               cGenerated,
		"chain_seq":                     cGenerated,
		"run_nonce":                     cGenerated,
		"key_transition":                cGenerated,
		"venue":                         cContent,
		"jurisdiction":                  cContent,
		"rulebook_id":                   cContent,
		"remedy_class":                  cContent,
		"contestation_window":           cContent,
		"redaction":                     cContent,
		"redaction.profile":             cContent,
		"redaction.provider":            cContent,
		"redaction.parser":              cContent,
		"redaction.total_redactions":    cContent,
		"redaction.by_class":            cDynamic,
		"redaction.by_class.*":          cContent,
		"redaction.cache_boundary_kept": cContent,
		"shield":                        cContent,
		"session_control":               cContent,
		"session_control.kind":          cEnum,
		"session_control.open":          cContent,
		"session_control.heartbeat":     cContent,
		"session_control.close":         cContent,
		// The recorder session embeds the operator's session base; it is a
		// pairing identity, validated at acquisition and never redacted. Only
		// the base is projected; the proven run suffix is generated.
		"session_control.open.recorder_session":   cRunSession,
		"session_control.open.policy_hash":        cComputedDigest,
		"session_control.open.heartbeat_seconds":  cContent,
		"session_control.open.genesis_anchor_log": cContent,
		"session_control.open.contained_uid":      cContent,
		"session_control.close.close_reason":      cContent,
	} {
		ar(path, c)
	}
	for _, list := range []string{"delegation_chain", "data_classes_in", "data_classes_out", "contract_policy_sources", "precedent_refs"} {
		ar(list, cContent)
		ar(list+"[]", cContent)
	}
	ar("shield.pipeline", cEnum)
	for _, name := range []string{
		"total_rewrites", "extension_probes", "tracking_beacons", "agent_traps",
		"fingerprint_shim_injected", "svg_foreign_objects", "svg_event_handlers", "svg_external_references",
		"svg_hidden_text", "svg_animation_injections", "body_bytes", "scanned_bytes", "partial",
		"adaptive_signals_recorded", "adaptive_signal_max_per_body",
	} {
		ar("shield."+name, receiptcontent.AuthoredScalar)
	}
	// Session-control nonces, chain heads, counters and the posture binding
	// are generated by the emitter or by the verified posture capsule it was
	// configured with; none comes from EmitOpts.
	for _, name := range []string{
		"run_nonce", "open_nonce", "signer_key_epoch", "chain_open_seq", "prior_chain_head",
		"prior_chain_seq", "genesis_hash", "genesis_anchor_head", "posture_capsule_sha256", "posture_signer_key_id",
		"containment_nonce", "group_binding",
	} {
		ar("session_control.open."+name, cGenerated)
	}
	for _, name := range []string{
		"run_nonce", "open_nonce", "beat", "chain_head", "chain_seq_head", "heartbeat_time",
		"fsync_errors_gated", "durability_blocks",
	} {
		ar("session_control.heartbeat."+name, cGenerated)
	}
	for _, name := range []string{
		"run_nonce", "open_nonce", "final_seq", "root_hash", "receipt_count",
		"fsync_errors_gated", "durability_blocks",
	} {
		ar("session_control.close."+name, cGenerated)
	}
	return f
}

// actionReceiptOuter derives the recorder mirror fields of a v1 receipt from
// its exact detail. It reads only Enum and Content values, never a generated
// field, so the mirror cannot reintroduce generated detector input.
func actionReceiptOuter(detail []byte) (receiptcontent.Outer, error) {
	var d struct {
		ActionRecord struct {
			ActionType ActionType `json:"action_type"`
			Verdict    string     `json:"verdict"`
			Transport  string     `json:"transport"`
		} `json:"action_record"`
	}
	if err := json.Unmarshal(detail, &d); err != nil {
		return receiptcontent.Outer{}, fmt.Errorf("decode action receipt mirror fields: %w", err)
	}
	ar := d.ActionRecord
	return receiptcontent.Outer{
		Type:      recorderEntryType,
		EventKind: string(ar.ActionType),
		Transport: ar.Transport,
		Summary:   fmt.Sprintf("receipt: %s %s %s", ar.Verdict, ar.ActionType, ar.Transport),
	}, nil
}

// ErrRetainedContent means configuration content that every receipt of an
// emitter carries (principal, actor, policy hash, recorder session) trips the
// recorder's receipt detector. It is a configuration refusal raised at
// activation or reload, never a per-request refusal.
var ErrRetainedContent = errors.New("receipt content: configuration content trips the receipt detector")

// validateRetainedContent scans the content every receipt of this emitter
// carries as one joint projection, with the same union of views and the
// recorder's own receipt detector that emission uses. The template is a
// session_open receipt, which carries every retained field at once.
func validateRetainedContent(rec *recorder.Recorder, principal, actor, policyHash, session string) error {
	if rec.ReceiptDetector() == nil {
		return nil
	}
	tmpl := Receipt{Version: ReceiptVersion, ActionRecord: ActionRecord{
		Version: ActionRecordVersion, ActionType: ActionRead, Principal: principal, Actor: actor, PolicyHash: policyHash,
		SideEffectClass: SideEffectNone, Reversibility: ReversibilityFull, Verdict: "allow", Transport: sessionControlTransport,
		Target:         sessionOpenTarget,
		SessionControl: &SessionControl{Kind: SessionControlOpen, Open: &SessionOpen{RecorderSession: session, PolicyHash: policyHash}},
	}}
	raw, err := json.Marshal(tmpl)
	if err != nil {
		return fmt.Errorf("%w: marshal template: %w", ErrRetainedContent, err)
	}
	rep, cs, err := rec.ScanReceiptContent(context.Background(), actionReceiptProducer, raw)
	if err == nil && cs == nil {
		err = rep.Err()
	}
	if err != nil {
		// The rejection names the field path and pattern, never the value.
		return fmt.Errorf("%w: %w", ErrRetainedContent, err)
	}
	return nil
}

// ValidateConfigHash checks a reloaded policy hash together with this
// emitter's retained content before UpdateConfigHash publishes it.
func (e *Emitter) ValidateConfigHash(hash string) error {
	if e == nil {
		return nil
	}
	return validateRetainedContent(e.recorder, e.principal, e.actor, hash, e.session)
}

// contentRecord builds every field of an action record that does not depend
// on chain state. The emitter adds only generated stamps under its chain lock.
func (e *Emitter) contentRecord(opts EmitOpts, actionType ActionType, sideEffect SideEffectClass, reversibility Reversibility, policyHash string) ActionRecord {
	// Retain source context in the unsigned template until content scanning
	// establishes its redaction obligations. Copy before reducing the URLs
	// so receipt retention cannot mutate the session's live taint state.
	sources := append([]session.TaintSourceRef(nil), opts.RecentTaintSources...)
	return ActionRecord{
		Version:               ActionRecordVersion,
		ActionID:              opts.ActionID,
		ParentActionID:        opts.ParentActionID,
		ActionType:            actionType,
		Principal:             e.principal,
		Actor:                 e.actorLabel(opts),
		DelegationChain:       nil, // Populated when delegation tracking ships
		Target:                opts.Target,
		SideEffectClass:       sideEffect,
		Reversibility:         reversibility,
		PolicyHash:            policyHash,
		Verdict:               NormalizeVerdict(opts.Verdict),
		DecisionPhase:         opts.DecisionPhase,
		DeferID:               opts.DeferID,
		ResolutionPolicy:      opts.ResolutionPolicy,
		ResolutionSource:      opts.ResolutionSource,
		SessionID:             opts.SessionID,
		SessionIDOriginal:     opts.SessionIDOriginal,
		SessionTaintLevel:     opts.SessionTaintLevel,
		SessionContaminated:   opts.SessionContaminated,
		RecentTaintSources:    sources,
		SessionTaskID:         opts.SessionTaskID,
		SessionTaskLabel:      opts.SessionTaskLabel,
		AuthorityKind:         opts.AuthorityKind,
		TaintDecision:         opts.TaintDecision,
		TaintDecisionReason:   opts.TaintDecisionReason,
		TaskOverrideApplied:   opts.TaskOverrideApplied,
		ContractWinningSource: opts.ContractWinningSource,
		ContractLiveVerdict:   opts.ContractLiveVerdict,
		ContractPolicySources: append([]string(nil), opts.ContractPolicySources...),
		ContractRuleID:        opts.ContractRuleID,
		ActiveManifestHash:    opts.ActiveManifestHash,
		ContractHash:          opts.ContractHash,
		ContractSelectorID:    opts.ContractSelectorID,
		ContractGeneration:    opts.ContractGeneration,
		Transport:             opts.Transport,
		Method:                opts.Method,
		Layer:                 opts.Layer,
		Pattern:               opts.PromptInjectionPattern(opts.Pattern),
		Severity:              opts.Severity,
		Redaction:             redactionSummaryFromReport(opts.RedactionProfile, opts.RedactionReport),
		Shield:                cloneShieldSummary(opts.Shield),
		RequestID:             opts.RequestID,
	}
}

// contentProducer retains the emitter's fixed configuration without treating
// a per-request Agent override as fixed. Exact matching makes an override
// that differs from the configured actor a fragment candidate.
func (e *Emitter) contentProducer() *receiptcontent.Producer {
	if e.receiptProducer != nil {
		return e.receiptProducer
	}
	return actionReceiptProducer
}

// scanActionContent scans the unsigned template with the recorder's receipt
// detector. Redactable content values (never identities or member names) are
// sanitized before signing and the template is scanned again; anything still
// flagged is a typed content rejection that leaves the chain untouched.
func (e *Emitter) scanActionContent(ctx context.Context, tmpl Receipt) (Receipt, *recorder.ContentScan, error) {
	// Text that reduction drops is never signed. It matters only as context: it
	// can mark a value as a secret on its own. Check the whole template for that
	// once. If nothing is flagged, reduce it now, so the full scan below, with its
	// search for a secret split between fields, reads exactly what is signed.
	reduced := tmpl
	reduced.ActionRecord.RecentTaintSources = slices.Clone(tmpl.ActionRecord.RecentTaintSources)
	if reduceActionTargets(&reduced.ActionRecord) {
		raw, err := json.Marshal(tmpl)
		if err != nil {
			return tmpl, nil, fmt.Errorf("marshal receipt content template: %w", err)
		}
		if e.recorder.ReceiptContextClean(ctx, e.contentProducer(), raw) {
			tmpl = reduced
		}
	}
	redactedOnce := false
	for {
		raw, err := json.Marshal(tmpl)
		if err != nil {
			return tmpl, nil, fmt.Errorf("marshal receipt content template: %w", err)
		}
		rep, cs, err := e.recorder.ScanReceiptContent(ctx, e.contentProducer(), raw)
		if err != nil {
			return tmpl, cs, err
		}
		if cs != nil {
			if reduceActionTargets(&tmpl.ActionRecord) {
				continue // Bind the scan to the exact reduced template.
			}
			return tmpl, cs, nil
		}
		if redactedOnce || !rep.Redactable() {
			return tmpl, nil, rep.Err()
		}
		det := e.recorder.ReceiptDetector()
		clean := func(text string) bool { return det(ctx, text).Clean }
		paths := make([]string, 0, len(rep.Findings))
		contextualPaths := make(map[string]bool)
		for _, f := range rep.Findings {
			paths = append(paths, f.Paths...)
			if f.Contextual {
				for _, path := range f.Paths {
					contextualPaths[path] = true
				}
			}
		}
		redacted, err := actionReceiptProducer.RedactValues(raw, paths, func(path, value string) string {
			if contextualPaths[path] {
				return redactedTarget
			}
			if path == "action_record.target" {
				return sanitizeSignedTarget(value, clean)
			}
			return redactedTarget
		})
		if err != nil {
			return tmpl, nil, err
		}
		var next Receipt
		if err := json.Unmarshal(redacted, &next); err != nil {
			return tmpl, nil, fmt.Errorf("decode redacted receipt content template: %w", err)
		}
		tmpl = next
		redactedOnce = true
	}
}

// IsContentScanCanceled reports whether the caller abandoned receipt content
// inspection before append.
func IsContentScanCanceled(err error) bool {
	return errors.Is(err, scanner.ErrTextDLPIncomplete) &&
		(errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded))
}

// reduceActionTargets removes URL content only after keyword-dependent
// findings have established which values must remain redacted.
func reduceActionTargets(record *ActionRecord) bool {
	changed := false
	reduce := func(value *string) {
		next := sanitizeSignedTarget(*value, nil)
		changed = changed || next != *value
		*value = next
	}
	reduce(&record.Target)
	for i := range record.RecentTaintSources {
		reduce(&record.RecentTaintSources[i].URL)
	}
	return changed
}
